"""Real Gen5 signing APDUs in Speculos. Public emulator seed, never hardware."""
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
from ledgered.devices import Devices
from ragger.backend.speculos import SpeculosBackend
from ragger.navigator import TouchNavigator, NavInsID
from ragger.error import ExceptionRAPDU
from elftools.elf.elffile import ELFFile

from app_client import AppClient, CLA
from raw_apdu import connection, send, receive
from test_shrincs import assert_status
from test_wallet import PUBLIC_SEED, PROFILE, ORACLE, approve_creation
from test_wallet_restart import persistent_backend

ROOT = Path(__file__).resolve().parents[2]
APP = Path(os.environ.get("SIGNING_APP", str(ROOT / "artifacts/signing-lab.elf")))
FAULT_APP = ROOT / "artifacts/signing-faults.elf"
DEVICE = Devices.get_by_name("apex_p")


def test_isolated_install_namespace():
    for app in (APP, FAULT_APP):
        with app.open("rb") as source:
            elf = ELFFile(source)
            symbols = elf.get_section_by_name(".symtab")
            symbol = symbols.get_symbol_by_name("install_parameters")[0]
            section = elf.get_section(symbol["st_shndx"])
            offset = symbol["st_value"] - section["sh_addr"]
            data = section.data()[offset:offset + symbol["st_size"]]
            tags = {}
            while data:
                tag, length = data[:2]
                assert length < 128 and tag not in tags
                tags[tag], data = data[2:2+length], data[2+length:]
            label = b"\0quip.network/SHRINCS/SIGN-LAB/v1\0"
            # Final zero is the regular-path placeholder, outside SLIP21 length.
            assert tags[4] == bytes([8, 0x80 | (len(label)-1)]) + label
            assert elf.get_section_by_name("ledger.app_flags").data().strip(b"\0\n") == b"0x200"


@pytest.fixture
def setup():
    with SpeculosBackend(APP, DEVICE, args=["--seed", "hex:" + PUBLIC_SEED.hex()]) as backend:
        yield AppClient(backend), backend, TouchNavigator(backend, DEVICE)


def approve_sign(client, backend, navigator, token, commitment, digest):
    with client.sign_finalize(token):
        backend.wait_for_text_on_screen("Sign SHRINCS digest?")
        screen = "".join(e.get("text", "") for e in backend._client.get_current_screen_content()["events"])
        joined = "".join(screen.split())
        assert commitment.hex() in joined
        assert digest.hex() in joined
        assert "Opaquedigest,32bytes" in joined
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
    assert backend.last_async_response.status == 0x9000
    return client.sign_metadata(token, backend.last_async_response.data)


def verified_output(tmp_path, commitment, digest, envelope, leaf):
    path = tmp_path / f"signature-{leaf}.bin"
    path.write_bytes(envelope)
    command = [str(ORACLE), "--verify", commitment.hex(), digest.hex(), str(path)]
    assert subprocess.check_output(command, text=True).strip() == str(leaf)
    changed = bytearray(envelope)
    changed[-1] ^= 1
    path.write_bytes(changed)
    assert subprocess.run(command, check=False).returncode != 0
    path.write_bytes(envelope)
    wrong = [str(ORACLE), "--verify", commitment.hex(), (bytes([255])*32).hex(), str(path)]
    assert subprocess.run(wrong, check=False).returncode != 0
    if directory := os.environ.get("SIGNING_OUTPUT"):
        out = Path(directory)
        name = f"{commitment.hex()}-{leaf}-{digest.hex()}.bin"
        (out/name).write_bytes(envelope)
        with (out/"outputs.jsonl").open("a") as stream:
            stream.write(json.dumps({"commitment":commitment.hex(),"digest":digest.hex(),"leaf":leaf,
                                    "bytes":len(envelope),"sha256":hashlib.sha256(envelope).hexdigest(),
                                    "file":name,"verification":"host Rust shared implementation"})+"\n")


def test_discovery_and_invalid_commands(setup):
    client, backend, _ = setup
    assert client.name() == "hashsigs-ledger-signing-lab"
    assert client.info()["capabilities"] == 7
    for ins in [0x40, 0x42, 0x43]:
        assert_status(0x6A86, lambda: backend.exchange(cla=CLA, ins=ins, p1=1))
        assert_status(0x6A80, lambda: backend.exchange(cla=CLA, ins=ins, data=b"bad"))
    for ins in [0x41, 0xf6, 0xf7, 0xf8, 0xf9]:
        assert_status(0x6D00, lambda: backend.exchange(cla=CLA, ins=ins))
    assert_status(0x6A88, lambda: client.sign_begin(bytes(32), bytes(32)))


def test_four_signatures_retries_chunks_and_exhaustion(setup, tmp_path):
    client, backend, navigator = setup
    commitment, _ = approve_creation(client, backend, navigator)
    tokens = set()
    for leaf in range(1, 5):
        # A fresh request for the same digest still consumes a fresh leaf.
        digest = bytes([max(1, leaf-1)])*32
        token = client.sign_begin(commitment, digest)
        assert token not in tokens
        tokens.add(token)
        assert client.state()["next_leaf"] == leaf
        assert client.state()["operation"] == 2
        assert_status(0x6986, lambda: client.sign_begin(commitment, digest))
        assert_status(0x6986, lambda: client.sha256(b"busy"))
        assert_status(0x6986, lambda: backend.exchange(cla=CLA, ins=0x20))
        assert_status(0x6986, lambda: backend.exchange(cla=CLA, ins=0x43, data=token+b"\0\0\1"))
        wrong_token = token[:-1] + bytes([token[-1]^128])
        assert_status(0x6A80, lambda: client.sign_finalize_again(wrong_token))
        actual_leaf, total = approve_sign(client, backend, navigator, token, commitment, digest)
        assert actual_leaf == leaf
        after = client.state()
        assert after["next_leaf"] == leaf+1 and after["sequence"] == leaf+1
        assert after["operation"] == 3
        assert_status(0x6986, lambda: backend.exchange(cla=CLA, ins=0x20))
        assert client.sign_finalize_again(token) == (leaf,total)
        assert client.signature_chunk(token,leaf,total,total-1,1)
        envelope = client.signature(token,leaf,total)
        assert client.signature_chunk(token,leaf,total,0,200) == envelope[:200]
        for offset, n in [(0,0),(0,201),(total,1),(total-1,2),(65535,200)]:
            assert_status(0x6A80, lambda: backend.exchange(cla=CLA,ins=0x43,data=token+offset.to_bytes(2,"big")+bytes([n])))
        assert client.state() == after
        verified_output(tmp_path,commitment,digest,envelope,leaf)
        client.cancel()
        assert client.state()["operation"] == 0
    assert client.state()["state"] == 2
    assert_status(0x6A84, lambda: client.sign_begin(commitment,bytes([5])*32))


def test_rejection_cancellation_and_malformed_begin(setup):
    client, backend, navigator = setup
    commitment, _ = approve_creation(client,backend,navigator)
    backend.exchange(cla=CLA, ins=0x20,
                     data=commitment+bytes(32)+(2784).to_bytes(4,"big"))
    assert_status(0x6986,lambda: client.sign_begin(commitment,bytes(32)))
    client.cancel()
    data = PROFILE+commitment+bytes([0,0,0,32])+bytes(32)
    for bad, status in [(data[:-1],0x6A80),(data+b"x",0x6A80),(bytes(32)+data[32:],0x6A80),
                        (data[:64]+bytes([1])+data[65:],0x6A81),(data[:66]+bytes([0,31])+data[68:],0x6A80)]:
        assert_status(status,lambda: backend.exchange(cla=CLA,ins=0x40,data=bad))
    token = client.sign_begin(commitment,bytes(32))
    assert_status(0x6A80,lambda: backend.exchange(cla=CLA,ins=0x23,data=b"x"))
    assert client.state()["signer_token"] == token
    with pytest.raises(ExceptionRAPDU) as error:
        with client.sign_finalize(token):
            backend.wait_for_text_on_screen("Sign SHRINCS digest?")
            navigator.navigate([NavInsID.USE_CASE_CHOICE_REJECT],screen_change_before_first_instruction=False)
    assert error.value.status == 0x6985
    assert client.state()["operation"] == 0 and client.state()["next_leaf"] == 1
    second = client.sign_begin(commitment,bytes(32))
    assert second != token
    client.cancel()
    client.cancel()
    assert_status(0x6986,lambda: client.sign_finalize_again(second))
    assert client.state()["next_leaf"] == 1


def test_competing_apdus_cannot_change_reviewed_digest(setup,tmp_path):
    client,backend,navigator = setup
    commitment,_ = approve_creation(client,backend,navigator)
    digest = bytes([19])*32
    token = client.sign_begin(commitment,digest)
    with connection(backend) as stream:
        send(stream,bytes.fromhex("e042000014")+token)
        backend.wait_for_text_on_screen("Sign SHRINCS digest?")
        for command in [bytes.fromhex(x) for x in ["e023000000","e032000000","e040000000","e010000001ff","e043000000"]]:
            send(stream,command)
            assert receive(stream) == bytes.fromhex("6986")
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM],screen_change_before_first_instruction=False)
        reply = receive(stream)
        assert reply[-2:] == bytes.fromhex("9000")
    leaf,total = client.sign_metadata(token,reply[:-2])
    verified_output(tmp_path,commitment,digest,client.signature(token,leaf,total),leaf)


def test_restart_after_partial_export_uses_next_leaf(tmp_path,monkeypatch):
    start,_,_ = persistent_backend(tmp_path,DEVICE,monkeypatch,APP)
    with start() as (client,backend,navigator):
        commitment,_ = approve_creation(client,backend,navigator)
        token = client.sign_begin(commitment,bytes([31])*32)
        leaf,total = approve_sign(client,backend,navigator,token,commitment,bytes([31])*32)
        retained = client.signature_chunk(token,leaf,total,0,100)
        assert leaf == 1 and len(retained) == 100
    with start() as (client,backend,navigator):
        assert client.state()["next_leaf"] == 2
        assert client.state()["operation"] == 0
        assert client.info()["boot_nonce"] != token[:16]
        assert_status(0x6986,lambda:client.sign_finalize_again(token))
        digest = bytes([32])*32
        new_token = client.sign_begin(commitment,digest)
        assert_status(0x6A80,lambda:client.sign_finalize_again(token))
        leaf,total = approve_sign(client,backend,navigator,new_token,commitment,digest)
        assert leaf == 2
        verified_output(tmp_path,commitment,digest,client.signature(new_token,leaf,total),leaf)


def test_lost_finalize_response_recovers_cached_output(setup,tmp_path):
    client,backend,navigator = setup
    commitment,_ = approve_creation(client,backend,navigator)
    digest = bytes([41])*32
    token = client.sign_begin(commitment,digest)
    with connection(backend) as stream:
        send(stream,bytes.fromhex("e042000014")+token)
        backend.wait_for_text_on_screen("Sign SHRINCS digest?")
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM],screen_change_before_first_instruction=False)
        backend.wait_for_text_on_screen("SHRINCS Sign Lab",timeout=120)
        # Close without reading the finalize response; the host retains its token.
    assert client.state()["next_leaf"] == 2
    assert client.state()["signer_token"] == token
    leaf,total = client.sign_finalize_again(token)
    assert leaf == 1 and client.state()["next_leaf"] == 2
    verified_output(tmp_path,commitment,digest,client.signature(token,leaf,total),leaf)


def test_restart_after_reservation_before_signature_burns_leaf(tmp_path,monkeypatch):
    start,_,_ = persistent_backend(tmp_path,DEVICE,monkeypatch,FAULT_APP)
    with start() as (client,backend,navigator):
        commitment,_ = approve_creation(client,backend,navigator)
        backend.exchange(cla=CLA,ins=0xf6)
        token = client.sign_begin(commitment,bytes([51])*32)
        with connection(backend) as stream:
            send(stream,bytes.fromhex("e042000014")+token)
            backend.wait_for_text_on_screen("Sign SHRINCS digest?")
            navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM],screen_change_before_first_instruction=False)
            backend.wait_for_text_on_screen("Reserved test stop")
            send(stream,bytes.fromhex("e032000000"))
            assert receive(stream) == bytes.fromhex("6986")
        # Terminate at the controlled post-commit checkpoint, before signing.
    with start() as (client,backend,navigator):
        assert client.state()["next_leaf"] == 2
        digest = bytes([52])*32
        token = client.sign_begin(commitment,digest)
        leaf,total = approve_sign(client,backend,navigator,token,commitment,digest)
        assert leaf == 2
        verified_output(tmp_path,commitment,digest,client.signature(token,leaf,total),leaf)
