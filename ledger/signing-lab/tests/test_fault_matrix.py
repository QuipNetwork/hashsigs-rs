"""Opt-in end-to-end signing faults at all four leaves; public emulator keys."""
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import subprocess

import pytest
from ragger.navigator import NavInsID

from app_client import CLA
from exposure import ExposureLog, check_events, verify_envelope
from fault_matrix import cases, expected_storage, recovered_state
from raw_apdu import connection, send, receive
from test_exposure_campaign import arm_control, commit_control, export
from test_shrincs import assert_status
from test_signing import DEVICE, FAULT_APP, approve_sign
from test_wallet import PUBLIC_SEED, ORACLE, approve_creation
from test_wallet_restart import persistent_backend

OUTPUT = os.environ.get("FAULT_MATRIX_OUTPUT")
pytestmark = pytest.mark.skipif(not OUTPUT, reason="Opt-in broad signing fault campaign")


def record(path, row):
    with path.open("a") as stream:
        stream.write(json.dumps(row, sort_keys=True)+"\n")
        stream.flush()
        os.fsync(stream.fileno())


def public_state(client):
    state = client.state()
    return {k: v.hex() if isinstance(v, bytes) else v for k,v in state.items()}


def verify_saved(out, name, data, commitment, digest, leaf):
    verify_envelope(data, commitment, digest, leaf)
    path = out/name
    path.write_bytes(data)
    result = subprocess.check_output([str(ORACLE), "--verify", commitment.hex(), digest.hex(), str(path)], text=True)
    assert int(result) == leaf
    return dict(file=name, leaf=leaf, bytes=len(data), digest=digest.hex(),
                sha256=hashlib.sha256(data).hexdigest())


@pytest.fixture(scope="module")
def leaf_snapshots(tmp_path_factory):
    out = Path(OUTPUT)/"_fixture"
    out.mkdir(parents=True, exist_ok=False)
    observer = ExposureLog(out/"prefix-trace.jsonl")
    directory = tmp_path_factory.mktemp("broad-fault-key")
    snapshots, histories, outputs = {}, {}, []
    with pytest.MonkeyPatch.context() as patch:
        start, _, marker = persistent_backend(directory, DEVICE, patch, FAULT_APP)
        with start() as (client, backend, navigator):
            commitment, _ = approve_creation(client, backend, navigator)
            initial_state = public_state(client)
        for leaf in range(1, 6):
            nvm = (directory/"main_nvram.bin").read_bytes()
            snapshots[leaf] = nvm
            histories[leaf] = observer.path.read_text()
            (out/f"before-leaf-{leaf}.bin").write_bytes(nvm)
            (out/f"before-leaf-{leaf}.jsonl").write_text(histories[leaf])
            if leaf == 5:
                break
            digest = hashlib.sha256(f"PUBLIC broad-fault prefix/{leaf}".encode()).digest()
            with start() as (client, backend, navigator):
                assert client.state()["next_leaf"] == leaf
                token = client.sign_begin(commitment, digest)
                actual, total = approve_sign(client, backend, navigator, token, commitment, digest)
                assert actual == leaf
                data = export(client, observer, token, commitment, digest, leaf, total)
                outputs.append(verify_saved(out, f"prefix-{leaf}.bin", data, commitment, digest, leaf))
                client.cancel()
        metadata = dict(commitment=commitment.hex(), public_seed=PUBLIC_SEED.hex(),
                        marker_offset=marker, initial_state=initial_state,
                        prefix_outputs=outputs, scope="PUBLIC disposable key; branches are separate test histories")
        (out/"metadata.json").write_text(json.dumps(metadata, indent=2)+"\n")
    return snapshots, histories, commitment, marker


@contextmanager
def retained_case(out, case):
    result = dict(case=case, status="started", verified_outputs=[],
                  model="Speculos saved NVM, controlled stops and synthesized prefix writes; no physical faults")
    record(out/"events.jsonl", dict(event="start", case=case))
    try:
        yield result
        result["status"] = "complete"
    except BaseException as error:
        result.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
        record(out/"events.jsonl", dict(event="end", status=result["status"]))


@pytest.mark.parametrize("case", cases(), ids=lambda row: row["id"])
def test_signing_fault_history(case, leaf_snapshots, tmp_path, monkeypatch):
    out = Path(OUTPUT)/case["id"]
    out.mkdir(parents=True, exist_ok=False)
    observer = ExposureLog(out/"trace.jsonl")
    snapshots, histories, commitment, marker = leaf_snapshots
    leaf, policy = case["leaf"], case["policy"]
    # Prefix history belongs to this branch. Never concatenate independent
    # restored test branches and label those intentional fixture reuses a fault.
    observer.path.write_text(histories[leaf])
    start, directory, actual_marker = persistent_backend(tmp_path, DEVICE, monkeypatch, FAULT_APP)
    assert marker == actual_marker
    (directory/"main_nvram.bin").write_bytes(snapshots[leaf])
    prior = snapshots[leaf][marker:marker+1024]
    advanced = snapshots[leaf+1][marker:marker+1024]
    expected_blocks, expected_first_success = expected_storage(case, prior, advanced)
    expected_state, expected_next = recovered_state(expected_blocks, prior, advanced, leaf)
    first_digest = hashlib.sha256(("PUBLIC first/"+case["id"]).encode()).digest()
    second_digest = hashlib.sha256(("PUBLIC retry/"+case["id"]).encode()).digest()
    with retained_case(out, case) as result:
        result.update(commitment=commitment.hex(), first_digest=first_digest.hex(),
                      retry_digest=second_digest.hex(), first_export_bytes=0,
                      expected_storage_sha256=hashlib.sha256(expected_blocks).hexdigest())
        first_complete = False
        with start() as (client, backend, navigator):
            assert client.state()["next_leaf"] == leaf
            first_boot = client.info()["boot_nonce"]
            arm_control(backend, policy)
            if case["kind"] == "checkpoint":
                backend.exchange(cla=CLA, ins=0xf9, data=bytes([0,case["stage"],0,0,0]))
            elif case["kind"] == "prefix":
                config = bytes([1,case["write"]])+case["prefix"].to_bytes(2,"big")+bytes([int(case["fail"])])
                backend.exchange(cla=CLA, ins=0xf9, data=config)
            elif case["kind"] == "reserved":
                backend.exchange(cla=CLA, ins=0xf6)
            token = client.sign_begin(commitment, first_digest)
            with connection(backend) as stream:
                send(stream, bytes.fromhex("e042000014")+token)
                backend.wait_for_text_on_screen("Sign SHRINCS digest?")
                navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
                if case["kind"] in ["checkpoint", "reserved"]:
                    screen = "Storage test stop" if case["kind"] == "checkpoint" else "Reserved test stop"
                    backend.wait_for_text_on_screen(screen)
                    # No completed output exists at a reservation checkpoint.
                    send(stream, bytes.fromhex("e043000017")+token+bytes([0,0,1]))
                    assert receive(stream) == bytes.fromhex("6986")
                    record(out/"events.jsonl", dict(event="checkpoint_reached", screen=screen))
                else:
                    reply = receive(stream)
                    status = int.from_bytes(reply[-2:], "big")
                    result["first_status"] = status
                    assert status == (0x9000 if expected_first_success else 0x6581)
                    if expected_first_success:
                        actual, total = client.sign_metadata(token, reply[:-2])
                        assert actual == leaf
                        cut = case.get("cut", total)
                        data = export(client, observer, token, commitment, first_digest, leaf, total, cut)
                        (out/"first-output.bin").write_bytes(data)
                        result["first_export_bytes"] = len(data)
                        first_complete = cut == total
                        if first_complete:
                            result["verified_outputs"].append(verify_saved(out,"first-output.bin",data,commitment,first_digest,leaf))
                        if cut:
                            duplicate = client.signature_chunk(token,leaf,total,0,min(cut,200))
                            observer.chunk(token,commitment,first_digest,leaf,total,0,duplicate)
                        assert client.sign_finalize_again(token) == (leaf,total)
                        if case["kind"] == "control_committed":
                            commit_control(backend, policy, token)
                    else:
                        assert client.state()["state"] == 3
                        assert_status(0x6986, lambda: client.signature_chunk(token,leaf,2752+32*leaf,0,1))
        saved = (directory/"main_nvram.bin").read_bytes()
        (out/"after-interruption-nvm.bin").write_bytes(saved)
        assert saved[marker:marker+1024] == expected_blocks
        result["saved_nvm_sha256"] = hashlib.sha256(saved).hexdigest()
        with start() as (client, backend, navigator):
            assert client.info()["boot_nonce"] != first_boot
            state = public_state(client)
            result["recovered_state"] = state
            assert state["state"] == {"READY":1,"EXHAUSTED":2,"LOCKED":3}[expected_state]
            if expected_next is not None:
                assert state["next_leaf"] == expected_next and state["commitment"] == commitment.hex()
            assert_status(0x6986, lambda: client.sign_finalize_again(token))
            if expected_state != "READY":
                status = 0x6984 if expected_state == "LOCKED" else 0x6A84
                assert_status(status, lambda: client.sign_begin(commitment,second_digest))
                result.update(retry="refused", retry_status=status)
            else:
                arm_control(backend, policy)
                retry_token = client.sign_begin(commitment,second_digest)
                actual,total = approve_sign(client,backend,navigator,retry_token,commitment,second_digest)
                assert actual == expected_next
                data = export(client,observer,retry_token,commitment,second_digest,actual,total)
                result["verified_outputs"].append(verify_saved(out,"retry-output.bin",data,commitment,second_digest,actual))
                commit_control(backend,policy,retry_token)
                result.update(retry="verified_signature", retry_leaf=actual)
        checked = observer.verdict()
        cut = result["first_export_bytes"]
        expected_unknown = int(0 < cut < 672)
        expected_reuse = case["kind"] == "export" and policy == "after_output" and cut >= 672
        assert checked["unknown_exposures"] == expected_unknown
        assert bool(checked["reuse"]) == expected_reuse
        assert checked["complete_verified"] == leaf-1+int(first_complete)+int(result["retry"]=="verified_signature")
        result.update(observer=checked, recovered=expected_state,
                      first_complete=first_complete,
                      capacity_lost_without_complete_output=(5-leaf if expected_state=="LOCKED" else
                          max(0,expected_next-leaf-int(first_complete))),
                      capacity_loss_scope="unusable under the tested policy, before the retry; no key-repair mechanism")
