"""Exact public roots, all hash paths/builds, protocol bounds and isolation."""
import json
from pathlib import Path
import sys

from elftools.elf.elffile import ELFFile
from ledgered.devices import Devices
import pytest
from ragger.backend.speculos import SpeculosBackend
from ragger.error import ExceptionRAPDU

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from check import CLA, MODES, SEED, digest, info, memory, oracle, run_one, source_id  # noqa: E402


def test_keccak_is_not_nist_sha3():
    import hashlib
    value = digest("keccak256", b"")
    assert value.hex() == "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"
    assert value != hashlib.sha3_256(b"").digest()


def test_both_profiles_agree_with_unchanged_core():
    reference = json.loads(Path("/speed-artifacts/dual-reference.json").read_text())
    for profile in reference:
        for case in profile["cases"]:
            assert oracle(1, case["capacity"], algorithm=profile["algorithm"]).hex() == case["root"]


def test_oracle_agrees_with_unchanged_core():
    reference = json.loads(Path("/speed-artifacts/reference.json").read_text())
    assert reference["seed"] == SEED.hex()
    assert reference["profile"] == "shrincs-256s-sha2"
    for case in reference["cases"]:
        assert oracle(1, case["capacity"]).hex() == case["root"]


@pytest.mark.parametrize("opt", ("z", "2", "3"))
def test_benchmark_digests_bounds_and_memory(opt):
    app = Path(f"/speed-artifacts/{opt}/app.elf")
    device = Devices.get_by_name("apex_p")
    with SpeculosBackend(app, device) as backend:
        info(backend.exchange, opt, source_id())
        with pytest.raises(ValueError, match="fingerprint mismatch"):
            info(backend.exchange, "3" if opt != "3" else "z", source_id())
        for data in (b"", bytes(35), bytes(37), bytes([8, 0, 0, 1]) + SEED,
                     bytes([0, 2, 0, 1]) + SEED, bytes([0, 0, 16, 1]) + SEED,
                     bytes([0, 1, 0, 17]) + SEED):
            with pytest.raises(ExceptionRAPDU) as error:
                backend.exchange(cla=CLA, ins=0x10, data=data)
            assert error.value.status == 0x6a80
        for instruction in (0x30, 0x40, 0xf1, 0xf3, 0xf4):
            with pytest.raises(ExceptionRAPDU) as error:
                backend.exchange(cla=CLA, ins=instruction)
            assert error.value.status == 0x6d00
        for mode in range(len(MODES)):
            for count in (0, 1, 129, 2048):
                run_one(backend.exchange, mode, 0, count)
            for count in (0, 1, 4, 16):
                run_one(backend.exchange, mode, 1, count)
            run_one(backend.exchange, mode, 0, 2, bytes(range(32)))
            run_one(backend.exchange, mode, 1, 2, bytes(range(32)))
        final = memory(backend.exchange)
        print(json.dumps({"opt": opt, "metrics": final}), flush=True)
        assert final["heap_peak"] <= 18 * 1024
        assert final["stack_headroom"] >= 4096


@pytest.mark.parametrize("opt", ("z", "2", "3"))
def test_install_isolation(opt):
    app = Path(f"/speed-artifacts/{opt}/app.elf")
    with app.open("rb") as source:
        elf = ELFFile(source)
        symbols = elf.get_section_by_name(".symtab")
        assert not any(any(word in s.name for word in ("WALLET_NVM", "wallet_nvm_write", "wallet_app_key"))
                       for s in symbols.iter_symbols())
        params = symbols.get_symbol_by_name("install_parameters")[0]
        section = elf.get_section(params["st_shndx"])
        offset = params["st_value"] - section["sh_addr"]
        raw = section.data()[offset:offset+params["st_size"]]
        tags = {}
        while raw:
            tag, length = raw[:2]
            assert length < 128 and tag not in tags
            tags[tag], raw = raw[2:2+length], raw[2+length:]
        assert tags[1] == b"SHRINCS Speed"
        label = b"quip.network/SHRINCS/SPEED-BENCH/v1"
        assert tags[4] == bytes([8, 0x80 | (len(label)+1), 0]) + label + b"\0"
    name = b"SHRINCS Speed"
    command = bytes.fromhex((app.parent / "install.apdu").read_text().splitlines()[0])
    assert command == bytes([0xe0, 0, 0, 0, len(name)+2, 0x0c, len(name)]) + name
