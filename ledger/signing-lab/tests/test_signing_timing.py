"""Opt-in four-signature histories; emulator host time, never device latency."""
import hashlib
import json
import os
from pathlib import Path
import random
import subprocess
import time

import pytest
from ragger.navigator import NavInsID

from exposure import ExposureLog, verify_envelope
from test_signing import APP, DEVICE
from test_wallet import PROFILE, ORACLE
from test_wallet_restart import persistent_backend

OUTPUT = os.environ.get("SIGNING_BENCH_OUTPUT")
COUNT = int(os.environ.get("SIGNING_BENCH_HISTORIES", "10"))
CASES = [(schedule, trial) for schedule in ["continuous", "restart_after_two"] for trial in range(COUNT)]
random.Random(20261210).shuffle(CASES)
pytestmark = pytest.mark.skipif(not OUTPUT, reason="Opt-in signing timing campaign")


def append(path, value):
    with path.open("a") as stream:
        stream.write(json.dumps(value, sort_keys=True)+"\n")
        stream.flush()
        os.fsync(stream.fileno())


def create(client, backend, navigator):
    with client.create_key(PROFILE):
        backend.wait_for_text_on_screen("Create SHRINCS key?")
        before = time.perf_counter()
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
        backend.wait_for_text_on_screen("Key created", timeout=120)
        elapsed = time.perf_counter()-before
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
    assert backend.last_async_response.status == 0x9000
    return backend.last_async_response.data[:32], elapsed


def sign_one(client, backend, navigator, commitment, digest, expected, out, observer):
    before = time.perf_counter()
    token = client.sign_begin(commitment, digest)
    begin = time.perf_counter()-before
    with client.sign_finalize(token):
        backend.wait_for_text_on_screen("Sign SHRINCS digest?")
        before = time.perf_counter()
        navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
    finalize = time.perf_counter()-before
    assert backend.last_async_response.status == 0x9000
    leaf, total = client.sign_metadata(token, backend.last_async_response.data)
    assert leaf == expected
    chunks, export_seconds = [], 0.0
    for offset in range(0, total, 200):
        before = time.perf_counter()
        data = client.signature_chunk(token, leaf, total, offset, min(200, total-offset))
        export_seconds += time.perf_counter()-before
        observer.chunk(token, commitment, digest, leaf, total, offset, data)
        chunks.append(data)
    envelope = b"".join(chunks)
    before = time.perf_counter()
    verify_envelope(envelope, commitment, digest, leaf)
    verify_seconds = time.perf_counter()-before
    path = out/f"signature-{leaf}.bin"
    path.write_bytes(envelope)
    before = time.perf_counter()
    result = subprocess.check_output([str(ORACLE), "--verify", commitment.hex(), digest.hex(), str(path)], text=True)
    rust_seconds = time.perf_counter()-before
    assert int(result) == leaf
    assert client.state()["next_leaf"] == leaf+1
    client.cancel()
    return {"leaf": leaf, "bytes": total, "digest": digest.hex(),
            "signature_sha256": hashlib.sha256(envelope).hexdigest(),
            "begin_seconds": begin, "finalize_after_approval_seconds": finalize,
            "export_rpc_seconds": export_seconds, "python_verify_seconds": verify_seconds,
            "rust_verify_process_seconds": rust_seconds}


@pytest.mark.parametrize("schedule,trial", CASES)
def test_four_signature_history(schedule, trial, tmp_path, monkeypatch):
    out = Path(OUTPUT)/f"{schedule}-{trial:02d}"
    out.mkdir(parents=True, exist_ok=False)
    events = out/"operations.jsonl"
    observer = ExposureLog(out/"exposure.jsonl")
    # Deliberately public and different for every history; no fixture-key reuse.
    seed = hashlib.sha512(f"PUBLIC signing benchmark 20261210/{schedule}/{trial}".encode()).digest()
    start, _, _ = persistent_backend(tmp_path, DEVICE, monkeypatch, APP)
    result = {"schedule": schedule, "trial": trial, "status": "started",
              "public_emulator_seed": seed.hex(), "operations": [], "restart_launch_seconds": 0.0}
    append(events, {"event": "start", "schedule": schedule, "trial": trial})
    clock = time.perf_counter()
    try:
        with start(seed) as (client, backend, navigator):
            commitment, setup = create(client, backend, navigator)
            result.update(commitment=commitment.hex(), setup_after_approval_seconds=setup)
            append(events, {"event": "setup", "seconds": setup, "commitment": commitment.hex()})
            for leaf in range(1, 3 if schedule == "restart_after_two" else 5):
                digest = hashlib.sha256(f"PUBLIC message/{schedule}/{trial}/{leaf}".encode()).digest()
                op = sign_one(client, backend, navigator, commitment, digest, leaf, out, observer)
                result["operations"].append(op)
                append(events, {"event": "signature", **op})
        if schedule == "restart_after_two":
            restart = time.perf_counter()
            with start(seed) as (client, backend, navigator):
                assert client.state()["commitment"] == commitment and client.state()["next_leaf"] == 3
                result["restart_launch_seconds"] = time.perf_counter()-restart
                for leaf in (3, 4):
                    digest = hashlib.sha256(f"PUBLIC message/{schedule}/{trial}/{leaf}".encode()).digest()
                    op = sign_one(client, backend, navigator, commitment, digest, leaf, out, observer)
                    if leaf == 3:
                        result["restart_to_verified_signature_seconds"] = time.perf_counter()-restart
                    result["operations"].append(op)
                    append(events, {"event": "signature", **op})
        result["automated_history_seconds"] = time.perf_counter()-clock
        result["observer"] = observer.verdict()
        assert result["observer"]["verdict"] == "no_reuse_observed"
        assert result["observer"]["complete_verified"] == 4
        result["measured_operation_sum_seconds"] = setup + result["restart_launch_seconds"] + sum(
            op[k] for op in result["operations"] for k in
            ["begin_seconds", "finalize_after_approval_seconds", "export_rpc_seconds", "python_verify_seconds"])
        result["status"] = "complete"
    except BaseException as error:
        result.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        append(events, {"event": "end", "status": result["status"]})
        (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
