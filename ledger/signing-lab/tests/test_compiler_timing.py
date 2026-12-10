"""Matched compiler histories: identical public inputs, separately initialized NVM."""
import hashlib
import json
import os
from pathlib import Path
import time

import pytest

from exposure import ExposureLog
from compiler_matrix import cases
from test_shrincs import assert_status
from test_signing import DEVICE
from test_signing_timing import append, create, sign_one
from test_wallet_restart import persistent_backend

OUTPUT = os.environ.get("COMPILER_BENCH_OUTPUT")
COUNT = int(os.environ.get("COMPILER_BENCH_PAIRS", "10"))
NAMESPACE = os.environ.get("COMPILER_BENCH_NAMESPACE", "compiler-default")
APPS = Path(os.environ.get("COMPILER_BENCH_APPS", "/compiler-artifacts"))
CASES = cases(COUNT, NAMESPACE)
pytestmark = pytest.mark.skipif(not OUTPUT, reason="Opt-in paired compiler benchmark")


@pytest.fixture(scope="module", autouse=True)
def check_protocol():
    if OUTPUT:
        protocol = json.loads((Path(OUTPUT)/"protocol.json").read_text())
        assert protocol["cases"] == CASES


def history(case, opt, directory, out):
    out.mkdir(parents=True, exist_ok=False)
    observer = ExposureLog(out/"exposure.jsonl")
    events = out/"operations.jsonl"
    app = APPS/opt/"app.elf"
    result = dict(case_id=case["id"], opt=opt, schedule=case["schedule"],
                  warmup=case["warmup"], status="started", operations=[],
                  elf_sha256=hashlib.sha256(app.read_bytes()).hexdigest(), restart_launch_seconds=0.0)
    append(events, dict(event="start", case=case, opt=opt))
    clock = time.perf_counter()
    try:
        with pytest.MonkeyPatch.context() as patch:
            start, _, _ = persistent_backend(directory, DEVICE, patch, app, rng_seeds=case["rng_seeds"])
            seed = bytes.fromhex(case["seed"])
            with start(seed) as (client, backend, navigator):
                assert client.info()["capabilities"] == 7
                first_nonce = client.info()["boot_nonce"]
                commitment, setup = create(client, backend, navigator)
                result.update(commitment=commitment.hex(), generation=client.state()["generation"].hex(),
                              setup_after_approval_seconds=setup)
                append(events, dict(event="setup", seconds=setup, commitment=commitment.hex()))
                for leaf in range(1, 3 if case["schedule"] == "restart_after_two" else 5):
                    op = sign_one(client, backend, navigator, commitment, bytes.fromhex(case["digests"][leaf-1]), leaf, out, observer)
                    result["operations"].append(op)
                    append(events, dict(event="signature", **op))
                if case["schedule"] == "continuous":
                    assert client.state()["state"] == 2
                    assert_status(0x6A84, lambda: client.sign_begin(commitment, bytes(32)))
            if case["schedule"] == "restart_after_two":
                restart = time.perf_counter()
                with start(seed) as (client, backend, navigator):
                    assert client.info()["boot_nonce"] != first_nonce
                    state = client.state()
                    assert state["commitment"] == commitment and state["next_leaf"] == 3
                    result["restart_launch_seconds"] = time.perf_counter()-restart
                    for leaf in (3, 4):
                        op = sign_one(client, backend, navigator, commitment, bytes.fromhex(case["digests"][leaf-1]), leaf, out, observer)
                        if leaf == 3:
                            result["restart_to_verified_signature_seconds"] = time.perf_counter()-restart
                        result["operations"].append(op)
                        append(events, dict(event="signature", **op))
                    assert client.state()["state"] == 2
                    assert_status(0x6A84, lambda: client.sign_begin(commitment, bytes(32)))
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
        append(events, dict(event="end", status=result["status"]))
        (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
    return result


@pytest.mark.parametrize("case", CASES, ids=lambda c: c["id"])
def test_compiler_pair(case, tmp_path):
    out = Path(OUTPUT)/case["id"]
    out.mkdir(parents=True, exist_ok=False)
    result = dict(case=case, status="started", arms={})
    try:
        for opt in case["order"]:
            directory = tmp_path/opt
            directory.mkdir()
            result["arms"][opt] = history(case, opt, directory, out/opt)
        a, b = result["arms"]["z"], result["arms"]["2"]
        assert a["commitment"] == b["commitment"] and a["generation"] == b["generation"]
        for x, y in zip(a["operations"], b["operations"]):
            assert (x["leaf"], x["digest"], x["bytes"], x["signature_sha256"]) == (y["leaf"], y["digest"], y["bytes"], y["signature_sha256"])
        result["status"] = "complete"
    except BaseException as error:
        result.update(status="failed", error=f"{type(error).__name__}: {error}")
        raise
    finally:
        (out/"pair.json").write_text(json.dumps(result, indent=2)+"\n")
