"""Matched experiments, opted in with EXPOSURE_OUTPUT. No physical device."""
import hashlib
import json
import os
from pathlib import Path

import pytest
from ragger.navigator import NavInsID

from app_client import CLA
from raw_apdu import connection, send
from test_wallet import approve_creation
from test_wallet_restart import persistent_backend
from test_signing import DEVICE, FAULT_APP, approve_sign, verified_output
from exposure import ExposureLog

pytestmark = pytest.mark.skipif(not os.environ.get("EXPOSURE_OUTPUT"), reason="Opt-in exposure campaign")


@pytest.fixture(scope="module")
def initial_snapshot(tmp_path_factory):
    directory = tmp_path_factory.mktemp("initial-exposure-key")
    with pytest.MonkeyPatch.context() as patch:
        start, _, _ = persistent_backend(directory, DEVICE, patch, FAULT_APP)
        with start() as (client, backend, navigator):
            commitment, _ = approve_creation(client, backend, navigator)
        return (directory/"main_nvram.bin").read_bytes(), commitment


def prepare(tmp_path, monkeypatch, initial_snapshot):
    start, directory, _ = persistent_backend(tmp_path, DEVICE, monkeypatch, FAULT_APP)
    snapshot, commitment = initial_snapshot
    (directory/"main_nvram.bin").write_bytes(snapshot)
    return start, directory, commitment


def arm_control(backend, policy):
    if policy == "after_output":
        backend.exchange(cla=CLA, ins=0xf7)


def commit_control(backend, policy, token):
    if policy == "after_output":
        backend.exchange(cla=CLA, ins=0xf8, data=token)


def export(client, log, token, commitment, digest, leaf, total, limit=None):
    limit = total if limit is None else limit
    chunks = []
    for offset in range(0, limit, 200):
        data = client.signature_chunk(token, leaf, total, offset, min(200, limit-offset))
        log.chunk(token, commitment, digest, leaf, total, offset, data)
        chunks.append(data)
    return b"".join(chunks)


@pytest.mark.parametrize("scenario", ["before_output", "partial_output", "full_output", "after_commit"])
@pytest.mark.parametrize("policy", ["reservation", "after_output"])
def test_matched_interruption(policy, scenario, initial_snapshot, tmp_path, monkeypatch):
    out = Path(os.environ["EXPOSURE_OUTPUT"])/f"{policy}-{scenario}"
    out.mkdir(parents=True, exist_ok=True)
    log = ExposureLog(out/"trace.jsonl")
    start, directory, commitment = prepare(tmp_path, monkeypatch, initial_snapshot)
    digest1, digest2 = bytes([31])*32, bytes([32])*32
    with start() as (client, backend, navigator):
        arm_control(backend, policy)
        if scenario == "before_output":
            backend.exchange(cla=CLA, ins=0xf6)
            token = client.sign_begin(commitment, digest1)
            with connection(backend) as stream:
                send(stream, bytes.fromhex("e042000014")+token)
                backend.wait_for_text_on_screen("Sign SHRINCS digest?")
                navigator.navigate([NavInsID.USE_CASE_CHOICE_CONFIRM], screen_change_before_first_instruction=False)
                backend.wait_for_text_on_screen("Reserved test stop")
        else:
            token = client.sign_begin(commitment, digest1)
            leaf, total = approve_sign(client, backend, navigator, token, commitment, digest1)
            assert leaf == 1
            first = export(client, log, token, commitment, digest1, leaf, total,
                           1024 if scenario == "partial_output" else None)
            (out/"first-output.bin").write_bytes(first)
            if scenario != "partial_output":
                verified_output(tmp_path, commitment, digest1, first, leaf)
            if scenario == "after_commit":
                commit_control(backend, policy, token)
    saved_hash = hashlib.sha256((directory/"main_nvram.bin").read_bytes()).hexdigest()
    expected = 2 if policy == "reservation" or scenario == "after_commit" else 1
    with start() as (client, backend, navigator):
        assert client.state()["commitment"] == commitment
        assert client.state()["next_leaf"] == expected
        arm_control(backend, policy)
        token = client.sign_begin(commitment, digest2)
        leaf, total = approve_sign(client, backend, navigator, token, commitment, digest2)
        assert leaf == expected
        second = export(client, log, token, commitment, digest2, leaf, total)
        (out/"second-output.bin").write_bytes(second)
        verified_output(tmp_path, commitment, digest2, second, leaf)
        # Retransmission must add neither an input nor a reservation.
        assert client.sign_finalize_again(token) == (leaf, total)
        duplicate = client.signature_chunk(token, leaf, total, 0, 200)
        log.chunk(token, commitment, digest2, leaf, total, 0, duplicate)
        commit_control(backend, policy, token)
    result = log.verdict()
    expected_reuse = policy == "after_output" and scenario in ("partial_output", "full_output")
    assert bool(result["reuse"]) == expected_reuse
    assert result["unknown_exposures"] == 0
    result.update(policy=policy, scenario=scenario, next_leaf_after_restart=expected,
                  commitment=commitment.hex(), saved_nvm_sha256=saved_hash,
                  lost_leaves_without_complete_output=int(policy == "reservation" and scenario in ("before_output", "partial_output")),
                  fault_model="controlled process stop with saved Speculos NVM; no physical interruption")
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")


def test_authentic_snapshot_restore(initial_snapshot, tmp_path, monkeypatch):
    out = Path(os.environ["EXPOSURE_OUTPUT"])/"reservation-stale-snapshot"
    out.mkdir(parents=True, exist_ok=True)
    log = ExposureLog(out/"trace.jsonl")
    start, directory, commitment = prepare(tmp_path, monkeypatch, initial_snapshot)
    for index, digest in enumerate([bytes([71])*32, bytes([72])*32]):
        if index:
            # Explicit adversarial rollback, separate from crash recovery.
            (directory/"main_nvram.bin").write_bytes(initial_snapshot[0])
        with start() as (client, backend, navigator):
            assert client.state()["next_leaf"] == 1
            token = client.sign_begin(commitment, digest)
            leaf, total = approve_sign(client, backend, navigator, token, commitment, digest)
            assert leaf == 1
            data = export(client, log, token, commitment, digest, leaf, total)
            verified_output(tmp_path, commitment, digest, data, leaf)
            (out/f"output-{index}.bin").write_bytes(data)
    result = log.verdict()
    assert len(result["reuse"]) == 1 and result["complete_verified"] == 2
    result.update(policy="reservation", scenario="authentic_stale_snapshot",
                  fault_model="restore complete authentic NVM snapshot before second signing")
    (out/"result.json").write_text(json.dumps(result, indent=2)+"\n")
