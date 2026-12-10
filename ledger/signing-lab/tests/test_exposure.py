"""Check observer rejection behavior against pre-existing public vectors."""
import json
from pathlib import Path

import pytest

from exposure import ExposureLog, verify_envelope


@pytest.fixture
def cases():
    return json.loads((Path(__file__).parents[2]/"artifacts/vectors.json").read_text())["cases"]


def test_independent_verification_and_tampering(cases):
    for case in cases:
        envelope = bytes.fromhex(case["envelope"])
        commitment, digest = bytes.fromhex(case["commitment"]), bytes.fromhex(case["hash"])
        verify_envelope(envelope, commitment, digest, case["leaf"])
        for offset in [0, 224, 512, 544, 672, len(envelope)-1]:
            altered = bytearray(envelope)
            altered[offset] ^= 1
            with pytest.raises(ValueError):
                verify_envelope(bytes(altered), commitment, digest, case["leaf"])
        with pytest.raises(ValueError):
            verify_envelope(envelope, commitment, bytes(32), case["leaf"])


def test_partial_output_and_repeated_reads(cases, tmp_path):
    case = cases[0]
    raw = bytes.fromhex(case["envelope"])
    args = (bytes(20), bytes.fromhex(case["commitment"]), bytes.fromhex(case["hash"]), 1, len(raw))
    log = ExposureLog(tmp_path/"exposure.jsonl")
    log.chunk(*args, 0, raw[:100])
    assert log.verdict()["verdict"] == "unresolved"
    for offset in range(0, len(raw), 200):
        log.chunk(*args, offset, raw[offset:offset+200])
    log.chunk(*args, 0, raw[:200])
    result = log.verdict()
    assert result["verdict"] == "no_reuse_observed"
    assert result["exposed_attempts"] == result["complete_verified"] == 1
    bad = bytearray(raw[:100])
    bad[-1] ^= 1
    log.chunk(*args, 0, bytes(bad))
    with pytest.raises(ValueError, match="Conflicting retransmission"):
        log.verdict()
