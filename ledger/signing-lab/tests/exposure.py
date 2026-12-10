"""Public-output observer for the experimental 256s-sha2 profile only.

The Python checker does not call the Rust signer/verifier. Full signatures are
checked with hashlib/PyCryptodome. Partial output establishes exposure only;
it cannot establish signature validity or a successful forgery.
"""
import hashlib
import json
import os
from pathlib import Path

from Crypto.Hash import keccak

PROFILE = b"shrincs-256s-sha2"


def require(condition, message):
    if not condition:
        raise ValueError(message)


def be(value):
    return value.to_bytes(4, "big")


def sha(*parts):
    return hashlib.sha256(b"".join(parts)).digest()


def kec(*parts):
    return keccak.new(digest_bits=256, data=b"".join(parts)).digest()


def word(data, offset):
    require(offset >= 0 and offset + 32 <= len(data), "Missing ABI word")
    return int.from_bytes(data[offset:offset + 32], "big")


def describe_prefix(data, commitment, digest, total, leaf):
    """Decode the fixed canonical header, without trusting a wallet label."""
    require(len(data) >= 672, "Insufficient prefix to identify exact OTS input")
    require(len(commitment) == len(digest) == 32, "Expected 32-byte inputs")
    require(1 <= leaf <= 4096 and total == 2752 + 32 * leaf, "Invalid size/leaf")
    require(word(data, 0) == 64 and word(data, 32) == 512, "Noncanonical envelope")
    require([word(data, 64 + 32*i) for i in range(4)] == [128, 256, 320, 384],
            "Noncanonical public key")
    require([word(data, p) for p in [192, 320, 384, 448]] == [68, 32, 32, 32],
            "Invalid public fields")
    require(data[292:320] == bytes(28), "Nonzero ABI padding")
    stateful = data[224:292]
    pk_seed, root = stateful[:32], stateful[32:64]
    capacity = int.from_bytes(stateful[64:], "big")
    require(leaf <= capacity <= 4096, "Invalid capacity")
    expected = kec(b"shrincs-public-key/", PROFILE, stateful, data[416:448], data[480:512])
    require(data[352:384] == commitment == expected, "Wrong key commitment")
    require(word(data, 576) == 128 and word(data, 608) == 2208
            and word(data, 640) == 64, "Noncanonical signature")
    randomizer, counter = data[512:544], word(data, 544)
    require(counter < 2**24, "Invalid grinding counter")
    message = kec(kec(b"shrincs-verify-stateful"), be(2), commitment, digest)
    ots_input = b"uxmss-wots-digits" + pk_seed + be(leaf) + randomizer + be(counter) + message
    digits = sha(ots_input)
    require(sum((b >> 4) + (b & 15) for b in digits) == 480, "Invalid WOTS-C digit sum")
    return {
        "tree_id": sha(PROFILE, stateful).hex(),
        "stateful_public_key": stateful.hex(), "leaf": leaf,
        "ots_input": ots_input.hex(), "ots_digest": digits.hex(),
        "bound_message": message.hex(), "randomizer": randomizer.hex(),
        "grinding_counter": counter, "pk_seed": pk_seed.hex(), "root": root.hex(),
    }


def verify_envelope(envelope, commitment, digest, leaf):
    """Independent implementation of this profile's stateful verification."""
    info = describe_prefix(envelope, commitment, digest, len(envelope), leaf)
    require(word(envelope, 2720) == leaf, "Wrong authentication-path length")
    pk_seed = bytes.fromhex(info["pk_seed"])
    digits = bytes.fromhex(info["ots_digest"])
    endpoints = []
    for chain in range(64):
        value = envelope[672 + 32*chain:704 + 32*chain]
        digit = digits[chain//2] >> 4 if chain % 2 == 0 else digits[chain//2] & 15
        for step in range(digit, 15):
            address = bytes(20) + be(leaf) + be(chain) + be(step)
            value = sha(b"uxmss-wots-chain", pk_seed, address, value)
        endpoints.append(value)
    node = sha(b"uxmss-wots-pk", pk_seed, be(leaf), b"".join(endpoints))
    path = [envelope[2752+32*i:2784+32*i] for i in range(leaf)]
    node = sha(b"uxmss-node", pk_seed, be(leaf), node, path[0])
    for offset, left in enumerate(path[1:], 1):
        node = sha(b"uxmss-node", pk_seed, be(leaf-offset), left, node)
    require(node.hex() == info["root"], "Signature root mismatch")
    return info


class ExposureLog:
    """Append and fsync every received chunk outside the restarted emulator."""
    def __init__(self, path):
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.touch(exist_ok=False)

    def chunk(self, token, commitment, digest, leaf, total, offset, data):
        event = {"event": "signature_chunk", "attempt": token.hex(),
                 "commitment": commitment.hex(), "host_digest": digest.hex(),
                 "leaf": leaf, "total": total, "offset": offset, "bytes": data.hex()}
        with self.path.open("a") as stream:
            stream.write(json.dumps(event, sort_keys=True) + "\n")
            stream.flush()
            os.fsync(stream.fileno())

    def verdict(self):
        return check_events([json.loads(line) for line in self.path.read_text().splitlines()])


def check_events(events):
    attempts = {}
    for event in events:
        require(event["event"] == "signature_chunk", "Unknown event")
        key = event["attempt"]
        meta = tuple(event[k] for k in ["commitment", "host_digest", "leaf", "total"])
        require(1 <= meta[2] <= 4096 and meta[3] == 2752 + 32*meta[2], "Invalid metadata")
        if key not in attempts:
            attempts[key] = {"meta": meta, "data": bytearray(meta[3]), "seen": set()}
        state = attempts[key]
        require(state["meta"] == meta, "Request identity changed")
        chunk, offset = bytes.fromhex(event["bytes"]), event["offset"]
        require(0 < len(chunk) <= 200 and 0 <= offset <= meta[3]-len(chunk), "Invalid chunk")
        for index, value in enumerate(chunk, offset):
            require(index not in state["seen"] or state["data"][index] == value,
                    "Conflicting retransmission")
            state["data"][index] = value
            state["seen"].add(index)
    exposures, unknown, complete = [], 0, 0
    for attempt, state in attempts.items():
        commitment, digest, leaf, total = state["meta"]
        if not set(range(672)).issubset(state["seen"]):
            unknown += 1
            continue
        args = (bytes.fromhex(commitment), bytes.fromhex(digest))
        if len(state["seen"]) == total:
            info = verify_envelope(bytes(state["data"]), *args, leaf)
            complete += 1
            info["complete_verified"] = True
        else:
            info = describe_prefix(bytes(state["data"][:672]), *args, total, leaf)
            info["complete_verified"] = False
        info.update(attempt=attempt, exposed_bytes=len(state["seen"]))
        exposures.append(info)
    by_leaf = {}
    for info in exposures:
        key = (info["tree_id"], info["leaf"])
        by_leaf.setdefault(key, set()).add(info["ots_input"])
    reuse = [{"tree_id": tree, "leaf": leaf, "distinct_inputs": len(inputs)}
             for (tree, leaf), inputs in by_leaf.items() if len(inputs) > 1]
    return {"reuse": reuse, "unknown_exposures": unknown, "exposed_attempts": len(attempts),
            "complete_verified": complete, "exposures": exposures,
            "verdict": "reuse" if reuse else "unresolved" if unknown else "no_reuse_observed"}


if __name__ == "__main__":
    import sys
    print(json.dumps(check_events([json.loads(line) for line in Path(sys.argv[1]).read_text().splitlines()]), indent=2))
