"""Public SHA-256/Keccak UXMSS timing with exact build selection and durable evidence."""
import argparse
from functools import lru_cache
import hashlib
import json
from pathlib import Path
import statistics
import sys
import time

ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(ROOT.parent / "hardware"))
from event_record import EventLog, RecordedBackend  # noqa: E402

CLA = 0xe5
MODES = ("rust-vectored", "ledger-vectored", "ledger-packed", "rust-packed")
MODES += ("keccak-rust-vectored", "keccak-ledger-vectored", "keccak-ledger-packed",
          "keccak-rust-packed")
SEED = bytes([0x42]) * 32  # PUBLIC fixture; never a wallet key.
SOURCES = ("Cargo.toml", "Cargo.lock", ".cargo/config.toml", "build.rs", "src/main.rs",
           "src/workload.rs", "../app/src/metrics.rs", "../app/src/review.rs")


def require(condition, message):
    if not condition:
        raise ValueError(message)


def source_id():
    digest = hashlib.sha256()
    for name in SOURCES:
        digest.update(name.encode() + b"\0")
        digest.update((ROOT / name).read_bytes())
    return digest.hexdigest()


def digest(algorithm, *parts):
    data = b"".join(parts)
    if algorithm == "sha256":
        return hashlib.sha256(data).digest()
    require(algorithm == "keccak256", "Unknown hash algorithm")
    from Crypto.Hash import keccak
    return keccak.new(digest_bits=256, data=data).digest()


def be(value):
    return value.to_bytes(4, "big")


@lru_cache(maxsize=128)
def oracle(kind, count, seed=SEED, algorithm="sha256"):
    def sha(*parts):
        return digest(algorithm, *parts)
    if count == 0:
        return seed
    if kind == 0:
        value = seed
        for index in range(count):
            address = bytes(20) + be(1) + be(0) + be(index)
            value = sha(b"uxmss-wots-chain", seed, address, value)
        return value
    sk = sha(b"shrincs-stateful-sk-seed", seed)
    pk = sha(b"shrincs-stateful-pk-seed", seed)
    right = sha(b"uxmss-empty-tail", pk, be(count))
    for index in range(count, 0, -1):
        endpoints = []
        for chain in range(64):
            value = sha(b"uxmss-wots-chain-secret", sk, pk, be(index), be(chain))
            for step in range(15):
                address = bytes(20) + be(index) + be(chain) + be(step)
                value = sha(b"uxmss-wots-chain", pk, address, value)
            endpoints.append(value)
        leaf = sha(b"uxmss-wots-pk", pk, be(index), b"".join(endpoints))
        right = sha(b"uxmss-node", pk, be(index), leaf, right)
    return right


def info(exchange, opt, expected_source):
    require(exchange(cla=CLA, ins=4).data == b"hashsigs-ledger-speed-bench", "Wrong benchmark app")
    require(exchange(cla=CLA, ins=3).data == bytes([0, 3, 0]), "Wrong app version")
    raw = exchange(cla=CLA, ins=6).data
    require(raw == bytes([3, ord(opt)]) + bytes.fromhex("10000010ff") + expected_source.encode(),
            "Compiler level, limits, or source fingerprint mismatch")
    return {"version": "0.3.0", "opt_level": opt, "source_sha256": expected_source,
            "modes": list(MODES),
            "max_hashes": 4096, "max_leaves": 16}


def memory(exchange):
    raw = exchange(cla=CLA, ins=0xf0).data
    require(len(raw) == 20, "Malformed metrics")
    names = ("heap_capacity", "heap_peak", "heap_current", "stack_capacity", "stack_peak")
    value = dict(zip(names, (int.from_bytes(raw[i:i+4], "big") for i in range(0, 20, 4))))
    value["stack_headroom"] = value["stack_capacity"] - value["stack_peak"]
    return value


def run_one(exchange, mode, kind, count, seed=SEED):
    algorithm = "keccak256" if mode >= 4 else "sha256"
    expected = oracle(kind, count, seed, algorithm)  # Outside timed USB interval.
    data = bytes([mode, kind]) + count.to_bytes(2, "big") + seed
    start = time.perf_counter_ns()
    raw = exchange(cla=CLA, ins=0x10, data=data).data
    elapsed = (time.perf_counter_ns() - start) / 1e9
    hashes = 0 if not count else count if kind == 0 else 3 + 1026 * count
    polls = count // 128 if kind == 0 else count
    require(raw == data[:4] + expected + be(hashes) + be(polls), "Incorrect digest/count/poll response")
    return {"backend": MODES[mode], "algorithm": algorithm,
            "workload": "chain-hashes" if kind == 0 else "stateful-root",
            "count": count, "hash_calls": hashes, "event_polls": polls,
            "seconds": elapsed, "digest": expected.hex()}


class SpeedBackend(RecordedBackend):
    @staticmethod
    def limit(apdu):
        return 90 if apdu[:2] == bytes([CLA, 0x10]) else RecordedBackend.limit(apdu)


def measure(exchange, opt, expected_source, log, result, samples=5, hashes=2048, leaves=4,
            modes=tuple(range(len(MODES)))):
    result["identity"] = info(exchange, opt, expected_source)
    result["memory_before"] = memory(exchange)
    result["samples"] = rows = []
    # Same response shape without hashing. Shows the USB/logging baseline;
    # raw sample timings remain authoritative and are never silently adjusted.
    for sample in range(5):
        row = dict(run_one(exchange, 0, 0, 0), phase="baseline", sample=sample)
        rows.append(row)
        log.emit("measurement", value=row)
    for kind, count in ((0, hashes), (1, leaves)):
        for sample in range(-1, samples):
            for position in range(len(modes)):
                mode = modes[(position + max(sample, 0)) % len(modes)]
                row = dict(run_one(exchange, mode, kind, count),
                           phase="warmup" if sample == -1 else "measured", sample=sample)
                rows.append(row)
                log.emit("measurement", value=row)
                print(f"{opt} {row['backend']} {row['workload']} {row['phase']}: {row['seconds']:.6f}s", flush=True)
    result["memory_after"] = memory(exchange)
    require(result["memory_after"]["heap_peak"] <= 18 * 1024, "Heap target exceeded")
    require(result["memory_after"]["stack_headroom"] >= 4096, "Stack headroom target missed")
    baseline = statistics.median(r["seconds"] for r in rows if r["phase"] == "baseline")
    result["baseline_median_seconds"] = baseline
    summary = result["summary"] = []
    for kind, count in (("chain-hashes", hashes), ("stateful-root", leaves)):
        for mode in modes:
            name = MODES[mode]
            times = [r["seconds"] for r in rows if r["phase"] == "measured"
                     and r["workload"] == kind and r["backend"] == name]
            median = statistics.median(times)
            summary.append({"backend": name, "workload": kind, "count": count, "samples": len(times),
                            "median_seconds": median, "min_seconds": min(times), "max_seconds": max(times),
                            "raw_seconds_per_unit": median / count,
                            "baseline_adjusted_estimate_seconds_per_unit": (median - baseline) / count})


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--opt", choices=("z", "2", "3"), required=True)
    parser.add_argument("--expected-elf", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--samples", type=int, default=5)
    parser.add_argument("--hashes", type=int, default=2048)
    parser.add_argument("--leaves", type=int, default=4)
    parser.add_argument("--modes", type=int, nargs="+", default=list(range(len(MODES))))
    args = parser.parse_args()
    require(not args.output.exists(), "Refusing to overwrite evidence")
    require(1 <= args.samples <= 10 and 1 <= args.hashes <= 4096 and 1 <= args.leaves <= 16,
            "Unbounded benchmark request")
    require(len(set(args.modes)) == len(args.modes) and
            all(mode in range(len(MODES)) for mode in args.modes), "Invalid backend selection")
    log = EventLog(args.output.with_suffix(".events.jsonl"))
    result = {"schema": 1, "backend": "physical Gen5", "hardware_acceptance": False,
              "fixture_seed": SEED.hex(), "samples_per_case": args.samples,
              "expected_elf_sha256": hashlib.sha256(args.expected_elf.read_bytes()).hexdigest(),
              "recorder_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
              "note": "Public fixtures only; no wallet derivation or NVM. Host timings include USB and durable logging."}
    backend = None
    log.emit("run_start", **result)
    try:
        backend = SpeedBackend(log)
        measure(backend.exchange, args.opt, source_id(), log, result,
                args.samples, args.hashes, args.leaves, args.modes)
        result["passed"] = True
    except BaseException as error:
        result["passed"] = False
        result["error"] = f"{type(error).__name__}: {error}"
        log.emit("error", detail=result["error"])
        raise
    finally:
        with args.output.open("x") as output:
            json.dump(result, output, indent=2)
            output.write("\n")
        log.emit("result", value=result)
        if backend is not None:
            backend.close()
        log.close()
    print(f"Saved {args.output}", flush=True)


if __name__ == "__main__":
    main()
