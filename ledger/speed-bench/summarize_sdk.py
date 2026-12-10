"""Summarize paired Keccak SDK/Rust hardware runs without merging backends."""
import argparse
import csv
import json
from pathlib import Path
import statistics


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    def read(name):
        return json.loads((args.evidence / name).read_text())
    metadata = read("metadata.json")
    runs = {name: read(name + ".json") for name in ("short", "four")}
    backends = ("keccak-rust-vectored", "keccak-ledger-vectored",
                "keccak-ledger-packed", "keccak-rust-packed")
    summaries = []
    for name, run in runs.items():
        assert run["passed"] and len(run["samples"]) == 53
        assert run["identity"]["version"] == "0.3.0" and run["identity"]["opt_level"] == "2"
        assert run["identity"]["source_sha256"] == metadata["source_id"]
        assert run["expected_elf_sha256"] == metadata["sha256"]["2/app.elf"]
        baseline = statistics.median(r["seconds"] for r in run["samples"] if r["phase"] == "baseline")
        assert baseline == run["baseline_median_seconds"]
        for workload, count in (("chain-hashes", 127), ("stateful-root", 1 if name == "short" else 4)):
            # These are the same algorithm/preimage, so every backend must agree.
            cases = [r for r in run["samples"] if r["phase"] in ("warmup", "measured")
                     and r["workload"] == workload]
            assert len({r["digest"] for r in cases}) == 1
            for backend in backends:
                rows = [r for r in cases if r["backend"] == backend and r["phase"] == "measured"]
                assert len(rows) == 5 and all(r["count"] == count and r["algorithm"] == "keccak256" for r in rows)
                times = [r["seconds"] for r in rows]
                median = statistics.median(times)
                summaries.append({"run": name, "backend": backend, "workload": workload,
                                  "count": count, "samples": len(rows), "median_seconds": median,
                                  "min_seconds": min(times), "max_seconds": max(times),
                                  "raw_seconds_per_unit": median / count,
                                  "baseline_adjusted_estimate_seconds_per_unit": (median - baseline) / count})
    def case(run, backend, workload):
        return next(r for r in summaries if (r["run"], r["backend"], r["workload"]) == (run, backend, workload))
    reference = case("four", backends[0], "stateful-root")["median_seconds"]
    comparison = []
    for backend in backends:
        four = case("four", backend, "stateful-root")["median_seconds"]
        comparison.append({"backend": backend,
                           "hash_estimate_seconds": case("short", backend, "chain-hashes")["baseline_adjusted_estimate_seconds_per_unit"],
                           "one_leaf_root_seconds": case("short", backend, "stateful-root")["median_seconds"],
                           "amortized_leaf_seconds": four / 4,
                           "duration_relative_to_rust_vectored": four / reference,
                           "stateful_4096_estimate_seconds": four * 1024,
                           "hybrid_4096_equal_leaf_model_seconds": four / 4 * 4352})
    output = {"schema": 1, "experiment": "Gen5 SDK Keccak-256 versus RustCrypto",
              "metadata": metadata, "device_os": read("os-version-home.json"),
              "summaries": summaries, "comparison": comparison, "runs": runs,
              "notes": ["All four backends compute Keccak-256, not NIST SHA3-256.",
                        "Physical results were independently checked by Python/PyCryptodome outside the timed exchange.",
                        "Hash estimate subtracts zero-work median from 127-hash median and divides by 127.",
                        "Leaf averages divide the raw four-leaf request median by four, including setup, tree work, USB and event servicing.",
                        "Stateful projection scales that four-leaf request by 1024; full hybrid model adds 256 stateless leaves at the same assumed cost.",
                        "No full hybrid keygen was measured here; UI, event cadence, and stateless work can differ.",
                        "SDK API measurements do not identify internal hardware acceleration."]}
    with args.output.open("x") as f:
        json.dump(output, f, indent=2)
        f.write("\n")
    with args.output.with_suffix(".csv").open("x", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    print(json.dumps(comparison, indent=2))


if __name__ == "__main__":
    main()
