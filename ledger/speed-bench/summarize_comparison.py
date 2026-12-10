"""Save native/physical algorithm comparison with explicit projection formulas."""
import argparse
import csv
import json
from pathlib import Path
import statistics


def summarize(rows, platform, run):
    cases = sorted({(r["algorithm"], r["workload"], r["count"])
                    for r in rows if r["phase"] == "measured"})
    summaries = []
    for algorithm, workload, count in cases:
        samples = [r for r in rows if r["phase"] == "measured"
                   and (r["algorithm"], r["workload"], r["count"]) ==
                   (algorithm, workload, count)]
        assert len(samples) == 5
        # Native samples time many repetitions; physical samples time one request.
        per_operation = [r["seconds"] / r.get("repetitions", 1) for r in samples]
        units = 1 if workload == "full-hybrid-keygen" else count
        summaries.append({"platform": platform, "run": run, "algorithm": algorithm,
                          "workload": workload, "count": count, "samples": len(samples),
                          "median_seconds": statistics.median(per_operation),
                          "min_seconds": min(per_operation), "max_seconds": max(per_operation),
                          "raw_seconds_per_unit": statistics.median(per_operation) / units})
    return summaries


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", type=Path)
    parser.add_argument("--output", type=Path, required=True, help="JSON output; CSV uses same stem")
    args = parser.parse_args()
    def read(name):
        return json.loads((args.evidence / name).read_text())
    native = read("native.json")
    validation = read("native-validation.json")
    assert validation["passed"] and validation["samples_validated"] == 60
    physical = {name: read(name + ".json") for name in ("short", "four")}
    summaries = summarize(native["samples"], "desktop", "native")
    for name, report in physical.items():
        assert report["passed"] and len(report["samples"]) == 29
        assert report["identity"]["opt_level"] == "2"
        assert report["identity"]["source_sha256"] == read("metadata.json")["source_id"]
        summaries.extend(summarize(report["samples"], "Ledger Gen5", name))

    def case(platform, run, algorithm, workload, count):
        return next(s for s in summaries if
                    (s["platform"], s["run"], s["algorithm"], s["workload"], s["count"]) ==
                    (platform, run, algorithm, workload, count))

    comparisons = []
    for platform, run in (("desktop", "native"), ("Ledger Gen5", "short")):
        for algorithm in ("sha256", "keccak256"):
            hashes = case(platform, run, algorithm, "chain-hashes", 127)
            one = case(platform, run, algorithm, "stateful-root", 1)
            four = case(platform, "native" if platform == "desktop" else "four",
                        algorithm, "stateful-root", 4)
            per_leaf = four["median_seconds"] / 4
            baseline = 0 if platform == "desktop" else physical["short"]["baseline_median_seconds"]
            value = {"platform": platform, "algorithm": algorithm,
                     "hash_seconds": (hashes["median_seconds"] - baseline) / 127,
                     "hash_timing_kind": "measured batch average" if platform == "desktop"
                                         else "baseline-adjusted estimate from 127-hash request",
                     "one_leaf_root_seconds": one["median_seconds"],
                     "amortized_leaf_seconds": per_leaf,
                     "stateful_4096_estimate_seconds": per_leaf * 4096,
                     "hybrid_4096_equal_leaf_model_seconds": per_leaf * (4096 + 256),
                     "hybrid_4096_measured_seconds": None}
            if platform == "desktop":
                value["hybrid_4096_measured_seconds"] = case(
                    platform, "native", algorithm, "full-hybrid-keygen", 4096)["median_seconds"]
            comparisons.append(value)
    result = {"schema": 1, "date": "2026-11-17", "metadata": read("metadata.json"),
              "device_os": read("os-version-usbgroup.json"),
              "native_validation": validation, "summaries": summaries, "comparison": comparisons,
              "formulas": {
                  "ledger_hash": "(median(127-hash request) - median(zero-work request)) / 127",
                  "amortized_leaf": "median(capacity-four root) / 4",
                  "stateful_4096": "median(capacity-four root) * 1024",
                  "hybrid_equal_leaf_model": "median(capacity-four root) / 4 * (4096 + 256)"},
              "limitations": [
                  "Keccak-256 is not NIST SHA3-256; no NIST SHA3-256 profile is measured.",
                  "Ledger timings include USB, fsync logging, and per-leaf event polls.",
                  "Hash baseline subtraction is an estimate, not CPU-cycle measurement.",
                  "Stateful projection scales a four-leaf request including setup/USB/polls.",
                  "Hybrid model assumes each of the 256 stateless leaves costs the same as a stateful leaf; full keygen UI/event/allocator overhead is not modeled.",
                  "Ledger full hybrid keygen is not measured in this experiment.",
                  "Desktop full hybrid keygen is measured, single-thread, opt 2/LTO; CPU not pinned and frequency not controlled.",
                  "Desktop full-keygen stateless roots were not independently recomputed by Python.",
                  "Artifact fingerprints do not attest installed code; these fixtures do not establish wallet acceptance."],
              "native": native, "physical": physical}
    args.output.parent.mkdir(parents=True, exist_ok=True)
    with args.output.open("x") as f:
        json.dump(result, f, indent=2)
        f.write("\n")
    with args.output.with_suffix(".csv").open("x", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=list(summaries[0]))
        writer.writeheader()
        writer.writerows(summaries)
    print(json.dumps(comparisons, indent=2))


if __name__ == "__main__":
    main()
