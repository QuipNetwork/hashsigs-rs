"""Validate public native timings against independent Python hash implementations."""
import argparse
import json
from pathlib import Path
from check import SEED, oracle, require


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("report", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text())
    require(report["seed"] == SEED.hex(), "Wrong public seed")
    checked = set()
    for profile in report["references"]:
        for case in profile["cases"]:
            expected = oracle(1, case["capacity"], algorithm=profile["algorithm"])
            require(case["root"] == expected.hex(), "Core reference root mismatch")
    require(len(report["samples"]) == 60, "Missing native samples")
    for row in report["samples"]:
        kind = 0 if row["workload"] == "chain-hashes" else 1
        expected = oracle(kind, row["count"], algorithm=row["algorithm"])
        require(row["digest"] == expected.hex(), "Native benchmark digest mismatch")
        require(row["seconds"] > 0 and row["seconds_per_unit"] > 0, "Invalid duration")
        checked.add((row["algorithm"], row["workload"], row["count"]))
    require(len(checked) == 10, "Missing algorithm/workload combination")
    result = {"passed": True, "samples_validated": len(report["samples"]),
              "independent_oracles": ["Python hashlib SHA-256", "PyCryptodome Keccak-256"],
              "full_capacity_stateful_roots_checked": True,
              "note": "Stateless roots are produced by the unchanged core, not independently recomputed here."}
    with args.output.open("x") as stream:
        json.dump(result, stream, indent=2)
        stream.write("\n")
    print(json.dumps(result))


if __name__ == "__main__":
    main()
