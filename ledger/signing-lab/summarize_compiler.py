"""Recheck paired timing evidence and summarize within-pair compiler changes."""
import argparse
import csv
import hashlib
import json
import math
from pathlib import Path
import statistics
import sys

from elftools.elf.elffile import ELFFile

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE/"tests"))
from compiler_matrix import cases
from exposure import verify_envelope
from summarize import replay, stats


def read(path):
    return json.loads(path.read_text())


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def metrics(row):
    return dict(operation_sum=row["measured_operation_sum_seconds"],
                setup=row["setup_after_approval_seconds"],
                finalize_sum=sum(op["finalize_after_approval_seconds"] for op in row["operations"]),
                export_sum=sum(op["export_rpc_seconds"] for op in row["operations"]),
                automated_wall=row["automated_history_seconds"])


def summarize(root):
    protocol = read(root/"protocol.json")
    matrix = cases(protocol["pairs_per_schedule"], protocol["namespace"])
    if protocol["cases"] != matrix:
        raise ValueError("Protocol differs from declared comparison")
    for file, expected in protocol["source_sha256"].items():
        if sha(HERE.parent/file) != expected:
            raise ValueError(f"Source changed; use archived source: {file}")
    builds = read(root/"builds/builds.json")
    if builds != protocol["builds"]:
        raise ValueError("Build metadata differs from protocol")
    for opt in ["z", "2"]:
        path = root/"builds"/opt/"app.elf"
        build = builds["builds"][opt]
        if sha(path) != build["sha256"] or path.stat().st_size != build["elf_file_bytes"]:
            raise ValueError("Archived ELF mismatch")
        if sha(path.parent/"build.log") != build["build_log_sha256"]:
            raise ValueError("Build log mismatch")
        with path.open("rb") as stream:
            actual = sum(s["sh_size"] for s in ELFFile(stream).iter_sections() if s["sh_flags"] & 4)
        if actual != build["executable_section_bytes"]:
            raise ValueError("ELF section-size mismatch")
    if builds["builds"]["z"]["sha256"] == builds["builds"]["2"]["sha256"]:
        raise ValueError("Compiler builds are identical")
    expected_ids = {c["id"] for c in matrix}
    actual_ids = {p.parent.name for p in root.glob("*/pair.json")}
    if expected_ids != actual_ids:
        raise ValueError(f"Missing/extra pairs: {expected_ids ^ actual_ids}")
    rows, commitments = [], set()
    for case in matrix:
        path = root/case["id"]
        pair = read(path/"pair.json")
        if pair["case"] != case or pair["status"] != "complete":
            raise ValueError(f"Incomplete or changed pair: {case['id']}")
        arms = {}
        for opt in ["z", "2"]:
            row = read(path/opt/"result.json")
            if row != pair["arms"][opt] or row["status"] != "complete":
                raise ValueError("Incomplete/inconsistent arm")
            if (row["case_id"], row["schedule"], row["warmup"], row["opt"]) != (case["id"], case["schedule"], case["warmup"], opt):
                raise ValueError("Arm labels differ")
            if row["elf_sha256"] != builds["builds"][opt]["sha256"]:
                raise ValueError("Wrong executable used")
            replay(path/opt/"exposure.jsonl", row["observer"])
            if row["observer"]["complete_verified"] != 4 or row["observer"]["verdict"] != "no_reuse_observed":
                raise ValueError("Invalid exposure history")
            if [op["leaf"] for op in row["operations"]] != [1, 2, 3, 4]:
                raise ValueError("Nonsequential leaves")
            for op, digest in zip(row["operations"], case["digests"]):
                raw = (path/opt/f"signature-{op['leaf']}.bin").read_bytes()
                if op["digest"] != digest or len(raw) != op["bytes"] or hashlib.sha256(raw).hexdigest() != op["signature_sha256"]:
                    raise ValueError("Signature or message mismatch")
                verify_envelope(raw, bytes.fromhex(row["commitment"]), bytes.fromhex(digest), op["leaf"])
                for key, value in op.items():
                    if key.endswith("seconds") and (not math.isfinite(value) or value < 0):
                        raise ValueError("Invalid timing")
            total = row["setup_after_approval_seconds"] + row["restart_launch_seconds"] + sum(
                op[k] for op in row["operations"] for k in
                ["begin_seconds", "finalize_after_approval_seconds", "export_rpc_seconds", "python_verify_seconds"])
            if not math.isclose(total, row["measured_operation_sum_seconds"], rel_tol=0, abs_tol=1e-9):
                raise ValueError("Operation sum differs")
            if case["schedule"] == "continuous" and row["restart_launch_seconds"] != 0:
                raise ValueError("Unexpected restart cost")
            arms[opt] = row
        a, b = arms["z"], arms["2"]
        if (a["commitment"], a["generation"]) != (b["commitment"], b["generation"]):
            raise ValueError("Paired keys differ")
        if a["commitment"] in commitments:
            raise ValueError("Key reused across independent pairs")
        commitments.add(a["commitment"])
        for leaf in range(1, 5):
            if (path/"z"/f"signature-{leaf}.bin").read_bytes() != (path/"2"/f"signature-{leaf}.bin").read_bytes():
                raise ValueError("Paired signature bytes differ")
        rows.append(dict(id=case["id"], schedule=case["schedule"], warmup=case["warmup"],
                         order=case["order"], commitment=a["commitment"],
                         arms={opt:metrics(arms[opt]) for opt in ["z", "2"]}))
    groups = {}
    for schedule in ["continuous", "restart_after_two"]:
        measured = [r for r in rows if r["schedule"] == schedule and not r["warmup"]]
        groups[schedule] = {}
        for metric in ["operation_sum", "setup", "finalize_sum", "export_sum", "automated_wall"]:
            a = [r["arms"]["z"][metric] for r in measured]
            b = [r["arms"]["2"][metric] for r in measured]
            if not all(math.isfinite(x) and x > 0 for x in a+b):
                raise ValueError("Invalid aggregate timing")
            groups[schedule][metric] = dict(z=stats(a), level2=stats(b),
                paired_ratio_2_over_z=stats([y/x for x,y in zip(a,b)]),
                paired_reduction_percent=stats([100*(1-y/x) for x,y in zip(a,b)]),
                level2_faster_pairs=sum(y<x for x,y in zip(a,b)))
    count = sum(not r["warmup"] for r in rows)
    size_z, size_2 = [builds["builds"][opt]["executable_section_bytes"] for opt in ["z", "2"]]
    return dict(namespace=protocol["namespace"], measured_pairs=count, measured_histories=count*2,
        measured_output_instances=count*8, warmup_pairs=len(rows)-count,
        pairwise_identical_signatures=True, distinct_keys=len(commitments), physical_device=False,
        groups=groups, executable_section_bytes={"z":size_z,"2":size_2},
        executable_size_increase_percent=100*(size_2/size_z-1),
        scope="Descriptive paired Speculos host timings; no physical latency, memory-peak, or tail inference",
        rows=rows)


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root", type=Path)
    args = parser.parse_args()
    result = summarize(args.root)
    (args.root/"summary.json").write_text(json.dumps(result, indent=2)+"\n")
    with (args.root/"summary.csv").open("w") as stream:
        fields = ["id","schedule","warmup","order","opt","commitment","operation_sum","setup","finalize_sum","export_sum","automated_wall"]
        writer = csv.DictWriter(stream, fieldnames=fields)
        writer.writeheader()
        for row in result["rows"]:
            for opt, values in row["arms"].items():
                writer.writerow({k:row[k] for k in ["id","schedule","warmup","commitment"]} |
                                {"order":"-".join(row["order"]),"opt":opt} | values)
    print(json.dumps({k:v for k,v in result.items() if k != "rows"}, indent=2))
