"""Recheck saved traces and summarize the emulator campaigns; no executions."""
import argparse
import hashlib
import json
from pathlib import Path
import statistics
import sys

sys.path.insert(0, str(Path(__file__).parent/"tests"))
from exposure import check_events, verify_envelope


def read(path):
    return json.loads(path.read_text())


def stats(values):
    q = statistics.quantiles(values, n=4, method="inclusive") if len(values) > 1 else [values[0]]*3
    return {"n": len(values), "median": statistics.median(values),
            "min": min(values), "max": max(values), "iqr": q[2]-q[0]}


def replay(path, recorded):
    checked = check_events([json.loads(line) for line in path.read_text().splitlines()])
    for key in checked:
        if checked[key] != recorded[key]:
            raise ValueError(f"Trace disagrees with saved result: {path}: {key}")
    return checked


def exposure(root):
    results = []
    for path in sorted(root.glob("*/result.json")):
        row = read(path)
        checked = replay(path.parent/"trace.jsonl", row)
        results.append({k: row[k] for k in ["policy", "scenario"]} | {
            k: checked[k] for k in ["verdict", "unknown_exposures", "complete_verified"]} | {
            "next_leaf_after_restart": row.get("next_leaf_after_restart"),
            "lost_leaves_without_complete_output": row.get("lost_leaves_without_complete_output"),
            "reuse_pairs": len(checked["reuse"])})
    return {"scope": "Matched software fault traces, one execution per cell", "cases": results}


def timing(root):
    histories = [read(p) for p in sorted(root.glob("*/result.json"))]
    completed = [h for h in histories if h["status"] == "complete"]
    if len({h["commitment"] for h in completed}) != len(completed):
        raise ValueError("Benchmark histories reuse a key")
    for path in sorted(root.glob("*/result.json")):
        row = read(path)
        if row["status"] != "complete":
            continue
        replay(path.parent/"exposure.jsonl", row["observer"])
        if [op["leaf"] for op in row["operations"]] != [1, 2, 3, 4]:
            raise ValueError("Nonsequential history")
        for op in row["operations"]:
            raw = (path.parent/f"signature-{op['leaf']}.bin").read_bytes()
            if len(raw) != op["bytes"] or hashlib.sha256(raw).hexdigest() != op["signature_sha256"]:
                raise ValueError("Signature archive mismatch")
            verify_envelope(raw, bytes.fromhex(row["commitment"]), bytes.fromhex(op["digest"]), op["leaf"])
        total = row["setup_after_approval_seconds"] + row["restart_launch_seconds"] + sum(
            op[k] for op in row["operations"] for k in
            ["begin_seconds", "finalize_after_approval_seconds", "export_rpc_seconds", "python_verify_seconds"])
        if abs(total-row["measured_operation_sum_seconds"]) > 1e-9:
            raise ValueError("Incorrect operation total")
    groups = {}
    for schedule in sorted({h["schedule"] for h in completed}):
        rows = [h for h in completed if h["schedule"] == schedule]
        ops = [op for h in rows for op in h["operations"]]
        groups[schedule] = {
            "histories": len(rows), "signatures": len(ops),
            "setup_seconds": stats([h["setup_after_approval_seconds"] for h in rows]),
            "operation_sum_seconds": stats([h["measured_operation_sum_seconds"] for h in rows]),
            "automated_history_seconds": stats([h["automated_history_seconds"] for h in rows]),
            "finalize_seconds": stats([op["finalize_after_approval_seconds"] for op in ops]),
            "export_rpc_seconds": stats([op["export_rpc_seconds"] for op in ops]),
            "python_verify_seconds": stats([op["python_verify_seconds"] for op in ops]),
            "total_encoded_bytes": sorted({sum(op["bytes"] for op in h["operations"]) for h in rows}),
        }
        if schedule == "restart_after_two":
            groups[schedule]["restart_to_verified_signature_seconds"] = stats([
                h["restart_to_verified_signature_seconds"] for h in rows])
    return {"scope": "Host elapsed time running Speculos; not physical-device latency",
            "histories_recorded": len(histories), "complete": len(completed),
            "failures": [h for h in histories if h["status"] != "complete"], "groups": groups}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--exposure", type=Path)
    parser.add_argument("--timing", type=Path)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    result = {}
    if args.exposure:
        result["exposure"] = exposure(args.exposure)
    if args.timing:
        result["timing"] = timing(args.timing)
    args.output.write_text(json.dumps(result, indent=2)+"\n")
    print(json.dumps(result, indent=2))
