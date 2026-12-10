"""Replay all fault traces and validate archived NVM/output evidence."""
import argparse
from collections import Counter, defaultdict
import csv
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).parent/"tests"))
from exposure import check_events, verify_envelope
from fault_matrix import cases, expected_storage, recovered_state


def sha(data):
    return hashlib.sha256(data).hexdigest()


def read(path):
    return json.loads(path.read_text())


def summarize(root, allow_partial=False):
    protocol = read(root/"protocol.json")
    matrix = {r["id"]:r for r in cases()}
    if protocol["matrix"] != list(matrix.values()):
        raise ValueError("Saved protocol differs from analysis matrix")
    if protocol["matrix_source_sha256"] != sha((Path(__file__).parent/"tests/fault_matrix.py").read_bytes()):
        raise ValueError("Matrix definition changed; use the archived analysis source")
    fixture = root/"_fixture"
    meta = read(fixture/"metadata.json")
    marker = meta["marker_offset"]
    commitment = bytes.fromhex(meta["commitment"])
    snapshots = {i:(fixture/f"before-leaf-{i}.bin").read_bytes() for i in range(1,6)}
    for item in meta["prefix_outputs"]:
        data = (fixture/item["file"]).read_bytes()
        if sha(data) != item["sha256"]:
            raise ValueError("Fixture output hash mismatch")
        verify_envelope(data,commitment,bytes.fromhex(item["digest"]),item["leaf"])
    results = {p.parent.name:read(p) for p in root.glob("*/result.json") if p.parent.name in matrix}
    missing = sorted(set(matrix)-set(results))
    if missing and not allow_partial:
        raise ValueError(f"Missing {len(missing)} declared cases")
    rows, failures = [], []
    for ident, result in sorted(results.items()):
        case = matrix[ident]
        if result["case"] != case:
            raise ValueError(f"Case metadata changed: {ident}")
        if result["status"] != "complete":
            failures.append({"id":ident,"error":result.get("error")})
            continue
        path = root/ident
        leaf = case["leaf"]
        prior, advanced = [snapshots[i][marker:marker+1024] for i in [leaf,leaf+1]]
        expected, first_success = expected_storage(case,prior,advanced)
        saved = (path/"after-interruption-nvm.bin").read_bytes()
        if saved[marker:marker+1024] != expected or sha(saved) != result["saved_nvm_sha256"]:
            raise ValueError(f"NVM evidence disagrees: {ident}")
        recovered, next_leaf = recovered_state(expected,prior,advanced,leaf)
        if result["recovered"] != recovered:
            raise ValueError(f"Recovery classification disagrees: {ident}")
        state = result["recovered_state"]
        if state["state"] != {"READY":1,"EXHAUSTED":2,"LOCKED":3}[recovered]:
            raise ValueError(f"App recovery disagrees: {ident}")
        if next_leaf is not None and (state["next_leaf"] != next_leaf or state["commitment"] != meta["commitment"]):
            raise ValueError(f"Counter/identity changed: {ident}")
        events = [json.loads(line) for line in (path/"trace.jsonl").read_text().splitlines()]
        checked = check_events(events)
        if checked != result["observer"]:
            raise ValueError(f"Observer replay disagrees: {ident}")
        for item in result["verified_outputs"]:
            data = (path/item["file"]).read_bytes()
            if len(data) != item["bytes"] or sha(data) != item["sha256"]:
                raise ValueError(f"Output archive mismatch: {ident}")
            verify_envelope(data,commitment,bytes.fromhex(item["digest"]),item["leaf"])
        cut = result["first_export_bytes"]
        first_events = [e for e in events if e["host_digest"] == result["first_digest"]]
        seen = {}
        for e in first_events:
            for offset, byte in enumerate(bytes.fromhex(e["bytes"]),e["offset"]):
                if offset in seen and seen[offset] != byte:
                    raise ValueError(f"Conflicting retained chunk: {ident}")
                seen[offset] = byte
        if set(seen) != set(range(cut)):
            raise ValueError(f"First-output coverage mismatch: {ident}")
        if first_success and case["kind"] not in ["reserved","checkpoint"]:
            if (path/"first-output.bin").read_bytes() != bytes(seen[i] for i in range(cut)):
                raise ValueError(f"Partial output archive mismatch: {ident}")
        loss = 5-leaf if recovered=="LOCKED" else max(0,next_leaf-leaf-int(result["first_complete"]))
        if result["capacity_lost_without_complete_output"] != loss:
            raise ValueError(f"Capacity accounting mismatch: {ident}")
        if result["retry"] != ("verified_signature" if recovered=="READY" else "refused"):
            raise ValueError(f"Retry classification mismatch: {ident}")
        rows.append({"id":ident, **case, "recovered":recovered,"next_leaf":next_leaf,
                     "retry":result["retry"],"retry_leaf":result.get("retry_leaf"),
                     "observer_verdict":checked["verdict"],"unknown_exposures":checked["unknown_exposures"],
                     "first_export_bytes":cut,"first_chain_bytes":max(0,min(2048,cut-672)),
                     "complete_new_outputs":len(result["verified_outputs"]),
                     "capacity_lost_without_complete_output":loss})
    groups = {}
    for policy in ["reservation","after_output"]:
        group = [r for r in rows if r["policy"]==policy]
        groups[policy] = {"cases":len(group),"recovery":dict(Counter(r["recovered"] for r in group)),
                          "observer":dict(Counter(r["observer_verdict"] for r in group)),
                          "retry":dict(Counter(r["retry"] for r in group))}
    categories = {}
    for kind in sorted({r["kind"] for r in rows}):
        group = [r for r in rows if r["kind"]==kind]
        categories[kind] = {"cases":len(group),"recovery":dict(Counter(r["recovered"] for r in group)),
                            "observer":dict(Counter(r["observer_verdict"] for r in group))}
    by_leaf = {}
    for leaf in range(1,5):
        group = [r for r in rows if r["leaf"]==leaf]
        by_leaf[str(leaf)] = {"cases":len(group),"recovery":dict(Counter(r["recovered"] for r in group)),
                            "observer":dict(Counter(r["observer_verdict"] for r in group))}
    return {"declared_cases":len(matrix),"completed_cases":len(rows),"missing":missing,"failures":failures,
            "scope":"One execution per declared case; separate branches of one public test key, not independent fault-rate trials",
            "profile":"shrincs-256s-sha2, capacity four, Speculos saved NVM",
            "fixture_commitment":commitment.hex(),"policies":groups,"categories":categories,"by_leaf":by_leaf,
            "reuse_with_chain_material":sum(r["observer_verdict"]=="reuse" and r["first_chain_bytes"]>0 for r in rows),
            "reuse_header_only":sum(r["observer_verdict"]=="reuse" and r["first_chain_bytes"]==0 for r in rows),
            "physical_device":False,"rows":rows}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("root",type=Path)
    parser.add_argument("--allow-partial",action="store_true")
    args = parser.parse_args()
    result = summarize(args.root,args.allow_partial)
    (args.root/"summary.json").write_text(json.dumps(result,indent=2)+"\n")
    fields = ["id","kind","leaf","policy","stage","write","prefix","fail","cut","recovered","next_leaf",
              "retry","retry_leaf","observer_verdict","unknown_exposures","first_export_bytes","first_chain_bytes",
              "complete_new_outputs","capacity_lost_without_complete_output"]
    with (args.root/"summary.csv").open("w") as stream:
        writer=csv.DictWriter(stream,fieldnames=fields)
        writer.writeheader()
        writer.writerows(result["rows"])
    print(json.dumps({k:v for k,v in result.items() if k!="rows"},indent=2))
    if result["failures"]:
        raise SystemExit("Campaign contains failed cases; see retained results")
