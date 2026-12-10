"""Freeze the declared matrix before execution; preserve an existing protocol."""
import hashlib
import json
from pathlib import Path
import sys

sys.path.insert(0,str(Path(__file__).parent/"tests"))
from fault_matrix import cases, PREFIXES

path=Path(sys.argv[1])
fingerprint=hashlib.sha256((Path(__file__).parent/"tests/fault_matrix.py").read_bytes()).hexdigest()
if path.exists():
    existing=json.loads(path.read_text())
    if existing["matrix"]!=cases() or existing["matrix_source_sha256"]!=fingerprint:
        raise SystemExit("Existing protocol differs; select a fresh output directory")
else:
    protocol={"matrix":cases(),"case_count":330,"matrix_source_sha256":fingerprint,
              "scope":"One execution per case; branches of one public test key at four starting leaves",
              "partial_prefixes":PREFIXES,"partial_write_returns":["reported error","silent short write"],
              "export_cuts":"All 200-byte boundaries, zero/first byte, 671/672/673, last incomplete byte and full output",
              "unknown_rule":"Prefixes shorter than 672 bytes remain unresolved in the observer",
              "cost":"Positions unusable without complete output under the tested policy, before retry",
              "physical_device":False,"snapshot_archive":"PUBLIC emulator state only"}
    path.write_text(json.dumps(protocol,indent=2)+"\n")
print(f"Declared {len(cases())} fault cases: {path}")
