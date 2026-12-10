"""Freeze the paired benchmark before its first execution."""
import hashlib
import json
import os
from pathlib import Path
import sys

HERE=Path(__file__).resolve().parent
sys.path.insert(0, str(HERE/"tests"))
from compiler_matrix import cases

root=Path(os.environ["COMPILER_BENCH_OUTPUT"])
count=int(os.environ.get("COMPILER_BENCH_PAIRS", "10"))
namespace=os.environ["COMPILER_BENCH_NAMESPACE"]
sources=[HERE/"tests/compiler_matrix.py", HERE/"tests/test_compiler_timing.py",
         HERE/"tests/test_signing_timing.py", HERE.parent/"tests/test_wallet_restart.py"]
protocol=dict(namespace=namespace, pairs_per_schedule=count, cases=cases(count, namespace),
    source_sha256={str(p.relative_to(HERE.parent)):hashlib.sha256(p.read_bytes()).hexdigest() for p in sources},
    builds=json.loads((Path(os.environ.get("COMPILER_BENCH_APPS", "/compiler-artifacts"))/"builds.json").read_text()),
    primary_metric="Measured operation sum: setup, begin/finalize, export RPC, Python verification, restart launch",
    secondary_metrics=["setup", "sum of four finalizations", "export RPC", "automated wall time", "ELF executable section bytes"],
    matching="Same public wallet seed, emulator RNG streams, messages and schedule in each pair; byte-identical signatures required",
    unit="One paired complete history; four signatures are not independent samples",
    warmup="One excluded pair per schedule, before measured pairs", physical_device=False)
path=root/"protocol.json"
if path.exists():
    raise SystemExit("Protocol already exists; choose a fresh output directory")
path.write_text(json.dumps(protocol, indent=2)+"\n")
print(f"Declared {2*count} measured pairs and two excluded warmup pairs")
