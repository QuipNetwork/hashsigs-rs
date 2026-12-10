"""Declared paired compiler experiment, with balanced order and public inputs."""
import hashlib
import random


def cases(count, namespace):
    if count < 2 or count % 2:
        raise ValueError("Use a positive even number of measured pairs per schedule")
    warmups, measured = [], []
    rng = random.Random(20261210)
    for number, schedule in enumerate(["continuous", "restart_after_two"]):
        orders = [["z", "2"]]*(count//2) + [["2", "z"]]*(count//2)
        rng.shuffle(orders)
        for trial in range(-1, count):
            ident = f"{schedule}-" + ("warmup" if trial < 0 else f"{trial:02d}")
            label = f"PUBLIC compiler benchmark/{namespace}/{ident}"
            row = dict(id=ident, schedule=schedule, trial=trial, warmup=trial < 0,
                       order=(["z", "2"] if number == 0 else ["2", "z"]) if trial < 0 else orders[trial],
                       seed=hashlib.sha512(label.encode()).hexdigest(),
                       # Keep seeds within positive signed 32-bit range. The
                       # pinned emulator repeats streams for some larger values.
                       rng_seeds=[(int.from_bytes(hashlib.sha256(f"{label}/boot/{i}".encode()).digest()[:4], "big") & 0x7fffffff) or 1 for i in range(2)],
                       digests=[hashlib.sha256(f"{label}/message/{i}".encode()).hexdigest() for i in range(1, 5)])
            (warmups if trial < 0 else measured).append(row)
    rng.shuffle(measured)
    assert len({seed for row in warmups+measured for seed in row["rng_seeds"]}) == 2*len(warmups+measured)
    return warmups + measured
