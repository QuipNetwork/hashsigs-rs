"""Predeclared broad fault matrix and byte-level expected storage effects."""
PREFIXES = [0, 1, 256, 511, 512]


def cases():
    result = []
    for leaf in range(1, 5):
        for stage in range(1, 10):
            result.append(dict(kind="checkpoint", leaf=leaf, stage=stage, policy="reservation"))
        for write in range(1, 4):
            for prefix in PREFIXES:
                for fail in [False, True]:
                    result.append(dict(kind="prefix", leaf=leaf, write=write,
                                       prefix=prefix, fail=fail, policy="reservation"))
        result.append(dict(kind="reserved", leaf=leaf, policy="reservation"))
        total = 2752 + 32*leaf
        # Include every 200-byte transport chunk boundary, the exact header
        # identification threshold, the first byte and the last incomplete byte.
        cuts = sorted({0, 1, 671, 672, 673, total-1, total, *range(200, total, 200)})
        for policy in ["reservation", "after_output"]:
            for cut in cuts:
                result.append(dict(kind="export", leaf=leaf, cut=cut, policy=policy))
        result.append(dict(kind="control_committed", leaf=leaf, policy="after_output"))
    for row in result:
        fields = [f"leaf-{row['leaf']}", row['policy'], row['kind']]
        fields += [f"{k}-{row[k]}" for k in ["stage", "write", "prefix", "fail", "cut"] if k in row]
        row["id"] = "_".join(fields)
    assert len(result) == 330 and len({r["id"] for r in result}) == len(result)
    return result


def expected_storage(case, prior, advanced):
    """Predict the two blocks from saved, valid before/after fixture records.

    This oracle models the declared fault only; it does not call the Rust record
    codec or trust the app's returned counter. All snapshots use public seeds.
    """
    assert len(prior) == len(advanced) == 1024
    kind = case["kind"]
    state = bytearray(prior)
    writes = [(0, bytes(512)), (512, advanced[512:]), (0, bytes([0xa5])*512)]
    if kind == "checkpoint":
        for index, (offset, data) in enumerate(writes):
            if case["stage"] == 3*index+1:
                return bytes(state), False
            state[offset:offset+512] = data
            if case["stage"] in [3*index+2, 3*index+3]:
                return bytes(state), False
    if kind == "prefix":
        for index, (offset, data) in enumerate(writes, 1):
            length = case["prefix"] if index == case["write"] else 512
            state[offset:offset+length] = data[:length]
            if index == case["write"] and case["fail"]:
                return bytes(state), False
            if state[offset:offset+512] != data:
                return bytes(state), False
        return bytes(state), True
    if kind == "reserved":
        return advanced, False
    if kind == "control_committed" or case["policy"] == "reservation":
        return advanced, True
    return prior, True


def recovered_state(blocks, prior, advanced, leaf):
    if blocks == prior:
        return "READY", leaf
    if blocks == advanced:
        return ("EXHAUSTED" if leaf == 4 else "READY"), leaf+1
    return "LOCKED", None
