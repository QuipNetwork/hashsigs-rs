# SHA-256 / Keccak benchmark audit — 2026-11-17

**The Ledger result repeats. The desktop gap is largely SHA-256 CPU
acceleration, not an intrinsic fourfold disadvantage for Keccak.** The
software-only control brings the selected desktop implementations within
about 3% on the 112-byte hash workload. No arithmetic, algorithm-selection,
digest, or sample-normalization error was found in the original report.

## Desktop acceleration control

The original executable was rerun unchanged. A second executable was built
from the same archived source, compiler, lockfile, optimization level 2, and
LTO setting, adding only Cargo's `--features sha2/force-soft`. This disables
SHA-256's architecture-specific backend; Keccak's implementation stays the
same. Two additional runs of each executable were then pinned to logical
CPU 0, in default / software / software / default order. Each run retains
one warmup and five measured batches per algorithm/workload.

These ranges are **the two pinned runs' medians**, not confidence intervals
or the minima/maxima of individual samples:

| Backend | 112-byte hash | Per leaf, four-leaf root ÷ 4 | Full hybrid keygen, capacity 4,096 |
| --- | ---: | ---: | ---: |
| SHA-256, CPU SHA instructions | 70.1–70.6 ns | 74.6–74.7 µs | 0.331–0.332 s |
| SHA-256, forced software | 268.1–268.7 ns | 280.7–280.8 µs | 1.217–1.219 s |
| Keccak, alongside accelerated SHA | 273.4–275.3 ns | 287.1–293.2 µs | 1.258–1.260 s |
| Keccak, alongside software SHA | 274.2–275.3 ns | 285.9–286.8 µs | 1.263–1.264 s |

The Rust CPU feature probe reported SHA, SSE2, SSSE3, and SSE4.1 present.
The pinned `sha2` 0.10.9 source selects its x86 SHA-instruction path when
those features are present. Disassembly contains 32 `sha256rnds2`
instructions in the original executable and zero in the forced-software
executable. `default-features = false` disables the crate's default `std`
feature; it does **not** disable this CPU dispatch. The selected `keccak`
0.1.6 path uses its generic scalar `u64` permutation on x86-64.

An earlier unpinned repeat returned approximately 122 µs per SHA-256 leaf,
versus the original 75 µs, while its hash and full-key timings remained
close to the original values. Both pinned repeats returned approximately
75 µs. The slower run is retained in the JSON; its cause was not isolated.
CPU clocks and background work were not controlled, so none of these
figures is a guaranteed latency or a claim about all desktop machines.

## Physical repeat

The already installed Speed 0.2.0 level-2 ELF was used without reinstalling
or changing firmware. A fresh four-leaf run reversed the initial backend
order. A sixteen-leaf run tested the same conclusion with less fixed
per-request overhead. All returned digests and hash/poll counts passed the
existing independent Python oracles.

| Workload | SHA-256 per leaf | Keccak per leaf | Keccak / SHA-256 |
| --- | ---: | ---: | ---: |
| Original four-leaf run | 192.551 ms | 341.773 ms | 1.775× |
| Repeated four-leaf run | 192.545 ms | 341.842 ms | 1.775× |
| New sixteen-leaf run | 189.362 ms | 338.586 ms | 1.788× |

These are raw request medians divided by leaf count. The lower per-leaf
time at sixteen leaves is consistent with amortizing fixed request/setup
cost. Subtracting the original four-leaf USB baseline also leaves Keccak
about 1.78× slower, so USB overhead does not explain the ranking. Full-key
times remain projections; this audit did not repeat complete key generation
on the Ledger. Both runners closed normally and the final exit succeeded.

## Interpretation

On the Ledger, both compared paths use software. The ELF targets **32-bit
ARM**, while the selected generic Keccak implementation uses **64-bit
lanes**; SHA-256 uses 32-bit words. Keccak-f[1600]'s 25 lanes and 24 rounds
are described by the [Keccak team's specification summary](https://keccak.team/keccak_specs_summary.html).
Mapping that implementation onto a 32-bit target is a plausible contributor
to its cost, but this audit does not isolate instruction-level bottlenecks.
Fewer sponge permutations than SHA compression calls does not imply less
execution time: the operations perform different amounts of work.

This is **not a comparison of the fastest possible implementations**.
The SDK also exposes `hash::sha3::Keccak256`, which has not been benchmarked
here. The [Keccak team's XKCP](https://github.com/XKCP/XKCP#how-can-i-build-the-xkcp)
provides 32-bit, ARM, and x86-specific implementations. Comparing the SDK
path and an appropriate optimized implementation, with the same correctness
and resource checks, would establish whether Keccak can improve on this
device. Neither a speedup nor a hardware acceleration benefit is assumed.

## Validation and evidence

All 41 files in the original evidence manifest passed their saved SHA-256
checksums. Original medians, units, baseline subtraction, and projection
arithmetic were recomputed. The physical repeats confirmed the original
source fingerprint and ELF hash.

**360 new native batches** (300 measured, 60 warmups) matched the original
public digests and core stateless roots; all six runs used the same public
seed and repetition counts. Original stateful roots had already been
checked independently; stateless roots remain unchanged-core agreement,
not a separate implementation's verification. **58 new physical results**
(40 measured, eight warmups, ten baselines) were independently checked by
the recorder. No firmware changes or additional emulator tests were needed.

The subsequent [SDK Keccak experiment](gen5-keccak-sdk-20261117.md) addresses
the previously untested SDK path: it was slower than RustCrypto for this
workload. The optimized ARM implementation comparison remains open.

[Full audit samples and summaries](gen5-keccak-audit-20261117.json) include
the slower unpinned run, backend inspection, affinity metadata, and source
hashes. Local evidence is in
`ledger/artifacts/benchmarks/20261117-keccak-speed-audit/`, including the
forced-software binary, build log, dependency source snapshots, USB events,
exit result, and audit summarizer. Original artifacts remain separate.

Reproduce the CPU control in the archived `hashsigs-ledger:speed-keccak`
image, from `/repo/ledger`, with:

```sh
cargo build --manifest-path speed-bench/native/Cargo.toml \
  --locked --offline --release --features sha2/force-soft \
  --target-dir /tmp/native-soft
```

Run `/speed-artifacts/native-speed` and the resulting
`/tmp/native-soft/release/shrincs-native-speed` sequentially. For the pinned
control, set the benchmark process's CPU affinity to one allowed logical
CPU before execution. Preserve separate raw outputs for every run.
