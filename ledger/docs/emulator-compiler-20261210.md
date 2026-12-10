# Compiler settings for complete signing histories

December 10, 2026. This experiment extends the
[complete-history baseline](emulator-experiments-20261210.md) from one compiler
setting to a matched comparison of Cargo release optimization levels `z` and
`2`. It measures Speculos host elapsed time for the capacity-four SHA-256 signer.

## Observed result

**Level `2` reduced the measured complete-workload time by about 10%, mainly
through initialization, while executable sections grew 30.2%.** Combined signing
finalization changed by less than 0.5% at the paired median in both schedules.
The earlier component speedup therefore does not imply a comparable reduction
in routine signing time at this host-visible boundary.

| Measured operation sum | Median at `z` | Median at `2` | Median paired reduction | Pairs favoring `2` |
| --- | ---: | ---: | ---: | ---: |
| Continuous, four signatures | 8.627 s | 7.718 s | 9.866% | 10/10 |
| Restart after leaf 2 | 9.014 s | 8.166 s | 9.464% | 10/10 |

| Component | Continuous median paired reduction | Restart median paired reduction |
| --- | ---: | ---: |
| Setup after automated approval | 18.441% | 18.452% |
| Sum of four signing finalizations | 0.408% | 0.311% |
| Export RPCs | −0.409% | 0.365% |
| Full automated wall time | 7.115% | 6.960% |

These are within-pair reductions, not differences of group medians. Negative
values mean level `2` took longer. Finalization and transfer include servicing
and transport; the experiment does not isolate pure cryptographic CPU time or
establish a reliable small effect in those components.

Executable section sizes were **64,512 bytes at `z` and 83,968 bytes at `2`**.
Heap/stack peaks remain unmeasured, so this does not identify a configuration
that minimizes time subject to a verified runtime-memory limit.

All **20 measured pairs / 40 histories** completed, producing 160 verified output
instances. The paired outputs are byte-identical: 80 distinct signature values
across 20 measured keys, each replayed by both builds. Two excluded warmup pairs
also passed. All 22 pairs passed archived-output replay, source/build checks,
and recalculation of timings; no main pair was dropped or rerun. The main pytest
duration was 511.74 seconds, which is not the per-history timing metric.

This strengthens RQ3 of the hybrid-evaluation paper with a matched full-workload
comparison. It also narrows RQ1's interpretation: component results alone do not
predict the gain at the complete signing interface. Physical signing timing,
memory peaks, fallback, caching, and cross-construction rankings remain separate
experiments. The [presentation data and figure](../../../umbc.dev/docs/experiments-2026-12-10/README.md)
are generated from the checked main summary.

## Method

Both normal signing-lab executables use the same source, lockfiles, target,
SHA-256 backend, features, and link-time optimization. Only the Cargo release
optimization level changes. The wallet's C shim keeps its explicit `-Oz` flag.
Fault features are disabled. The ordinary wallet's compiler setting is unchanged.
Executable section sizes are measured from each ELF; these are code sizes,
not peak heap, stack, or installed-device memory measurements.

The main design has ten measured pairs per schedule. A pair independently
initializes both builds with the same public wallet seed and deterministic
emulator random streams, signs the same four distinct messages, and verifies
every output with Rust and the independent Python implementation. Keys and all
signature bytes must match between builds. Different pairs use different keys;
the two arms deliberately replay one public fixture's history. The experimental
unit is a paired history, not a signature or an individual timing interval.

The two schedules are continuous signing and a fresh-process restart after
leaf 2 with intact usage state. The restart uses a different declared random
stream, must change the boot nonce, and must preserve the key and next leaf.
Every history ends exhausted and refuses a fifth request. This is neither
fallback signing nor recovery after state loss.

Each schedule has five `z`-first and five `2`-first measured pairs. Pair order
is randomized with a recorded seed. One excluded warmup pair per schedule runs
first. Pilot and main namespaces produce different fixtures. The protocol and
source hashes are saved before the first case; failed and missing cases cannot
be silently removed by the analysis.

The primary metric is the sum of setup after automated approval, begin and
finalize calls, export RPCs, Python verification, and restart launch where
applicable. Finalization includes reservation, signing, self-verification, UI
automation, and transport. Export timing excludes observer logging. Rust
verifier process time is recorded but excluded from the sum. A separate automated
wall time includes additional harness work. These boundaries match the earlier
study; per-history finalization sums and setup are reported separately.

Results use group medians and within-pair ratios (`2` divided by `z`); reported
percentage reductions are the median of individual paired reductions. They
are not ratios of group medians. All observations are retained. Ten pairs per
schedule support a descriptive comparison, not population tail estimates.
Both arms run serially on the same shared host without exclusive CPU isolation.

## Pilot record

The first pilot retained four passing and two failing pairs. Both failures
caught repeated boot nonces after restart when distinct deterministic-RNG seed
values exceeded the positive signed 32-bit range. This is a benchmark-emulator
configuration observation, not a physical wallet result. The revised protocol
uses distinct positive 31-bit seeds and keeps the nonce-change assertion. The
failed records, exact image, and source snapshot are retained separately; none
are included in the measured main comparison.

The revised pilot passed all six pairs (four exploratory measured pairs and two
warmups), including byte equality and nonce changes. Its outputs passed replay
analysis. These pilot timings remain excluded from the 20-pair main result.

Both compiler builds passed the seven non-fault signing functional tests,
including malformed requests, cancellation, competing commands, complete
signatures, retries, exhaustion, and partial-output restart. Two ordinary-wallet
restart tests also passed: **16 functional test executions in total**. The
unchanged fault-build-only test was deliberately deselected in each compiler
run; the expanded fault campaign is documented separately.

## Retained evidence

The Git-ignored directories in `ledger/artifacts/benchmarks/` are
`20261210-compiler-pilot` (failed initial pilot), `20261210-compiler-pilot-v2`
(revised pilot), `20261210-compiler-main`, and `20261210-compiler-validation`.
They retain failures, frozen protocols, ELF files, verbose build logs, source
snapshots, exact signature bytes, external traces, and timing records.
The evidence archive is `20261210-compiler-evidence.tar.gz`, with an adjacent
SHA-256 checksum and per-run manifests. Preserve it separately from Git.

The revised pilot, main run, and functional validation share immutable image
`sha256:83da7d1d093d8f0ba14718c76413dcb0ebeba2fc2108e64cb6fc0b0246dd5ce6`.
Its source is base commit `1e19e65` plus the archived experimental changes;
that commit alone does not reproduce this experiment. The main run used the
already-validated image directly, without rebuilding during measurement.
Host metadata and load observations are retained; the host was not exclusively
reserved for this benchmark. Pilot and main keys are disjoint.

## Reproduction

From `hashsigs-rs`:

```sh
make -C ledger bench-compiler \
  IMAGE=hashsigs-ledger:my-compiler-base \
  COMPILER_IMAGE=hashsigs-ledger:my-compiler-comparison \
  COMPILER_PAIRS=10 \
  BENCH_OUTPUT=/absolute/path/to/fresh-results
```

The target builds both non-fault executables, saves their sizes and hashes,
freezes the input/order protocol, and retains per-pair outputs and timings.
`COMPILER_PAIRS` is the number of measured pairs **per schedule** and must be
even. The output directory must not contain an earlier protocol or build copy.
Run `python -B signing-lab/summarize_compiler.py /out` inside the same image,
with the results directory mounted at `/out`, to replay and summarize evidence.
Analysis rejects missing pairs, changed source definitions, differing paired
keys/signatures, incorrect aggregate times, and invalid archived outputs.
