# Signing faults across all four leaves

December 10, 2026. This extends the
[initial exposure experiment](emulator-experiments-20261210.md) using the same
capacity-four experimental SHA-256 profile. It connects reservation failures
to actual signature output, restart, retry, and exhaustion in Speculos.

## Observed result

**Single-record reservation retained committed allocations or locked ambiguous
records.** Incomplete record updates could make all remaining signing positions
unavailable under the tested policy, which has no repair mechanism. A committed
reservation without complete output consumed one position. At the final leaf,
committed allocations remained exhausted after restart.

The full campaign completed **330/330 declared cases** with no test failures;
the separate fault-configuration check also passed (331 pytest tests total).
Reanalysis verified saved outputs, replayed the external observer, checked exact
NVM bytes against the declared write model, and confirmed capacity accounting.

| Policy | Declared cases | No reuse observed | Unresolved short output | Reuse observed |
| --- | ---: | ---: | ---: | ---: |
| Reserve before output | 243 | 223 | 20 | 0 |
| Persist after output (unsafe control) | 87 | 8 | 20 | 59 |

These counts describe different declared case sets, not comparative failure
rates: storage faults apply to reservation, while both policies share the export
cuts. Cases with no first output also appear under “no reuse observed.” The 40
unresolved traces remain unclassified by the output-only observer; storage
checks do not turn them into safety passes. Of the 59 control reuse observations,
55 included WOTS chain bytes and four included only the identifying header.
No signature forgery was attempted or demonstrated.

| State after restart | Reservation | Unsafe control | Interpretation |
| --- | ---: | ---: | --- |
| READY | 95 | 86 | Retry produced a verified signature; readiness alone does not establish reuse safety |
| LOCKED | 120 | 0 | Retry refused; remaining capacity unavailable under this policy |
| EXHAUSTED | 28 | 1 | Last allocation retained; retry refused |

Selected checkpoint costs make the availability consequence explicit:

| Starting leaf | Before invalidation | Marker cleared | Payload replaced | Marker committed |
| --- | ---: | ---: | ---: | ---: |
| 1 | 0 | 4 | 4 | 1 |
| 2 | 0 | 3 | 3 | 1 |
| 3 | 0 | 2 | 2 | 1 |
| 4 | 0 | 1 | 1 | 1 |

Each number counts positions unavailable without complete output, before retry.
The middle columns are locked records. The final column retains advancement,
including exhaustion at leaf 4. In all four cases where the final marker write
completed but reported an error, restart likewise retained the advanced state:
an error return did not make the allocation reusable.

This supplies an RQ2 trace result and an RQ3 capacity-cost baseline for the safety
paper. It does not rank recovery policies or answer the physical-transfer
question. The [presentation data and capacity figure](../../../umbc.dev/docs/experiments-2026-12-10/README.md)
are derived from the full replayed summary.

## Declared experiment

The matrix is fixed in
[`fault_matrix.py`](../signing-lab/tests/fault_matrix.py). It contains 330
cases, executed as separate branches of one disposable public-test key:

| Case class | Selection | Cases |
| --- | --- | ---: |
| Reservation checkpoints | Before each write, after its return, and after readback; all four leaves | 36 |
| Modeled prefix writes | Each of three writes; 0, 1, 256, 511, or 512 bytes; reported error or silent success; all leaves | 120 |
| Reserved, before computation | Stop after successful reservation; all leaves | 4 |
| Export interruptions | Both policies, all leaves, every 200-byte chunk boundary and selected byte boundaries | 166 |
| Explicitly committed unsafe control | Complete output, then commit, then restart; all leaves | 4 |

The prefix lengths cover no effect, minimal effect, midpoint, last-byte omission,
and complete write. They are representative selections, not exhaustive physical
fault patterns. Existing native reservation tests cover all 513 byte-prefix
lengths with both return statuses. Here the extra evidence is the complete
signing/session/storage path and the host's retained output history.

Export cuts include zero bytes, one byte, 671/672/673 bytes, every ordinary
200-byte boundary, the last incomplete byte, and the complete output. Leaf 1
has a 2,784-byte envelope; leaves 2–4 have 2,816, 2,848, and 2,880 bytes.

## Storage and process model

The `F9` hook is restricted to the separate `signing-faults` build. Its stop
mode uses the existing shared commit checkpoints; normal reservation semantics
are unchanged. Its prefix mode merges the selected new prefix with the previous
block's unchanged suffix, writes that merged block through the emulator adapter,
and returns the selected status. This is a synthesized partial-write outcome,
not a physical flash interruption. Successful readback remains required.

Both ordinary and non-fault signing builds reject `F9`. Fault configurations
are bounded, cleared by cancellation, and excluded from overlapping fault modes.
The ordinary physical wallet's signing capability remains disabled.

Each starting snapshot is reached by genuine sequential signing: leaf 2 starts
after a verified leaf-1 signature, and so on. The external observer carries that
branch's prefix history. A fresh emulator process loads the interrupted NVM and
receives a different signing request. Independent test branches are never joined
into one artificial exposure history.

Raw NVM is compared byte-for-byte with the predicted block effect, using valid
before/after records from the same key. This catches discrepancies that checking
only the app's returned counter would miss. Exact public-test NVM snapshots are
retained, together with complete and partial outputs and external JSONL logs.

## Outcome definitions

- **READY:** the same key can produce a newly verified signature after restart.
- **EXHAUSTED:** the final allocation survived; another request is refused.
- **LOCKED:** the current policy cannot use the stored key; refusal does not count
  as successful recovery.
- **Capacity unavailable without complete output:** measured before the retry.
  A reserved leaf whose output is lost costs one position. A locked key loses
  access to all its remaining positions under this policy, which has no repair
  mechanism. This is not a claim that no future recovery design could help.

The output-only observer retains its conservative treatment of partial output.
For nonempty output below 672 bytes it cannot reconstruct the complete OTS input and reports
**unresolved**, even if the storage checks pass. At exactly 672 bytes it can
identify the input, but no WOTS chain bytes have been exported. Such a reuse
flag is distinguished from reuse with chain material; neither proves forgery.
Zero output means no first exposure. Complete signatures are verified in Rust
and independently in Python.

## Reproduction and evidence

From the `hashsigs-rs` root:

```sh
make -C ledger test-fault-matrix \
  IMAGE=hashsigs-ledger:my-fault-run \
  BENCH_OUTPUT=/absolute/path/to/fresh-results
python3 ledger/signing-lab/summarize_fault_matrix.py /absolute/path/to/fresh-results
```

The summary needs the lab's Python dependencies, available in its Docker image.
The target writes the declared protocol before execution. Analysis rejects missing
cases, changed matrix definitions, inconsistent saved outputs, mismatched NVM,
and observer/accounting discrepancies. `--allow-partial` is only for labeled
pilot analysis; it does not convert missing cases into passes.

Local, Git-ignored artifacts are under
`ledger/artifacts/benchmarks/20261210-fault-matrix/`, with the separate last-leaf
pilot under `20261210-fault-matrix-pilot/`. Each has its protocol, build/test log,
ELFs, public-state fixture, per-case results, and exact image-source archive.
The first pilot invocation ran only the control-configuration check because of
shell quoting; that log is retained separately as `selection-check.log`.
The subsequent pilot selected all 83 leaf-4 cases explicitly.
That pilot passed on a different disposable key; its results are not added to
the 330-case main campaign. The main campaign took 1,012.52 seconds of pytest
wall time; this is test-run duration, not a signing or recovery benchmark.

The final ordinary regression passed **151 tests and eight formatting checks**:
22 common-storage tests, 11 host tests, 71 ordinary-app tests, 36 diagnostic
tests, and 11 signing-lab/observer/control tests. Its 359 skipped cases are the
explicitly opt-in exposure, timing, and fault campaigns. The 330 main cases
were run separately above; skips are not counted as passes. The exact command
was `make -C ledger test test-nvm-diag test-signing` with a separate image tag.
The regression log and source identity are retained in
`20261210-fault-matrix-regression/`.

The main, pilot, and regression runs are preserved together in
`ledger/artifacts/benchmarks/20261210-fault-matrix-evidence.tar.gz`, with an
adjacent SHA-256 checksum. Per-run manifests identify raw files, executable
images, matrix definitions, analysis sources, and uncommitted source snapshots.
The main image ID is
`sha256:caa06512d10cb37367355a4830b1c29a26fab7567308fb65a728ab129a08f1ff`;
the base source commit is `edbe5f30122aaf50e9447f0dd4d358b9e559fdfb` plus the
archived experimental changes. That commit alone does not reproduce this run.

These are bounded software experiments, not independent fault-rate samples or
physical power-loss tests. Snapshot rollback remains the separate earlier
experiment. Additional persistence policies, compiler comparisons, and memory
measurements are outside this campaign.
