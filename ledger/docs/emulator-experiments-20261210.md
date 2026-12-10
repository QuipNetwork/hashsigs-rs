# Emulator signature exposure and complete signing histories

Measured December 10, 2026, after merging at `edbe5f3`, with the experimental
changes preserved alongside the artifacts. No physical wallet was used.

**Finding:** persisting usage after output allowed a one-time key to be reused
after restart. Reserving the leaf before output prevented reuse in the four
matched checkpoint traces, at the cost of consuming a leaf when complete output
was unavailable. Restoring an authentic stale snapshot defeated that reservation
policy. This distinguishes crash consistency from rollback protection.

The performance experiment completed 20 fresh-key histories and 80 verified
signatures. The measured operation sums had medians of 8.73 seconds continuously
and 9.06 seconds with an intact-state restart after the second signature. The
ranges overlap; this is a small emulator baseline, not an estimate of physical
Gen5 latency or a ranking of hybrid designs.

## Implementation and observation

The separate [signing lab](../signing-lab/README.md) uses the experimental
`shrincs-256s-sha2` profile, capacity four, and uncached stateful signing. It
computes both public roots at creation, persists the key, reserves a leaf,
signs, self-verifies, and exports the canonical encoded signature. Stateless
fallback signing and a complete blockchain transaction flow are not implemented
in this lab. Ordinary hardware signing remains disabled.

The deliberately unsafe control exists only under `signing-faults`. Command
`F7` makes the next reservation update a RAM-backed record; signing and output
then proceed while NVM still has the prior counter. Command `F8`, supplied with
the completed session token after export, commits that deferred record with the
same invalidation/payload/marker sequence and readback checks. The safe policy
commits to NVM before signing. Both use the same fault ELF and starting snapshot.
`F6` stops immediately after reservation, before signing. The ordinary app and
non-fault signing lab reject all three commands. This is an experimental control,
not a defect discovered in the normal reservation implementation.

The [external observer](../signing-lab/tests/exposure.py) fsyncs every received
chunk to JSONL outside the emulator. It reconstructs outputs and identifies a
tree by its cryptographic public seed, root, capacity, and profile, rather than
by an application name. For each leaf it retains the exact OTS input, including
the randomizer and domain separation. Two distinct inputs at the same tree/leaf
are reuse; identical retransmissions are not. Conflicting overlaps are rejected.
An exposed prefix too short to identify the OTS input is reported as unresolved,
never silently treated as safe. The partial-output experiment exports 1,024 bytes.

A separate Python verifier reconstructs the WOTS-C chains and unbalanced tree
path using `hashlib` and PyCryptodome Keccak, without calling the Rust verifier.
It checks canonical encoding, message binding, and the public commitment. It
was checked against all four pre-existing public vectors and tampered inputs.
Every complete campaign signature also passed the Rust verifier. Partial outputs
cannot undergo complete cryptographic verification: their tree/leaf assignment
uses decoded public fields and checked experimental metadata. This verifier
covers this local profile, not every SHRINCS variant or a whole-wallet proof.

## Matched interruption results

Eight policy/checkpoint cells share a freshly generated public-test key and
initial NVM snapshot. Each cell was executed once. After the selected checkpoint,
the test stops Speculos, starts a fresh process with saved NVM, and requests a
different message. Duplicate reads are also checked. A ninth case separately
restores the authentic initial snapshot after complete output.

| Checkpoint | Persist after output: next leaf / verdict | Reserve before output: next leaf / verdict |
| --- | --- | --- |
| After reservation, before output | 1 / no first output | 2 / no first output; one leaf consumed |
| After 1,024 bytes of output | 1 / reuse detected | 2 / no reuse observed; one leaf without complete output |
| After complete output | 1 / reuse detected | 2 / no reuse observed |
| After commit | 2 / no reuse observed | 2 / no reuse observed |
| Restore authentic stale snapshot | Not run | 1 / reuse detected |

The reservation policy advances before output, so the last two safe-policy rows
in the four-checkpoint matrix have the same persistence condition. Reallocating
the control's leaf in the before-output case is not an observed OTS exposure
violation: no first signature bytes reached the host. No completed test had an
unresolved exposure. No forgery was constructed; reuse is the measured condition.

These are controlled software checkpoints and saved-NVM process restarts.
They do not interrupt a physical write or establish the behavior of a secure
element, battery, flash controller, watchdog, or separate application/OS resets.
Existing byte-prefix and NVM diagnostic tests supply different evidence. A MAC
authenticates the restored record but does not establish that it is the latest
record. The snapshot result does not depend on corrupting or forging that MAC.

## Complete signing histories

The protocol was fixed before the main run: 10 histories per schedule, capacity
four, no cache, randomized balanced order (seed `20261210`). One pilot history
per schedule was excluded. Each main history creates a fresh key using public
emulator seed material and a fresh generation identifier, then signs four distinct
digests at leaves 1–4. The restart schedule retains intact NVM between leaves
2 and 3; it does not restore a seed or recover lost signing state. All main
commitments are distinct, with no pilot commitment reused.

| Host measurement | Continuous: median [min, max], seconds | Restart after two: median [min, max], seconds |
| --- | --- | --- |
| Setup after automated approval | 4.531 [4.493, 4.614] | 4.543 [4.499, 4.629] |
| Measured operation sum per history | 8.734 [8.098, 8.966] | 9.063 [8.789, 9.770] |
| Automated history wall time | 11.875 [11.256, 12.135] | 12.216 [11.938, 12.941] |
| Restart to first verified signature | Not applicable | 1.937 [1.918, 2.315] |

All 20 histories completed with four independently verified outputs and no
observed reuse. Encoded sizes at leaves 1–4 are 2,784, 2,816, 2,848, and 2,880
bytes: 11,328 bytes per history. There were no failed or incomplete main histories.
The experimental unit is a fresh-key history; its four operations are not four
independent key trials. Ten histories per schedule do not support tail estimates.
The overlapping ranges do not establish a precise causal restart penalty.

Timing uses host `perf_counter`:

- **Setup:** from automated approval through the key-created screen, including
  key generation and persistence; subsequent acknowledgement/readback is excluded.
- **Begin:** the signing-begin RPC and its client information query.
- **Finalize:** from automated approval to the completed response, including
  reservation, signing, self-verification, transport, and UI/event processing.
  These components are not separately instrumented CPU timings.
- **Export:** sum of chunk RPC durations, excluding observer fsync between chunks.
- **Verification:** Python verification time. Rust process execution is also
  recorded, but is not added to the measured operation sum.
- **Operation sum:** setup, restart launch where applicable, and each begin,
  finalize, export, and Python verification interval. It excludes some navigation,
  logging, process teardown, and other harness overhead; the separate automated
  wall time includes these costs.
- **Restart to verified signature:** launch through the first completed
  `sign_one` call, including logging, both verification paths, and state checks.

This is a baseline for larger lifecycle workloads. It does not answer which
policy minimizes recovery cost, whether caching is beneficial at a given memory
budget, or whether hybrid signing beats fallback-only signing. Memory peaks,
separate persistence latency, physical signing, and cross-wallet comparisons
were not measured here.

## Validation and reproduction

The clean merged baseline passed **144 distinct tests and eight Rust formatting
checks**. After this implementation, the final regression passed **149 tests**:
22 common, 11 host tools, 70 ordinary-app, 36 NVM diagnostic, and 10 signing-lab
tests, plus eight formatting checks. The 29 opt-in campaign cases are skipped in
that default run; all were run separately: nine exposure cases and 20 timing
histories. The exposure command reports 11 passes because it also repeats the
two observer unit tests. Counts are not independent repetitions of a fault.

From the repository root, choose fresh output paths:

```sh
make -C ledger test test-nvm-diag test-signing
make -C ledger test-exposure BENCH_OUTPUT=/absolute/path/to/new-exposure
make -C ledger bench-signing BENCH_HISTORIES=10 BENCH_OUTPUT=/absolute/path/to/new-timing
python3 ledger/signing-lab/summarize.py \
  --exposure /absolute/path/to/new-exposure \
  --timing /absolute/path/to/new-timing \
  --output /absolute/path/to/summary.json
```

The summary needs the lab's Python dependencies (including PyCryptodome), which
are available in the pinned Docker image. It replays the observer logs, verifies
serialized outputs and hashes, checks key/leaf sequences and timing sums, and
reports medians/ranges/IQRs. The normal test path does not run benchmarks or access
hardware. A failed initial control build is retained as `failed-build.log`; it
was a Rust borrow/type error fixed before any campaign result was collected.

## Retained evidence

Artifacts are local and Git-ignored under `ledger/artifacts/benchmarks/`:

The [combined experiment archive](../artifacts/benchmarks/20261210-experiments.tar.gz)
preserves these records and source snapshots; its adjacent `.sha256` file
records the archive checksum.

| Directory/file | Contents |
| --- | --- |
| `20261210-merged-baseline/` | Clean `edbe5f3` source archive, initial test log, ELF, vectors, manifest |
| `20261210-exposure/` | Normal/fault ELF, build log, nine case traces/results, serialized outputs, manifest |
| `20261210-signing-pilot/` | Predeclared protocol and two excluded pilot histories |
| `20261210-signing-timing/` | Main-run log, normal ELF, 20 history records, per-operation logs and 80 outputs, manifest |
| `20261210-final-regression/` | Final log, exit status, manifest |
| `20261210-provenance/` | Working-source archive/patch, retained timing/regression image-source snapshots and build metadata |
| `20261210-experiments-summary.json` | Rechecked exposure and timing summary |

The manifests record source and artifact hashes and immutable Docker image IDs;
a mutable image tag alone is not the source pin. The first exposure/pilot image
was replaced under its mutable tag before archival. Its identity is retained in
the build logs, and its saved normal/fault ELF bytes match the final tested build;
the exact original image-source snapshot is not retained. The main timing and
final regression image sources, including lockfiles, are archived and their
executable experiment sources match the final working files. Post-interruption
NVM hashes are retained, but temporary NVM files were not archived. Reproduction
creates new public test keys. All seed material in these experiments is deliberately
public; no production wallet state is present. The archive must accompany any
public reproducibility release; committing the source alone does not preserve it.

The two paper directories in `umbc.dev/papers/` contain updated four-page drafts
and presentation notes. `umbc.dev/docs/experiments-2026-12-10/` contains the
rechecked summary, individual history data, and reproducible PDF/PNG figures.
