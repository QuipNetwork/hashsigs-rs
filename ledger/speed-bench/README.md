# Gen5 SHA-256, Keccak-256, and stateful-leaf speed experiment

The [November 17 comparison](../docs/gen5-keccak-speed-20261117.md) measures
both profiles on desktop and Gen5, with full-budget projections and a graph.
Its [follow-up audit](../docs/gen5-keccak-audit-20261117.md) repeats the device
measurements and separates desktop SHA instruction acceleration from software
hashing. Those runs used version 0.2.0 and its RustCrypto Keccak mode.
The later [SDK Keccak comparison](../docs/gen5-keccak-sdk-20261117.md) uses
version 0.3.0: the SDK path took 3.87× as long for the four-leaf workload,
and packing short inputs did not improve the leaf calculation.

The [November 12 physical results](../docs/gen5-speed-20261112.md) cover all
three compiler variants and four backends: 240 measured samples, 48 warmups,
and 30 USB baselines, with every result verified. Portable Rust at level 2
reduced the four-leaf workload by 28.7% versus `z`; the SDK API was slower in
these tests. Full hybrid keygen was not repeated. Raw sample times and
summaries are also saved as [JSON](../docs/gen5-speed-20261112.json) and
[CSV](../docs/gen5-speed-20261112.csv).

`SHRINCS Speed` 0.3.0 compares portable Rust and Ledger SDK Keccak-256 and
SHA-256 paths under release optimization levels `z`, `2`, and `3`.
This is the existing `shrincs-256s-keccak` profile's hash, **not NIST SHA3-256**.
The November 12 results above used version 0.1.0 with SHA-256 only. All builds use
LTO and the same pinned SDK, allocator, sources, and public fixtures. This is
a separate installed application, CLA `E5`. It has no wallet derivation,
signing, key import, application NVM, or real key generation. The installation
script targets only `SHRINCS Speed`; replacing a variant loses no wallet state.

## Workloads and correctness

Eight backends hash identical preimages: SHA-256 Rust vectored (mode 0), SDK
vectored (1), SDK packed (2), Rust packed (3), and Keccak-256 Rust vectored (4),
SDK vectored (5), SDK packed (6), Rust packed (7).
Different algorithms produce different digests. Vectored hashing absorbs each preimage part separately.
Packed variants concatenate preimages of at most 128 bytes in a stack buffer
and hash them in one update. The longer 2,097-byte WOTS public-key compression
streams parts in every variant, avoiding a second large scratch buffer.
The backend is selected outside the measured loop using monomorphized code.

The short-input workload repeatedly hashes the actual 112-byte stateful WOTS
chain preimage: tag, public seed, address, previous chain value. Its final
digest depends on every iteration; host-supplied public input prevents constant
folding. It services an event after each 128 hashes.

The stateful-root workload reproduces the core's seed derivations, 64 chains
of 15 steps per leaf, chain-start derivation, endpoint compression, empty tail,
and unbalanced-tree parent hashes. A count of one measures the complete
capacity-one stateful-root construction. A batch of four measures four leaves
with the same construction and reports per-leaf costs, including its small
setup/tree overhead. The public `0x42` seed must never secure assets.
Each completed leaf services an event. This differs from full keygen's event
cadence and excludes its stateless root and progress rendering.

Python's independent `hashlib` SHA-256 and PyCryptodome Keccak-256 oracles check
every device result and the exact hash/poll counts. Native calls to the unchanged
core library generate capacity 1, 4, and 16 hybrid keys for both profiles; their
stateful roots must match those oracles. Speculos exercises every backend and compiler variant, multiple public
inputs, malformed requests, limits, resource targets, and install isolation.
These checks establish byte agreement for these fixtures, not integration of
an alternative backend into the ordinary wallet.

## Build and emulator checks

From the repository root:

```sh
make -C ledger test-speed-bench
```

This first builds the regular pinned image, then a separate
`hashsigs-ledger:speed` image. Exported artifacts are in
`ledger/artifacts/speed-bench/{z,2,3}/`. Each variant reports its actual Cargo
optimization level and a SHA-256 fingerprint of its sources and lockfile.
The source fingerprint stays identical across compiler variants. Artifact
hashes and reported identity do not attest installed code.

## Physical timing

Archive artifacts in a fresh dated report directory before installation. Close
Ledger Live and use only one USB client. Use the same device/settings for all
variants. Install the selected `install.apdu` with its paired `app.elf`, open
**SHRINCS Speed**, and leave it untouched. The native APIs process only public
fixture data; no per-sample approval or wallet unlock secret is requested.

Example for optimization level `z`, with the archived directory mounted at
`/out` and this source tree at `/lab`:

```sh
timeout 900 python -B -u /lab/speed-bench/check.py \
  --opt z --expected-elf /out/z/app.elf --output /out/z/physical.json
```

Repeat explicitly for `2` and `3` after installing/opening each matching
variant. Version, optimization level, source fingerprint, and request limits
must match before the runner sends workloads. A single native computation is
bounded at 90 seconds; ordinary operations retain ten-second deadlines. Stop
on a failure instead of automatically retrying the device.

Defaults: five measured samples after one warmup per workload/backend,
2,048 chain hashes or four leaves per request. Backend order rotates between
samples. Five zero-work requests establish the host/USB/logging baseline.
Every result is validated and flushed to the event log immediately, with a
partial JSON result retained on exceptions. Reports refuse overwrite.

The November 12 run also measures `--hashes 127 --leaves 1` in a separate
`short.json` per build. These hash batches finish below the first event-poll
boundary, and the root batch directly measures one leaf. Keep these separate
from the longer batches: 16 event polls in a 2,048-hash request can materially
affect its duration, and a zero-work USB baseline cannot remove that cost.

For an algorithm comparison using one level-2 installation, run once with
`--opt 2 --hashes 127 --leaves 1 --modes 0 4` and again with
`--opt 2 --hashes 127 --leaves 4 --modes 0 4`, supplying separate output paths
and the matching level-2 ELF. Each invocation records five baselines, four
warmups, and twenty measured results. No interactive device approval is needed
between workloads.

For the SDK Keccak comparison, use `--modes 4 5 6 7` with `--hashes 127`.
Run separate `--leaves 1` and `--leaves 4` cases with distinct output paths.
Each run records five baselines, eight warmups, and forty measured results.
Packed modes copy preimages of at most 128 bytes into a local buffer and use
one hash call; longer preimages still stream. Both implementations initialize
a new hash state for each digest. These are SDK API measurements and do not
identify whether the OS uses hardware acceleration internally.

## Desktop comparison

The same image contains `/speed-artifacts/native-speed`, a single-thread
level-2/LTO executable sharing the device's `src/workload.rs`. It measures
112-byte chain hashes, capacity 1/4/16 stateful roots, and actual complete
4,096-capacity hybrid key generation for both profiles. It uses the deliberately
public fixture only; it does not create a persistent wallet. Each case has one
warmup and five measured batches with rotating algorithm order. The hash batches
contain 4,096 repetitions of 127 dependent hashes. Root batches process 256
leaves total. Full keygen batches contain one key generation.

```sh
docker run --rm --network none hashsigs-ledger:speed \
  /speed-artifacts/native-speed > native.json 2> native.log
```

Validate after timing, with this Ledger directory mounted at `/lab` and the
evidence directory mounted at `/out` in the same image:

```sh
python -B /lab/speed-bench/validate_native.py /out/native.json \
  --output /out/native-validation.json
```

This independently checks all returned stateful roots, including capacity
4,096. Full-keygen stateless roots are produced by the unchanged core and are
not separately recomputed by that validator. Record the CPU model, compiler,
image identity, and frequency/affinity conditions alongside the raw results.
Desktop timings include the loop/API overhead; full keygen also includes key
destruction and converting the stateless root to hex. SHA-256 can use the
desktop CPU's SHA instructions, so this is a comparison of the selected
implementations, not a claim about all SHA-256 or Keccak implementations.

With `native.json`, `native-validation.json`, `short.json`, `four.json`,
`metadata.json`, and the OS read in a dated evidence directory, the report
helpers used on November 17 are:

```sh
python3 ledger/speed-bench/summarize_comparison.py EVIDENCE_DIR --output REPORT.json
python3 ledger/speed-bench/plot_comparison.py REPORT.json --output REPORT
```

The summary helper expects the November 17 metadata schema and
`os-version-usbgroup.json`; preserve those fields/names when reproducing or
adapt them explicitly for a new run. It writes JSON and CSV and refuses to
overwrite them. The plot helper requires Matplotlib (3.10.8 used here), and
writes PNG/SVG with measured values and projections labelled separately.

The authoritative durations are host request-to-response times, including
USB, event servicing, and the recorder's fsync overhead. Medians, minima,
maxima, and per-unit times are saved. Baseline-subtracted values are explicitly
estimates, not CPU cycle counts. Memory high-water marks accumulate across
the whole run, and code size is recorded separately. SDK measurements are
labelled native-API measurements; they do not by themselves identify which
operations the OS accelerates in hardware.

This experiment cannot establish full-keygen latency, signing performance,
watchdog thresholds, or final hardware-wallet acceptance. Any projection from
leaf throughput must be labelled an estimate and followed by a complete
keygen measurement before reporting a new full-budget result.
