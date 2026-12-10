# Ledger SDK Keccak-256 versus RustCrypto — 2026-11-17

**Ledger's SDK Keccak-256 path took 3.87× as long as RustCrypto for the
four-leaf workload on this Gen5.** Combining short preimages into one buffer
did not improve the leaf workload for either implementation. These results
support keeping RustCrypto for the current benchmark workload; they do not
establish the fastest possible Keccak implementation or identify the SDK's
internal hardware acceleration.

| Keccak-256 backend | One 112-byte hash, estimated | One-leaf root, measured | Per leaf, four-leaf root ÷ 4 | Duration relative to Rust vectored |
| --- | ---: | ---: | ---: | ---: |
| RustCrypto, vectored | 322.2 µs | 350.275 ms | **336.782 ms** | 1.000× |
| Ledger SDK, vectored | 1,261.6 µs | 1,319.332 ms | **1,302.804 ms** | **3.868×** |
| Ledger SDK, packed | 1,267.1 µs | 1,327.239 ms | 1,311.880 ms | 3.895× |
| RustCrypto, packed | 329.5 µs | 356.046 ms | 343.156 ms | 1.019× |

All rows compute **Keccak-256**, not NIST SHA3-256. Vectored hashing passes
each preimage part to `update`. Packed hashing first copies preimages of at
most 128 bytes into a local buffer and uses a single hash/update call.
The 2,097-byte endpoint compression streams parts in both variants. Each
digest initializes a new hash state. SDK modes use
`ledger_device_sdk::hash::sha3::Keccak256`, backed by the SDK's `cx_keccak`
and `cx_hash` interfaces; Rust modes use `sha3::Keccak256` 0.10.9.

[Raw samples, metadata, and estimates](gen5-keccak-sdk-20261117.json) ·
[All case summaries and ranges](gen5-keccak-sdk-20261117.csv)

## Method and uncertainty

The separate **SHRINCS Speed 0.3.0** application adds SDK Keccak vectored
(mode 5), SDK Keccak packed (6), and Rust Keccak packed (7), retaining modes
0–4. The ordinary wallet source, compiler settings, keys, and NVM were not
changed. The public seed is `42` repeated 32 times.

One level-2/LTO build was installed. All four Keccak modes ran in the same
app session, first with 127 hashes / one leaf, then with 127 hashes / four
leaves. Each case has one warmup and five measured samples; backend order
rotates, and the second run starts with a different backend. In total:
**80 measured results, 16 warmups, and ten zero-work baselines**, all verified.

Host request-to-response durations include USB and durable logging. The
127-hash batches stay below the first event-poll boundary. The per-hash
estimate is `(median(batch) − median(zero-work)) / 127`; it is not a CPU
cycle measurement. Baseline medians were 9.277 ms and 9.295 ms. The second
run's hash estimates were approximately 322.2 / 1,261.3 / 1,267.4 / 321.7 µs
for Rust vectored / SDK vectored / SDK packed / Rust packed respectively;
the small packed-Rust hash difference did not translate into faster leaves.

Root timings are raw medians, including seed derivation, tree combination,
USB, and one event poll per leaf. A capacity-one root uses 1,029 hash calls;
a capacity-four root uses 4,107. The fresh Rust control is approximately
1.5% below the earlier version-0.2.0 four-leaf result. Comparing the new SDK
measurement against this same-build control gives the reported 3.87× ratio.

| Backend | Four-leaf median | Range of five measured requests |
| --- | ---: | ---: |
| RustCrypto, vectored | 1.347128 s | 1.339861–1.354585 s |
| Ledger SDK, vectored | 5.211215 s | 5.206348–5.212960 s |
| Ledger SDK, packed | 5.247521 s | 5.242109–5.251433 s |
| RustCrypto, packed | 1.372625 s | 1.366904–1.373115 s |

Packing did not help here, but this does not independently separate
initialization, interface calls, memory access, and permutation costs.
Calling the SDK is not evidence that the underlying hash is accelerated
in hardware, nor does a slower SDK result prove hardware is absent.

## Full-budget estimates

| Backend | Stateful 4,096 estimate | Illustrative full hybrid estimate |
| --- | ---: | ---: |
| RustCrypto, vectored | 23.0 min | 24.4 min |
| Ledger SDK, vectored | 88.9 min | 94.5 min |
| Ledger SDK, packed | 89.6 min | 95.2 min |
| RustCrypto, packed | 23.4 min | 24.9 min |

Stateful estimates multiply the raw four-leaf median by 1,024. The hybrid
model multiplies its per-leaf average by 4,352, assuming the additional 256
stateless leaves cost the same. These models scale fixed request/setup
cost and do not model the full-keygen UI, event cadence, storage, or different
stateless call graph. **No complete hybrid key generation was measured in
this experiment.**

## Validation, resources, and provenance

**Nine Speculos/ELF tests passed in 98.07 seconds**, exercising all eight
backends at compiler levels `z`, `2`, and `3`, multiple public inputs,
malformed commands, bounds, memory targets, and exact installation isolation.
Core stateful roots for both profiles still match independent Python oracles.
All 106 physical results passed their independent digest/hash-count/poll-count
checks, and all four Keccak modes returned identical roots.

Physical peak heap was **2,196 bytes**; app stack peak was **6,480 bytes**
with **12,016 bytes headroom** in both runs. Level-2 ELF text is **82,351
bytes**. These are resources of the isolated benchmark, not the wallet.
The pinned environment uses SDK 1.36.1, RustCrypto `sha2` / `sha3` 0.10.9,
and nightly-2026-04-15 (`rustc 1.97.0-nightly a5c825cd8`).

Device readback identified LedgerOS 1.1.1, MCU 8.1.2, bootloader 7.1.2, target
0x33400004. The first OS query encountered an open app and returned `6e00`;
the subsequent query from the home screen succeeded. The operator confirmed
auto-lock Disabled and Ledger Live closed, approved replacement of the
separate Speed app, and opened it. Both timing runners closed with no
outstanding requests. Final exit succeeded; auto-lock remains Disabled and
the installed benchmark is Speed 0.3.0, compiler level 2.

Exact evidence is archived in
`ledger/artifacts/benchmarks/20261117-keccak-sdk/`: all three ELFs and install
APDUs, compiled-source archive, build/emulator logs, SDK wrapper source,
identity metadata, native references, installation/OS/exit records, timing
JSON, and fsynced APDU events. The summarizer and current runbook are saved
separately because they were updated after the build.

- Source fingerprint: `babedba7f1bd2d6f1797d724f31ff206a3ced24a6dad57807f38a32f3b2840a3`.
- Measured ELF SHA-256: `fce16fae18086869357b44547df5d621e021e13bf191b2db6c211c05d3ba4849`.
- Compiled-source archive SHA-256: `6edb49b693a4199f1e20eec112e6bf5c9eafea825208ace379efd88b012c035a`.

Fingerprints identify files; they are not installed-code attestation. See the
[benchmark runbook](../speed-bench/README.md) for building and timing. To
regenerate this JSON/CSV from the saved evidence:

```sh
python3 ledger/speed-bench/summarize_sdk.py \
  ledger/artifacts/benchmarks/20261117-keccak-sdk --output NEW_REPORT.json
```
