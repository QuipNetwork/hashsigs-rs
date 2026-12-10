# SHA-256 and Keccak-256 on desktop and Gen5 — 2026-11-17

The existing SHA-3-family profile is **`shrincs-256s-keccak` (Keccak-256)**,
not NIST SHA3-256. This experiment compares it with `shrincs-256s-sha2` using
the same numeric parameters and preimages. Keccak was **1.78× slower per leaf
on the Gen5** and **3.87× slower on this desktop** with these implementations.

**Follow-up audit:** [physical repeats and a CPU acceleration control](gen5-keccak-audit-20261117.md)
confirmed the Ledger result. Disabling SHA-256's CPU SHA instructions brings
the desktop hash implementations within about 3%. Two CPU-pinned repeats
reproduced the original desktop leaf timing; one slower unpinned result is
also retained. These comparisons do not establish Keccak's best achievable
performance or an inherent fourfold algorithmic disadvantage.

| Platform / hash | One 112-byte hash | Per leaf, four-leaf root ÷ 4 | Full hybrid keygen, capacity 4,096 |
| --- | ---: | ---: | ---: |
| Desktop / SHA-256 | 71.4 ns | 75.1 µs | **0.333 s measured** |
| Desktop / Keccak-256 | 278.8 ns | 290.8 µs | **1.271 s measured** |
| Gen5 / SHA-256 | ≈183.7 µs | 192.6 ms | ≈14.0 min, illustrative model |
| Gen5 / Keccak-256 | ≈325.0 µs | 341.8 ms | ≈24.8 min, illustrative model |

Desktop hash times are measured batch averages. Gen5 hash times subtract a
zero-work USB baseline before dividing by 127; they are estimates, not CPU
cycle measurements. Leaf times include setup and tree work, plus transport
and event servicing on the Ledger. Desktop is an AMD Ryzen 9 9950X3D using
one thread. SHA-256 can use its SHA instructions; this is not a universal
ranking of hash algorithms or hardware limits.

![Hash, leaf, and full-budget comparison](gen5-keccak-speed-20261117.png)

[Vector graph](gen5-keccak-speed-20261117.svg) ·
[Raw samples, metadata, and formulas](gen5-keccak-speed-20261117.json) ·
[Case summaries with ranges](gen5-keccak-speed-20261117.csv)

## Measured workloads

Both profiles use 64 WOTS chains with 15 steps. One leaf requires 64
chain-start derivations, 960 chain-step hashes, and one endpoint compression:
**1,025 hash calls**. Each leaf also needs one stateful parent hash. A complete
capacity-B stateful root costs **3 + 1,026 × B** calls, including two seed
derivations and an empty tail. The chain preimage is 112 bytes; the endpoint
compression preimage is 2,097 bytes. Hash calls therefore do not all have the
same cost. Full hybrid keygen also generates the stateless top tree.

The exact raw Gen5 medians were:

| Hash | 127 hashes, no event polls | Capacity-one root | Capacity-four root |
| --- | ---: | ---: | ---: |
| SHA-256 | 32.293 ms | 199.366 ms | 770.205 ms |
| Keccak-256 | 50.231 ms | 355.243 ms | 1,367.094 ms |

The short run's zero-work median was 8.958 ms. The second run also measured
127-hash requests: 32.168 / 50.225 ms, with a 9.370 ms baseline. Both runs'
individual samples and ranges remain in the JSON. Each algorithm/workload
case has one warmup and five measured samples; algorithm order rotates.
Across both physical runs there are **40 measured results, eight warmups,
and ten baselines**, all verified before being accepted.

Desktop timings use the exact same Rust workload source for hash and
capacity 1/4/16 root measurements, with repeated operations to amortize the
timer overhead. Each hash batch performs 4,096 repetitions of 127 dependent
hashes; each root batch processes 256 leaves in total. Full hybrid timings
call the unchanged core's `ShrincsSigner::keygen` at capacity 4,096 once per
sample. There are **50 measured batches and ten warmups**. The full-keygen
measured ranges were 0.332165–0.338777 s for SHA-256 and 1.266757–1.273500 s
for Keccak. Key destruction and stateless-root hex conversion are inside
that timer. The CPU was not pinned and frequency was not controlled;
`lscpu` reported boost disabled. There was no concurrent benchmark during
the native timing run.

## Full-budget projections

The stateful projection is `median(four-leaf root) × 1,024`:

| Hash | Gen5 stateful 4,096 projection | Gen5 full-hybrid illustrative model |
| --- | ---: | ---: |
| SHA-256 | 788.690 s — **13 min 8.7 s** | 837.983 s — **13 min 58.0 s** |
| Keccak-256 | 1,399.904 s — **23 min 19.9 s** | 1,487.398 s — **24 min 47.4 s** |

The hybrid model multiplies per-leaf time by `4,096 + 256 = 4,352`.
It assumes the 256 stateless leaves cost the same as the measured stateful
leaves. It does not model differences in the full keygen call graph, UI,
event cadence, allocation, or storage. Scaling four-leaf requests also scales
their small fixed setup and USB cost. These estimates are neither full-key
measurements nor confidence bounds.

For comparison, that model predicts 0.327 / 1.266 s on the desktop against
the actual 0.333 / 1.271 s results. Agreement on the desktop does not validate
Ledger UI or event-overhead assumptions. The previous actual Gen5 full-key
measurement remains **20 min 49.6 s** with the older size-optimized SHA-256
build. This experiment does not replace it with a measured level-2 result.

## Build, validation, and device state

The separate **SHRINCS Speed 0.2.0** app adds portable Rust Keccak as mode 4
while retaining modes 0–3. It uses only the public `42` × 32 fixture and has
no wallet derivation, signing, secret import, or application NVM. All three
compiler levels (`z`, `2`, `3`) were built and tested; **only level 2 was
installed and physically timed** for this comparison. The native executable
also uses level 2 and LTO. Dependencies are pinned to SDK 1.36.1 and RustCrypto
`sha2` / `sha3` 0.10.9; the compiler is nightly-2026-04-15,
`rustc 1.97.0-nightly (a5c825cd8 2026-04-14)`.

**Nine Speculos/ELF tests passed in 62.15 seconds.** They cover all five
backends and three builds, profile/core/oracle agreement, another public
seed, malformed commands, bounds, memory targets, and install isolation.
Independent Python `hashlib` and PyCryptodome Keccak oracles checked every
physical digest and reported hash/poll count. Separate validation checked
all 60 native sample digests, including capacity-4,096 stateful roots.
Native full-keygen stateless roots come from the unchanged core and were
not independently recomputed by that validator.

Both physical runs passed with **2,196 bytes peak heap**, **6,496 bytes app
stack peak**, and **12,000 bytes stack headroom**. These belong to the small
benchmark, not the ordinary wallet. Level-2 ELF text is 70,575 bytes. The
device reported LedgerOS 1.1.1, MCU 8.1.2, bootloader 7.1.2, target 0x33400004.
The operator disabled auto-lock and closed Ledger Live. The initial USB
connect timed out, then a reconnect and Docker device-group correction
restored access. Those events preceded installation and timing and are
preserved. Installation and both runners completed successfully; both
runners closed with no outstanding requests. The final host exit returned
the device to its home screen. Auto-lock remains at the operator-selected
Disabled setting; the installed Speed app is version 0.2.0, level 2.

## Evidence and reproduction

The JSON contains the CPU description, image identity, original sample data,
validation result, and projection formulas. Local evidence is archived under
`ledger/artifacts/benchmarks/20261117-keccak-speed/`: paired ELFs/install APDUs,
the actual compiled sources, native executable, reference outputs, emulator
log, USB/APDU events, installer log, OS reads, and exit result. Source base
is `98fe4c0069aceff011508aa395ff15554f72b176` plus the uncommitted benchmark.

- Firmware source fingerprint: `d6a79ae93ff562e627ad99a9140496448695c6ba3cade802e45ea16369b6595e`.
- Measured ELF SHA-256: `6492509e865095ab000165119c199b2275922f3753491c2a95092d433daa1f70`.
- Compiled-source archive SHA-256: `47373a727381a3d1438d6a53c7404be0ce7079845fb9bd40ea4961434b0c0e67`.

Artifact fingerprints identify files; they do not attest installed code.
The compiled-source archive precedes the summary, plotting, and native
validation helper additions, which are saved separately with the evidence.
Reproduce through the [benchmark runbook](../speed-bench/README.md).
The ordinary wallet's algorithm, signing capability, and acceptance status
are unchanged; this is a performance experiment.
