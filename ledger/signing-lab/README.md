# Emulator signing laboratory

This separate Gen5 Speculos application connects capacity-four durable leaf
reservation to SHRINCS digest signing. It uses the isolated SLIP-0021 namespace
`quip.network/SHRINCS/SIGN-LAB/v1` and advertises capabilities `7`. The ordinary
wallet and hardware-check builds retain their signing gate and capabilities `3`.

Run from the repository root:

```sh
make -C ledger test-signing IMAGE=hashsigs-ledger:signing-20261209
```

The target exports `artifacts/signing-lab/signing-lab.elf` and
`signing-faults.elf`, runs Speculos tests, and retains public signature envelopes
and `outputs.jsonl`. Each envelope is verified with the shared Rust verifier;
the additional Python observer tests check a separately implemented stateful
verifier against existing public vectors and tampered outputs. All test seeds are public.
There is no hardware installation or USB target for this application.

`SIGN_BEGIN` (`40`) binds a commitment and opaque 32-byte digest to a boot-scoped
token. `SIGN_FINALIZE` (`42`) requires explicit key/digest/leaf approval, reserves
the leaf durably, computes and self-verifies the canonical signature, then caches
its public output in RAM. Retrying that token returns cached metadata.
`READ_SIGNATURE` (`43`) supports bounded, repeatable reads. Cancellation and
restart discard transient output but cannot reclaim reserved leaves. A new
request for the same digest consumes another leaf. Stateless signing is absent.

Only the fault ELF accepts `F6`, which arms a stop immediately after successful
reservation and before signing. The test harness restarts the process with saved
NVM and checks that the next leaf advanced. This models an emulator process stop,
not physical power loss or LedgerOS write-durability guarantees. Never install
the fault ELF on a device.

The fault ELF also accepts `F7` to defer the next reservation's writes to RAM,
and `F8` with the ready signature's token to persist that deferred state. The
experiment harness sends `F8` only after receiving the signature. This explicit
acknowledgement models the unsafe output-before-persistence window; it is not a
production protocol. A process stop before `F8` loses the allocation. Normal
signing and ordinary wallet builds reject all three fault commands.

The extended fault ELF accepts `F9` with five bytes:
`mode, point, prefix_hi, prefix_lo, report_error`. Mode 0 stops at commit
checkpoint 1–9 and requires the other three bytes to be zero. Mode 1 replaces
write 1–3 with a modeled prefix of 0–512 bytes and either reports success (0)
or an error (1). The unchanged suffix comes from the existing block; the merged
block is written through the emulator storage adapter. This synthesizes a
partial-write outcome, not an interruption inside a physical flash syscall.
The hook applies to the next reservation, is canceled by `CANCEL`, and cannot
be combined with the other armed fault modes. Normal builds reject `F9`.

Run the matched exposure experiment or the separate timing campaign with a
fresh output directory each time:

```sh
make -C ledger test-exposure BENCH_OUTPUT=/absolute/path/to/new-exposure-run
make -C ledger bench-signing BENCH_HISTORIES=10 BENCH_OUTPUT=/absolute/path/to/new-timing-run
make -C ledger test-fault-matrix BENCH_OUTPUT=/absolute/path/to/new-fault-matrix
make -C ledger bench-compiler COMPILER_PAIRS=10 BENCH_OUTPUT=/absolute/path/to/new-compiler-run
```

The exposure campaign records every received chunk in an external, flushed
JSONL log and replays it by cryptographic tree identity, leaf, and exact WOTS-C
input. Complete outputs are checked by Rust and the separate Python verifier.
A 1,024-byte partial export contains the input header and some chain material;
its input can be identified but the incomplete signature cannot be fully verified.
Shorter prefixes lacking the header remain unresolved. Repeated identical reads
do not count as new signing inputs. The stale-snapshot test is reported separately
from ordinary process interruption.

The broader matrix uses all four starting leaves, nine reservation checkpoints,
five representative write-prefix lengths with both return statuses, and every
normal export-chunk boundary plus header/first/last-byte boundaries. It also
checks the unsafe control after an explicit commit. The 330 cases are separate
branches of one public test key; saved prefixes contain the genuine earlier
signatures. This is coverage of declared traces, not a sample of real-world
fault probabilities. Temporary refusal, exhaustion, and a locked key are
reported separately. A header-only exposure does not establish chain-value
leakage or forgery.

`summarize_fault_matrix.py DIR` independently replays the observer, verifies
complete outputs, checks saved NVM against the declared byte-write model, and
emits `summary.json` and `summary.csv`. It rejects missing cases by default;
`--allow-partial` is for explicitly labeled pilots. The retained NVM files use
the deliberately public emulator seed and must never be substituted with
production wallet state. Use a new output directory for every campaign.

Timing compares continuous four-signature histories with a restart after two
signatures, using fresh public test keys and the normal lab ELF. It reports host
elapsed time for setup after automated approval, signing finalization, chunk
transfer, host verification, and restart. Reservation, signing, self-verification,
UI events, and transport are not isolated within finalization. No public-node
cache, stateless path, physical timing, or peak-memory claim is made.

The separate [compiler comparison](../docs/emulator-compiler-20261210.md) builds
the normal signer at Cargo release levels `z` and `2`, keeping LTO and the other
settings fixed. Ten matched pairs per schedule use identical public seeds,
deterministic emulator random streams, messages, and signature bytes. Keys differ
between pairs; both arms initialize their own NVM. Order is randomized and
balanced, with two excluded warmup pairs. The source and input protocol are
frozen before execution. `summarize_compiler.py DIR` rechecks all paired outputs,
trace histories, timings, and ELF sizes before reporting within-pair changes.
The ordinary app's compiler configuration is not modified by this experiment.

`summarize.py --exposure DIR --timing DIR --output SUMMARY.json` rechecks raw
traces and signature files before calculating descriptive statistics. Run it in
the pinned Docker image or an environment with PyCryptodome. See the
[December 10 results](../docs/emulator-experiments-20261210.md) for measured
outcomes, sample counts, provenance, and limitations.

Real-device signing remains gated on the storage contract and physical acceptance
stage in `wallets.dev/docs/ledger-nano-gen5-plan.md`. Emulator runtime is not a
measurement of Nano Gen5 signing latency.
