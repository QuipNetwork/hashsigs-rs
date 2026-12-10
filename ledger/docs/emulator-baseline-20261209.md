# Gen5 emulator baseline — December 9, 2026

The updated key-management and verification baseline passed before signing
implementation: **125 distinct tests and seven Rust formatting checks**.
No physical device was used. Signing and leaf reservation remain unimplemented.

## Source and command

Source: `98fe4c0069aceff011508aa395ff15554f72b176`, clean working tree at execution.
App 0.2.2, protocol 2, `shrincs-256s-sha2`, capacity four.

From the `hashsigs-rs` root:

```sh
make -C ledger test test-nvm-diag PYTEST_ARGS='-v' IMAGE=hashsigs-ledger:baseline-98fe4c0
```

Exit status: 0. The application and diagnostic source build steps executed;
Docker reused the pinned base/toolchain layers. This was not a cold-cache build.
All test containers ran with networking disabled and without USB devices.

## Results

| Check | Result | Test-run duration |
| --- | --- | --- |
| Rust formatting across seven manifests | Passed | Not separately measured |
| Native common storage/derivation tests | 11 passed | 0.04 s |
| Host hardware-tool tests (no physical device) | 11 passed | 0.45 s |
| Wallet Speculos/ELF suite | 67 passed | 65.08 s |
| NVM diagnostic Speculos/ELF suite | 36 passed | 46.30 s |

The native common tests also ran during Docker build; the total counts that
suite only once. These durations are test-suite runtimes, not signing latency.

The wallet suite covers key creation and rejection, public export, busy-request
handling, verification, malformed commands, wrong-seed/corrupt-record locking,
fresh-process saved-NVM recovery, and recovery after a lost creation response.
It also verifies that signing commands are still unavailable.

The diagnostic suite includes 30 fresh-process recovery cases: three transitions
(creation, next leaf 1 to 2, and 4 to exhausted 5), each with nine checkpoints
and an uninterrupted control. Six other cases cover request validation, record
corruption, and binary permissions/isolation. Native tests cover the existing
4,617 byte-prefix interruption cases across creation and counter transitions.

The build emitted the existing unused-import warning for
`dispatch::stateful_raw_message_hash` in `src/shrincs/mod.rs:143`. It did not
prevent compilation or test completion. No source fix was required.

## Provenance and retained artifacts

- Rust: `1.97.0-nightly (a5c825cd8 2026-04-14)`.
- Cargo: `1.97.0-nightly (eb94155a9 2026-04-09)`.
- Speculos 0.27.0, Ragger 1.47.3, pytest 8.4.2.
- Ledger Rust SDK 1.36.1; C SDK commit
  `22d1131a03fcd89c5d2e660de886c8b0417b0789`.
- Docker image ID:
  `sha256:0229d5366f03cb7d7e289c12235d88895c562d956f6d2a0cb59ce5e56523292c`.

| Artifact | SHA-256 |
| --- | --- |
| Wallet ELF | `242b97548fd375b4d64da011fdc1ca363c51b7f7e9b20bc7b8d2929339fa267c` |
| Public verification vectors | `6e0fd371e4109793b46e326f748c102e687bf4d968bb7fc252bdff160c106828` |
| NVM diagnostic ELF | `7977c0f49c6f7a1e6ecb2e573f17c23c618d87049b0c5dc788b3f8057586d04d` |
| Public NVM fixtures | `35a190e6618e05ede662c6449735e28e9235473c69b472c7ecb3cedd7b73bef6` |

The [local artifact directory](../artifacts/benchmarks/20261209-emulator-baseline/)
contains copied binaries/fixtures, the complete `baseline.log`, `manifest.json`
with source-file hashes and results, toolchain/image records, and `SHA256SUMS`.
Copies are isolated from the usual build-export paths so subsequent builds do
not overwrite this baseline. The directory is Git-ignored and must be archived
separately when sharing the experiment. Per-process temporary NVM images were
not retained; the log records the assertions exercised by the test suite.

## Interpretation

This establishes a passing software baseline for adding durable leaf reservation.
It does not establish signing safety, physical write durability, erase isolation,
rollback freshness, or Gen5 performance. Beads was unavailable (`bd` not found),
so no issue-tracker entry was created. No commit or push was performed.
