# Durable leaf reservation — December 9, 2026

Implemented on top of `98fe4c0069aceff011508aa395ff15554f72b176` after the
[passing emulator baseline](emulator-baseline-20261209.md). This adds the
reservation layer; the application still advertises capabilities `0x3`, and
device signing commands remain disabled.

## Behavior

`Keys::reserve_next_stateful_leaf` advances a valid, non-exhausted counter in
RAM and returns the old leaf. It cannot select or rewind a leaf, and makes no
persistence claim by itself. It rejects malformed capacities/counters.

`Wallet::reserve_leaf` performs the persistent operation:

1. Require READY and exclusive access to the storage operation.
2. Re-read the committed marker and authenticate the payload before decoding
   secrets. Require its identity, generation, public key, counter, and sequence
   to match the wallet's loaded state.
3. Advance the core key and encode the next counter in both stored locations,
   preserving `sequence == next_leaf` and the existing record format/MAC.
4. Use the existing invalidation, payload write, marker commit, and readback
   sequence. Require the final loaded identity to match the candidate.
5. Return a non-cloneable `ReservedLeaf` only on success. Its consuming
   `into_signing_material` interface is for the trusted in-process coordinator,
   using the commitment-bound at-leaf adapter once. It is not a host API.

Any authentication, state mismatch, crypto, or storage failure during reservation
locks the running wallet. Non-READY requests fail without writes. Successful
allocations remain consumed after dropping the returned object, failed signing,
or restart. The allocation owns keys whose secret fields zeroize on drop;
serialized temporary secret buffers use `Zeroizing`.

Application integration must still enforce immutable request review, approval
before reservation, one signing operation per allocation, self-verification,
and bounded output. The Rust allocation object alone is not a proof that its
trusted caller cannot misuse the extracted key material.

## Native tests

The common suite has **21 passing tests**, including ten new tests:

- Four sequential allocations, reload after abandoning each request, exact
  record bytes, final exhaustion, and no writes after exhaustion.
- Actual host-side signatures at each reserved leaf, canonical sizes, correct
  authentication-path position, valid verification, and wrong-message rejection.
  Signer/verifier share the Rust implementation; this is not independent validation.
- **40 checkpoint cases:** four source leaves, nine stops plus completion.
- **12,312 write-prefix/status cases:** four leaves × three writes × 513 prefix
  lengths × error/success status. These exhaust this model, not physical faults.
- **1,024 post-load byte corruptions**, wrong app key, stale concurrent wallet
  objects, live rollback, and changed authenticated generation.
- Failures at every HMAC invocation during reservation, non-READY wallets,
  and invalid core counters/capacities.
- A deliberate authentic snapshot restore before reload, documenting that the
  record MAC/sequence does not provide external freshness across reboot.

Short writes reporting success are accepted only if their final stored bytes
match the candidate exactly; omitted unchanged bytes are not corruption. A
reported write failure never returns signing material, even if a restart later
finds the fully committed advanced counter. If no invalidation byte was written,
restart may recover the previous counter because no allocation was released.

## Validation and artifacts

The targeted native run passed all 21 tests. The subsequent full rebuild and
regression command exited 0: **135 distinct tests and seven formatting checks
passed**. Repeated executions of the native suite during build are counted once.

| Suite | Result | Suite runtime |
| --- | --- | --- |
| Native common | 21 passed | 0.18 s |
| Host tools | 11 passed | 0.48 s |
| Wallet Speculos/ELF | 67 passed | 66.66 s |
| NVM diagnostic Speculos/ELF | 36 passed | 44.98 s |

These are test runtimes, not device signing benchmarks. The existing unused
import warning in `src/shrincs/mod.rs:143` remains; no new warning was observed.

Full regression command, from the repository root:

```sh
make -C ledger test test-nvm-diag PYTEST_ARGS='-v' IMAGE=hashsigs-ledger:reservation-20261209
```

The [local artifact directory](../artifacts/benchmarks/20261209-reservation/)
contains the targeted native log and full regression log. Provenance includes
the source patch/file hashes, image identity, binaries, public fixtures, and
checksums. Generated artifacts are Git-ignored and require separate archival.

## Remaining boundary

New reservation fault tests run against the native storage model. The existing
Speculos suites provide regressions for key management, verification, and NVM
diagnostics; they do not yet execute the new reservation through an APDU.
Physical durability, write ordering, erase isolation, signing stack/heap use,
and authorized recovery remain later validation obligations. No physical device,
production seed, or network transaction was used. Beads is unavailable (`bd`
not found); no commit or push was performed.
