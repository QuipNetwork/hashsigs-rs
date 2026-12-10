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
this is not independent cryptographic validation. All test seeds are public.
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

Real-device signing remains gated on the storage contract and physical acceptance
stage in `wallets.dev/docs/ledger-nano-gen5-plan.md`. Emulator runtime is not a
measurement of Nano Gen5 signing latency.
