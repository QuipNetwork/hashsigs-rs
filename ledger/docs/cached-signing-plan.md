# Cached stateful signing and Ledger app controls

Prepared: 2026-11-12. Status: implementation plan; no signing capability is
enabled by this document. The requested scope for this change is the plan,
including the on-device UI. The existing [signer contract](hashsig-spec.md)
remains the implementation baseline until explicitly revised.

## Intended result and delivery order

SHRINCS Lab will create a key from its own screen, accept a digest from a host,
show that exact digest for approval, reserve one signing leaf durably, and
produce a signature using cached public tree nodes. Its home screen will show
the installed key's remaining capacity and provide Create key, Sign, Public key,
Statistics, and About/Exit actions.

Deliver the capacity-four signer first, using the existing profile, key identity,
record format, and canonical signature encoding. Then extend the cache and
transport for larger budgets up to 4,096. A large keygen benchmark alone is not
evidence that large signatures fit the app. Stateless signing, key rotation,
seed-based state recovery, and a different tree construction remain separate
projects.

Native and Speculos implementation can proceed now. Physical signing remains
subject to the existing storage durability/erase-isolation and device acceptance
gates in [the contract](hashsig-spec.md#8-acceptance-evidence-and-remaining-device-assumptions).
The historical reset investigation stays open. UI work and offline signing tests
do not depend on closing that investigation, and do not close it themselves.

## What the cache must contain

The current [UXMSS tree](../../src/shrincs/uxmss.rs) is unbalanced. For capacity
`B`, define:

```text
L[i]   = public WOTS-C leaf hash for leaf i
R[B+1] = existing domain-separated empty tail
R[i]   = existing parent_hash(i, L[i], R[i+1])
root   = R[1]
auth(i) = [R[i+1], L[i-1], L[i-2], ..., L[1]]
```

Cache `L[1..B]` and `R[2..B+1]` as keygen already computes them, without a
second pass over the WOTS chains. `R[1]` remains in the public key. The cache
contains only final public leaf hashes and public subtree hashes: never seeds,
chain starts, private WOTS values, or intermediate chain values.

| Capacity | Raw cache, `64 * B` bytes | Largest auth path | Largest canonical envelope |
| --- | ---: | ---: | ---: |
| 4 | 256 B | 128 B | 2,880 B |
| 256 | 16 KiB | 8 KiB | 10,944 B |
| 4,096 | 256 KiB | 128 KiB | 133,824 B |

Cache metadata/authentication adds storage beyond these raw-node sizes.
The canonical envelope remains `2752 + 32 * i` bytes. Caching removes repeated
generation of other leaves' WOTS public keys. Authentication-path traversal,
verification, encoding, and USB transfer still grow with `i`; neither the path
nor the signature becomes logarithmic or constant-size.

Full keygen must still compute every committed leaf. The measured full hybrid
capacity-4,096 baseline is 20 min 49.6 s; the level-2 microbenchmark does not
establish a new full-keygen time. See [the performance evidence](gen5-speed-20261112.md).

### Initial cache ownership and reload

Use a fixed, app-owned 256-byte RAM cache for capacity four. Fill it during
creation and retain it between signatures. Bind its metadata to the validated
profile, capacity, generation ID, public seed, root, and hybrid commitment.
It is an optimization, never the authority for next leaf or remaining capacity.

After app restart, existing key records have no cache. On the first signing
attempt, rebuild only the stateful cache from the authenticated stored key,
check its root against the installed root, and retain it for the session.
Show a Preparing key stage before final approval; do not regenerate the
stateless root, create a new identity, or change counters. Keep public queries
and the home screen fast by avoiding unconditional rebuilding at launch.

No cache NVM region or record migration is needed for this first delivery.
This deliberately trades a small, separately measured restart cost for keeping
the current authoritative storage layout unchanged. A root mismatch stops
signing for the run and reports an error; it must not trigger key replacement.
Missing cache with a valid wallet record is distinct from a LOCKED wallet.

## 1. Add the core cache APIs and equivalence tests

Extend [key generation](../../src/shrincs/signer.rs) with an optional bounded
public-node sink. Emit each `L[i]` and `R[i+1]` from the existing reverse tree
loop, and report sink failures explicitly. Preserve the existing keygen API
and progress callback as wrappers with unchanged outputs.

Add a cached counterpart to `sign_stateful_adapter_at_leaf`. It must retain the
existing commitment-bound message domain, randomizer, first winning WOTS-C
grinding counter, path order, and envelope bytes. The leaf is supplied by the
device's reservation object, never an APDU field. Validate cache identity,
capacity, index bounds, and availability before starting secret computation;
the public core API must document whether its node provider is trusted or
validated by the caller. Keep the uncached signer as a differential reference.

Provide bounded event/progress hooks inside grinding batches and WOTS-chain
work, not only after a completed signature. Hooks expose public progress only.
Use an explicit aborted/error result; any abort after reservation burns the
leaf. Do not allow callbacks to replace the frozen signing input. Retain the
current grinding limit and deterministic order.

Acceptance: cached and uncached key roots, authentication paths, signatures,
and canonical envelopes match byte-for-byte for several seeds/digests and every
leaf of small capacities. Test boundary leaves at large capacities, wrong-key
and wrong-capacity caches, missing/swapped/corrupted nodes, sink failure, and
grinding failure. Use operation counters to show that a warm cached signature
does not regenerate any other leaf's WOTS public key. Include `no_std + alloc`
and existing profile/vector regressions; use host-only public fixtures for
explicit at-leaf comparisons.

## 2. Implement durable leaf reservation

Extend [ledger/common](../common/src/lib.rs) with one device-owned reservation
operation and a non-cloneable, single-use live reservation handle. Validate the
current record, take `i = next_leaf`, advance both serialized next-leaf fields
and sequence, and use the existing invalidate/write/commit/readback routine.
Return the handle only after the advanced record is authoritative. Check that
it belongs to the frozen request, generation, and commitment when consumed.

The at-leaf signer consumes that handle once. It must not call the ordinary
in-memory advancing signer on the already-advanced key. At the fourth
reservation the persisted wallet becomes EXHAUSTED, while that live reservation
still authorizes completion of leaf 4.

Validate the request and prepare cache/output resources before approval where
possible. Rejecting a request consumes nothing. After approval, reserve before
computing or releasing any signature. Grinding failure, failed self-check,
cancel, transport loss, or restart after reservation never restores the leaf.
Any uncertain state-write result locks signing; never fall back to an older
record or repair a counter from cache data.

Acceptance: native fault tests cover every write prefix and each readback
boundary for actual reservation, including leaf 4 to exhausted leaf 5. Check
rejection/no writes, reloading advanced counters, stale/double handle use,
overflow/bounds, and loss of output. Extend the existing diagnostic tests with
the shared reservation path, keeping their public-fixture isolation.

## 3. Integrate the capacity-four signer and host session

Implement the existing protocol-2 commands `SIGN_BEGIN` (`40`),
`SIGN_FINALIZE` (`42`), `READ_SIGNATURE` (`43`), and `CANCEL` (`23`), preserving
`41` as unsupported. One app-owned operation coordinator must serve both APDU
and touch actions:

```text
IDLE -> SIGN_PENDING -> prepare cache -> review -> reserve durably
     -> cached sign -> canonical encode -> self-verify -> SIGN_READY
```

Keep `C`, `D`, token, candidate leaf, and identity immutable through the flow.
Recheck state immediately before reservation. Prepare/review/compute are busy
phases; competing APDUs receive the existing busy response without replacing
the original response context. Exclude concurrent verification uploads and
second signing jobs. Own UI strings and callbacks for their full screen lifetime.

Hold at most one 2,880-byte completed envelope. Self-verify it against the
installed commitment and approved digest before publishing any bytes. Erase
keys and secret scratch on every exit. Repeated finalize and chunk reads for
the same ready token replay existing output without signing or reserving again.
Restart loses the output/token but preserves the consumed leaf. Host recovery
uses the contract's boot/token/state rules; a timeout must never cause an
automatic new signing request.

Extend the Python client/CLI to prepare a digest, prompt for on-device review,
read the complete signature, verify it, and save the envelope plus public
metadata. Reject incomplete or mislabelled downloads. Verify outputs with both
the Rust reference and a pinned independent verifier compatible with this exact
SHA-2 profile; document any gap instead of calling a same-library check
independent. Reuse the Solidity parity vectors and record the verifier revision.

Acceptance: all four leaves sign and verify; a fifth request fails. Test every
rejection/failure transition, interleaving, stale tokens, repeat finalize,
out-of-order reads, partial download, cancel, disconnect, and restart. The
signing capability bit is advertised only by builds where that path is enabled
and its required acceptance gates have passed.

## 4. Make the on-device app usable

Replace the passive home loop with an NBGL event-driven controller using the
pinned SDK. Keep crypto/storage work out of UI callbacks: callbacks queue an
intent, and the operation coordinator executes it. Touch-only actions must work
when no APDU is pending. Record whether an operation owns a host response;
never synthesize an APDU reply for a local button press.

| Control/screen | Behavior |
| --- | --- |
| Home | Show key status, a short key fingerprint, and remaining/reserved capacity. Refresh after creation, reservation, cancellation, and reload. |
| Create key | Enabled only for EMPTY and IDLE. Review profile/capacity and experimental status; explicit confirmation uses the same validation/KDF/storage path as `CREATE_KEY`. A host connection is not required. Existing keys are never replaced. |
| Sign | With no request, show “Send a signing request from the companion app.” With `SIGN_PENDING`, open preparation/review of that frozen request. With a ready result, show its result screen. No arbitrary demo digest or secret input is generated. |
| Review | Show profile, full commitment, “Opaque digest, 32 bytes,” all 64 digest hex digits, candidate leaf, and remaining capacity. Require an explicit Sign/Reject decision. Do not present host text as verified transaction details. |
| Progress | Show Preparing key, Reserving leaf, Signing, Checking signature, and Signature ready as applicable. Keygen shows separate stateless/stateful progress with completed/total leaves. Keep OS events responsive and avoid a fabricated time estimate. |
| Result | Show the consumed leaf and remaining capacity, or a clear failure. After reservation, failures state that capacity was consumed. Done returns home while retaining ready output; a separate Clear result action performs `CANCEL`. |
| Public key | Show the full commitment and profile/capacity with scrolling; explain that the host exports the canonical public-key bytes. No private fields. |
| Statistics | Show capacity, reserved/consumed leaves, remaining leaves, next leaf, cache status/backend/bytes, and measured keygen/sign durations when available. Label volatile timing history “this app session”; missing values are unavailable, not zero. |
| About / Exit | App/profile versions and existing exit control. Benchmark-only heap/stack metrics stay in diagnostics unless reliably supported by the normal build. |

“Consumed” includes burned reservations and is not a count of successfully
delivered signatures. Remaining capacity comes from the authenticated record,
not a UI counter. Cache preparation or cache absence must not masquerade as
EMPTY or EXHAUSTED. LOCKED state disables creation/signing and does not display
untrusted stored counters. Gate an unavailable Sign action with an explanatory
screen rather than an apparently working button.

The host may still invoke `SIGN_FINALIZE` to open review directly. A touch
Sign action may instead finish an existing `SIGN_PENDING` request without a
pending finalize APDU; the host retrieves that same token through `GET_STATE`
and finalize/read. During either review, a second initiation is busy. Rejection
clears the request in both paths. Document this additive UI initiation behavior
in a new spec revision while retaining protocol-2 payloads and retry semantics.
No prior button tap is blanket approval for future requests.

Use the existing host state fields to provide the initial home/statistics data.
Do not silently extend `GET_INFO`/`GET_STATE` responses. Any new host metrics or
cache command needs an explicit capability, exact schema, bounds, and tests.

Acceptance: Speculos navigation/screen assertions cover local creation, host
creation, no-request Sign, local/host review, approve/reject, result retention,
stats, cache rebuild, exhaustion, locked state, and exit/reopen. Test touch and
APDU interleaving and confirm that visiting screens consumes no leaves or NVM
writes. Test supported lock/unlock behavior and loss of live approval context;
never carry an ambiguous approval into a different request.

## 5. Measure and accept the small cached signer

Retain the current 20 KiB allocator, at most 18 KiB measured peak heap, at least
4 KiB stack headroom, 120-second capacity-four full keygen target, and 10-second
post-approval signing target. These are acceptance targets, not promised
performance. Include UI, cache, codec, self-check, and the largest existing
verification case in resource measurements. Do not retain unnecessary buffers
between mutually exclusive operations.

Record cold-cache preparation separately from warm-cache signing. Split durable
reservation, grinding/chains, encoding/self-check, output transfer, and operator
time. Count leaf hashes/cache accesses and report signature length per leaf.
Use fresh test identities for additional samples; never roll back a real key to
repeat a timing run. Save source/ELF identity, parameters, individual samples,
summary statistics, public outputs, and verification results.

Evaluate compiler level 2 with portable SHA-256 as a separate measured change
after correctness. Repeat memory checks and time complete keygen/signing; do
not infer them from component benchmarks. Preserve functional and fault tests.

Physical work uses the existing explicit operator runbook on the fresh,
unfunded test setup, one pending action at a time, with durable host logs.
Before enabling physical signing, close the required NVM evidence gaps and
record the status of the unresolved reset/ordinary-acceptance gate. Passing
Speculos, menu power cycles, and completed-write checkpoints alone do not
establish in-flight flash durability. Finish with final uninstrumented app
acceptance and independent verification of device-produced signatures.

## 6. Extend to persistent large-budget caches and streamed signatures

This is part of the intended caching implementation, but follows the small
signer's acceptance. Do not expose a 4,096-capacity selector before this phase
passes. A 256 KiB raw cache and 133,824-byte envelope cannot fit the current
20 KiB heap or the protocol's 16-bit lengths/offsets.

Use host storage for the large **public** cache, retaining seeds and authoritative
counters on-device. Generate/cache all nodes on-device and export them in
bounded chunks. Extend keygen into a cooperative job with backpressure so host
collection cannot force an unbounded RAM queue. Missing/disconnected host
storage leaves cache preparation incomplete, with no signing capability for
that key until a complete cache is available. Never export secret computation
to accelerate this step.

Authenticate each cache record with a separately domain-separated device MAC
key. Bind node kind/index/value to format, profile, generation, capacity, and
public seed. Seal a final authenticated manifest binding those records to the
completed root, hybrid commitment, expected counts, and canonical cache digest.
Generation identity is available before the root; the final manifest prevents
an unfinished cache from being accepted as complete. Freeze exact bytes/KDF
and test vectors before implementing this format. The host has no MAC oracle
for arbitrary nodes; only locally computed nodes can be exported with tags.

On import/access, bound lengths and authenticate metadata/nodes before use.
Reject cache splicing, missing entries, swapped indices, wrong generations,
and partial manifests. Replaying the same immutable cache for the same key is
allowed; cache files never authorize counter rollback. A missing cache may be
rebuilt from a valid on-device key without changing its identity or next leaf.
Cache restoration cannot restore a lost wallet record, and an invalid wallet
record must not be repaired from host files. No per-signature writes to the
immutable cache are required.

Specify protocol 3 for larger capacities, 32-bit totals/offsets, authenticated
cache transfer, resumable transport, and explicit maximum envelope limits.
Version the capacity-dependent KDF/record contract before enabling variable
budgets, with fixed vectors preserving capacity-four compatibility where
intended. Never reinterpret installed version-1 records as a larger budget.
Retain existing key/commitment/signature cryptographic formats.

Replace whole-path/whole-envelope `Vec` construction and ABI decoding with
bounded iterators, a canonical streaming encoder, and incremental verification.
Keep the current leaf's WOTS signature and immutable request metadata in RAM.
Complete a verification pass over the authenticated path before any signature
output is released. A later output pass revalidates host-supplied nodes and
emits the exact same canonical bytes; retain a verified output digest to detect
incomplete or mixed downloads. Host mutation between passes must not change
the verified result. Subsequent reads may replay that live result but must not
invoke the signer again. Failure after reservation still consumes the leaf.

Cache loss/tampering during preparation fails before reservation where possible;
loss during signing/output burns an already-reserved leaf. Test both cases.
Specify the narrow token-bound cache messages allowed during a large signing
job; all unrelated APDUs remain busy. Do not silently relax protocol 2's
immutable-review or busy-response rules.

Acceptance: compare streamed and existing buffered canonical output for all
small cases; test lengths crossing 4 KiB and 65,535 bytes, first/middle/final
leaves at capacity 4,096, independent verification, malicious chunk streams,
restarts, cache reattachment, and bounded memory. Measure full cached keygen,
signing by leaf position, cache transfer/storage, and signature download.
Define separate large-budget latency targets from those results; the
capacity-four targets do not automatically apply.

## Implementation map and first change

| Area | Planned changes |
| --- | --- |
| `src/shrincs/uxmss.rs`, `signer.rs` | Public-node sink/provider, cached adapter, cooperative signing, differential and operation-count tests |
| `ledger/common/` | Authoritative reservation and single-use handle, authenticated reload, fault tests |
| `ledger/app/src/wallet.rs` | Cache ownership/rebuild and shared creation/signing operations |
| `ledger/app/src/main.rs`, `review.rs`, new UI/sign-session modules | Event-driven controls, immutable review, request/result lifetime, APDU dispatch |
| `ledger/tests/`, host client/runner | Sign/download/verify flows, UI/session/fault tests, durable evidence collection |
| `ledger/docs/hashsig-spec.md` | Explicit spec revision for UI initiation/capabilities; later versioned large-cache and protocol-3 contract |
| `ledger/Makefile`, diagnostics | Offline test integration and explicit resource/timing targets; no automatic USB access |

The first implementation change is the core public-node cache plus cached
at-leaf adapter and equivalence/operation-count tests. It leaves device signing
disabled. Durable reservation follows, then the capacity-four APDU signer and
UI, then physical acceptance and the large-budget transport/cache extension.
