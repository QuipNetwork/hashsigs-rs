// Copyright (C) 2026 quip.network
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU Affero General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU Affero General Public License for more details.
//
// You should have received a copy of the GNU Affero General Public License
// along with this program.  If not, see <https://www.gnu.org/licenses/>.
//
// SPDX-License-Identifier: AGPL-3.0-or-later

//! Public SHRINCS key generation and signing facade.
//!
//! `ShrincsSigner` derives seed material into a [`Keys`] + `PublicKey` pair
//! and drives both signing paths: `uxmss` for the stateful fast path,
//! `sphincs_plus_c` for stateless recovery. Consumed by `wasm` as the only
//! place that advances signer-side state (`next_leaf_index`).

use alloc::vec::Vec;

use super::action_context::ActionContext;
use super::key::{encode_stateful_public_key, Commitment, PublicKey};
use super::signature::Signature;
use crate::hash::{derive32, word32};
use crate::profile::Profile;
use crate::shrincs::uxmss;
use crate::sphincs_plus_c::Signature as StatelessSignature;
use crate::sphincs_plus_c::{self};
use crate::HASH_LEN;

use super::dispatch::{
    stateful_action_message_hash, stateful_raw_message_hash, stateless_raw_message_hash,
};
use super::key::Keys;

/// Signer operations return `None` when stateful leaves are exhausted or
/// WOTS-C/FORS-C grinding fails within the configured counter budget. (Folded
/// in from the former `signer_types` module.)
pub type ShrincsSignerResult<T> = Option<T>;

/// Assemble the SHRINCS public-key bundle from an encoded stateful sub-key, a
/// stateless `pk_seed`, and a hypertree root, recomputing the commitment.
/// (Folded in from the former `signer_utils` module.)
pub(crate) fn public_key_from_components<P: Profile>(
    stateful_public_key: Vec<u8>,
    pk_seed: [u8; HASH_LEN],
    hypertree_root: [u8; HASH_LEN],
) -> PublicKey {
    let commitment = Commitment::of::<P>(&stateful_public_key, &pk_seed, &hypertree_root);
    PublicKey {
        stateful_public_key,
        public_key_commitment: commitment.as_bytes().to_vec(),
        pk_seed: pk_seed.to_vec(),
        hypertree_root: hypertree_root.to_vec(),
    }
}

/// Derive the public-key bundle implied by a signing key's two public halves.
/// The stateful/stateless seeds and roots fully determine it, so a caller
/// holding only a [`Keys`] can recover the `PublicKey` a verifier needs.
fn public_key_of<P: Profile>(keys: &Keys) -> PublicKey {
    public_key_from_components::<P>(
        encode_stateful_public_key(
            *keys.stateful().public_key().pk_seed.as_bytes(),
            *keys.stateful().public_key().root.as_bytes(),
            keys.stateful().public_key().max_signatures,
        ),
        *keys.stateless().public_key.pk_seed.as_bytes(),
        *keys.stateless().public_key.root.as_bytes(),
    )
}

/// Sign a 32-byte hash on the stateful fast path and return the signature
/// bytes a [`ShrincsVerifier`](crate::shrincs::ShrincsVerifier) accepts.
///
/// The one-time UXMSS leaf is consumed and the counter advances **in `keys`**,
/// not in any signer object — that is why `keys` is `&mut` and no signer
/// struct exists. Returns `None` once the leaf budget is exhausted. The
/// caller hash is wrapped with the stateful operation tag, suite ID, and
/// complete public-key commitment before the stateful primitive signs it.
pub fn sign<P: Profile, const NUM_CHAINS: usize>(
    keys: &mut Keys,
    hash: &[u8; HASH_LEN],
) -> Option<Vec<u8>> {
    let public_key = public_key_of::<P>(keys);
    let commitment = word32(&public_key.public_key_commitment)?;
    let message = stateful_raw_message_hash::<P>(commitment, *hash);
    let signature = ShrincsSigner::sign_stateful_raw::<P, NUM_CHAINS>(keys, &message)?;
    Some(super::signature::encode_stateful_envelope(
        &public_key,
        &signature,
    ))
}

#[cfg(test)]
use crate::shrincs::ShrincsVerifier;

/// Facade for SHRINCS key generation and signing.
///
/// # Examples
///
/// ```rust,no_run
/// # fn main() -> Result<(), ()> {
/// # use hashsigs_rs::profiles::selected::{SelectedProfile, NUM_CHAINS, NUM_LAYERS};
/// use hashsigs_rs::shrincs::{sign, ShrincsSigner, ShrincsVerifier, VerifierInterface};
///
/// let (mut keys, public_key) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(b"example-seed", 4).ok_or(())?;
/// let hash = [7u8; 32];
/// let envelope = sign::<SelectedProfile, NUM_CHAINS>(&mut keys, &hash).ok_or(())?;
/// let outcome = ShrincsVerifier::new().verify(
///     &public_key.public_key_commitment,
///     &hash,
///     &envelope,
/// );
/// assert_eq!(outcome, hashsigs_rs::VerifyOutcome::Valid);
/// # Ok(())
/// # }
/// ```
#[derive(Debug, Clone, Copy)]
pub struct ShrincsSigner;

pub(crate) use super::uxmss::{INITIAL_STATEFUL_LEAF_INDEX, MAX_STATEFUL_SIGNATURES_LIMIT};

use crate::trace_macros::stateless_trace_enabled;

impl ShrincsSigner {
    /// Deterministically derive signing material and a public key from seed material.
    ///
    /// The public key contains one stateful tree plus one stateless `PK.seed`
    /// and hypertree `PK.root`. The message-specific FORS root is derived
    /// during signing and authenticated by the hypertree.
    ///
    /// Returns `None` if `max_stateful_signatures` is 0 or exceeds the
    /// stateful budget limit (4096).
    pub fn keygen<P: Profile, const NUM_CHAINS: usize, const NUM_LAYERS: usize>(
        seed_material: &[u8],
        max_stateful_signatures: u32,
    ) -> ShrincsSignerResult<(Keys, PublicKey)> {
        Self::keygen_with_progress::<P, NUM_CHAINS, NUM_LAYERS>(
            seed_material,
            max_stateful_signatures,
            || {},
        )
    }

    /// Generate the same keys as [`Self::keygen`], yielding to the caller
    /// after each completed tree leaf. Embedded callers can service device
    /// events without exposing secret material or changing the computation.
    /// With `parallel`, callbacks run on the calling thread after each batch
    /// of stateless leaves has finished; they do not bound worker runtime.
    pub fn keygen_with_progress<P: Profile, const NUM_CHAINS: usize, const NUM_LAYERS: usize>(
        seed_material: &[u8],
        max_stateful_signatures: u32,
        mut progress: impl FnMut(),
    ) -> ShrincsSignerResult<(Keys, PublicKey)> {
        if max_stateful_signatures == 0 {
            return None;
        }
        if max_stateful_signatures > MAX_STATEFUL_SIGNATURES_LIMIT {
            return None;
        }

        // Stateless half derived through the SPHINCS+C boundary helper — the
        // same code path the wasm pure-SPHINCS keygen uses, so the shared
        // master-seed material is structurally identical between the two.
        let stateless = sphincs_plus_c::keygen_from_master_seed_with_progress::<P, NUM_LAYERS>(
            seed_material,
            &mut progress,
        );

        Some(Self::build_keys_with_progress::<P, NUM_CHAINS>(
            seed_material,
            max_stateful_signatures,
            stateless,
            &mut progress,
        ))
    }

    /// Derive the stateful half and assemble the full [`Keys`] + `PublicKey`
    /// pair from already-built stateless key material.
    ///
    /// Shared by [`Self::keygen`] (real stateless keygen) and the
    /// `stateful_only_key` test helper (placeholder stateless key), so the
    /// stateful derivation and assembly logic exist in exactly one place.
    #[cfg(all(test, feature = "std"))]
    pub(crate) fn build_keys<P: Profile, const NUM_CHAINS: usize>(
        seed: &[u8],
        max: u32,
        stateless: sphincs_plus_c::Key,
    ) -> (Keys, PublicKey) {
        Self::build_keys_with_progress::<P, NUM_CHAINS>(seed, max, stateless, &mut || {})
    }

    fn build_keys_with_progress<P: Profile, const NUM_CHAINS: usize>(
        seed: &[u8],
        max: u32,
        stateless: sphincs_plus_c::Key,
        progress: &mut impl FnMut(),
    ) -> (Keys, PublicKey) {
        let stateful_sk_seed = derive32::<P::Suite>(b"shrincs-stateful-sk-seed", seed, &[]);
        let stateful_prf_seed = derive32::<P::Suite>(b"shrincs-stateful-prf-seed", seed, &[]);
        let stateful_pk_seed = derive32::<P::Suite>(b"shrincs-stateful-pk-seed", seed, &[]);
        let stateful_root = uxmss::stateful_subtree_root_with_progress::<P, NUM_CHAINS>(
            &stateful_sk_seed,
            &stateful_pk_seed,
            INITIAL_STATEFUL_LEAF_INDEX,
            max,
            progress,
        );

        let stateful = uxmss::Key::new(
            uxmss::PrivateKey::new(
                uxmss::SkSeed::new(stateful_sk_seed),
                uxmss::PrfSeed::new(stateful_prf_seed),
            ),
            uxmss::StructuredPublicKey {
                pk_seed: uxmss::PkSeed::new(stateful_pk_seed),
                root: uxmss::Root::new(stateful_root),
                max_signatures: max,
            },
            INITIAL_STATEFUL_LEAF_INDEX,
        );
        let hypertree_root = *stateless.public_key.root.as_bytes();
        let stateless_pk_seed = *stateless.public_key.pk_seed.as_bytes();
        let signing_key = Keys::new::<P>(stateless, stateful);
        let public_key = public_key_from_components::<P>(
            encode_stateful_public_key(stateful_pk_seed, stateful_root, max),
            stateless_pk_seed,
            hypertree_root,
        );

        (signing_key, public_key)
    }

    /// Reconstruct a signing key from previously exported fields (the inverse
    /// of the wasm `shrincsKeygen`'s `secretKey` output, consumed by
    /// `shrincsImportSigningKey`). Enforces the same bounds as `keygen`,
    /// accepts the exhausted state (`next == max + 1`, which
    /// `sign_stateful_raw` legitimately produces), and recomputes both roots
    /// from the seeds — returns `None` if the candidate's stored roots don't
    /// match (corrupted or field-spliced input). The rebuilt `PublicKey`
    /// (including the commitment) is derived, never taken from the caller.
    ///
    /// Delegates the root-recompute/reject validation to [`Keys::import`] (the
    /// same 264-byte flat layout), then derives the `PublicKey` from the
    /// validated fields.
    pub fn import_signing_key<P: Profile, const NUM_CHAINS: usize, const NUM_LAYERS: usize>(
        candidate: Keys,
    ) -> ShrincsSignerResult<(Keys, PublicKey)> {
        let validated = Keys::import::<P, NUM_CHAINS, NUM_LAYERS>(&candidate.to_bytes())?;
        let public_key = public_key_from_components::<P>(
            encode_stateful_public_key(
                *validated.stateful().public_key().pk_seed.as_bytes(),
                *validated.stateful().public_key().root.as_bytes(),
                validated.stateful().public_key().max_signatures,
            ),
            *validated.stateless().public_key.pk_seed.as_bytes(),
            *validated.stateless().public_key.root.as_bytes(),
        );
        Some((validated, public_key))
    }

    /// Sign the verifier's canonical stateful action hash and advance the leaf counter.
    ///
    /// Returns `None` if the public key's commitment field is not exactly
    /// 32 bytes, if the stateful leaves are exhausted, or if WOTS-C
    /// grinding fails.
    pub fn sign_stateful_action<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &mut Keys,
        public_key: &PublicKey,
        context: &ActionContext,
    ) -> ShrincsSignerResult<Signature> {
        let expected = word32(&public_key.public_key_commitment)?;
        let message = stateful_action_message_hash::<P>(expected, context);
        uxmss::sign_stateful_raw::<P, NUM_CHAINS>(signing_key.stateful_mut(), &message)
    }

    /// Sign a caller hash for the commitment-bound stateful ERC-7913 adapter.
    pub fn sign_stateful_adapter<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &mut Keys,
        public_key: &PublicKey,
        hash: [u8; HASH_LEN],
    ) -> ShrincsSignerResult<Signature> {
        let expected = word32(&public_key.public_key_commitment)?;
        let message = stateful_raw_message_hash::<P>(expected, hash);
        Self::sign_stateful_raw::<P, NUM_CHAINS>(signing_key, &message)
    }

    /// Sign a caller hash for the commitment-bound stateful ERC-7913 adapter
    /// at a caller-supplied leaf; does NOT advance the counter. The at-leaf
    /// counterpart of `sign_stateful_adapter` for signers that read the
    /// authoritative used-leaf state from elsewhere (e.g. on-chain bitmaps).
    ///
    /// Returns `None` if the public key's commitment field is not exactly
    /// 32 bytes, if `leaf_index` is 0 or beyond `max_signatures`, or if
    /// WOTS-C grinding fails.
    pub fn sign_stateful_adapter_at_leaf<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &Keys,
        public_key: &PublicKey,
        leaf_index: u32,
        hash: [u8; HASH_LEN],
    ) -> ShrincsSignerResult<Signature> {
        let expected = word32(&public_key.public_key_commitment)?;
        let message = stateful_raw_message_hash::<P>(expected, hash);
        Self::sign_stateful_raw_at_leaf::<P, NUM_CHAINS>(signing_key, leaf_index, &message)
    }

    /// Cooperative equivalent of the at-leaf adapter. The callback receives no
    /// secrets and runs every 64 grinding attempts, after chain signing, and
    /// after each authentication-path leaf. It must not alter signing state.
    pub fn sign_stateful_adapter_at_leaf_with_progress<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &Keys,
        public_key: &PublicKey,
        leaf_index: u32,
        hash: [u8; HASH_LEN],
        mut progress: impl FnMut(),
    ) -> ShrincsSignerResult<Signature> {
        let expected = word32(&public_key.public_key_commitment)?;
        let message = stateful_raw_message_hash::<P>(expected, hash);
        uxmss::sign_stateful_raw_at_leaf_with_progress::<P, NUM_CHAINS>(
            signing_key.stateful(),
            leaf_index,
            &message,
            &mut progress,
        )
    }

    /// Sign a caller hash for the commitment-bound stateless ERC-7913 adapter.
    pub fn sign_stateless_adapter<P: Profile, const NUM_LAYERS: usize>(
        signing_key: &Keys,
        public_key: &PublicKey,
        hash: [u8; HASH_LEN],
    ) -> ShrincsSignerResult<StatelessSignature> {
        let expected = word32(&public_key.public_key_commitment)?;
        let message = stateless_raw_message_hash::<P>(expected, hash);
        Self::sign_stateless_raw::<P, NUM_LAYERS>(signing_key, &message)
    }

    /// Sign raw bytes with the next unused stateful leaf.
    ///
    /// Returns `None` if the stateful leaves are exhausted or if WOTS-C
    /// grinding fails.
    pub fn sign_stateful_raw<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &mut Keys,
        message: &[u8],
    ) -> ShrincsSignerResult<Signature> {
        uxmss::sign_stateful_raw::<P, NUM_CHAINS>(signing_key.stateful_mut(), message)
    }

    /// Sign raw bytes with a caller-supplied stateful leaf; does NOT advance
    /// the counter. The caller is responsible for leaf-reuse discipline: the
    /// wasm `shrincsSignStatefulRawAt` binding exposes this for signers whose
    /// used-leaf state is authoritative elsewhere (e.g. an on-chain bitmap),
    /// and for tests and vector generation. The message is signed as-is —
    /// commitment binding, if required by the verifying path, is the
    /// caller's responsibility (canonical action hashes already carry it;
    /// ERC-7913 raw-adapter callers use `sign_stateful_adapter_at_leaf`).
    pub fn sign_stateful_raw_at_leaf<P: Profile, const NUM_CHAINS: usize>(
        signing_key: &Keys,
        leaf_index: u32,
        message: &[u8],
    ) -> ShrincsSignerResult<Signature> {
        uxmss::sign_stateful_raw_at_leaf::<P, NUM_CHAINS>(
            signing_key.stateful(),
            leaf_index,
            message,
        )
    }

    /// Sign raw bytes with FORS-C plus the hypertree.
    ///
    /// The signature verifies under the long-lived public key returned by
    /// `keygen`; the message-specific FORS root is carried only inside the
    /// signature/hypertree flow.
    pub fn sign_stateless_raw<P: Profile, const NUM_LAYERS: usize>(
        signing_key: &Keys,
        message: &[u8],
    ) -> ShrincsSignerResult<StatelessSignature> {
        if stateless_trace_enabled() {
            hashsigs_println!(
                "stateless trace: signer start message_len={}",
                message.len()
            );
        }
        let sig = sphincs_plus_c::sign::<P, NUM_LAYERS>(signing_key.stateless(), message)?;
        if stateless_trace_enabled() {
            hashsigs_println!("stateless trace: signer done");
        }
        Some(sig)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hash::hash_packed;
    use crate::profiles::selected::{SelectedProfile, NUM_CHAINS, NUM_LAYERS};
    use crate::shrincs::test_fixtures::{
        fixture_entry_opt, fixture_pair, fixture_path, load_fixture_file,
        stateful_signer_fixture_path, TestKeyMode,
    };
    use crate::HASH_LEN;
    #[cfg(not(target_arch = "wasm32"))]
    use proptest::prelude::*;

    use crate::test_support::stateful_only_key;

    fn action_context() -> ActionContext {
        ActionContext {
            domain_separator: [7u8; HASH_LEN],
            nonce: [1u8; HASH_LEN],
            key_version: [2u8; HASH_LEN],
            action_type: [3u8; HASH_LEN],
            payload_hash: [4u8; HASH_LEN],
        }
    }

    fn expected_key(public_key: &PublicKey) -> [u8; HASH_LEN] {
        word32(&public_key.public_key_commitment).unwrap()
    }

    fn fixture_or_fresh_full_key(
        seed_label: &'static str,
        max_stateful_signatures: u32,
    ) -> (Keys, PublicKey) {
        match TestKeyMode::from_env() {
            TestKeyMode::Fresh => ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
                seed_label.as_bytes(),
                max_stateful_signatures,
            )
            .unwrap_or_else(|| panic!("fresh keygen failed for seed label {seed_label:?}")),
            TestKeyMode::Fixture => {
                let path = fixture_path();
                if path.is_file() {
                    let fixture_file = load_fixture_file(&path);
                    assert_eq!(
                        fixture_file.profile_name,
                        <crate::profiles::selected::SelectedProfile as crate::profile::Profile>::PROFILE_NAME,
                        "fixture profile mismatch",
                    );
                    if let Some(entry) = fixture_entry_opt(&fixture_file, seed_label) {
                        return fixture_pair(entry);
                    }
                }
                // Loud fallback: a missing fixture file or entry silently
                // shifting coverage to fresh keygen would mask a stale
                // fixture set.
                eprintln!(
                    "shrincs test fixtures: no full-key entry for {seed_label:?}; \
                     falling back to fresh keygen"
                );
                ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
                    seed_label.as_bytes(),
                    max_stateful_signatures,
                )
                .unwrap_or_else(|| panic!("fresh keygen failed for seed label {seed_label:?}"))
            }
        }
    }

    fn fixture_or_stateful_only_key(
        seed_label: &'static str,
        max_stateful_signatures: u32,
    ) -> (Keys, PublicKey) {
        match TestKeyMode::from_env() {
            TestKeyMode::Fresh => stateful_only_key::<SelectedProfile, NUM_CHAINS>(
                seed_label.as_bytes(),
                max_stateful_signatures,
            ),
            TestKeyMode::Fixture => {
                let path = stateful_signer_fixture_path();
                if path.is_file() {
                    let fixture_file = load_fixture_file(&path);
                    assert_eq!(
                        fixture_file.profile_name,
                        <crate::profiles::selected::SelectedProfile as crate::profile::Profile>::PROFILE_NAME,
                        "fixture profile mismatch",
                    );
                    if let Some(entry) = fixture_entry_opt(&fixture_file, seed_label) {
                        return fixture_pair(entry);
                    }
                }
                // Loud fallback, same rationale as fixture_or_fresh_full_key.
                eprintln!(
                    "shrincs test fixtures: no stateful-only entry for {seed_label:?}; \
                     falling back to fresh keygen"
                );
                stateful_only_key::<SelectedProfile, NUM_CHAINS>(
                    seed_label.as_bytes(),
                    max_stateful_signatures,
                )
            }
        }
    }

    // The 256s profile pins these exact counts; the 128s profiles use a
    // different tuple (h=18, d=1, len=32), so this constant-identity check is
    // scoped to the default build. 256s behaviour is unchanged.
    #[cfg(not(any(
        shrincs_default_profile_128s_q18,
        shrincs_default_profile_128s_q20,
        shrincs_default_profile_128s_q18_sha2,
        shrincs_default_profile_128s_q20_sha2
    )))]
    #[test]
    fn signer_constants_match_verifier_constants() {
        use crate::shrincs::{
            HYPERTREE_HEIGHT, NUM_HYPERTREE_LAYERS, NUM_WOTS_CHAINS, WOTS_CHAIN_LEN,
        };
        assert_eq!(HASH_LEN, 32);
        assert_eq!(HYPERTREE_HEIGHT, 64);
        assert_eq!(NUM_HYPERTREE_LAYERS, 8);
        assert_eq!(HYPERTREE_HEIGHT / NUM_HYPERTREE_LAYERS, 8);
        assert_eq!(NUM_WOTS_CHAINS, 64);
        assert_eq!(WOTS_CHAIN_LEN, 16);
    }

    // 128s stateless keygen/signing (a 2^18-leaf hypertree and 2^24-leaf FORS
    // trees) is computationally infeasible in-process, so the 128s truncation
    // path is proven through the feasible stateful subsystem. The stateful
    // verifier never rebuilds the hypertree, so a signing key with a placeholder
    // hypertree root exercises the real stateful WOTS-C and unbalanced-tree
    // hashing at n=16. This also confirms `mask_hash` actually truncates: every
    // masked node value must have a zero low half.
    #[cfg(any(
        shrincs_default_profile_128s_q18,
        shrincs_default_profile_128s_q20,
        shrincs_default_profile_128s_q18_sha2,
        shrincs_default_profile_128s_q20_sha2
    ))]
    #[test]
    fn stateful_round_trip_verifies_under_128s_truncation() {
        use crate::shrincs::HASH_TRUNC_LEN;
        let seed = b"128s stateful truncation seed";
        let max = 4u32;
        let stateful_sk_seed = derive32::<<SelectedProfile as crate::profile::Profile>::Suite>(
            b"shrincs-stateful-sk-seed",
            seed,
            &[],
        );
        let stateful_prf_seed = derive32::<<SelectedProfile as crate::profile::Profile>::Suite>(
            b"shrincs-stateful-prf-seed",
            seed,
            &[],
        );
        let stateful_pk_seed = derive32::<<SelectedProfile as crate::profile::Profile>::Suite>(
            b"shrincs-stateful-pk-seed",
            seed,
            &[],
        );
        let stateful_root = uxmss::stateful_subtree_root::<SelectedProfile, NUM_CHAINS>(
            &stateful_sk_seed,
            &stateful_pk_seed,
            INITIAL_STATEFUL_LEAF_INDEX,
            max,
        );
        let pk_seed = derive32::<<SelectedProfile as crate::profile::Profile>::Suite>(
            b"shrincs-pk-seed",
            seed,
            &[],
        );
        // Placeholder: a real hypertree root is infeasible here and irrelevant to
        // the stateful path, but it is still committed by the public key.
        let hypertree_root = derive32::<<SelectedProfile as crate::profile::Profile>::Suite>(
            b"placeholder-hypertree-root",
            seed,
            &[],
        );

        let stateful = uxmss::Key::new(
            uxmss::PrivateKey::new(
                uxmss::SkSeed::new(stateful_sk_seed),
                uxmss::PrfSeed::new(stateful_prf_seed),
            ),
            uxmss::StructuredPublicKey {
                pk_seed: uxmss::PkSeed::new(stateful_pk_seed),
                root: uxmss::Root::new(stateful_root),
                max_signatures: max,
            },
            INITIAL_STATEFUL_LEAF_INDEX,
        );
        let stateless = sphincs_plus_c::Key::new(
            sphincs_plus_c::PrivateKey::new(
                sphincs_plus_c::SkSeed::new(derive32::<
                    <SelectedProfile as crate::profile::Profile>::Suite,
                >(
                    b"shrincs-stateless-sk-seed", seed, &[]
                )),
                sphincs_plus_c::PrfSeed::new(derive32::<
                    <SelectedProfile as crate::profile::Profile>::Suite,
                >(
                    b"shrincs-stateless-prf-seed", seed, &[]
                )),
            ),
            sphincs_plus_c::PublicKey {
                pk_seed: sphincs_plus_c::PkSeed::new(pk_seed),
                root: sphincs_plus_c::Root::new(hypertree_root),
            },
        );
        let signing_key = Keys::new::<SelectedProfile>(stateless, stateful);
        let public_key = public_key_from_components::<SelectedProfile>(
            encode_stateful_public_key(stateful_pk_seed, stateful_root, max),
            pk_seed,
            hypertree_root,
        );
        let expected = word32(&public_key.public_key_commitment).unwrap();
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"128s stateful message",
        ]);

        let signature = ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(
            &signing_key,
            2,
            &message,
        )
        .unwrap();
        assert_eq!(signature.auth_path.len(), 2);
        assert!(ShrincsVerifier::new().verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));

        // Truncation actually happened: the second auth-path node is a masked
        // `uxmss-wots-pk` leaf, so its low (HASH_LEN - HASH_TRUNC_LEN) bytes are
        // zero while its high half is not. At 256s this assertion would fail.
        assert_eq!(
            &signature.auth_path[1][HASH_TRUNC_LEN..],
            &[0u8; HASH_LEN - HASH_TRUNC_LEN]
        );
        assert_ne!(
            &signature.auth_path[1][..HASH_TRUNC_LEN],
            &[0u8; HASH_TRUNC_LEN]
        );
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s full keygen remains manual; stateful signer behavior is covered by stateful fixtures"
    )]
    #[test]
    fn keygen_is_deterministic_for_same_seed_material() {
        let (signing_key_a, public_key_a) =
            fixture_or_fresh_full_key("deterministic keygen seed", 4);
        let (signing_key_b, public_key_b) =
            fixture_or_fresh_full_key("deterministic keygen seed", 4);

        assert_eq!(signing_key_a, signing_key_b);
        assert_eq!(public_key_a, public_key_b);
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s full keygen remains manual; stateful signer behavior is covered by stateful fixtures"
    )]
    #[test]
    fn keygen_public_key_uses_single_stateless_seed_and_root() {
        let (_, public_key) = fixture_or_fresh_full_key("deterministic keygen seed", 4);

        assert_eq!(
            public_key.stateful_public_key.len(),
            uxmss::STATEFUL_PUBLIC_KEY_BYTES
        );
        assert_eq!(public_key.public_key_commitment.len(), HASH_LEN);
        assert_eq!(public_key.pk_seed.len(), HASH_LEN);
        assert_eq!(public_key.hypertree_root.len(), HASH_LEN);
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s full keygen remains manual; stateful signer behavior is covered by stateful fixtures"
    )]
    #[test]
    fn keygen_starts_stateful_signer_at_leaf_one() {
        let (signing_key, _) = fixture_or_fresh_full_key("deterministic keygen seed", 4);

        assert_eq!(
            signing_key.stateful().next_leaf_index(),
            INITIAL_STATEFUL_LEAF_INDEX
        );
    }

    #[test]
    fn generated_stateful_signature_verifies() {
        let (mut signing_key, public_key) = fixture_or_stateful_only_key("stateful signer seed", 4);
        let expected = expected_key(&public_key);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateful test message",
        ]);
        let signature = ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &message,
        )
        .unwrap();

        // Positive example matching `lib.rs`: a signer-generated signature must
        // verify against the public key returned by the same key generation.
        assert!(ShrincsVerifier::new().verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));
    }

    #[test]
    fn generated_stateful_action_signature_verifies() {
        let (mut signing_key, public_key) = fixture_or_stateful_only_key("action signer seed", 4);
        let context = action_context();
        let expected = expected_key(&public_key);
        let signature = ShrincsSigner::sign_stateful_action::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &public_key,
            &context,
        )
        .unwrap();

        // The safe action path signs the verifier's canonical action hash, not
        // caller-supplied raw bytes.
        assert!(ShrincsVerifier::new().verify_stateful(
            expected,
            &public_key,
            &context,
            &signature,
        ));
    }

    #[test]
    fn explicit_leaf_test_helper_verifies_for_requested_leaf() {
        let (signing_key, public_key) =
            fixture_or_stateful_only_key("explicit leaf helper seed", 4);
        let expected = expected_key(&public_key);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"explicit leaf test message",
        ]);
        let signature = ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(
            &signing_key,
            2,
            &message,
        )
        .unwrap();

        assert_eq!(signature.auth_path.len(), 2);
        assert!(ShrincsVerifier::new().verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));
    }

    #[cfg(not(any(
        shrincs_default_profile_128s_q18,
        shrincs_default_profile_128s_q20,
        shrincs_default_profile_128s_q18_sha2,
        shrincs_default_profile_128s_q20_sha2
    )))]
    #[test]
    fn stateless_sign_via_sphincs_plus_c_verifies_hybrid_and_independent() {
        use crate::sphincs_plus_c::{self};
        let (signing_key, public_key) =
            fixture_or_fresh_full_key("sphincs-plus-c hybrid cross-check", 4);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"sphincs-plus-c-hybrid-cross",
        ]);
        let spk = signing_key.stateless().clone();
        let sig = sphincs_plus_c::sign::<SelectedProfile, NUM_LAYERS>(&spk, &message)
            .expect("independent sign");
        let pk = spk.public_key;
        assert!(sphincs_plus_c::verify::<SelectedProfile, NUM_CHAINS>(
            &pk, &message, &sig
        ));
        let expected = expected_key(&public_key);
        assert!(ShrincsVerifier::new().verify_stateless_unsafe_raw(
            expected,
            &public_key,
            &message,
            &sig,
        ));
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s stateless keygen/signing is compute-infeasible in-process"
    )]
    #[test]
    fn generated_stateless_raw_signature_verifies() {
        let (signing_key, public_key) = ShrincsSigner::keygen::<
            SelectedProfile,
            NUM_CHAINS,
            NUM_LAYERS,
        >(b"stateless signer seed", 2)
        .unwrap();
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateless test",
        ]);
        let signature = ShrincsSigner::sign_stateless_raw::<SelectedProfile, NUM_LAYERS>(
            &signing_key,
            &message,
        )
        .unwrap();
        let expected = expected_key(&public_key);

        // Stateless signatures should verify through the FORS-C opening and all
        // hypertree layers up to the generated hypertree public root.
        assert!(ShrincsVerifier::new().verify_stateless_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));
    }

    #[test]
    fn keygen_rejects_empty_or_excessive_stateful_budget() {
        assert!(
            ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(b"seed", 0).is_none()
        );
        assert!(
            ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
                b"seed",
                MAX_STATEFUL_SIGNATURES_LIMIT + 1
            )
            .is_none()
        );
    }

    // Relocated from the removed `crate::signer` interface module. The
    // free-function `sign` advances the leaf counter in `keys` (not in any
    // signer object) and its output round-trips through the opaque
    // `VerifierInterface::verify`.
    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s full keygen remains manual; covered by stateful fixtures"
    )]
    #[test]
    fn sign_round_trips_and_advances_the_key() {
        use crate::verifier::{VerifierInterface, VerifyOutcome};
        let (mut keys, public_key) =
            ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
                b"signer iface shrincs seed",
                4,
            )
            .expect("keygen");
        let hash = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"signer-interface-round-trip",
        ]);
        let key = public_key.public_key_commitment.clone();

        assert_eq!(
            keys.stateful().next_leaf_index(),
            INITIAL_STATEFUL_LEAF_INDEX
        );
        let sig1 = sign::<SelectedProfile, NUM_CHAINS>(&mut keys, &hash).expect("first sign");
        assert_eq!(
            ShrincsVerifier::new().verify(&key, &hash, &sig1),
            VerifyOutcome::Valid
        );
        // The leaf advanced in the key itself.
        assert_eq!(
            keys.stateful().next_leaf_index(),
            INITIAL_STATEFUL_LEAF_INDEX + 1
        );

        let sig2 = sign::<SelectedProfile, NUM_CHAINS>(&mut keys, &hash).expect("second sign");
        assert_ne!(sig1, sig2, "distinct leaves yield distinct signatures");
        assert_eq!(
            ShrincsVerifier::new().verify(&key, &hash, &sig2),
            VerifyOutcome::Valid
        );
    }

    #[test]
    fn stateful_signing_advances_leaf_and_rejects_exhaustion() {
        let (mut signing_key, public_key) =
            fixture_or_stateful_only_key("stateful exhaustion seed", 1);
        let expected = expected_key(&public_key);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"first and only stateful signature",
        ]);

        let signature = ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &message,
        )
        .unwrap();
        assert_eq!(
            signing_key.stateful().next_leaf_index(),
            INITIAL_STATEFUL_LEAF_INDEX + 1
        );
        assert!(ShrincsVerifier::new().verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));

        // The stateful signer is one-time per leaf. With a budget of one, the
        // next signing attempt must fail instead of reusing the previous leaf.
        assert!(
            ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
                &mut signing_key,
                &message
            )
            .is_none()
        );
    }

    #[test]
    fn stateful_signature_rejects_wrong_message_and_tampered_chain() {
        let (mut signing_key, public_key) =
            fixture_or_stateful_only_key("stateful negative seed", 4);
        let expected = expected_key(&public_key);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateful valid message",
        ]);
        let wrong_message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateful wrong message",
        ]);
        let signature = ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &message,
        )
        .unwrap();
        let verifier = ShrincsVerifier::new();

        // Equivalent to the invalid-message test in `lib.rs`: the signature is
        // bound to the exact message hash that was signed.
        assert!(!verifier.verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &wrong_message,
            &signature,
        ));

        let mut tampered = signature.clone();
        tampered.chains[0][0] ^= 1;
        // Equivalent to the invalid-signature test in `lib.rs`: mutating a WOTS
        // chain value prevents reconstruction of the committed public key hash.
        assert!(!verifier.verify_stateful_unsafe_raw(expected, &public_key, &message, &tampered,));
    }

    #[test]
    fn stateful_action_rejects_tampered_context() {
        let (mut signing_key, public_key) = fixture_or_stateful_only_key("action negative seed", 4);
        let expected = expected_key(&public_key);
        let context = action_context();
        let signature = ShrincsSigner::sign_stateful_action::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &public_key,
            &context,
        )
        .unwrap();

        let mut tampered_context = context;
        tampered_context.nonce[31] ^= 1;

        // Safe action verification hashes the structured context, so changing a
        // replay-control field invalidates the same signature.
        assert!(!ShrincsVerifier::new().verify_stateful(
            expected,
            &public_key,
            &tampered_context,
            &signature,
        ));
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s stateless keygen/signing is compute-infeasible in-process"
    )]
    #[test]
    fn stateless_signature_rejects_wrong_message_and_tampered_hypertree_path() {
        let (signing_key, public_key) = fixture_or_fresh_full_key("stateless negative seed", 2);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateless valid message",
        ]);
        let wrong_message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateless wrong message",
        ]);
        let signature = ShrincsSigner::sign_stateless_raw::<SelectedProfile, NUM_LAYERS>(
            &signing_key,
            &message,
        )
        .unwrap();
        let expected = expected_key(&public_key);
        let verifier = ShrincsVerifier::new();

        // The FORS-C digest binds the stateless signature to the signed raw
        // message, so a different message must not verify.
        assert!(!verifier.verify_stateless_unsafe_raw(
            expected,
            &public_key,
            &wrong_message,
            &signature,
        ));

        let mut tampered = signature.clone();
        tampered.hypertree[0].auth_path[0][0] ^= 1;
        // A changed auth-path sibling should stop the verifier from climbing to
        // the committed hypertree root.
        assert!(!verifier.verify_stateless_unsafe_raw(expected, &public_key, &message, &tampered,));
    }

    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s stateless keygen/signing is compute-infeasible in-process"
    )]
    #[test]
    fn stateless_signature_rejects_malformed_lengths() {
        let (signing_key, public_key) = fixture_or_fresh_full_key("stateless malformed seed", 2);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateless malformed message",
        ]);
        let signature = ShrincsSigner::sign_stateless_raw::<SelectedProfile, NUM_LAYERS>(
            &signing_key,
            &message,
        )
        .unwrap();
        let expected = expected_key(&public_key);
        let verifier = ShrincsVerifier::new();

        let mut missing_layer = signature.clone();
        missing_layer.hypertree.pop();
        // Similar to the invalid-signature-length test in `lib.rs`: the
        // hypertree must carry exactly one proof per configured layer.
        assert!(!verifier.verify_stateless_unsafe_raw(
            expected,
            &public_key,
            &message,
            &missing_layer,
        ));

        let mut missing_chain = signature;
        missing_chain.hypertree[0].wots_c_signature.chains.pop();
        // Each WOTS-C signature must include one chain value for every configured
        // WOTS chain.
        assert!(!verifier.verify_stateless_unsafe_raw(
            expected,
            &public_key,
            &message,
            &missing_chain,
        ));
    }

    #[test]
    fn public_key_commitment_rejects_tampered_component() {
        let (mut signing_key, mut public_key) =
            fixture_or_stateful_only_key("public key negative seed", 4);
        let expected = expected_key(&public_key);
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"public key commitment message",
        ]);
        let signature = ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
            &mut signing_key,
            &message,
        )
        .unwrap();

        public_key.stateful_public_key[0] ^= 1;

        // Like a serialization/round-trip check in spirit: the composite key is
        // a commitment to every public-key component, so changing one component
        // while keeping the old expected commitment must be rejected.
        assert!(!ShrincsVerifier::new().verify_stateful_unsafe_raw(
            expected,
            &public_key,
            &message,
            &signature,
        ));
    }

    #[test]
    fn import_round_trips_a_keygen_key() {
        let (key, pk) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import round trip seed",
            4,
        )
        .unwrap();
        let (imported_key, imported_pk) =
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .unwrap();
        let (key_again, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import round trip seed",
            4,
        )
        .unwrap();
        assert_eq!(imported_key, key_again);
        assert_eq!(imported_pk, pk);
    }

    /// Rebuild `key` with a different stateful leaf index (tests only).
    fn with_next_leaf(key: &Keys, next_leaf_index: u32) -> Keys {
        Keys::new::<SelectedProfile>(
            key.stateless().clone(),
            uxmss::Key::new(
                key.stateful().secret().clone(),
                *key.stateful().public_key(),
                next_leaf_index,
            ),
        )
    }

    #[test]
    fn import_accepts_advanced_and_exhausted_counters() {
        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import counter seed",
            4,
        )
        .unwrap();
        let key = with_next_leaf(&key, 3);
        let (imported, _) =
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .unwrap();
        assert_eq!(imported.stateful().next_leaf_index(), 3);

        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import counter seed",
            4,
        )
        .unwrap();
        let key = with_next_leaf(&key, 5); // max + 1: exhausted, still valid
        let (imported, _) =
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .unwrap();
        assert!(
            ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
                &mut { imported },
                b"no leaves left"
            )
            .is_none()
        );
    }

    #[test]
    fn import_rejects_out_of_range_counters_and_budgets() {
        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import bounds seed",
            4,
        )
        .unwrap();
        let key = with_next_leaf(&key, 0);
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );

        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import bounds seed",
            4,
        )
        .unwrap();
        let key = with_next_leaf(&key, 6); // max + 2
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );

        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import bounds seed",
            4,
        )
        .unwrap();
        let mut public_key = *key.stateful().public_key();
        public_key.max_signatures = 0;
        let key = Keys::new::<SelectedProfile>(
            key.stateless().clone(),
            uxmss::Key::new(
                key.stateful().secret().clone(),
                public_key,
                key.stateful().next_leaf_index(),
            ),
        );
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );

        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import bounds seed",
            4,
        )
        .unwrap();
        let mut public_key = *key.stateful().public_key();
        public_key.max_signatures = 4097; // > MAX_STATEFUL_SIGNATURES_LIMIT
        let key = Keys::new::<SelectedProfile>(
            key.stateless().clone(),
            uxmss::Key::new(
                key.stateful().secret().clone(),
                public_key,
                key.stateful().next_leaf_index(),
            ),
        );
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );
    }

    #[test]
    fn import_rejects_tampered_roots() {
        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import tamper seed",
            4,
        )
        .unwrap();
        let mut stateful_root = *key.stateful().public_key().root.as_bytes();
        stateful_root[0] ^= 0x01;
        let mut public_key = *key.stateful().public_key();
        public_key.root = uxmss::Root::new(stateful_root);
        let key = Keys::new::<SelectedProfile>(
            key.stateless().clone(),
            uxmss::Key::new(
                key.stateful().secret().clone(),
                public_key,
                key.stateful().next_leaf_index(),
            ),
        );
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );

        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import tamper seed",
            4,
        )
        .unwrap();
        let mut hypertree_root = *key.stateless().public_key.root.as_bytes();
        hypertree_root[0] ^= 0x01;
        let mut stateless = key.stateless().clone();
        stateless.public_key.root = sphincs_plus_c::Root::new(hypertree_root);
        let key = Keys::new::<SelectedProfile>(stateless, key.stateful().clone());
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .is_none()
        );

        // Field splice: seeds from one key, roots from another.
        let (key_a, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import splice seed A",
            4,
        )
        .unwrap();
        let (key_b, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import splice seed B",
            4,
        )
        .unwrap();
        let mut public_key = *key_b.stateful().public_key();
        public_key.root = key_a.stateful().public_key().root;
        let key_b = Keys::new::<SelectedProfile>(
            key_b.stateless().clone(),
            uxmss::Key::new(
                key_b.stateful().secret().clone(),
                public_key,
                key_b.stateful().next_leaf_index(),
            ),
        );
        assert!(
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key_b)
                .is_none()
        );
    }

    #[test]
    fn imported_key_signs_and_verifies() {
        let (key, _) = ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(
            b"import sign seed",
            4,
        )
        .unwrap();
        let key = with_next_leaf(&key, 2);
        let (mut imported, pk) =
            ShrincsSigner::import_signing_key::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(key)
                .unwrap();
        let message = b"signed after import".to_vec();
        let signature = ShrincsSigner::sign_stateful_raw::<SelectedProfile, NUM_CHAINS>(
            &mut imported,
            &message,
        )
        .unwrap();
        assert_eq!(signature.auth_path.len(), 2);
        let expected = word32(&pk.public_key_commitment).unwrap();
        assert!(
            ShrincsVerifier::new().verify_stateful_unsafe_raw(expected, &pk, &message, &signature)
        );
    }

    // Boundary coverage for the stateful tree: the lowest live leaf (1) and the
    // budget leaf (leaf == max_signatures) must both round-trip, and an empty
    // message must round-trip while a signature over `&[]` must not verify a
    // one-byte message. Uses the placeholder-hypertree key so it runs on every
    // profile. (Bead 0lh.)
    #[test]
    fn stateful_boundary_leaves_and_empty_message_round_trip() {
        let budget = 4u32;
        let (signing_key, public_key) =
            stateful_only_key::<SelectedProfile, NUM_CHAINS>(b"stateful boundary seed", budget);
        let expected = expected_key(&public_key);
        let verifier = ShrincsVerifier::new();
        let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
            b"stateful boundary message",
        ]);

        // Leaf 1: the first live leaf.
        let leaf_one = ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(
            &signing_key,
            1,
            &message,
        )
        .unwrap();
        assert_eq!(leaf_one.auth_path.len(), 1);
        assert!(verifier.verify_stateful_unsafe_raw(expected, &public_key, &message, &leaf_one));

        // Leaf == budget: the last usable leaf.
        let leaf_budget = ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(
            &signing_key,
            budget,
            &message,
        )
        .unwrap();
        assert_eq!(leaf_budget.auth_path.len(), budget as usize);
        assert!(verifier.verify_stateful_unsafe_raw(expected, &public_key, &message, &leaf_budget));

        // Empty message round-trips; the same signature must reject a 1-byte message.
        let empty = ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(
            &signing_key,
            1,
            &[],
        )
        .unwrap();
        assert!(verifier.verify_stateful_unsafe_raw(expected, &public_key, &[], &empty));
        assert!(!verifier.verify_stateful_unsafe_raw(expected, &public_key, &[0u8], &empty));
    }

    // Stateless boundary: an empty message signs and verifies through FORS-C plus
    // the full hypertree, and the FORS-C opening carries exactly `num_fors_trees
    // - 1` entries (the omitted final tree is forced to leaf index 0). The
    // empty-message signature must not verify a one-byte message. (Bead 0lh.)
    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s stateless keygen/signing is compute-infeasible in-process"
    )]
    #[test]
    fn stateless_empty_message_round_trip_and_fors_boundary() {
        use crate::shrincs::NUM_FORS_TREES;
        let (signing_key, public_key) =
            fixture_or_fresh_full_key("stateless empty message seed", 2);
        let expected = expected_key(&public_key);
        let verifier = ShrincsVerifier::new();

        let signature =
            ShrincsSigner::sign_stateless_raw::<SelectedProfile, NUM_LAYERS>(&signing_key, &[])
                .unwrap();
        // FORS-C forces the omitted final tree's leaf to 0: only k - 1 entries.
        assert_eq!(signature.fors.entries.len(), NUM_FORS_TREES as usize - 1);
        assert!(verifier.verify_stateless_unsafe_raw(expected, &public_key, &[], &signature));

        // A signature over `&[]` must not verify a different (1-byte) message.
        assert!(!verifier.verify_stateless_unsafe_raw(expected, &public_key, &[0u8], &signature));
    }

    #[cfg(not(target_arch = "wasm32"))]
    proptest! {
        // Modest case count: each case builds a placeholder-hypertree stateful
        // key and grinds one WOTS-C signature. (Bead aur.)
        #![proptest_config(ProptestConfig::with_cases(24))]

        // Sign->verify round-trip plus the universal single-byte-tamper-rejects
        // property over the stateful WOTS-C path, across random messages
        // (including empty), leaves, and tamper positions.
        #[test]
        fn stateful_sign_verify_round_trip_and_single_byte_tamper_rejects(
            message in proptest::collection::vec(any::<u8>(), 0..48usize),
            leaf in 1u32..=4,
            tamper_chain in 0usize..NUM_CHAINS,
            tamper_byte in 0usize..HASH_LEN,
        ) {
            let (signing_key, public_key) = stateful_only_key::<SelectedProfile, NUM_CHAINS>(b"proptest stateful seed", 4);
            let expected = word32(&public_key.public_key_commitment).unwrap();
            let verifier = ShrincsVerifier::new();
            let signature =
                ShrincsSigner::sign_stateful_raw_at_leaf::<SelectedProfile, NUM_CHAINS>(&signing_key, leaf, &message).unwrap();

            // Round-trip: a freshly produced signature verifies.
            prop_assert!(verifier.verify_stateful_unsafe_raw(
                expected,
                &public_key,
                &message,
                &signature
            ));

            // Flipping any single byte of any revealed WOTS chain value breaks the
            // reconstruction to the committed public-key hash, so verification
            // must reject.
            let mut tampered = signature;
            tampered.chains[tamper_chain][tamper_byte] ^= 1;
            prop_assert!(!verifier.verify_stateful_unsafe_raw(
                expected,
                &public_key,
                &message,
                &tampered
            ));
        }
    }
}
