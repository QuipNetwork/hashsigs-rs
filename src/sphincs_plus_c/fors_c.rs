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

//! FORS-C sign and verify, plus the FORS-C signature wire type and its ABI
//! codec.
//!
//! Signs the external message digest with `NUM_FORS_TREES - 1` few-time
//! secret-tree openings, mirroring Solidity's `ForsC.sol`. Builds on the
//! shared `hash`/`treehash` helpers and is consumed by `sphincs_plus_c`, which
//! chains the reconstructed FORS root into the hypertree.
//!
//! `Entry::to_bytes`/`from_bytes` and `Signature::to_bytes`/`from_bytes` are
//! byte-identical to the historical
//! `envelope::encode_fors_entry_body`/`decode_fors_entry` and
//! `envelope::encode_fors_signature_body`/`decode_fors_signature`, which now
//! delegate here.

use alloc::format;
use alloc::vec::Vec;

use zeroize::Zeroizing;

use super::key::Key;
use crate::abi::{
    collect_hash_words, encode_bytes, encode_dynamic_array, encode_tuple, word_from_u32, AbiReader,
    Field,
};
use crate::hash::{
    fors_address_word, fors_roots_address_word, hash_node, hash_packed, read_bits32, read_bits64,
};
use crate::profile::Profile;
use crate::HASH_LEN;
use core::marker::PhantomData;

/// Signed FORS trees per signature: the final tree is omitted (FORS-C).
pub(crate) const fn signed_trees<P: Profile>() -> usize {
    P::NUM_FORS_TREES as usize - 1
}

/// FORS digest length: `NUM_FORS_TREES * FORS_TREE_HEIGHT` leaf-index bits
/// plus `HYPERTREE_HEIGHT` coordinate bits, rounded up to whole bytes.
const fn fors_digest_len<P: Profile>() -> usize {
    (P::NUM_FORS_TREES as usize * P::FORS_TREE_HEIGHT as usize + P::HYPERTREE_HEIGHT as usize)
        .div_ceil(8)
}

/// Capacity of the per-signed-tree buffers.
///
/// The FORS widths derive from `P::NUM_FORS_TREES` by subtraction, so they
/// cannot be a bare const generic parameter the way `NUM_CHAINS` and
/// `NUM_LAYERS` are, and stable Rust rejects `NUM_FORS_TREES - 1` as an array
/// length. The buffers are therefore fixed at this capacity and sliced down to
/// `signed_trees::<P>()`. They stay on the stack; nothing moves to the heap.
/// `ForsWidthsFit` turns a profile that exceeds the capacity into a build
/// failure, so a mis-tuned profile can never silently truncate.
const MAX_SIGNED_TREES: usize = 32;

/// Capacity of the FORS message digest buffer, sized the same way.
/// The shipping profiles need 47 bytes (256s) and 21 bytes (128s).
const FORS_DIGEST_CAPACITY: usize = 2 * HASH_LEN;

/// Carrier for the per-profile FORS width assertions.
///
/// Associated-const form, not a bare `assert!` in a `const fn`: only an
/// associated const is guaranteed to be evaluated at monomorphisation, so
/// only this form turns an over-wide profile into a build failure instead of
/// a runtime panic. Same pattern as `ShrincsCore::WIDTHS_AGREE`.
struct ForsWidthsFit<P: Profile>(PhantomData<fn() -> P>);

impl<P: Profile> ForsWidthsFit<P> {
    const CHECK: () = {
        assert!(
            P::NUM_FORS_TREES >= 2,
            "NUM_FORS_TREES must be at least 2: FORS-C omits the final tree"
        );
        assert!(
            signed_trees::<P>() <= MAX_SIGNED_TREES,
            "NUM_FORS_TREES - 1 exceeds MAX_SIGNED_TREES; raise the capacity"
        );
        assert!(
            fors_digest_len::<P>() <= FORS_DIGEST_CAPACITY,
            "FORS digest exceeds FORS_DIGEST_CAPACITY; raise the capacity"
        );
    };
}

/// Revealed FORS secret leaf and authentication path for one signed FORS
/// tree.
///
/// Kept `pub` (rather than `pub(crate)`, unlike the sign/verify internals in
/// this module) because it is part of the crate's public wire-type surface:
/// the `tests/` integration suite and the `solana` workspace member
/// reconstruct it from their DTOs, importing it at its canonical path
/// `crate::sphincs_plus_c::ForsEntry`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Entry {
    /// Revealed FORS secret leaf for one signed FORS tree.
    pub secret_leaf: [u8; HASH_LEN],
    /// Authentication path from that FORS leaf to that FORS tree root.
    pub auth_path: Vec<[u8; HASH_LEN]>,
}

impl Entry {
    /// ABI-encode the FORS entry body. Byte-identical to the historical
    /// `envelope::encode_fors_entry_body`.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_tuple(alloc::vec![
            Field::Dynamic(encode_bytes(&self.secret_leaf)),
            Field::Dynamic(encode_dynamic_array(
                self.auth_path
                    .iter()
                    .map(|node| encode_bytes(node))
                    .collect(),
            )),
        ])
    }

    /// Decode a FORS entry already located at `base` within a shared
    /// `AbiReader`. No trailing-bytes check here: `base` commonly sits
    /// inside a larger encoded envelope, so exhaustion is the calling
    /// top-level decoder's responsibility (see `from_bytes` for the
    /// standalone entrypoint that does check).
    pub(crate) fn decode<P: Profile>(reader: &AbiReader, base: usize) -> Option<Self> {
        Some(Self {
            secret_leaf: reader.decode_bytes32_field(base, base)?,
            auth_path: collect_hash_words(reader.decode_array_bytes(
                base,
                base.checked_add(32)?,
                P::FORS_TREE_HEIGHT as usize,
            )?)?,
        })
    }

    /// Decode a standalone byte blob produced by `to_bytes`. Byte-identical
    /// to the historical `envelope::decode_fors_entry`, built as a top-level
    /// entrypoint: a fresh `AbiReader` at base 0, rejecting trailing bytes.
    pub fn from_bytes<P: Profile>(data: &[u8]) -> Option<Self> {
        let reader = AbiReader::new(data);
        let decoded = Self::decode::<P>(&reader, 0)?;
        reader.finish()?;
        // Reject non-canonical encodings (see `AbiReader::finish` docs).
        if decoded.to_bytes() != data {
            return None;
        }
        Some(decoded)
    }
}

/// FORS-C signature: randomizer, target-sum grind counter, and one revealed
/// entry per signed FORS tree.
///
/// Kept `pub` (rather than `pub(crate)`, unlike the sign/verify internals in
/// this module) because it is part of the crate's public wire-type surface:
/// the `tests/` integration suite and the `solana` workspace member
/// reconstruct it from their DTOs, importing it at its canonical path
/// `crate::sphincs_plus_c::ForsSignature`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Signature {
    /// Randomizer mixed into FORS digest derivation.
    pub randomizer: [u8; HASH_LEN],
    /// Counter mixed into FORS digest derivation.
    pub counter: u32,
    /// FORS-C reveals `num_fors_trees - 1` entries; the omitted final tree must select leaf 0.
    pub entries: Vec<Entry>,
}

impl Signature {
    /// ABI-encode the FORS signature body. Byte-identical to the historical
    /// `envelope::encode_fors_signature_body`.
    pub fn to_bytes(&self) -> Vec<u8> {
        encode_tuple(alloc::vec![
            Field::Dynamic(encode_bytes(&self.randomizer)),
            Field::Static(word_from_u32(self.counter)),
            Field::Dynamic(encode_dynamic_array(
                self.entries.iter().map(Entry::to_bytes).collect(),
            )),
        ])
    }

    /// Decode a FORS signature already located at `base` within a shared
    /// `AbiReader`. No trailing-bytes check here: `base` commonly sits
    /// inside a larger encoded envelope, so exhaustion is the calling
    /// top-level decoder's responsibility (see `from_bytes` for the
    /// standalone entrypoint that does check).
    pub(crate) fn decode<P: Profile>(reader: &AbiReader, base: usize) -> Option<Self> {
        Some(Self {
            randomizer: reader.decode_bytes32_field(base, base)?,
            counter: reader.read_u32(base.checked_add(32)?)?,
            entries: reader.decode_dynamic_array(
                base,
                base.checked_add(64)?,
                P::NUM_FORS_TREES as usize,
                Entry::decode::<P>,
            )?,
        })
    }

    /// Decode a standalone byte blob produced by `to_bytes`. Byte-identical
    /// to the historical `envelope::decode_fors_signature`, built as a
    /// top-level entrypoint: a fresh `AbiReader` at base 0, rejecting
    /// trailing bytes.
    pub fn from_bytes<P: Profile>(data: &[u8]) -> Option<Self> {
        let reader = AbiReader::new(data);
        let decoded = Self::decode::<P>(&reader, 0)?;
        reader.finish()?;
        // Reject non-canonical encodings (see `AbiReader::finish` docs).
        if decoded.to_bytes() != data {
            return None;
        }
        Some(decoded)
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct ForsDigest {
    tree_index: u64,
    leaf_index: u32,
    digest: [u8; FORS_DIGEST_CAPACITY],
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SigningForsDigest {
    pub tree_index: u64,
    pub leaf_index: u32,
    pub signed_tree_indices: [u32; MAX_SIGNED_TREES],
    pub omitted_final_tree_is_zero: bool,
}

pub(crate) fn verify_fors_c_and_return_root<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    hypertree_root: &[u8; HASH_LEN],
    message: &[u8],
    signature: &Signature,
) -> Option<([u8; HASH_LEN], u64, u32)> {
    let () = ForsWidthsFit::<P>::CHECK;
    let signed_trees = signed_trees::<P>();
    if signature.entries.len() != signed_trees {
        return None;
    }

    let digest = fors_digest::<P>(
        pk_seed,
        hypertree_root,
        message,
        &signature.randomizer,
        signature.counter,
    )?;
    let fors_tree_height = P::FORS_TREE_HEIGHT as usize;
    if read_bits32(
        &digest.digest,
        signed_trees * fors_tree_height,
        P::FORS_TREE_HEIGHT as u32,
    )? != 0
    {
        return None;
    }

    let mut roots = crate::buf::node_buf::<MAX_SIGNED_TREES>();
    for (fors_tree_index, root_slot) in roots[..signed_trees].iter_mut().enumerate() {
        let entry = signature.entries.get(fors_tree_index)?;
        if entry.auth_path.len() != fors_tree_height {
            return None;
        }
        let entry_leaf_index = read_bits32(
            &digest.digest,
            fors_tree_index * fors_tree_height,
            P::FORS_TREE_HEIGHT as u32,
        )?;
        *root_slot = fors_entry_root32::<P>(
            fors_tree_height as u32,
            pk_seed,
            ForsLeafCoords {
                tree_index: digest.tree_index,
                leaf_index: digest.leaf_index,
                fors_tree: fors_tree_index as u32,
                leaf: entry_leaf_index,
            },
            entry,
        )?;
    }

    Some((
        fors_public_key_hash::<P>(
            pk_seed,
            digest.tree_index,
            digest.leaf_index,
            &roots[..signed_trees],
        ),
        digest.tree_index,
        digest.leaf_index,
    ))
}

/// Aggregate FORS public key hash: `"fors-pk" ‖ pk_seed ‖ root_0 ‖ …` fed to
/// the hash vectored, byte-identical to the packed form.
///
/// The roots go in as one flat slice rather than one slice per tree.
/// `[[u8; HASH_LEN]]` is contiguous, so `as_flattened` is the same bytes in
/// the same order, and both backends hash the plain concatenation of the
/// parts. The array-of-slices form this replaces needed a `SIGNED_TREES + 2`
/// array length, which is a generic const expression and not expressible on
/// stable Rust once the tree count comes from `P`.
fn fors_public_key_hash<P: Profile>(
    pk_seed: &[u8],
    tree_index: u64,
    leaf_index: u32,
    roots: &[[u8; HASH_LEN]],
) -> [u8; HASH_LEN] {
    let address = fors_roots_address_word(tree_index, leaf_index);
    hash_node::<P>(&[b"fors-pk", pk_seed, address.as_ref(), roots.as_flattened()])
}

pub(crate) fn signer_fors_digest<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    hypertree_root: &[u8; HASH_LEN],
    message: &[u8],
    randomizer: &[u8; HASH_LEN],
    counter: u32,
) -> Option<SigningForsDigest> {
    let () = ForsWidthsFit::<P>::CHECK;
    let signed = signed_trees::<P>();
    let index_bits = u32::from(P::NUM_FORS_TREES) * u32::from(P::FORS_TREE_HEIGHT);
    let subtree_height = u32::from(P::HYPERTREE_HEIGHT / P::NUM_HYPERTREE_LAYERS);
    let tree_bits = u32::from(P::HYPERTREE_HEIGHT) - subtree_height;
    let digest = fors_digest_bytes::<P>(pk_seed, hypertree_root, randomizer, counter, message);
    let mut signed_tree_indices = [0u32; MAX_SIGNED_TREES];
    for (tree, index_slot) in signed_tree_indices[..signed].iter_mut().enumerate() {
        *index_slot = read_bits32(
            &digest,
            tree * P::FORS_TREE_HEIGHT as usize,
            P::FORS_TREE_HEIGHT as u32,
        )?;
    }
    let omitted_final_tree_is_zero = read_bits32(
        &digest,
        signed * P::FORS_TREE_HEIGHT as usize,
        P::FORS_TREE_HEIGHT as u32,
    )? == 0;
    let cursor = index_bits as usize;
    Some(SigningForsDigest {
        tree_index: read_bits64(&digest, cursor, tree_bits)?,
        leaf_index: read_bits32(&digest, cursor + tree_bits as usize, subtree_height)?,
        signed_tree_indices,
        omitted_final_tree_is_zero,
    })
}

/// ADRS coordinates for one FORS leaf (hypertree position + FORS tree/leaf).
#[derive(Clone, Copy)]
pub(crate) struct ForsLeafCoords {
    pub tree_index: u64,
    pub leaf_index: u32,
    pub fors_tree: u32,
    pub leaf: u32,
}

pub(crate) fn fors_leaf_secret<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    sk_seed: &[u8; HASH_LEN],
    coords: ForsLeafCoords,
) -> [u8; HASH_LEN] {
    let tree_leaf = (u64::from(coords.fors_tree) << P::FORS_TREE_HEIGHT) + u64::from(coords.leaf);
    let address_word = fors_address_word(coords.tree_index, coords.leaf_index, 0, tree_leaf);
    hash_packed::<P::Suite>(&[
        b"fors-sk".as_ref(),
        sk_seed.as_ref(),
        pk_seed.as_ref(),
        address_word.as_ref(),
    ])
}

pub(crate) fn fors_leaf_hash<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    sk_seed: &[u8; HASH_LEN],
    coords: ForsLeafCoords,
) -> [u8; HASH_LEN] {
    let secret = Zeroizing::new(fors_leaf_secret::<P>(pk_seed, sk_seed, coords));
    fors_leaf_hash_from_secret::<P>(pk_seed, coords, &secret)
}

fn fors_leaf_hash_from_secret<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    coords: ForsLeafCoords,
    secret: &[u8; HASH_LEN],
) -> [u8; HASH_LEN] {
    let tree_leaf = (u64::from(coords.fors_tree) << P::FORS_TREE_HEIGHT) + u64::from(coords.leaf);
    let address_word = fors_address_word(coords.tree_index, coords.leaf_index, 0, tree_leaf);
    hash_node::<P>(&[
        b"fors-leaf".as_ref(),
        pk_seed.as_ref(),
        address_word.as_ref(),
        secret.as_ref(),
    ])
}

pub(crate) fn fors_tree_root_and_auth_path<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    sk_seed: &[u8; HASH_LEN],
    coords: ForsLeafCoords,
) -> ([u8; HASH_LEN], [u8; HASH_LEN], Vec<[u8; HASH_LEN]>) {
    let height = u32::from(P::FORS_TREE_HEIGHT);
    // Compute the selected leaf secret once and reuse it for both the revealed
    // signature field and the leaf-hash step (avoids a second SK derivation).
    let selected_secret_leaf = fors_leaf_secret::<P>(pk_seed, sk_seed, coords);

    let (root, auth_path) = crate::treehash::treehash_root_and_auth_path(
        height,
        coords.leaf,
        |index| {
            if index == coords.leaf {
                fors_leaf_hash_from_secret::<P>(pk_seed, coords, &selected_secret_leaf)
            } else {
                fors_leaf_hash::<P>(
                    pk_seed,
                    sk_seed,
                    ForsLeafCoords {
                        leaf: index,
                        ..coords
                    },
                )
            }
        },
        |node_height, parent_index, left, right| {
            let shifted_tree = u64::from(coords.fors_tree) << (height - node_height);
            let parent_low_index = shifted_tree + parent_index;
            let address_word = fors_address_word(
                coords.tree_index,
                coords.leaf_index,
                node_height,
                parent_low_index,
            );
            hash_node::<P>(&[
                b"fors-node".as_ref(),
                pk_seed.as_ref(),
                address_word.as_ref(),
                left.as_ref(),
                right.as_ref(),
            ])
        },
    );

    (root, selected_secret_leaf, auth_path)
}

fn fors_entry_root32<P: Profile>(
    height: u32,
    pk_seed: &[u8],
    coords: ForsLeafCoords,
    entry: &Entry,
) -> Option<[u8; HASH_LEN]> {
    let shifted_fors_tree = u64::from(coords.fors_tree) << height;
    let leaf_low_index = shifted_fors_tree + u64::from(coords.leaf);
    let leaf = hash_fors_leaf32::<P>(
        pk_seed,
        fors_address_word(coords.tree_index, coords.leaf_index, 0, leaf_low_index),
        &entry.secret_leaf,
    )?;
    crate::treehash::root_from_auth_path(
        height,
        coords.leaf,
        leaf,
        &entry.auth_path,
        |node_height, parent_index, left, right| {
            let shifted_tree = u64::from(coords.fors_tree) << (height - node_height);
            let parent_low_index = shifted_tree + u64::from(parent_index);
            let address_word = fors_address_word(
                coords.tree_index,
                coords.leaf_index,
                node_height,
                parent_low_index,
            );
            hash_node::<P>(&[b"fors-node", pk_seed, &address_word, left, right])
        },
    )
}

fn hash_fors_leaf32<P: Profile>(
    pk_seed: &[u8],
    address_word: [u8; HASH_LEN],
    sk: &[u8],
) -> Option<[u8; HASH_LEN]> {
    if pk_seed.len() != HASH_LEN || sk.len() != HASH_LEN {
        return None;
    }
    Some(hash_node::<P>(&[b"fors-leaf", pk_seed, &address_word, sk]))
}

fn fors_digest<P: Profile>(
    pk_seed: &[u8; HASH_LEN],
    hypertree_root: &[u8; HASH_LEN],
    message: &[u8],
    randomizer: &[u8],
    counter: u32,
) -> Option<ForsDigest> {
    let index_bits = u32::from(P::NUM_FORS_TREES) * u32::from(P::FORS_TREE_HEIGHT);
    let subtree_height = u32::from(P::HYPERTREE_HEIGHT / P::NUM_HYPERTREE_LAYERS);
    let tree_bits = u32::from(P::HYPERTREE_HEIGHT) - subtree_height;
    let digest = fors_digest_bytes::<P>(pk_seed, hypertree_root, randomizer, counter, message);

    let cursor = index_bits as usize;
    Some(ForsDigest {
        tree_index: read_bits64(&digest, cursor, tree_bits)?,
        leaf_index: read_bits32(&digest, cursor + tree_bits as usize, subtree_height)?,
        digest,
    })
}

/// FORS message digest, MGF1-style: block `i` is
/// `H("fors-digest" ‖ PROFILE_ID ‖ pk_seed ‖ root ‖ randomizer ‖ counter
/// ‖ message [‖ i])`,
/// with the block counter suffix only in the multi-block (>32 byte) regime.
/// The preimage parts are fed to the hash vectored, byte-identical to the
/// previously packed `base` buffer.
fn fors_digest_bytes<P: Profile>(
    pk_seed: &[u8],
    hypertree_root: &[u8],
    randomizer: &[u8],
    counter: u32,
    message: &[u8],
) -> [u8; FORS_DIGEST_CAPACITY] {
    let digest_len = fors_digest_len::<P>();
    let counter_be = counter.to_be_bytes();
    // Fixed capacity, filled only to `digest_len`. The tail stays zero and is
    // never read: every `read_bits*` offset lies inside the real digest.
    let mut out = [0u8; FORS_DIGEST_CAPACITY];
    if digest_len <= HASH_LEN {
        let word = hash_packed::<P::Suite>(&[
            b"fors-digest",
            &P::PROFILE_ID,
            pk_seed,
            hypertree_root,
            randomizer,
            &counter_be,
            message,
        ]);
        // `min` keeps the wide-digest profiles (which never reach this
        // compile-time-dead branch) borrow-checkable and lint-clean.
        let take = digest_len.min(HASH_LEN);
        out[..take].copy_from_slice(&word[..take]);
        return out;
    }

    let mut filled = 0usize;
    let mut block_counter = 0u32;
    while filled < digest_len {
        let digest_word = hash_packed::<P::Suite>(&[
            b"fors-digest",
            &P::PROFILE_ID,
            pk_seed,
            hypertree_root,
            randomizer,
            &counter_be,
            message,
            &block_counter.to_be_bytes(),
        ]);
        let take = (digest_len - filled).min(HASH_LEN);
        out[filled..filled + take].copy_from_slice(&digest_word[..take]);
        filled += take;
        block_counter = block_counter.wrapping_add(1);
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::profiles::selected::{SelectedProfile, NUM_LAYERS};
    use alloc::vec;

    fn sample_entry() -> Entry {
        Entry {
            secret_leaf: [0x88; HASH_LEN],
            auth_path: vec![[0x99; HASH_LEN], [0xA0; HASH_LEN]],
        }
    }

    #[test]
    fn entry_from_bytes_rejects_interior_gap() {
        // Head layout: secret-leaf offset and auth-path offset, both dynamic.
        let encoded = sample_entry().to_bytes();
        let gapped = crate::test_support::insert_abi_head_gap(&encoded, 2, &[0, 1]);
        assert!(
            Entry::from_bytes::<SelectedProfile>(&gapped).is_none(),
            "an encoding with unread interior bytes must be rejected"
        );
    }

    #[test]
    fn signature_from_bytes_rejects_interior_gap() {
        // Head layout: randomizer offset (dynamic), counter (static),
        // entries offset (dynamic).
        let signature = Signature {
            randomizer: [0x77; HASH_LEN],
            counter: 7,
            entries: vec![sample_entry()],
        };
        let encoded = signature.to_bytes();
        let gapped = crate::test_support::insert_abi_head_gap(&encoded, 3, &[0, 2]);
        assert!(
            Signature::from_bytes::<SelectedProfile>(&gapped).is_none(),
            "an encoding with unread interior bytes must be rejected"
        );
    }

    #[test]
    fn selected_leaf_hash_reuse_matches_direct_leaf_hash() {
        let pk_seed = [0x11u8; HASH_LEN];
        let sk_seed = [0x22u8; HASH_LEN];
        let tree_index = 7u64;
        let leaf_index = 3u32;
        let fors_tree = 5u32;
        let leaf = 9u32;

        let coords = ForsLeafCoords {
            tree_index,
            leaf_index,
            fors_tree,
            leaf,
        };
        let secret = fors_leaf_secret::<SelectedProfile>(&pk_seed, &sk_seed, coords);
        let reused = fors_leaf_hash_from_secret::<SelectedProfile>(&pk_seed, coords, &secret);
        let direct = fors_leaf_hash::<SelectedProfile>(&pk_seed, &sk_seed, coords);

        assert_eq!(reused, direct);
    }

    /// Direct negative test for `verify_fors_c_and_return_root`: a tampered
    /// revealed leaf secret, auth-path node, or counter must each recompute a
    /// root different from the one the honest signature reconstructs. The
    /// only prior coverage was indirect, through the committed golden vector
    /// (`shrincs::vector_conformance`'s `tamperedFors` case).
    #[cfg_attr(
        any(
            shrincs_default_profile_128s_q18,
            shrincs_default_profile_128s_q20,
            shrincs_default_profile_128s_q18_sha2,
            shrincs_default_profile_128s_q20_sha2
        ),
        ignore = "128s key generation takes minutes; local run with --include-ignored. CI verifies the committed vectors"
    )]
    #[test]
    fn verify_rejects_tampered_secret_auth_path_and_counter() {
        let key = crate::sphincs_plus_c::keygen::<SelectedProfile, NUM_LAYERS>(
            [0x33u8; HASH_LEN],
            [0x44u8; HASH_LEN],
            [0x55u8; HASH_LEN],
        );
        let message = b"fors-c negative test message";
        let signed =
            sign_fors_c::<SelectedProfile>(&key, message).expect("sign_fors_c should succeed");

        let pk_seed = key.public_key.pk_seed.as_bytes();
        let hypertree_root = key.public_key.root.as_bytes();

        // Sanity: the honest signature verifies and reconstructs the signed root.
        let (root, tree_index, leaf_index) = verify_fors_c_and_return_root::<SelectedProfile>(
            pk_seed,
            hypertree_root,
            message,
            &signed.signature,
        )
        .expect("honest signature verifies");
        assert_eq!(root, signed.root);
        assert_eq!(tree_index, signed.tree_index);
        assert_eq!(leaf_index, signed.leaf_index);

        let recomputed_root = |signature: &Signature| {
            verify_fors_c_and_return_root::<SelectedProfile>(
                pk_seed,
                hypertree_root,
                message,
                signature,
            )
            .map(|(root, ..)| root)
        };

        let mut tampered_secret = signed.signature.clone();
        tampered_secret.entries[0].secret_leaf[0] ^= 0x01;
        assert_ne!(recomputed_root(&tampered_secret), Some(signed.root));

        let mut tampered_auth = signed.signature.clone();
        tampered_auth.entries[0].auth_path[0][0] ^= 0x01;
        assert_ne!(recomputed_root(&tampered_auth), Some(signed.root));

        // Tampering the counter changes the implied tree/leaf indices and
        // digest, so the whole reconstruction diverges (may also return
        // `None` if the omitted-final-tree constraint no longer holds).
        let mut tampered_counter = signed.signature.clone();
        tampered_counter.counter = tampered_counter.counter.wrapping_add(1);
        assert_ne!(recomputed_root(&tampered_counter), Some(signed.root));

        // One sibling more than the FORS tree height: the length guard
        // rejects the signature outright. Checked here so the 128s profiles
        // do not pay for a second keygen.
        let mut long_auth = signed.signature.clone();
        long_auth.entries[0].auth_path.push([0xEEu8; HASH_LEN]);
        assert_eq!(recomputed_root(&long_auth), None);
    }
}

// ---- signing ----

#[cfg(not(feature = "parallel"))]
use crate::trace_macros::stateless_trace_counter_every;
use crate::trace_macros::{stateless_trace, stateless_trace_enabled};

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignedForsC {
    /// Aggregate FORS public root reconstructed from the opened tree roots.
    pub root: [u8; HASH_LEN],
    /// Signature payload that the verifier consumes: one secret leaf and auth path
    /// for every signed FORS tree.
    pub signature: Signature,
    /// Layer-0 hypertree tree selected by the FORS message digest.
    pub tree_index: u64,
    /// Layer-0 hypertree leaf selected by the FORS message digest.
    pub leaf_index: u32,
}

pub(crate) fn sign_fors_c<P: Profile>(signing_key: &Key, message: &[u8]) -> Option<SignedForsC> {
    let () = ForsWidthsFit::<P>::CHECK;
    let signed = signed_trees::<P>();
    if stateless_trace_enabled() {
        stateless_trace(&format!(
            "stateless trace: FORS start message_len={} signed_trees={} max_counter={}",
            message.len(),
            signed,
            P::FORS_C_MAX_GRIND_COUNTER
        ));
    }
    // FORS-C signs k - 1 trees. The final tree is omitted only when the digest
    // selects leaf zero for that final tree, so the signer grinds the counter
    // until that condition holds.

    // This is the FORS-C local message randomizer. It is deterministic for the
    // same stateless PRF seed and message, matching the SPHINCS-style separation
    // between SK.seed-derived signing secrets and SK.prf-derived randomness.
    let randomizer = hash_packed::<P::Suite>(&[
        b"fors-randomizer",
        signing_key.secret().as_prf_seed().as_bytes(),
        message,
    ]);
    stateless_trace("stateless trace: FORS randomizer ready");

    if let Some((counter, digest)) = winning_fors_counter_and_digest::<P>(
        signing_key,
        message,
        &randomizer,
        P::FORS_C_MAX_GRIND_COUNTER,
    ) {
        if stateless_trace_enabled() {
            stateless_trace(&format!(
                "stateless trace: FORS winner counter={} tree_index={} leaf_index={}",
                counter, digest.tree_index, digest.leaf_index
            ));
        }

        let mut roots = crate::buf::node_buf::<MAX_SIGNED_TREES>();
        let mut entries = Vec::with_capacity(signed);
        for (fors_tree, root_slot) in roots[..signed].iter_mut().enumerate() {
            if stateless_trace_enabled() && (fors_tree == 0 || fors_tree + 1 == signed) {
                hashsigs_println!(
                    "stateless trace: FORS materializing tree {}/{}",
                    fors_tree + 1,
                    signed
                );
            }
            // For each selected tree, reveal exactly the chosen secret leaf and
            // provide the siblings needed to recompute that tree's root.
            let leaf = digest.signed_tree_indices[fors_tree];
            let (root, secret_leaf, auth_path) = fors_tree_root_and_auth_path::<P>(
                signing_key.public_key.pk_seed.as_bytes(),
                signing_key.secret().as_sk_seed().as_bytes(),
                ForsLeafCoords {
                    tree_index: digest.tree_index,
                    leaf_index: digest.leaf_index,
                    fors_tree: fors_tree as u32,
                    leaf,
                },
            );
            *root_slot = root;
            entries.push(Entry {
                secret_leaf,
                auth_path,
            });
        }

        // The verifier aggregates the reconstructed per-tree roots the same way.
        // The public seed is included so roots from a different FORS key cannot
        // be transplanted into this key.
        return Some(SignedForsC {
            root: fors_public_key_hash::<P>(
                signing_key.public_key.pk_seed.as_bytes(),
                digest.tree_index,
                digest.leaf_index,
                &roots[..signed],
            ),
            signature: Signature {
                randomizer,
                counter,
                entries,
            },
            tree_index: digest.tree_index,
            leaf_index: digest.leaf_index,
        });
    }

    stateless_trace("stateless trace: FORS no winning counter found");
    None
}

/// Sequential fallback (default / `parallel` feature off). Kept byte-identical
/// to the parallel version below: both return the lowest winning counter.
#[cfg(not(feature = "parallel"))]
fn winning_fors_counter_and_digest<P: Profile>(
    signing_key: &Key,
    message: &[u8],
    randomizer: &[u8; HASH_LEN],
    limit: u32,
) -> Option<(u32, SigningForsDigest)> {
    let trace_enabled = stateless_trace_enabled();
    let trace_every = stateless_trace_counter_every();
    if trace_enabled {
        hashsigs_println!("stateless trace: FORS counter search start limit={limit}");
    }
    // The counter is public and stored in the signature. Its only job is to
    // find a digest whose omitted final FORS tree opens leaf zero.
    let result = crate::wots_c::lowest_winning_counter(limit, |counter| {
        if trace_enabled && counter > 0 && counter % trace_every == 0 {
            hashsigs_println!("stateless trace: FORS counter search tried={counter}/{limit}");
        }
        let digest = signer_fors_digest::<P>(
            signing_key.public_key.pk_seed.as_bytes(),
            signing_key.public_key.root.as_bytes(),
            message,
            randomizer,
            counter,
        )?;
        digest.omitted_final_tree_is_zero.then_some(digest)
    });
    if trace_enabled {
        match &result {
            Some((counter, _)) => {
                hashsigs_println!("stateless trace: FORS counter search success counter={counter}")
            }
            None => {
                hashsigs_println!("stateless trace: FORS counter search exhausted limit={limit}")
            }
        }
    }
    result
}

/// Parallel grind: shards the counter range across the rayon global pool.
/// Uses `find_map_first` so the winner is always the lowest matching counter,
/// matching the sequential search and keeping signature bytes identical.
#[cfg(feature = "parallel")]
fn winning_fors_counter_and_digest<P: Profile>(
    signing_key: &Key,
    message: &[u8],
    randomizer: &[u8; HASH_LEN],
    limit: u32,
) -> Option<(u32, SigningForsDigest)> {
    let trace_enabled = stateless_trace_enabled();
    if trace_enabled {
        hashsigs_println!("stateless trace: FORS counter search start (parallel) limit={limit}");
    }
    let winner = crate::wots_c::lowest_winning_counter(limit, |counter| {
        let digest = signer_fors_digest::<P>(
            signing_key.public_key.pk_seed.as_bytes(),
            signing_key.public_key.root.as_bytes(),
            message,
            randomizer,
            counter,
        )?;
        digest.omitted_final_tree_is_zero.then_some(digest)
    });
    if trace_enabled {
        match &winner {
            Some((counter, _)) => {
                hashsigs_println!("stateless trace: FORS counter search success counter={counter}")
            }
            None => {
                hashsigs_println!("stateless trace: FORS counter search exhausted limit={limit}")
            }
        }
    }
    winner
}

#[cfg(all(
    test,
    any(
        shrincs_default_profile_128s_q18,
        shrincs_default_profile_128s_q20,
        shrincs_default_profile_128s_q18_sha2,
        shrincs_default_profile_128s_q20_sha2
    )
))]
mod measurement_tests {
    use super::super::key::{Key, PkSeed, PrfSeed, PrivateKey, PublicKey, Root, SkSeed};
    use super::{signer_fors_digest, SigningForsDigest};
    use crate::hash::hash_packed;
    use crate::profile::Profile;
    use crate::profiles::selected::SelectedProfile;
    const FORS_C_MAX_GRIND_COUNTER: u32 = SelectedProfile::FORS_C_MAX_GRIND_COUNTER;
    use crate::HASH_LEN;

    fn measurement_key(seed: &[u8], _max: u32) -> Key {
        hashsigs_println!(
            "measurement setup: deriving stateless key profile={}",
            SelectedProfile::PROFILE_NAME
        );
        fn d(domain: &[u8], seed: &[u8]) -> [u8; HASH_LEN] {
            hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[domain, seed, &[]])
        }
        let key = Key::new(
            PrivateKey::new(
                SkSeed::new(d(b"shrincs-stateless-sk-seed", seed)),
                PrfSeed::new(d(b"shrincs-stateless-prf-seed", seed)),
            ),
            PublicKey {
                pk_seed: PkSeed::new(d(b"shrincs-pk-seed", seed)),
                root: Root::new(d(b"placeholder-hypertree-root", seed)),
            },
        );
        hashsigs_println!("measurement setup: key material ready");
        key
    }

    fn measurement_env_u32(name: &str, default: u32) -> u32 {
        std::env::var(name)
            .ok()
            .and_then(|value| value.parse::<u32>().ok())
            .unwrap_or(default)
    }

    fn measurement_progress_interval(samples: u32) -> u32 {
        let default = if samples <= 10 { 1 } else { samples / 10 };
        measurement_env_u32("SHRINCS_FORS_MEASURE_PROGRESS_EVERY", default).max(1)
    }

    fn measurement_counter_progress_interval(limit: u32) -> u32 {
        let default = (limit / 16).max(1);
        measurement_env_u32("SHRINCS_FORS_MEASURE_COUNTER_PROGRESS_EVERY", default).max(1)
    }

    /// Progress reporting knobs for the ignored measurement harness.
    struct MeasurementProgress {
        sample_index: u32,
        counter_progress_every: u32,
    }

    fn measured_winning_fors_counter_and_digest(
        signing_key: &Key,
        message: &[u8],
        randomizer: &[u8; HASH_LEN],
        limit: u32,
        progress: MeasurementProgress,
    ) -> Option<(u32, SigningForsDigest)> {
        for counter in 0..limit {
            if counter > 0 && counter % progress.counter_progress_every == 0 {
                hashsigs_println!(
                    "counter progress profile={} sample={}/? tried={counter}/{limit}",
                    SelectedProfile::PROFILE_NAME,
                    progress.sample_index + 1
                );
            }
            let Some(digest) = signer_fors_digest::<SelectedProfile>(
                signing_key.public_key.pk_seed.as_bytes(),
                signing_key.public_key.root.as_bytes(),
                message,
                randomizer,
                counter,
            ) else {
                continue;
            };
            if digest.omitted_final_tree_is_zero {
                return Some((counter, digest));
            }
        }
        None
    }

    #[test]
    #[ignore = "manual 128s FORS-C success/failure measurement"]
    fn measure_128_fors_signature_success_rate() {
        let samples = measurement_env_u32("SHRINCS_FORS_MEASURE_SAMPLES", 32);
        let limit = measurement_env_u32("SHRINCS_FORS_MEASURE_LIMIT", FORS_C_MAX_GRIND_COUNTER);
        let progress_every = measurement_progress_interval(samples);
        let counter_progress_every = measurement_counter_progress_interval(limit);
        hashsigs_println!(
            "starting FORS measurement profile={} samples={samples} limit={limit} progress_every={progress_every} counter_progress_every={counter_progress_every}",
            SelectedProfile::PROFILE_NAME,
        );
        let signing_key = measurement_key(b"fors success-rate measurement key", 4);

        let mut successes = 0u32;
        let mut failures = 0u32;
        let mut max_success_counter = 0u32;
        let mut sum_success_counters = 0u64;

        for i in 0..samples {
            let counter_bytes = i.to_be_bytes();
            let message = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
                b"fors-success-rate-measurement".as_ref(),
                counter_bytes.as_ref(),
            ]);
            let randomizer = hash_packed::<<SelectedProfile as crate::profile::Profile>::Suite>(&[
                b"fors-randomizer".as_ref(),
                signing_key.secret().as_prf_seed().as_bytes().as_ref(),
                message.as_ref(),
            ]);
            match measured_winning_fors_counter_and_digest(
                &signing_key,
                &message,
                &randomizer,
                limit,
                MeasurementProgress {
                    sample_index: i,
                    counter_progress_every,
                },
            ) {
                Some((counter, _)) => {
                    successes += 1;
                    sum_success_counters += u64::from(counter);
                    max_success_counter = max_success_counter.max(counter);
                }
                None => failures += 1,
            }

            let completed = i + 1;
            if completed % progress_every == 0 || completed == samples {
                hashsigs_println!(
                    "progress profile={} completed={completed}/{samples} successes={successes} failures={failures}",
                    SelectedProfile::PROFILE_NAME
                );
            }
        }

        let success_pct = if samples == 0 {
            0.0
        } else {
            (successes as f64 * 100.0) / samples as f64
        };
        let failure_pct = if samples == 0 {
            0.0
        } else {
            (failures as f64 * 100.0) / samples as f64
        };
        let avg_success_counter = if successes == 0 {
            0.0
        } else {
            sum_success_counters as f64 / successes as f64
        };

        hashsigs_println!(
            "profile={} samples={samples} limit={limit} successes={successes} failures={failures} success_pct={success_pct:.2} failure_pct={failure_pct:.2} avg_success_counter={avg_success_counter:.2} max_success_counter={max_success_counter}",
            SelectedProfile::PROFILE_NAME
        );
    }
}

/// Flat-argument access to the private steps of this module, for the
/// EasyCrypt known-answer tests in `proofs/easycrypt`.
#[cfg(feature = "kat-trace")]
pub(crate) mod kat_access {
    use super::*;

    pub(crate) fn digest_bytes<P: Profile>(
        pk_seed: &[u8],
        hypertree_root: &[u8],
        randomizer: &[u8],
        counter: u32,
        message: &[u8],
    ) -> [u8; FORS_DIGEST_CAPACITY] {
        fors_digest_bytes::<P>(pk_seed, hypertree_root, randomizer, counter, message)
    }

    pub(crate) fn digest<P: Profile>(
        pk_seed: &[u8; HASH_LEN],
        hypertree_root: &[u8; HASH_LEN],
        message: &[u8],
        randomizer: &[u8],
        counter: u32,
    ) -> Option<(u64, u32, [u8; FORS_DIGEST_CAPACITY])> {
        fors_digest::<P>(pk_seed, hypertree_root, message, randomizer, counter)
            .map(|d| (d.tree_index, d.leaf_index, d.digest))
    }

    pub(crate) fn public_key_hash<P: Profile>(
        pk_seed: &[u8],
        tree_index: u64,
        leaf_index: u32,
        roots: &[[u8; HASH_LEN]],
    ) -> [u8; HASH_LEN] {
        fors_public_key_hash::<P>(pk_seed, tree_index, leaf_index, roots)
    }

    pub(crate) fn entry_root<P: Profile>(
        pk_seed: &[u8],
        coords: ForsLeafCoords,
        entry: &Entry,
    ) -> Option<[u8; HASH_LEN]> {
        fors_entry_root32::<P>(u32::from(P::FORS_TREE_HEIGHT), pk_seed, coords, entry)
    }
}
