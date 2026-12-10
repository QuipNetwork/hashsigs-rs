// SPDX-License-Identifier: AGPL-3.0-or-later
//! Independent core oracle for the separate PUBLIC-fixture speed experiment.
use hashsigs_rs::{
    profiles::selected::{SelectedProfile, NUM_CHAINS, NUM_LAYERS},
    shrincs::ShrincsSigner,
};
use serde_json::json;

fn main() {
    let seed = [0x42; 32];
    let cases: Vec<_> = [1, 4, 16]
        .into_iter()
        .map(|capacity| {
            let (_, public) =
                ShrincsSigner::keygen::<SelectedProfile, NUM_CHAINS, NUM_LAYERS>(&seed, capacity)
                    .unwrap();
            json!({"capacity": capacity, "root": hex::encode(&public.stateful_public_key[32..64])})
        })
        .collect();
    println!(
        "{}",
        json!({"seed": hex::encode(seed), "profile": "shrincs-256s-sha2", "cases": cases})
    );
}
