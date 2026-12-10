//! Single-thread public-fixture timings. Shares the Ledger workload verbatim.
extern crate alloc;
use hashsigs_rs::{
    profile::Profile,
    profiles::{p256s::Profile256s, p256s_sha2::Profile256sSha2},
    shrincs::ShrincsSigner,
};
use serde_json::{json, Value};
use std::{hint::black_box, time::Instant};

#[derive(Debug)]
enum AppSW {
    UnsupportedInstruction,
}
#[path = "../../src/workload.rs"]
#[allow(dead_code)]
mod workload;

const SEED: [u8; 32] = [0x42; 32];

fn reference<P: Profile, const MODE: u8>(algorithm: &str) -> Value {
    let cases: Vec<_> = [1u16, 4, 16]
        .into_iter()
        .map(|capacity| {
            let (_, pk) = ShrincsSigner::keygen::<P, 64, 8>(&SEED, u32::from(capacity)).unwrap();
            let (root, hashes, polls) = workload::run::<MODE>(1, capacity, &SEED, || {}).unwrap();
            assert_eq!(root, pk.stateful_public_key[32..64]);
            assert_eq!(hashes, 3 + 1026 * u32::from(capacity));
            assert_eq!(polls, u32::from(capacity));
            json!({"capacity": capacity, "root": hex::encode(root)})
        })
        .collect();
    json!({"algorithm": algorithm, "profile": P::PROFILE_NAME, "cases": cases})
}

fn measure<P: Profile, const MODE: u8>(
    algorithm: &str,
    kind: u8,
    count: u16,
    repetitions: u32,
) -> Value {
    let seed = black_box(SEED);
    let start = Instant::now();
    let mut digest = [0; 32];
    let mut stateless_root = None;
    if kind == 2 {
        assert_eq!(repetitions, 1);
        let (keys, pk) = ShrincsSigner::keygen::<P, 64, 8>(&seed, u32::from(count)).unwrap();
        digest.copy_from_slice(&pk.stateful_public_key[32..64]);
        stateless_root = Some(hex::encode(&pk.hypertree_root));
        black_box(&pk);
        drop(keys);
    } else {
        for _ in 0..repetitions {
            let result = workload::run::<MODE>(kind, count, black_box(&seed), || {}).unwrap();
            digest = black_box(result.0);
        }
    }
    let seconds = start.elapsed().as_secs_f64();
    let units = if kind == 2 {
        1
    } else {
        u32::from(count) * repetitions
    };
    json!({"algorithm": algorithm, "profile": P::PROFILE_NAME,
        "workload": match kind { 0 => "chain-hashes", 1 => "stateful-root", _ => "full-hybrid-keygen" },
        "count": count, "repetitions": repetitions, "seconds": seconds,
        "seconds_per_unit": seconds / f64::from(units),
        "digest": hex::encode(digest), "stateless_root": stateless_root})
}

fn main() {
    let references = vec![
        reference::<Profile256sSha2, 0>("sha256"),
        reference::<Profile256s, 4>("keccak256"),
    ];
    if std::env::args().nth(1).as_deref() == Some("reference") {
        println!("{}", serde_json::to_string_pretty(&references).unwrap());
        return;
    }
    let mut samples = Vec::new();
    for (kind, count, repetitions) in [
        (0, 127, 4096),
        (1, 1, 256),
        (1, 4, 64),
        (1, 16, 16),
        (2, 4096, 1),
    ] {
        for sample in -1i32..5 {
            for position in 0..2 {
                let algorithm = (position + sample.max(0)) % 2;
                let mut row = if algorithm == 0 {
                    measure::<Profile256sSha2, 0>("sha256", kind, count, repetitions)
                } else {
                    measure::<Profile256s, 4>("keccak256", kind, count, repetitions)
                };
                row["sample"] = json!(sample);
                row["phase"] = json!(if sample < 0 { "warmup" } else { "measured" });
                eprintln!(
                    "{} {} {}: {:.6}s",
                    row["algorithm"],
                    row["workload"],
                    count,
                    row["seconds"].as_f64().unwrap()
                );
                samples.push(row);
            }
        }
    }
    println!("{}", serde_json::to_string_pretty(&json!({
        "schema": 1, "platform": "native CPU", "threads": 1, "opt_level": "2", "lto": true,
        "seed": hex::encode(SEED), "references": references, "samples": samples,
        "notes": ["No parallel feature; public fixed fixture only.",
            "Instant elapsed time includes loop/API overhead; no baseline subtraction.",
            "Full hybrid keygen is actually measured at capacity 4096; component projections are separate.",
            "Keccak-256 is not NIST SHA3-256."]
    })).unwrap());
}
