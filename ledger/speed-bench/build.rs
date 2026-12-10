use sha2::{Digest, Sha256};
use std::{env, fs};

fn main() {
    let opt = env::var("OPT_LEVEL").expect("Cargo optimization level");
    assert!(["z", "2", "3"].contains(&opt.as_str()));
    println!("cargo:rustc-env=SPEED_OPT={opt}");
    let mut hash = Sha256::new();
    for path in [
        "Cargo.toml",
        "Cargo.lock",
        ".cargo/config.toml",
        "build.rs",
        "src/main.rs",
        "src/workload.rs",
        "../app/src/metrics.rs",
        "../app/src/review.rs",
    ] {
        println!("cargo:rerun-if-changed={path}");
        hash.update(path.as_bytes());
        hash.update([0]);
        hash.update(fs::read(path).expect("benchmark source"));
    }
    let id = hash
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    println!("cargo:rustc-env=SPEED_SOURCE_ID={id}");
}
