ARG BASE_IMAGE=hashsigs-ledger:local
FROM ${BASE_IMAGE}
COPY ledger/speed-bench/ /repo/ledger/speed-bench/
COPY ledger/host/examples/speed_reference.rs /repo/ledger/host/examples/speed_reference.rs
WORKDIR /repo/ledger/speed-bench
RUN cargo fmt --check && cargo fmt --manifest-path ../host/Cargo.toml --check
RUN for opt in z 2 3; do \
      CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt cargo ledger build apex_p -- --locked --offline && \
      mkdir -p /speed-artifacts/$opt && \
      cp target/apex_p/release/hashsigs-ledger-speed-bench /speed-artifacts/$opt/app.elf && \
      cp target/apex_p/release/*.apdu /speed-artifacts/$opt/install.apdu || exit 1; \
    done
WORKDIR /repo/ledger
RUN cargo run --locked --offline --release --manifest-path host/Cargo.toml --example speed_reference > /speed-artifacts/reference.json
RUN cargo fmt --manifest-path speed-bench/native/Cargo.toml --check && \
    cargo build --locked --offline --release --manifest-path speed-bench/native/Cargo.toml && \
    cp speed-bench/native/target/release/shrincs-native-speed /speed-artifacts/native-speed && \
    /speed-artifacts/native-speed reference > /speed-artifacts/dual-reference.json
CMD ["python", "-B", "-m", "pytest", "speed-bench/tests", "--confcutdir=speed-bench", "-v", "-s", "--timeout=180"]
