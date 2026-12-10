ARG BASE_IMAGE=hashsigs-ledger:local
FROM ${BASE_IMAGE}
WORKDIR /repo/ledger/signing-lab
# Only the Cargo release optimization level changes. LTO, target, features,
# dependencies, and the wallet C shim's explicit -Oz remain unchanged.
RUN for opt in z 2; do \
      mkdir -p /compiler-artifacts/$opt && \
      CARGO_PROFILE_RELEASE_OPT_LEVEL=$opt cargo ledger build apex_p -- --locked --offline -vv \
        > /compiler-artifacts/$opt/build.log 2>&1 && \
      cp target/apex_p/release/hashsigs-ledger-signing-lab /compiler-artifacts/$opt/app.elf || exit 1; \
    done
WORKDIR /repo/ledger
RUN python -B signing-lab/compiler_metadata.py /compiler-artifacts
