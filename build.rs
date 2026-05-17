// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.

//! Generates Rust types from the canonical `.proto` schema at build time. The
//! schema lives in `proto/` and tracks the canonical schema in `carvetrace-verify`'s
//! `src/main/proto/` so the WASM verifier and the Java verifier compile against
//! byte-identical message definitions.

fn main() {
    // Use the vendored protoc so the build does not depend on a system install.
    // The binary is bundled via the `protoc-bin-vendored` crate and lives only
    // in the `target/` build directory; nothing of it ships in the WASM artefact.
    let protoc = protoc_bin_vendored::protoc_bin_path()
        .expect("protoc-bin-vendored should ship a protoc binary for the host platform");
    std::env::set_var("PROTOC", protoc);

    let mut config = prost_build::Config::new();
    // Generated `.rs` lands under `OUT_DIR` and is `include!`d from `src/lib.rs`.
    config
        .compile_protos(
            &["proto/ctp_witness_proof.proto", "proto/ctp_envelope.proto"],
            &["proto"],
        )
        .expect("prost-build should compile ctp_witness_proof.proto + ctp_envelope.proto");

    println!("cargo:rerun-if-changed=proto/ctp_witness_proof.proto");
    println!("cargo:rerun-if-changed=proto/ctp_header.proto");
    println!("cargo:rerun-if-changed=proto/ctp_envelope.proto");
}
