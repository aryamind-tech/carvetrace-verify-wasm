#!/usr/bin/env node
/*
 * Copyright (c) 2026 Aryamind SARL
 * Apache License, Version 2.0
 *
 * Article 14 H2 cross-impl harness — WASM-side wrapper.
 *
 * Reads a raw/events.proto byte stream from stdin (the SAME bytes the Java-side wrapper
 * receives — the Python orchestrator at carvetrace-verify/cross-impl/oversight-binding-h2/
 * generates them ONCE and pipes the IDENTICAL stream to both), invokes the WASM-exported
 * verify_oversight_binding(), and emits a canonical compact JSON verdict to stdout.
 *
 * Canonical verdict JSON shape (sorted keys, no trailing newline) — MUST be byte-identical
 * to the Java wrapper's output for the same input :
 *
 *   {"oversight_count":<N>,"verdict":"VERIFIED"}
 *   {"chain_index":<N>,"failure_category":"EMPTY_HASH"|"DANGLING_REFERENT"|"WRONG_TYPE_REFERENT"|"OTHER","verdict":"FAILED"}
 *
 * Failure-category derivation matches the Java wrapper's three-matcher substring contract
 * (same priority order). Both wrappers key off the reason wording set inside their respective
 * verifiers ; refactors to either side's reason text must update BOTH wrappers in lockstep.
 *
 * Required env var :
 *   CARVETRACE_WASM_NODE_PKG  absolute path to the wasm-pack --target nodejs output directory,
 *                             i.e. the dir containing carvetrace_verify_wasm.js
 *
 * Build the WASM node target with :
 *   wasm-pack build --target nodejs --release --out-dir pkg-node -- --features wasm
 *
 * Then point CARVETRACE_WASM_NODE_PKG at <wasm-repo>/pkg-node and invoke this script.
 */

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const pkgDir = process.env.CARVETRACE_WASM_NODE_PKG;
if (!pkgDir) {
  process.stderr.write(
    "ERROR: CARVETRACE_WASM_NODE_PKG not set. Point it at the wasm-pack --target nodejs output dir " +
      "(the dir containing carvetrace_verify_wasm.js).\n",
  );
  process.exit(2);
}

const require = createRequire(import.meta.url);
const wasmModulePath = path.resolve(pkgDir, "carvetrace_verify_wasm.js");
const wasm = require(wasmModulePath);

// Read all stdin bytes. fs.readFileSync(0) reads from FD 0 = stdin.
const bytes = readFileSync(0);

const r = wasm.verify_oversight_binding(bytes);

function categorise(reason) {
  if (!reason) return "OTHER";
  if (reason.includes("empty or malformed inference_event_hash")) return "EMPTY_HASH";
  if (reason.includes("not present on this chain")) return "DANGLING_REFERENT";
  if (reason.includes("not ai.inference")) return "WRONG_TYPE_REFERENT";
  return "OTHER";
}

let out;
if (r && r.result === "VERIFIED") {
  // Key order : alphabetical — must match the Java wrapper's emission for byte-identity.
  out = `{"oversight_count":${r.oversight_count},"verdict":"VERIFIED"}`;
} else {
  const category = categorise(r?.reason ?? "");
  out = `{"chain_index":${r?.chain_index ?? -1},"failure_category":"${category}","verdict":"FAILED"}`;
}
process.stdout.write(out);
