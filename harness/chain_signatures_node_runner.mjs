#!/usr/bin/env node
/*
 * Copyright (c) 2026 Aryamind SARL
 * Apache License, Version 2.0
 *
 * CARVETRACE.FORGEABILITY Phase A.5 — WASM-side runner for the chain-signature
 * symmetry smoke. Reads the events.proto byte stream from stdin and the
 * producer public key PEM from argv[2], invokes verify_chain_signatures, emits
 * a canonical compact alphabetical-key JSON verdict to stdout.
 *
 * Required env var :
 *   CARVETRACE_WASM_NODE_PKG  absolute path to the wasm-pack --target nodejs output dir
 */

import { readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";

const pkgDir = process.env.CARVETRACE_WASM_NODE_PKG;
if (!pkgDir) {
  process.stderr.write("ERROR: CARVETRACE_WASM_NODE_PKG not set.\n");
  process.exit(2);
}
const publicKeyPem = process.argv[2];
if (!publicKeyPem) {
  process.stderr.write("ERROR: argv[2] (public key PEM string) required.\n");
  process.exit(2);
}

const require = createRequire(import.meta.url);
const wasm = require(path.resolve(pkgDir, "carvetrace_verify_wasm.js"));

const bytes = readFileSync(0);
const r = wasm.verify_chain_signatures(bytes, publicKeyPem);

let out;
if (r && r.result === "VERIFIED") {
  out = `{"events_authenticated":${r.events_authenticated},"verdict":"VERIFIED"}`;
} else {
  // Reason strings differ across Java/WASM crypto libs ; emit verdict+chain_index
  // for the structural comparison (reason is informational, not in the contract).
  out = `{"chain_index":${r?.chain_index ?? -1},"reason":${JSON.stringify(r?.reason ?? "")},"verdict":"FAILED"}`;
}
process.stdout.write(out);
