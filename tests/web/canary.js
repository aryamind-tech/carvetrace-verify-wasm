/*
 * Copyright (c) 2026 Aryamind SARL
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

/*
 * verify.carvetrace.com deploy canary (07.03 Phase 4).
 *
 * Loads the freshly-built WASM bundle and runs a small, fast subset of the
 * shared cross-impl fixture corpus through it before publishing the static
 * site. Designed to fail FAST in CI: a small fixture set keeps the canary
 * under a few seconds, but covers every verdict axis the verifier emits
 * (PASS, file-format FAIL, signature FAIL, etc.).
 *
 * For the full 28-fixture conformance harness, see
 * tests/conformance/conformance.js (D-CC1..D-CC4 / prompt 09.02.1). This
 * canary is the deploy gate — it is intentionally smaller, both because the
 * deploy workflow does not check out carvetrace-verify-python by default and
 * because the gate's job is "fail fast on regressions," not "prove
 * three-way agreement."
 *
 * Fixture resolution priority:
 *   1. CARVETRACE_FIXTURES_DIR env var (if set and exists) — full corpus available.
 *   2. ../../carvetrace-verify-python/tests/corpus/ — local sibling checkout.
 *   3. tests/web/fixtures/ — minimal in-repo fallback (currently the same
 *      sample-payments.ctp the static site bundles, plus the tampered copy).
 *
 * Exit code 0 = canary green; non-zero = at least one verdict / attribution
 * disagreement, which BLOCKS the deploy.
 */

const fs = require("node:fs");
const path = require("node:path");

// --------------------------------------------------------------------------
// 1. Locate the WASM Node.js bundle. Built by the deploy workflow into
//    tests/conformance/pkg-node/ via `wasm-pack build --target nodejs`.
// --------------------------------------------------------------------------

const PKG_PATH = path.resolve(
  __dirname,
  "..",
  "conformance",
  "pkg-node",
  "carvetrace_verify_wasm.js",
);
if (!fs.existsSync(PKG_PATH)) {
  console.error("ERROR: WASM Node.js bundle not found at " + PKG_PATH);
  console.error(
    "Build it with:\n" +
      "  wasm-pack build --target nodejs --out-dir tests/conformance/pkg-node -- --features wasm",
  );
  process.exit(2);
}
const { verify_ctp } = require(PKG_PATH);

// --------------------------------------------------------------------------
// 2. Resolve the fixture corpus.
// --------------------------------------------------------------------------

function resolveFixturesDir() {
  const fromEnv = process.env.CARVETRACE_FIXTURES_DIR;
  if (fromEnv && fs.existsSync(fromEnv)) return fromEnv;
  const sibling = path.resolve(
    __dirname,
    "..",
    "..",
    "..",
    "carvetrace-verify-python",
    "tests",
    "corpus",
  );
  if (fs.existsSync(sibling)) return sibling;
  return path.resolve(__dirname, "fixtures");
}
const FIXTURES_DIR = resolveFixturesDir();

// Pick a small but axis-covering subset. The strings here are basenames the
// canary will look up under FIXTURES_DIR/{valid,tampered}/. If the corpus
// resolver landed on the in-repo fallback (tests/web/fixtures/), the canary
// expects sample-payments.ctp + sample-payments-tampered.ctp to live at the
// FIXTURES_DIR root.
const CANARY_FIXTURES = [
  // Valid baselines.
  { rel: "valid/V01-vector-a-genesis-single-leaf.ctp", expected: "PASS" },
  { rel: "valid/V02-sample-payments-static-site-demo.ctp", expected: "PASS" },
  { rel: "valid/V07-multi-segment-2.ctp", expected: "PASS" },
  // File-format tampering — magic bytes.
  { rel: "tampered/T01-bad-magic.ctp", expected: "FAIL", axis: "file_format" },
  // Payload tampering — header.h hash mismatch.
  {
    rel: "tampered/T06-payload-byte-flip.ctp",
    expected: "FAIL",
    axis: "file_format",
  },
  // Signature tampering — last byte flip on signature.
  {
    rel: "tampered/T07-signature-last-byte-flip.ctp",
    expected: "FAIL",
    axis: "signature",
  },
  // Producer fingerprint mismatch.
  {
    rel: "tampered/T09-fingerprint-string-mismatch.ctp",
    expected: "FAIL",
    axis: "producer_identity",
  },
];

// In-repo fallback: if the full corpus is not on disk, fall back to the
// bundled samples. This keeps the canary runnable in environments where
// carvetrace-verify-python is not checked out alongside.
const FALLBACK_FIXTURES = [
  { rel: "sample-payments.ctp", expected: "PASS" },
  {
    rel: "sample-payments-tampered.ctp",
    expected: "FAIL",
    axis: "signature",
  },
];

// --------------------------------------------------------------------------
// 3. Run the canary set.
// --------------------------------------------------------------------------

function normalizeVerdict(v) {
  if (v === "VERIFIED" || v === "PASS") return "PASS";
  if (v === "FAILED" || v === "FAIL" || v === "ERROR") return "FAIL";
  return v || "UNKNOWN";
}

function runOne(absPath) {
  const bytes = fs.readFileSync(absPath);
  let raw;
  try {
    raw = verify_ctp(new Uint8Array(bytes));
  } catch (e) {
    return {
      verdict: "FAIL",
      axis: "WASM-PANIC",
      attribution: e && e.message ? e.message.slice(0, 200) : String(e),
    };
  }
  const failure = raw && raw.failure ? raw.failure : null;
  return {
    verdict: normalizeVerdict(raw && raw.result),
    axis: failure ? failure.check : null,
    attribution: failure ? failure.attribution : null,
  };
}

function pickFixtures() {
  const fullCorpus = CANARY_FIXTURES.every((f) =>
    fs.existsSync(path.join(FIXTURES_DIR, f.rel)),
  );
  if (fullCorpus) return CANARY_FIXTURES.map((f) => ({
    ...f,
    abs: path.join(FIXTURES_DIR, f.rel),
  }));
  // Fallback to bundled samples under tests/web/fixtures/. The samples used
  // to live in web/ but were moved out of the public site in the 2026-05-21
  // .ctp-landing cleanup ; they remain in-repo as canary fallback fixtures
  // so this gate stays runnable when the cross-impl corpus isn't checked out.
  const fallbackDir = path.resolve(__dirname, "fixtures");
  const fallbackOk = FALLBACK_FIXTURES.every((f) =>
    fs.existsSync(path.join(fallbackDir, f.rel)),
  );
  if (!fallbackOk) {
    console.error(
      "ERROR: neither the full corpus at " +
        FIXTURES_DIR +
        " nor the in-repo fallback at " +
        fallbackDir +
        " has the expected fixtures.",
    );
    process.exit(2);
  }
  console.warn(
    "WARN: full corpus not found; running CANARY against bundled web/ samples only.",
  );
  return FALLBACK_FIXTURES.map((f) => ({
    ...f,
    abs: path.join(fallbackDir, f.rel),
  }));
}

const fixtures = pickFixtures();

console.log("verify.carvetrace.com deploy canary");
console.log("  pkg:      " + path.relative(process.cwd(), PKG_PATH));
console.log("  fixtures: " + fixtures.length);
console.log("");

let passed = 0;
let failed = 0;
const failures = [];

for (const f of fixtures) {
  const result = runOne(f.abs);
  const verdictOk = result.verdict === f.expected;
  // Axis check is strict only when the expected fixture spec includes one.
  const axisOk = f.axis ? result.axis === f.axis : true;
  const ok = verdictOk && axisOk;
  if (ok) {
    passed++;
    console.log(
      "  OK   " +
        path.basename(f.rel).padEnd(50) +
        " verdict=" +
        result.verdict +
        (result.axis ? " axis=" + result.axis : ""),
    );
  } else {
    failed++;
    failures.push({ fixture: f, result });
    console.log(
      "  FAIL " +
        path.basename(f.rel).padEnd(50) +
        " expected=" +
        f.expected +
        (f.axis ? "/" + f.axis : "") +
        " got=" +
        result.verdict +
        (result.axis ? "/" + result.axis : ""),
    );
  }
}

console.log("");
console.log("=".repeat(60));
console.log("  passed:  " + passed);
console.log("  failed:  " + failed);
console.log("  TOTAL:   " + (passed + failed));

if (failed > 0) {
  console.error("");
  console.error("Canary FAILED — deploy must be blocked.");
  for (const f of failures) {
    console.error(
      "  " +
        f.fixture.rel +
        ": expected verdict=" +
        f.fixture.expected +
        (f.fixture.axis ? " axis=" + f.fixture.axis : "") +
        ", got verdict=" +
        f.result.verdict +
        (f.result.axis ? " axis=" + f.result.axis : "") +
        (f.result.attribution ? " attribution=" + f.result.attribution : ""),
    );
  }
  process.exit(1);
}

console.log("");
console.log("Canary PASSED — deploy may proceed.");
process.exit(0);
