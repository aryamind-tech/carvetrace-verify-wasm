// Copyright (c) 2026 Aryamind SARL.
// Licensed under the Apache License, Version 2.0.
//
// WASM verifier conformance harness against the shared cross-impl fixture
// corpus (28 fixtures: 9 valid + 19 tampered) hosted in carvetrace-verify-python.
// Implements D-CC1 (three-way agreement) + D-CC2 (corpus in
// carvetrace-verify-python) + D-CC3 (Node.js target).
//
// Per carvetrace-verify-python/tools/run_cross_impl.py the canonical comparison is
// at AXIS granularity: Python emits 16 fine-grained step IDs that map onto
// six Java/WASM axis names (file_format, producer_identity,
// schema_references, chain_integrity, merkle_inclusion, signature). The
// expected.json file stores the Python step IDs; this harness translates
// each Python step ID to its corresponding axis at comparison time and
// matches that against the WASM verifier's `failure.check` field. The
// attribution string is normalised the same way run_cross_impl.py does
// (lowercase, strip 'header.' / 'OndeWitnessProof.' / 'ProofSubject.'
// prefixes) so semantic equivalents read as match.
//
// Verdicts collapse to the OWP §7 2-state contract: WASM "VERIFIED" -> PASS,
// "FAILED" / "ERROR" -> FAIL.
//
// Exit code 0 only when every fixture's verdict + axis + attribution agree.
// Non-zero exit on any disagreement; per-fixture diff printed to stderr.

const fs = require('fs');
const path = require('path');

// --------------------------------------------------------------------------
// 1. Locate the WASM module. wasm-pack --target nodejs writes to pkg-node/.
// --------------------------------------------------------------------------

const PKG_PATH = path.resolve(__dirname, 'pkg-node', 'carvetrace_verify_wasm.js');
if (!fs.existsSync(PKG_PATH)) {
    console.error(`ERROR: WASM Node.js bundle not found at ${PKG_PATH}`);
    console.error('Build it with:  wasm-pack build --target nodejs --out-dir tests/conformance/pkg-node');
    process.exit(2);
}
const { verify_ctp } = require(PKG_PATH);

// --------------------------------------------------------------------------
// 2. Locate the fixture corpus. Default: sibling carvetrace-verify-python/. Allow
//    CARVETRACE_FIXTURES_DIR override per D-CC2.
// --------------------------------------------------------------------------

const FIXTURES_DIR = process.env.CARVETRACE_FIXTURES_DIR ||
    path.resolve(__dirname, '../../../carvetrace-verify-python/tests/corpus');

const VALID_DIR = path.join(FIXTURES_DIR, 'valid');
const TAMPERED_DIR = path.join(FIXTURES_DIR, 'tampered');
const EXPECTED_FILE = path.join(FIXTURES_DIR, 'expected.json');

if (!fs.existsSync(EXPECTED_FILE)) {
    console.error(`ERROR: expected.json not found at ${EXPECTED_FILE}`);
    console.error('Set CARVETRACE_FIXTURES_DIR to carvetrace-verify-python/tests/corpus');
    process.exit(2);
}

const EXPECTED = JSON.parse(fs.readFileSync(EXPECTED_FILE, 'utf-8'));

// --------------------------------------------------------------------------
// 3. Python step ID -> axis mapping. Mirrors PY_STEP_TO_JAVA_AXIS in
//    carvetrace-verify-python/tools/run_cross_impl.py — the cross-impl harness's
//    canonical translation table. Keep in sync with that file.
// --------------------------------------------------------------------------

const PY_STEP_TO_AXIS = {
    '01_MAGIC_BYTES':           'file_format',
    '02_CBOR_HEADER_PARSE':     'file_format',
    '03_HEADER_FIELD_SET':      'file_format',
    '04_PAYLOAD_LENGTH':        'file_format',
    '05_PAYLOAD_HASH':          'file_format',
    '06_PROTOBUF_PARSE':        'file_format',
    '07_VERSION':               'file_format',
    '08_PRODUCER_FINGERPRINT':  'producer_identity',
    '09_TRUST':                 null,
    '10_SCHEMA_HASHES':         'schema_references',
    '11_CHAIN_ALGORITHM':       'chain_integrity',
    '12_ANCHOR_PATH_COUNTS':    'chain_integrity',
    '13_MERKLE_RECONSTRUCT_*':  'merkle_inclusion',
    '14_SUBJECT_ENDPOINTS':     'chain_integrity',
    '15_SIGNATURE_RECONSTRUCT': 'signature',
    '16_SIGNATURE_VERIFY':      'signature',
};

function pyStepToAxis(stepId) {
    if (stepId == null) return null;
    if (stepId.startsWith('13_MERKLE_RECONSTRUCT_')) return 'merkle_inclusion';
    return PY_STEP_TO_AXIS[stepId] != null ? PY_STEP_TO_AXIS[stepId] : null;
}

// --------------------------------------------------------------------------
// 4. Verdict + attribution normalisation. Mirrors run_cross_impl.py.
// --------------------------------------------------------------------------

function normalizeVerdict(verdict) {
    if (verdict === 'VERIFIED' || verdict === 'PASS') return 'PASS';
    if (verdict === 'FAILED' || verdict === 'FAIL' || verdict === 'ERROR') return 'FAIL';
    return verdict || 'UNKNOWN';
}

function normalizeAttribution(attr) {
    if (attr == null) return null;
    let s = String(attr).trim().toLowerCase();
    const prefixes = ['header.', 'ondewitnessproof.', 'proofsubject.', 'producer', 'schemaentry['];
    for (const prefix of prefixes) {
        if (s.startsWith(prefix)) {
            s = s.slice(prefix.length);
            break;
        }
    }
    return s;
}

// --------------------------------------------------------------------------
// 5. Run a single fixture through the WASM verifier and collect the result
//    in a normalised shape.
// --------------------------------------------------------------------------

function runWasm(owpPath) {
    const bytes = fs.readFileSync(owpPath);
    let raw;
    try {
        raw = verify_ctp(new Uint8Array(bytes));
    } catch (e) {
        // The browser bridge wraps parse errors into a synthetic failure
        // record, so this catch is for genuine WASM panics. Surface as
        // FAIL with attribution=WASM-PANIC so the diff is loud.
        return {
            verdict: 'FAIL',
            axis: 'WASM-PANIC',
            attribution: e && e.message ? e.message.slice(0, 200) : String(e),
            raw: null,
        };
    }
    const failure = raw && raw.failure ? raw.failure : null;
    return {
        verdict: raw && raw.result ? raw.result : 'UNKNOWN',
        axis: failure ? failure.check : null,
        attribution: failure ? failure.attribution : null,
        raw,
    };
}

// --------------------------------------------------------------------------
// 6. Compare WASM result to expected. Verdict + axis + attribution all must
//    match per the OWP §7 deterministic-output guarantee.
// --------------------------------------------------------------------------

function compare(wasmResult, expected) {
    const wasmVerdict = normalizeVerdict(wasmResult.verdict);
    const expVerdict = normalizeVerdict(expected.verdict);
    const verdictMatch = wasmVerdict === expVerdict;

    let axisMatch, attrMatch;
    if (expVerdict === 'PASS') {
        axisMatch = (wasmResult.axis == null);
        attrMatch = (wasmResult.attribution == null);
    } else {
        const expAxis = pyStepToAxis(expected.first_failure_step);
        axisMatch = wasmResult.axis === expAxis;
        attrMatch = normalizeAttribution(wasmResult.attribution)
            === normalizeAttribution(expected.attribution);
    }

    return {
        verdictMatch,
        axisMatch,
        attrMatch,
        full: verdictMatch && axisMatch && attrMatch,
    };
}

// --------------------------------------------------------------------------
// 7. Iterate the corpus, print per-fixture lines + summary.
// --------------------------------------------------------------------------

function listOwpFiles(dir) {
    if (!fs.existsSync(dir)) return [];
    return fs.readdirSync(dir)
        .filter(f => f.endsWith('.owp'))
        .sort()
        .map(f => path.join(dir, f));
}

const fixtures = [
    ...listOwpFiles(VALID_DIR),
    ...listOwpFiles(TAMPERED_DIR),
];

if (fixtures.length === 0) {
    console.error(`ERROR: no .owp fixtures found under ${FIXTURES_DIR}`);
    process.exit(2);
}

console.log(`WASM conformance harness: ${fixtures.length} fixtures`);
console.log(`  pkg:      ${path.relative(process.cwd(), PKG_PATH)}`);
console.log(`  fixtures: ${path.relative(process.cwd(), FIXTURES_DIR)}`);
console.log('');

let passed = 0;
let failed = 0;
const failures = [];

for (const owpPath of fixtures) {
    const basename = path.basename(owpPath);
    const expected = EXPECTED[basename];
    if (!expected) {
        console.warn(`  SKIP      ${basename} — no entry in expected.json`);
        continue;
    }
    const wasmResult = runWasm(owpPath);
    const cmp = compare(wasmResult, expected);

    const expAxis = expected.first_failure_step
        ? pyStepToAxis(expected.first_failure_step) : null;

    if (cmp.full) {
        passed++;
        console.log(`  OK   ${basename.padEnd(55)} ${normalizeVerdict(wasmResult.verdict)} ${wasmResult.axis || '-'}`);
    } else {
        failed++;
        failures.push({ basename, wasmResult, expected, expAxis, cmp });
        console.log(`  FAIL ${basename.padEnd(55)} ${normalizeVerdict(wasmResult.verdict)} ${wasmResult.axis || '-'}`);
    }
}

console.log('');
console.log('='.repeat(70));
console.log(`  passed:  ${passed}`);
console.log(`  failed:  ${failed}`);
console.log(`  TOTAL:   ${passed + failed}`);

if (failed > 0) {
    console.error('');
    console.error('Disagreements (WASM vs expected):');
    for (const f of failures) {
        console.error(`  ${f.basename}`);
        console.error(`    expected: verdict=${normalizeVerdict(f.expected.verdict)} axis=${f.expAxis} attribution=${f.expected.attribution}`);
        console.error(`    wasm:     verdict=${normalizeVerdict(f.wasmResult.verdict)} axis=${f.wasmResult.axis} attribution=${f.wasmResult.attribution}`);
        console.error(`    match:    verdict=${f.cmp.verdictMatch} axis=${f.cmp.axisMatch} attribution=${f.cmp.attrMatch}`);
    }
    process.exit(1);
}

console.log('');
console.log('All WASM conformance tests passed.');
process.exit(0);
