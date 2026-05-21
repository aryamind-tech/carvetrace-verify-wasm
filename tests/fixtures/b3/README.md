# B3 trust-chain validator test fixtures

Synthetic, **test-only** X.509 certificates used by `src/rfc3161.rs`'s chain
validator tests. They are NEVER bundled into the WASM binary and NEVER read
at runtime; only the `#[cfg(test)]` block in `rfc3161.rs` pulls them in via
`include_bytes!`.

## Files

- `ca1.crt` — self-signed P-256 root, subject `CN=B3 Test CA`.
- `ca2.crt` — DIFFERENT self-signed P-256 root with the SAME subject DN as
  `ca1.crt`. This is the "evil twin": same name, different keypair. Pre-B3
  DN-string-match would have accepted it as an anchor; the real PKIX check
  in `validate_trust_chain` rejects it because its pubkey does not verify
  the leaf's signature.
- `leaf.crt` — P-256 leaf cert signed by `ca1.crt`'s private key. Plays the
  role of a TSA signing cert.

## Regenerating

```bash
openssl ecparam -name prime256v1 -genkey -noout -out ca1.key
openssl req -new -x509 -key ca1.key -out ca1.crt -days 3650 \
    -subj "/CN=B3 Test CA/O=CarveTrace Test Only" -sha256

openssl ecparam -name prime256v1 -genkey -noout -out ca2.key
openssl req -new -x509 -key ca2.key -out ca2.crt -days 3650 \
    -subj "/CN=B3 Test CA/O=CarveTrace Test Only" -sha256

openssl ecparam -name prime256v1 -genkey -noout -out leaf.key
openssl req -new -key leaf.key -out leaf.csr \
    -subj "/CN=B3 Test TSA Leaf/O=CarveTrace Test Only"
openssl x509 -req -in leaf.csr -CA ca1.crt -CAkey ca1.key -out leaf.crt \
    -days 1825 -sha256 -CAcreateserial

rm -f *.key leaf.csr ca1.srl
```

After regeneration, the `FIX_AT_TIME` constant in `rfc3161.rs` must remain
inside both CAs' validity windows (notBefore/notAfter). Bump if the new
fixtures shift the window.

## Why hand-rolled, not `rcgen`

We do not depend on `rcgen` as a dev-dep — these three PEMs are stable
artifacts checked into the repo, generated once with off-the-shelf openssl.
That keeps the test build hermetic and free of an extra transitive crypto
stack just for fixture creation.
