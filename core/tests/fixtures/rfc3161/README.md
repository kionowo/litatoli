# RFC 3161 test fixtures (generated offline with `openssl ts`)

A throwaway TSA (root CA + timeStamping cert) used to produce real, signed
TimeStampResp blobs so the validation code can be tested without a live TSA.

- `ca.crt`        — the TSA root CA (trust anchor for the valid case)
- `other_ca.crt`  — an unrelated CA (trust anchor for the "wrong chain" case)
- `req.tsq`       — the TimeStampReq (imprint of "evidence-under-test" + a nonce)
- `granted.tsr`   — a GRANTED response for `req.tsq`, signed by the TSA cert
- `mismatch.tsr`  — a granted response for a DIFFERENT imprint/nonce
- `tampered.tsr`  — `granted.tsr` with its last byte flipped (broken signature)

Expected `openssl ts -verify -queryfile req.tsq -in <x> -CAfile <ca>`:
| response       | CA           | result |
|----------------|--------------|--------|
| granted.tsr    | ca.crt       | OK     |
| mismatch.tsr   | ca.crt       | FAILED (imprint/nonce) |
| tampered.tsr   | ca.crt       | FAILED (signature)     |
| granted.tsr    | other_ca.crt | FAILED (chain)         |
