# Interoperability verification

Litatoli's JSONL evidence format is language-neutral. A producer can be written in any language; a verifier needs only the published format and the trusted public key. The independent Python verifier lives in the PimaTika repository at [tools/verify_bundle.py](https://github.com/kionowo/pimatika/blob/main/tools/verify_bundle.py). Its `--chain` mode verifies a bare Litatoli log and does not import Litatoli or PimaTika code.

Litatoli's core, wire format, and verification do not depend on Python.

## Verify one chain with two implementations

Create a test chain with the Rust CLI, then run both verifiers against the same bytes and pinned key:

```bash
litatoli keygen
printf '%s\n' '{"command":"make test","exit_code":0,"stdout":"ok","stderr":""}' \
  | litatoli attest --log-file evidence.jsonl
litatoli checkpoint --log-file evidence.jsonl

PUBKEY="$(litatoli export-pubkey)"
HEAD="$(python3 -c 'import json; print(json.loads(open("evidence.jsonl").readlines()[-1])["blake3_signature"])')"

litatoli verify-chain --log-file evidence.jsonl \
  --expected-pubkey "$PUBKEY" --expected-head "$HEAD"
python3 /path/to/pimatika/tools/verify_bundle.py --chain evidence.jsonl \
  --expected-pubkey "$PUBKEY" --expected-head "$HEAD"
```

Obtain `verify_bundle.py` from the PimaTika repository and install its documented Python dependencies (`blake3`, `cryptography`, and `pyyaml`). The Python verifier returns a JSON report and exit code 0 for a passing check, 1 for a failed check, and 2 for invalid input or I/O failure. Compare per-check results, not just the overall pass/fail.

## What existing CI comparison establishes

PimaTika's `cli/tests/second_verifier_agrees.rs` runs the Rust verifier and the independent Python verifier against the same generated bundles. It compares the overall verdict and failed check names. The test requires Python and its dependencies and fails if the independent verifier did not run. This is a reproducible cross-implementation check over that test corpus.

The comparison does not prove that every producer captured every real-world event, that a producer's statements are truthful, or that all possible malformed inputs have been covered. A signature verifies bytes under a key; deciding who controls that key still requires an out-of-band trust decision.

## Trust boundary

- Pin the expected public key or a trusted key-registry root. A self-contained key proves only consistency with that embedded key.
- Use `--expected-head` when you need to detect truncation at the end. A verifier cannot infer the expected last entry from an unanchored file it receives.
- `rekor:` verifies each returned candidate's SET, Merkle inclusion path, and signed checkpoint. This proves inclusion at that checkpoint. The searchable index still does not prove freshness, checkpoint consistency, or that all matching entries were returned. Use a monotonic HTTP or file witness for a freshness/rollback verdict.
