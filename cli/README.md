# litatoli

Sealed, offline-verifiable evidence chains for work a machine did.

`litatoli` records what a command actually did — its exit code, its output, and
on request the files it touched (`--watch-dir`) and, on Linux, the TCP
connections it opened — into an append-only log where every entry is
BLAKE3-chained and Ed25519-signed. Anyone can check that log later with
this binary and nothing else: no key, no account, no network, no server.

```sh
litatoli keygen
litatoli run --log-file evidence.jsonl -- make test
litatoli verify-chain --log-file evidence.jsonl \
    --expected-pubkey "$(litatoli export-pubkey)" \
    --expected-head   "<the head recorded when the log was closed>"
```

**Read `proves`, not `overall_ok`.** Verification answers two independent
questions — who signed, and whether anything is missing — and a result that
collapses them is misleading even when every check passed. Without a pinned
public key a log forged end to end by one attacker is perfectly self-consistent.
Without a pinned head, entries cut from the *end* leave nothing to find: the
remainder still numbers 1..n and still chains. The report says which of the two
a given run established.

- **Documentation** — <https://docs.litatoli.dev>
- **Evidence format** — the on-disk format is specified precisely enough to
  build an independent verifier with no litatoli code, and that specification is
  Apache-2.0 so anyone can.

## Licence

Business Source License 1.1, converting to Apache-2.0 on 2030-12-23. Use it,
modify it, run it in production, redistribute it, and verify anyone's evidence
with it. The one use the licence withholds is running *this code* as a hosted
evidence service for third parties. See `LICENSE` for the exact terms.
