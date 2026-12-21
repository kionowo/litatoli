# litatoli-core

The library behind [`litatoli`](https://github.com/kionowo/litatoli): sealed,
offline-verifiable evidence chains for work a machine did.

It executes and records commands, appends BLAKE3-chained and Ed25519-signed
entries to an append-only log, and verifies one — signatures, sequence, chain
continuity, Merkle checkpoints, signed key registries and freshness witnesses.
Verification needs no secret: the public key travels inside every entry, and the
pin comes from outside.

Most people want the command-line tool rather than this crate. Reach for the
library when you are appending evidence from inside your own program.

- **Documentation** — <https://docs.litatoli.dev>
- **Evidence format** — specified precisely enough to build an independent
  verifier with no litatoli code, under Apache-2.0 so anyone can.

## Licence

Business Source License 1.1, converting to Apache-2.0 on 2030-12-23. Use it,
modify it, run it in production, redistribute it, and verify anyone's evidence
with it. The one use the licence withholds is running *this code* as a hosted
evidence service for third parties. See `LICENSE` for the exact terms.
