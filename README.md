# Litatoli

Cryptographic evidence records for AI-assisted software work.

*Litatoli* seals evidence that a workflow submits: records a producer provides
about commands, tests, package builds, policy decisions, and approvals. It
preserves those submitted bytes in a signed, chain-linked file that can be
checked offline. Litatoli does not observe every agent or system action by
itself, and it cannot prove that a producer submitted every relevant event.

**Litatoli does not generate the code or the evidence it receives.** It can
record evidence supplied by Copilot, Cursor, Claude Code, an in-house agent, or
a human. The verifier checks the submitted record against configured trust
anchors; it does not turn an unobserved action into evidence.

## Install

**Get a binary** from the
[latest release](https://github.com/kionowo/litatoli/releases/latest), with
the `SHA256SUMS` to check it against:

- `litatoli-x86_64-linux-static` runs on any x86_64 Linux (statically linked);
- `litatoli-x86_64-linux-gnu` is the same command, dynamically linked against
  glibc;
- `litatoli-aarch64-apple-darwin` runs on Apple Silicon Macs;
- `litatoli-x86_64-apple-darwin` runs on Intel Macs;
- `litatoli-x86_64-windows.exe` runs on 64-bit Windows 10 or later, with
  nothing else to install — every command, `run` and `secure-run` included,
  runs natively (rename it `litatoli.exe` and put it on your `PATH`).

On macOS, **install it with Homebrew**:

```bash
brew install kionowo/litatoli/litatoli
```

Or **build it from a checkout** (Rust 1.89+) on Linux, macOS or Windows; the
binary is `target/release/litatoli`:

```bash
cargo build --release -p litatoli-cli
```

Verifying a chain needs nothing else — no key, no config, no network. Full
install steps and the optional tools some checks use are in
[Getting Started](docs/GETTING-STARTED.md).

## 30-second quickstart

From nothing to a sealed chain an auditor can check offline:

```bash
# 1. Create your keys. This is the ONLY command that makes key material.
litatoli keygen

# 2. Seal something that happened.
echo '{"command":"make test","exit_code":0,"stdout":"ok","stderr":""}' \
  | litatoli attest --log-file evidence.jsonl

# 3. Verify it, pinned to your public key.
litatoli verify-chain --log-file evidence.jsonl \
    --expected-pubkey "$(litatoli export-pubkey)"
```

**Read `proves` in the output, not `overall_ok`.** `overall_ok` is `true`
whether you pinned anything or not; `proves` names what the pass actually
established. To also prove nothing was cut from the end of the log, pin the head
with `--expected-head` — see
[Getting Started](docs/GETTING-STARTED.md).

## Two more things it does

**Prove that the package you shipped is the one you built.** A HarmonyOS HAP
and an Android APK are ZIP archives, and a ZIP stamps a date on every entry, so
two builds of one unchanged source are two different files. `attest-package`
records a digest the date does not move, and the SDK version that compiled the
bytecode — read out of the package itself, with no SDK installed.
`compare-package` then answers whether two packages carry the same payload.

**Seal with the Chinese national algorithms.** `keygen --suite gm` and
`LITATOLI_SUITE=gm` write a chain sealed with HMAC-SM3 and SM2 instead of keyed
BLAKE3 and Ed25519 — the pair a commercial cryptography assessment
(商用密码应用安全性评估) accepts, where it accepts neither of the others.

## Documentation

- **[Getting Started](docs/GETTING-STARTED.md)** — install to your first
  sealed-and-verified evidence chain, step by step.
- **[Independent verification and interoperability](docs/INTEROPERABILITY.md)** — verify a Litatoli chain with the separate Python implementation and see exactly what the comparison establishes.
- **[Reference](docs/REFERENCE.md)** — every CLI command, the evidence-log
  format, hypothesis gating, the Rust API, the security model, and
  troubleshooting.
- **[中文文档](docs/zh/index.md)** — the 国密 suite and HarmonyOS package
  attestation, written in Chinese rather than translated.
- **[Format specification](docs/FORMAT.md)** — the on-disk format, precise
  enough to build an independent verifier with no litatoli code. Apache-2.0.

## License

`litatoli-core` and `litatoli-cli` are published under the Business Source
License 1.1 (see [LICENSE](LICENSE)), converting to Apache License 2.0 (see
[LICENSE-APACHE](LICENSE-APACHE)) on 2030-12-23. Read it, build it, run it in
production, audit it, and verify anyone's evidence with it — all unrestricted.
The one thing the licence does not allow is running *this code* as a hosted
evidence service for third parties. It is source-available, not open source,
and pre-1.0: the evidence format is specified, while CLI flags and Rust APIs
may still change before 1.0.

One part is Apache-2.0 today, not on that date: `docs/FORMAT.md`, the
evidence-format specification, so anyone can build an independent verifier.

`litatoli-core` and `litatoli-cli` are free of charge. See
[litatoli.dev](https://litatoli.dev) for the rest of what is offered.
