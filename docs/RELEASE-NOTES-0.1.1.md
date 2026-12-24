# Litatoli 0.1.1

A security update of 0.1.0. Nothing else changes: the evidence format, the
commands and the Rust API are the same.

## Security fixes

- Ed25519 signing and verification move to `ed25519-dalek` 3, on
  `curve25519-dalek` 5.1 (RUSTSEC-2026-0620, a scalar multiplication bug in the
  AVX-512 backend).
- P-256 moves to `p256` 0.14 with `ecdsa` 0.17, which no longer use
  `crypto-bigint` 0.5 (RUSTSEC-2026-0387, timing variability in operations meant
  to be constant-time).
- SHA-256, HMAC and SM3 move to `sha2` 0.11, `hmac` 0.13 and `sm3` 0.5, and
  `crossbeam-epoch` to 0.9.21 (RUSTSEC-2026-0204).

## Compatibility with 0.1.0

Every hash, MAC and signature, and their encodings, is byte-identical to 0.1.0
for the same input. A chain written by 0.1.0 verifies with 0.1.1, and one
written by 0.1.1 verifies with 0.1.0. Known-answer tests computed with 0.1.0,
and chains written by the 0.1.0 binary, now run in the test suite to keep it so.

## Install

The same downloads as 0.1.0: x86_64 Linux (`litatoli-x86_64-linux-static`,
`litatoli-x86_64-linux-gnu`), x86_64 Windows, and macOS for Apple Silicon and
Intel, with their SHA-256 in `SHA256SUMS`. On macOS:

```sh
brew upgrade litatoli   # or: brew install kionowo/litatoli/litatoli
```

To build from source, run `cargo build --release -p litatoli-cli` in a checkout
(Rust 1.89 or later).

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

On Apple Silicon macOS:

```sh
grep 'litatoli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -
```

Use `litatoli-x86_64-apple-darwin` in the check on Intel Macs. On Windows, in
PowerShell, compare the output of
`(Get-FileHash .\litatoli-x86_64-windows.exe).Hash.ToLower()` with the
executable's line in `SHA256SUMS`.
