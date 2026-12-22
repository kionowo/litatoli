# Litatoli 0.1.0

This is the first pre-1.0 release of Litatoli. The evidence format is specified, while CLI flags and Rust APIs may still change before 1.0.

## What is included

- A command-line tool and Rust library for writing signed, chain-linked evidence records and verifying them offline.
- Verification against an expected signer key and, when supplied, an independently recorded chain head.
- Scoped in-toto/DSSE exports, package attestations for Android APK and HarmonyOS HAP files, and an alternate SM2/HMAC-SM3 suite.
- Rekor candidate-entry verification using the Signed Entry Timestamp, RFC 6962 inclusion path, and signed checkpoint.
- x86_64 Linux binaries — `litatoli-x86_64-linux-static` (statically linked, musl) and `litatoli-x86_64-linux-gnu` (dynamically linked against glibc) — a native x86_64 Windows binary, and native macOS binaries for Apple Silicon (arm64) and Intel (x86_64). The SHA-256 of every download is listed in one `SHA256SUMS` file. The macOS binaries are not Developer ID signed or notarized; macOS Gatekeeper may warn when they are first opened.
- A Homebrew formula for macOS (`brew install kionowo/litatoli/litatoli`). The crates are not published on crates.io; to build from source, run `cargo build --release -p litatoli-cli` in a checkout (Rust 1.89 or later).

## Security fixes

- Keyed-MAC verification compares the MAC in constant time, so the time a check takes no longer reveals how much of a forged MAC was right.
- An HTTP witness is never sent its bearer token over plain `http://`. `witness-submit` and `witness-latest` refuse that combination unless the witness is on this host (`localhost`, `127.0.0.0/8`, `[::1]`); use `https://`, or `--public-witness` for a witness that takes no token.
- `stamp` follows a TSA redirect only to `https://`, so whoever answers an `https://` TSA cannot downgrade the request to plain http. A TSA addressed over `http://` in the first place, as the default one is, is unaffected unless it redirects.

## What the verification establishes

Litatoli seals records that a producer submits. It does not observe every agent or system action by itself and cannot prove that every relevant event was submitted. A pinned expected head or monotonic witness can detect a shorter history relative to a head recorded elsewhere; neither proves exhaustive capture.

The Rekor integration verifies that a candidate entry is included in the signed checkpoint it carries. Rekor's searchable index does not prove that the checkpoint is the latest view or that all matching entries were returned. The result therefore does not claim freshness or index completeness.

## License

The `litatoli-core` and `litatoli-cli` source is available under BUSL-1.1 with the Additional Use Grant in `LICENSE`; the Change Date is 2030-12-23. The format specification (`docs/FORMAT.md`) is Apache-2.0. Read the applicable license before using or redistributing the software.

## Verify a download

```sh
sha256sum -c SHA256SUMS --ignore-missing
```

On Apple Silicon macOS:

```sh
grep 'litatoli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -
```

Use `litatoli-x86_64-apple-darwin` in the check on Intel Macs.

On macOS, Homebrew installs the same binary as `litatoli`:

```sh
brew install kionowo/litatoli/litatoli
```

On Windows, in PowerShell, compare the output of `(Get-FileHash .\litatoli-x86_64-windows.exe).Hash.ToLower()` with the executable's line in `SHA256SUMS`.
