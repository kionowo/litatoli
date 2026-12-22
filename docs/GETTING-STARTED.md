# Getting Started

This walks you from an empty shell to your first sealed-and-verified evidence
chain. It takes a few minutes. The commands below print a JSON report to
stdout (`export-pubkey` prints the bare hex key); warnings and logs go to
stderr.

## 1. Install

**Get the binary** from the
[latest release](https://github.com/kionowo/litatoli/releases/latest).
`litatoli-x86_64-linux-static` is statically linked and runs on any x86_64
Linux — the one to use when verifying evidence on a host you do not control.
`litatoli-x86_64-linux-gnu` is the same command, dynamically linked against
glibc.
`litatoli-x86_64-windows.exe` runs on 64-bit Windows 10 or later with nothing
else installed. On macOS, use litatoli-aarch64-apple-darwin for Apple Silicon or
litatoli-x86_64-apple-darwin for Intel. The macOS binaries are not notarized,
so Gatekeeper may warn on first launch.

Check what you downloaded against the `SHA256SUMS` published beside it, then put
it on your path. On Apple Silicon macOS, verify the matching binary with:

```sh
grep 'litatoli-aarch64-apple-darwin' SHA256SUMS | shasum -a 256 -c -
chmod +x litatoli-aarch64-apple-darwin
```

On Intel Macs, replace the binary name with litatoli-x86_64-apple-darwin.
On Linux:

```bash
sha256sum -c SHA256SUMS --ignore-missing
chmod +x litatoli-x86_64-linux-static && sudo mv litatoli-x86_64-linux-static /usr/local/bin/litatoli
```

On Windows, in PowerShell, compare the hash with its line in `SHA256SUMS`, then
keep it as `litatoli.exe` in a directory on your `PATH`:

```powershell
(Get-FileHash .\litatoli-x86_64-windows.exe).Hash.ToLower()
Rename-Item .\litatoli-x86_64-windows.exe litatoli.exe
```

**Verifying a chain someone sent you** needs the same binary and nothing else —
no key, no account, no network.

**With Homebrew**, on macOS. The formula installs the same release binary as
the command `litatoli`:

```bash
brew install kionowo/litatoli/litatoli
litatoli --version
```

**From source** (Rust 1.89+), on Linux, macOS or Windows, in a checkout of the
repository. The binary is `target/release/litatoli`; put it on your path:

```bash
cargo build --release -p litatoli-cli
```

Verifying a chain needs nothing else — no key, no config, no network. The
optional checks call standard tools: `git` for commit verification,
`psql`/`sqlite3` for database state, `curl` for the HTTP and Rekor witnesses
and for RFC 3161 timestamps (`stamp`), and `openssl` to validate a timestamp
(`stamp --tsa-ca`).

## 2. Make your keys

Sealing needs key material, and this is the only command that creates it:

```bash
litatoli keygen
litatoli export-pubkey    # publish this — auditors pin it
```

`keygen` writes two secrets: an Ed25519 key (the public-key signature a third
party verifies) and a keyed-BLAKE3 MAC key (which chains entries together and
never leaves your trust domain). By default they are written to
`~/.config/litatoli/ed25519.key` and `~/.config/litatoli/signing.key`, mode
`0600`, and an existing key is never overwritten without `--force`. Nothing is
ever auto-generated. The details of
both keys are in [Reference — keygen](REFERENCE.md#keygen-create-the-two-keys).

## 3. Seal something that happened

The simplest path signs a result you already have. Pipe a JSON result into
`attest` and append it to a log:

```bash
echo '{"command":"make test","exit_code":0,"stdout":"ok","stderr":""}' \
  | litatoli attest --log-file evidence.jsonl
```

`evidence.jsonl` is now a chain-linked log with one signed entry. Each entry is
keyed-BLAKE3-signed and linked to the previous one.

You can also run a command and seal it in one go:

```bash
litatoli run --log-file evidence.jsonl echo "hello world"
```

This captures the exit code, stdout, stderr, elapsed time, a keyed signature,
and (on Linux) any new outbound TCP connections. Add `--watch-dir ./src` to also
record a before/after filesystem diff.

## 4. Commit to everything so far

A checkpoint appends a signed entry carrying the Merkle root of every entry
before it. `verify-chain` validates checkpoints automatically, which catches
in-place tampering below one:

```bash
litatoli checkpoint --log-file evidence.jsonl
```

## 5. Verify it, pinned

This is the command an auditor runs. Pin it to your public key so a log signed
end to end by someone else's key cannot pass:

```bash
litatoli verify-chain --log-file evidence.jsonl \
    --expected-pubkey "$(litatoli export-pubkey)"
```

**Read `proves`, not `overall_ok`.** `overall_ok` is `true` whether you pinned
anything or not. `proves` names what the pass actually established. The command
also prints the log's head, as `metrics.head` — the MAC (`blake3_signature`)
of the last entry. Record it.

## 6. Verify again with the head pinned

Now pass the head back. This is the step that also proves nothing was removed
from the end of the log:

```bash
litatoli verify-chain --log-file evidence.jsonl \
    --expected-pubkey "$(litatoli export-pubkey)" \
    --expected-head <the metrics.head value from step 5>
```

Step 6 is not optional ceremony. Without `--expected-head`, entries cut from the
end of a log are undetectable — the full reasoning is in
[Reference — the completeness gap](REFERENCE.md#detecting-a-truncated-tail-is-not-proving-capture-completeness).

## Try it against broken chains

A worked example, with three deliberately broken chains to run the same commands
against, is in [`first-chain/`](first-chain/README.md). Run the verify commands against
them and watch which check each one fails.

## Where to next

- **[Reference](REFERENCE.md)** — every CLI command, the evidence-log format,
  hypothesis gating (blocking a costly action until prior evidence exists), the
  Rust API, and the security model.
- **[Format specification](FORMAT.md)** — the on-disk format, precise enough to
  build an independent verifier with no litatoli code.
