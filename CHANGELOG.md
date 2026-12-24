# Changelog

Notable changes to `litatoli-core` and the `litatoli` CLI.

This project is pre-1.0: the evidence format is specified in
[`docs/FORMAT.md`](docs/FORMAT.md) and treated as a contract, but CLI flags and
Rust APIs may still move.

## Unreleased

No changes recorded yet.

## 0.1.1 - 2026-12-24

### Security

- ed25519-dalek 3 (curve25519-dalek 5.1, RUSTSEC-2026-0620), p256 0.14 with
  ecdsa 0.17 (crypto-bigint 0.5 gone, RUSTSEC-2026-0387), sha2 0.11, hmac 0.13
  and sm3 0.5; crossbeam-epoch 0.9.21 (RUSTSEC-2026-0204).

### Compatibility

- Hashes, MACs, signatures and their encodings are byte-identical to 0.1.0.
  Chains written by 0.1.0 verify with 0.1.1 and the reverse; known-answer tests
  computed with 0.1.0 and chains written by the 0.1.0 binary guard it.

## 0.1.0 - 2026-12-23

### Security fixes before the release

- Keyed-MAC verification compares in constant time.
- A witness token is never sent over plain `http://`, except to the local
  machine; `witness-submit` refuses instead.
- `stamp` follows a TSA redirect only to `https://`.

### Fixed before the release

- With `ENVIRONMENT=production` the startup guard refused every command. It now
  applies only to commands that sign or MAC; `verify-chain`, `verify-ed25519`,
  `registry-verify`, `keygen` and the other commands that need no secret run
  without a MAC key. REFERENCE lists the split.
- `export-pubkey` prints the SM2 key under `LITATOLI_SUITE=gm` (or
  `--suite gm`) instead of failing for want of an Ed25519 key.
- `litatoli --version` prints the binary's name and release.
- A closed stdout (`litatoli … | head -c1`) no longer panics with exit 101.
- `keygen` creates the key directory `0700` on Unix.
- Appending to a log of the other suite says `suite mismatch`, naming the suite
  and the `LITATOLI_SUITE` value that opens it, instead of "invalid signature".
- `export-attestations` and `sign-attestation` refusals, the `registry-*`
  commands that write a file, `witness-submit` and `witness-latest` now print
  the standard JSON report. A non-monotonic `witness-submit` is
  `witness_rejected`, as from `witness-record`; a workload a witness has never
  seen is the new code `witness_record_absent`.
- The `checkpoint` help no longer names PimaTika's `verify-bundle`.
- Install: Homebrew on macOS (`brew install kionowo/litatoli/litatoli`); the
  crate is not on crates.io, so `cargo install litatoli-cli` is gone from the
  docs in favour of building from a checkout.

### Release boundary

- Litatoli seals evidence submitted by producers; it does not prove exhaustive event capture.
- Rekor candidate inclusion is verified against its signed checkpoint; the search index does not prove freshness or a complete result set.
- A pinned head or monotonic witness can detect rollback relative to its recorded state, but cannot show what the producer never submitted.
- README and website copy now describe the product as a verifier for submitted workflow evidence.


### Windows: the whole CLI, `run` and `secure-run` included

- `run` and `secure-run` execute natively on Windows. The command starts
  suspended, joins its own Job Object, then runs, so everything it starts is in
  the job; a timeout terminates the job (there is no SIGTERM to try first).
  Output is read through `PeekNamedPipe`, cancellable as on Unix.
- `--unsafe-shell` uses `cmd.exe /C` on Windows. `C:\…\git.exe` and
  `/usr/bin/git` are the same program to the verifiers and proof gates.
- The recorded `cwd` is the plain path (`C:\work`), not the verbatim
  `\\?\C:\work` that `cmd.exe` refuses as a current directory.
- Keys default under `%USERPROFILE%` when `HOME` is unset.
- The CLI runs on an 8 MiB stack: Windows' 1 MiB main thread overflowed before
  any command ran.
- CI runs the whole workspace on Windows.

### Deep review: what a proof ran, what a scan read, what a write leaves

- A wrapper is peeled only under options with which it still runs its operand.
  `nice --help cargo check` exits 0 without running cargo, and no longer proves
  `cargo check` nor gets an exit-code-only verification in `secure-run`; nor
  do `nohup --help`, `sudo -l` or `command -v`. `make -i` (failing recipes
  ignored) does not prove either.
- An entry and its `\n` go out in one write at any size; a writer that already
  had the log open accepts a whole last entry missing its `\n`, as a fresh one
  does, instead of refusing the log for good.
- `AppendOnlyLog::sync()` opens the log with write access, which Windows
  requires to flush it.
- Opening, verifying or listing a log waits for an append in progress (a
  shared lock) instead of reading under it. Windows refused that read with
  `os error 33` and an open reported a sound log as broken; a CI test reads
  while another process holds the writer's lock.

### Windows: the core library builds and passes its tests

- Checkpoints, legacy commitments and full-verify appends read the log through
  the handle holding the lock. Windows locks are mandatory, so reopening the
  file by path failed with `os error 33`.
- Keys and RFC 3161 nonces come from the OS entropy API (`getrandom`) instead
  of `/dev/urandom`, which Windows lacks; a TSA nonce there silently stayed
  zero. Missing entropy is an error.
- CI runs `litatoli-core` Clippy and tests on Windows. The CLI stays Unix-only.

### Second review: concurrent checkpoints and faithful execution evidence

- Compute checkpoint payloads under the append lock, including entries added
  by another writer before the checkpoint is committed.
- Refuse automatic verification for `env --split-string` and unsupported env
  options rather than treating their operands as the executed command. Explicit
  `--no-verify` remains available. The shared shell-word lexer preserves empty
  quoted arguments.
- Enforce an explicit usable MAC key for the selected suite in production and
  staging. GM no longer requires BLAKE3; HITL searches read GM logs too.
- Preserve timed-out executions as signed outcomes, including partial output,
  truncation metadata and requested post-termination filesystem diffs. `run`
  appends these before returning exit 2. The Rust error now has a structured
  `CommandTimedOut` variant carrying that outcome.
- Bind executed commands to a version-2 `execution` object (executable, argv,
  resolved cwd and timeout state). This changes standalone command-outcome MACs;
  existing evidence entries and pre-captured `attest` MACs remain readable.
  A working directory that is not valid UTF-8 is refused before the command
  runs, since it could not be bound into the MAC losslessly.
  `secure-run` propagates this object and all four capture metadata fields.
- Match proof keywords against executable/subcommand prefixes, not arbitrary
  argument substrings: `echo 'cargo check'` is not a Cargo check. Help/version
  invocations and make dry runs do not count; wrappers (`timeout 600 cargo
  test`), cargo/make/docker global options and `docker compose` are understood,
  and `psql -h host` still proves. Bundled short flags (`-qh`, `make -sn`) are
  inert when any letter is. This is still a preflight heuristic, not proof of
  source freshness, test coverage or a caller-supplied attestation's truth.
- Resolve the publication version before any upload for manual runs as well
  as tags; validate tags against it. Regression tests execute preflight only,
  never a real publish.

### Review fixes: what is proved, and what a write leaves behind

- **Fixed** a ZIP whose EOCD count hid entries of its central directory was
  attested over the rest, so two different packages compared as `matched`. The
  directory must now be read to its last byte, end at the record closing it, and
  agree with both counts.
- **Fixed** `secure-run` classified the raw string while running its argv, so
  `"rm" -f x` escaped the effect check of `rm -f x`. Verification now reads the
  executed argv, past `env`, `sudo`, `nice`, `nohup`, `time`, `timeout`,
  `command` and git's global options. A command given to `--unsafe-shell` is
  still classified by its leading words only, and `sh -c` is not followed.
- **Fixed** `run` and `attest` required a default-suite key under
  `LITATOLI_SUITE=gm`. The outcome's MAC now follows the suite: an `sm3_signature`
  field, and no `blake3_signature`.
- **Fixed** an append after a verified last line without `\n` joined two objects
  on one line and made the log unreadable. The separator is written with the
  entry, under the lock. Offsets count the file's bytes, so a CRLF log resumes.
- **Changed** `run --log-file` resolves its key and opens its log before the
  command starts, and refuses without running it. A failure of the append itself
  remains possible after the command, and is still reported.
- **Fixed** `verify-ed25519` reported `chain integrity`. It reads no link between
  entries, and `proves` now says so.

### A revoked key stays revoked; an append reads only the chain head

- **Fixed** a key listed twice for one role — a valid row, then the same key
  revoked — stayed authorised when the valid row came first. Every row is now
  read, and the earliest revocation at or before the entry's time decides
  (FORMAT.md §3).
- **Added** `attest --continue-from-head`: the log file holds only the last
  entry of a chain kept elsewhere. That entry is verified and the new one
  chains onto it, so an append costs the same on any length of chain.

### A witness receipt signs its time and its tenant; an HTTP witness gets a credential

- **Changed** the witness receipt (FORMAT.md §7.2–7.3): `receipt_version: 1`.
  The signature now covers `observed_at` and a new `namespace` as well as the
  head. Before, the time sat beside the signature, so anyone could move it.
  And nothing said whose timeline a head came from: on a witness serving
  several tenants with one key, tenant B could record an old head under A's
  workload id and show the receipt as A's. The witness sets `namespace`
  itself — the authenticated tenant, or a `file:` registry's
  `LITATOLI_WITNESS_NAMESPACE` (default `default`). A receipt in the earlier
  format, with no `receipt_version`, is refused.
- **Changed** `check_freshness` takes the expected namespace. A receipt from
  another namespace is `wrong_namespace`; one checked with no expected
  namespace is `namespace_unpinned`. Both fail. `FreshnessReport` gains
  `namespace`.
- **Changed** `witness-sign` requires `--namespace`; `witness-latest` takes
  `--namespace` for a `file:` registry. `WitnessedHead::sign` and
  `FileWitness::new` take the namespace. `Head::canonical_bytes` is gone: a
  head is signed only inside a receipt.
- **Added** a credential for an `http(s)` witness: `LITATOLI_WITNESS_TOKEN` (or
  `LITATOLI_WITNESS_TOKEN_FILE`), sent as a bearer token through a mode-0600
  header file, never a command-line argument. With none, the CLI refuses to
  call the witness unless `--public-witness` says it is public. With
  `--public-witness`, no token is sent even when one is set in the environment.
  `open_witness` takes the credential explicitly.

### Format-1 entries are reported as limited, and can be bound; four more findings

**A signed head did not make the entries before it trustworthy.** A format-1
entry's signature covers its content but not its MAC, and entries are linked
by MAC. Another entry signed by the same key — the first entry of a second log,
say — could take a format-1 entry's place under its original MAC, and
everything verified, signer and head pinned, a format-2 checkpoint at the end.

- **Changed** `verify-chain`: a log holding format-1 entries no legacy
  commitment covers reports **LIMITED chain integrity** in `proves`, with
  `metrics.positions_bound` and `metrics.unbound_seqs`, and a warning.
- **Added** `seal-legacy`: checks every MAC with the key, then appends a
  format-2 `legacy_commitment` over each earlier entry's content and MAC
  (FORMAT.md §2.2). Codes `legacy_commitment_mismatch`, `_malformed`,
  `_unsigned`.
- **Fixed** Rekor: an entry is accepted only when the response names the entry
  asked for and its body hashes to that id; one entry served for another, or
  relabeled, is refused, as are two entries claiming one log index. The module
  now says what this does not cover: the index answer itself is unsigned.
- **Fixed** a PostgreSQL URL or keyword string ending in `.db`, `.sqlite` or
  `.sqlite3` was sent to sqlite3 and printed whole, password included.
- **Fixed** `run`: after a timeout, readers held by a process that left the
  group (`setsid`) are stopped and joined; threads and descriptors no longer
  accumulate.
- **Fixed** package attestation: a stored entry must declare equal sizes, and
  the bytes actually read and inflated are budgeted per entry and in total —
  directory records repeating one data range no longer multiply the work.

### A head is signed now, and eight more findings from one review

**The completeness anchor could be forged without the MAC key.** Both anchors —
a pinned head and a witness — compare the MAC of the last entry, and the
public signature did not cover that MAC. Cutting the end off a log and writing
the old head into the new last entry's MAC field passed with the signer and
the original head both pinned.

- **Changed** the format: an entry with a public signer now carries
  `sig_version: 2`, and its signature covers the canonical payload **and** the
  MAC (`docs/FORMAT.md` §2.1). Format-1 entries still verify.
- **Changed** `verify-chain`: a matching head on a format-1 last entry is
  refused with `head_unauthenticated` instead of reported as completeness.
  Appending one entry with this version re-anchors such a log.
  `metrics.head_authenticated` says which. `witness-submit` refuses a head no
  signature covers.
- **Changed** `docs/first-chain/`: a new specimen in format 2. The old one
  could not be re-signed, and its head no longer proves anything.
- **Fixed** Rekor freshness: an entry that could not be fetched or read (HTTP
  500, a timeout, a malformed body) was skipped, and an older head was then
  reported fresh. It is now an error, and an entry is authenticated by its SET
  before it is set aside as another signer's. `curl` that does not complete is
  an error, whatever status it printed.
- **Fixed** PostgreSQL connection strings: parsed as libpq does (quotes,
  escapes, spaces around `=`, URI query parameters). The password reaches
  `psql` only through `PGPASSWORD`, and reports name host, port and database
  from an allowlist — a quoted multi-word or `?password=` value used to leak.
- **Fixed** the file witness: submit holds an exclusive lock from read to sync,
  reads hold a shared one, and two different heads at one seq in an existing
  file are refused instead of resolved.
- **Fixed** `verify-git-commit`: the object must be a commit. A four-line blob
  used to pass. Abbreviated ids resolve to exactly one object, and the reported
  id is git's.
- **Fixed** a panic on a non-ASCII SM2 signature, key or SM3 MAC. All hex is
  decoded byte by byte, length first, and `+f` is no longer read as `0f`.
- **Fixed** package attestation: ZIP64 sizes and offsets are checked against
  the file with arithmetic that cannot wrap, entries are inflated as a stream,
  and the central directory, the manifest, each entry and the total have
  limits — `package_too_large`.
- **Fixed** `run` with a timeout: one deadline covers the command and its
  output, so a background child holding stdout, or a descendant ignoring
  SIGTERM, can no longer keep it running. The timeout message keeps the
  partial output.
- **Changed** the minimum Rust to 1.87, the version the source needs, in
  `Cargo.toml`, both crates, the Docker images and the docs. CI builds with it,
  and builds the default Docker image.

### `verify-chain` says which anchor it applied, as a value

The format requires a verifier to report which of the two completeness anchors
it used, and this one said so only in `proves` — an English sentence. The one
machine-readable field nearby, `metrics.head`, is the head **observed** and is
present whether or not a head was pinned.

Found the way these are found: the chain viewer read it, and drew "nothing cut
from the end — CHECKED" directly above the report's own sentence saying it had
proved no such thing.

- **Added** `metrics.head_pinned`, a boolean. `proves` is unchanged, for a
  person; `head` is unchanged, because an operator closing a log needs to read
  the head off it.
- **Fixed** `metrics.head` on a 国密 log, where it read the BLAKE3 field alone
  and so reported `null`.

### Three pages in Chinese, written rather than translated

The reader who needs the 国密 suite explained is a Chinese auditor, and the
reader who needs the package attestation explained is a porting team in
Shenzhen. Both read those pages in their own language or not at all.

- **Added** `docs/zh/` — a short home, the 国密 suite (including the canonical
  signed bytes, the distinguishing identifier, and the OpenSSL invocation that
  is *not* the right one), and HarmonyOS package attestation with the measured
  numbers. Everything else stays in English; a full translation drifts, and
  these are the pages where the language decides whether the work counts.

### 国密 — a log a Chinese assessment can accept

`litatoli keygen --suite gm`, then `LITATOLI_SUITE=gm`, and every command
writes a log sealed with HMAC-SM3 and SM2 instead of keyed BLAKE3 and Ed25519.

- **A log is one suite for its whole life.** Each entry links to the previous
  one's MAC and a chain cannot have two links, so mixing is not a configuration
  but a broken chain — and opening a log with the other suite's keys says so
  rather than appending a link nothing joins.
- **An entry carries one suite's fields and not the other's.** A 国密 entry has
  `sm3_signature` and `sm2_signature`/`sm2_pubkey`; a default entry keeps
  `blake3_signature` and the `ed25519_*` pair. A reader that knows one suite
  finds its field absent rather than a value in an algorithm it did not expect.
- **Every log written until now still verifies, byte for byte.** The 国密
  fields sit where the Ed25519 ones sat in the canonical signing payload and
  are skipped when absent, so a default-suite entry signs exactly what it
  signed before this existed. The published specimen chain still passes.
- **Added** three chain failure codes: `mac_absent` (a MAC was stripped),
  `mac_ambiguous` (an entry carries one in both suites, so it would verify
  under either), `suite_unknown` (an `algorithm` this build does not verify).
- **Added** `suite` and `signed` to the chain report. `ed25519_signed` keeps
  its name and its meaning — the count of public-key signatures — because a
  gate reads it; `signed` is the same number said without the lie.
- `LITATOLI_SUITE` refuses an unrecognised value instead of falling back to the
  default. A typo must not quietly write a log an auditor cannot accept.

### 国密 — the primitives, locked against an implementation that is not ours

A Chinese commercial cryptography assessment (商用密码应用安全性评估, "密评")
asks that integrity and non-repudiation rest on the national algorithms, and
names two ways to protect stored data: an SM3-SM2 signature, or an SM3-HMAC
value. Neither BLAKE3 nor Ed25519 is one of them. A log this engine signs today
is therefore evidence a Chinese auditor cannot accept, however sound it is —
which closes the Chinese market to it whatever else it does.

- **Added** `litatoli_core::gm`: HMAC-SM3 as a keyed MAC, and SM2 with SM3 as a
  signature. This is the primitives layer only; **no evidence entry uses it
  yet**, and the format is unchanged.
- **Every value in it is pinned against OpenSSL 3.0**, which implements both
  independently. The two SM3 vectors are also the ones published in
  GM/T 0004-2012. A fixture computed by the code it checks pins nothing.
- **Published `SM2_DIST_ID`.** SM2 does not sign the message alone: it signs
  `Z || M`, where `Z` folds in a distinguishing identifier. A verifier that does
  not know it reports a sound signature as forged, and it cannot be recovered
  from the signature. Ours is the standard default, `1234567812345678`.
- **A trap worth naming**: `openssl dgst -sm3 -sign` on an SM2 key produces
  ECDSA over an SM3 digest, which is **not** SM2DSA — the two compute `r` and
  `s` by different equations, and neither verifier accepts the other's output.
  The SM2 path needs `openssl pkeyutl -rawin -digest sm3 -pkeyopt distid:…`.
  An auditor running the wrong one reads genuine evidence as forged. The test
  fixture records the command that produced it.
- Signing is deterministic: the same key over the same bytes gives the same
  signature, so re-signing an entry is a check rather than a new fact.

### An application package, minus the date stamped on it

A HarmonyOS HAP is a ZIP, and so is an Android APK. A ZIP writes a date on every
entry, so **two builds of one unchanged source produce two different files**.
Comparing their hashes answers "different" and says nothing about the code —
which is the whole question a team porting an Android application to HarmonyOS
has to answer about the binary it ships.

Measured, not assumed: the same four entries packed twice by the OpenHarmony SDK
four seconds apart gave two files of identical length and different hashes, and
the only difference was the timestamp.

- **Added** `attest-package` and `compare-package`, and a sixth evidence type,
  `app_package` (`docs/FORMAT.md` §1.2). The payload carries three digests:
  `file_digest` over the whole file, which moves on every build;
  `inventory_digest` over the central directory; and `content_digest` over every
  entry's uncompressed bytes. The last two do not move.
- **Added** `ignored` to that payload — the list of what normalisation drops,
  travelling inside the evidence rather than only in the documentation. "Only
  the envelope differs" is unverifiable unless the reader can see which envelope
  was meant.
- **Added** three levels, and a verdict that always names the one that settled
  it. `identity` reads the tail of the file and answers which package, which
  version, and **which SDK compiled it** — `compileSdkVersion`, read from
  `module.json` without an SDK installed. `inventory` reads the central
  directory. `content` reads the bytes.
- **The inventory level may not claim identity.** It compares CRC-32, which is
  32 bits and collides on demand, so a difference it finds is conclusive and an
  agreement is a hint. It reports `no_difference_found` and exits non-zero;
  only `content` reports `matched`.
- **Added** the consistency checks that separate an attestation from
  `unzip -l | sha256sum`: an entry described one way centrally and another in
  its local header, bytes that do not match their declared CRC-32, and a name
  that appears twice. Each is a way to make one archive read as two different
  things, and each is now refused or reported by its own code.
- **Added** six reason codes: `package_content_mismatch`, `package_diverged`,
  `package_entry_duplicated`, `package_header_mismatch`,
  `package_identity_unproven`, `package_unreadable`.
- **ZIP64 is read**, not refused. A package whose sizes or offsets exceed
  32 bits — or whose packer simply chose 64-bit fields, which some do at any
  size — carries sentinels and a record of its own. The same payload in either
  encoding gives the same digests, so the container's choice never reports a
  build as changed. Sentinels with no record to explain them stay refused:
  that is a crafted archive, not a large one.

### The published specimen chain had stopped verifying

`docs/first-chain/` ships a real four-link chain and invites a reader to check
it with nothing but the binary. A company rename on 2026-08-24 rewrote an author
name inside one entry's recorded stdout; the signature reported it, as designed,
and the chain the documentation points at failed. Two of the three deliberately
broken copies also picked up `signature_invalid` on top of their own failure, so
the page's lesson — that only a pinned head catches a truncation — was no longer
demonstrable.

- **Fixed** by restoring the signed bytes. Nothing here can be re-signed: the
  keys were destroyed on purpose.
- **Added** `cli/tests/documented_examples.rs`, which runs the documented
  sequences with the real binary and an empty HOME, and pins each specimen's own
  failure mode. The examples had never been executed, which is why this and the
  next two went unseen.
- **Fixed** the reference's walkthrough, whose first example (`litatoli run echo
  "hello world"`, shown succeeding) exited 2 for anyone who had not run
  `keygen` — the key requirement was written 900 lines further down.
- **Added** `AiInferenceRecord` to the API reference. `attest-ai-inference`
  requires six fields on stdin and the documentation named none of them, so the
  command could not be used from the docs alone.

### The report says why, in a word a machine can read

A caller who wanted to tell a missing file from a bad hash had to match English
prose, which every message here is free to reword.

- **Changed** every spec entry's `errors: [String]` to
  `findings: [{reason, message}]`. **This breaks a consumer reading `errors`.**
  `reason` is stable and never reworded once published; `message` stays prose.
  One object rather than two aligned arrays, because two arrays that must stay
  in the same order are two places to get it wrong.
- **Added** both published vocabularies to the reference — the 21 report codes
  and the 11 per-entry chain codes. They were guarded by a source scan and
  written down nowhere a reader could see.
- **Added** `LITATOLI_ED25519_PUBKEY`, `LITATOLI_EXPECTED_HEAD`,
  `LITATOLI_MAX_OUTPUT_BYTES` and `LITATOLI_APPEND_FULL_VERIFY` to the
  configuration reference. The output cap in particular decides how much of a
  command's output the evidence keeps.

### The completeness gap

Verification used to report a truncated log as *"chain integrity AND signer
identity"*. The checks were not broken — cutting entries off the end leaves
nothing to find, because `seq` still runs 1..n, every `prev_hash` still matches,
and every signature is genuine. Deletion in the *middle* was always caught; the
tail breaks neither invariant, and checkpoints do not help since the same cut
removes them.

- **Added** `verify-chain --expected-head` (or `LITATOLI_EXPECTED_HEAD`) — pins
  the last entry's `blake3_signature` as recorded at close. The only check that
  detects truncation from the log alone.
- **Changed** the `proves` field to cover completeness as a second axis instead
  of implying it, and `verify-chain` now warns on stderr when no head is
  pinned. The caveat travels with the result rather than sitting in
  documentation.
- **Added** the observed `head` to the verification report, so "record the head
  when you close a log" is an instruction that can be followed.

### The witness — an anchor outside the log

`HttpWitness` could talk to a witness; nothing could *be* one over the wire, so
a witness could only ever be a local file.

- **Added** `witness-record` — receive a head as JSON on stdin, check
  monotonicity, sign and record it. What a witness service runs.
- **Added** `witness-latest` — serve the signed `WitnessedHead` for a workload,
  raw (the shape `HttpWitness` parses).
- **Added** `witness-sign` — sign a head *without* storing it, for a witness
  whose registry is a database. Enforces nothing: monotonicity belongs to a
  registry, and this has none.
- Exit codes are distinct so a service can map them: **1** = the evidence says
  no (non-monotonic, or no record), **2** = bad input or broken backend.

### Keys

- **Fixed** `keygen` created only the Ed25519 key, so the very next command
  failed on the *other* secret with an error asking the operator to invent 64
  hex characters that no command produced. It now creates both, with
  `--mac-out` to place the MAC key, and skips it when `LITATOLI_SIGNING_KEY` is
  already set.

### Identity

- **Changed** the in-toto predicate types and the default log path from
  their earlier internal names to `litatoli.dev` / `.litatoli/`. Safe only because
  litatoli had never been used in anger — there are no attestation consumers
  and no evidence under the old default. pimatika's independent verifier moved
  in lockstep, and the pinned Rekor `payloadHash` was re-derived from *its*
  implementation rather than copied from this one.

### Documentation and packaging

- **Added** `docs/FORMAT.md` §7 (freshness witness: `Head`, its sorted-key
  canonical bytes, `WitnessedHead`, the monotonicity rule, the HTTP protocol,
  and the comparison table) and §8 (what a verification result must state).
  §7.7 records that a `file:` registry signs at *read* time with the reader's
  own key and is therefore not a countersignature.
- **Added** `docs/first-chain/` — a real four-link chain over real commits,
  with three deliberately broken copies, verifiable with nothing but the
  binary.
- **Added** CI (fmt, clippy, tests, plus the README quick start and a
  truncation check that must keep failing) and tag-triggered releases with
  static Linux binaries and `SHA256SUMS`.
- **Changed** the README to lead with the evidence layer for AI-written code
  and to document `keygen`, `checkpoint`, `verify-chain` and the witness — none
  of which had a section.
