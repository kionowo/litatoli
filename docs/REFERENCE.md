# Reference

Everything technical: every CLI command, the evidence-log format, hypothesis
gating, the Rust API, the security model, and troubleshooting. For a guided
first run, start with [Getting Started](GETTING-STARTED.md). For the on-disk
format, see [FORMAT.md](FORMAT.md).

## Why Litatoli?

SOC 2, HIPAA, IEC 62304 and the rest all assume the person who approved your
code understood it. AI-generated code strains that assumption, and when the
model writes both the implementation and the tests, the coverage reflects *the
model's* reading of the requirements rather than an independent check of them.

Litatoli records the difference — structurally, not on the model's word:

- **Command execution with evidence** — captures exit code, stdout/stderr, FS diffs, network activity, all keyed-BLAKE3-signed
- **Git verification** — proves a commit exists, a push reached the remote, commit details match expectations
- **Hypothesis gating** — blocks costly actions (cargo build, docker-compose up, database migrations) unless chain-validated prior evidence exists
- **Message scanning** — detects success claims in agent output and verifies them against reality
- **Shell injection prevention** — POSIX-compliant lexer rejects injection attempts before execution
- **Database state verification** — hashes query output to prove database state at a point in time
- **Network activity capture** — monitors `/proc/net/tcp{,6}` to record new outbound TCP connections during execution
- **Append-only evidence log** — keyed-BLAKE3-signed, chain-linked JSONL for forensic audit trails

## Command walkthrough

Every command that seals needs a key first. `keygen` is the only command that
creates key material, and it writes both keys to `~/.config/litatoli/`:

```bash
litatoli keygen
```

Without it, `run` and `attest` exit 2 and say so. Verification needs no key —
see [Configuration reference](#configuration-reference).

### Run a command and capture evidence

```bash
litatoli run echo "hello world"
```

Output:

```json
{
  "overall_ok": true,
  "specs": [
    {
      "id": "run:echo 'hello world'",
      "ok": true
    }
  ],
  "metrics": {
    "blake3_signature": "0ce70862…",
    "command": "echo 'hello world'",
    "elapsed_ms": 20,
    "evidence_type": "command_run",
    "execution": {
      "argv": ["hello world"],
      "cwd": "/home/you/project",
      "executable": "echo",
      "timed_out": false,
      "version": 2
    },
    "exit_code": 0,
    "network_activity": {
      "new_connections": [],
      "outbound_count": 0
    },
    "stderr": "",
    "stderr_total_bytes": 0,
    "stderr_truncated": false,
    "stdout": "hello world\n",
    "stdout_total_bytes": 12,
    "stdout_truncated": false,
    "verified": true
  }
}
```

### Verify a file exists

```bash
litatoli verify-file ./README.md
```

```json
{
  "overall_ok": true,
  "specs": [{ "id": "verify-file:./README.md", "ok": true }],
  "metrics": {
    "evidence_type": "file_existence",
    "details": { "path": "./README.md", "exists": true, "size": 1234, "content_hash": "abc123..." }
  }
}
```

### Verify with expected hash

```bash
litatoli verify-file ./output.json --expected-hash 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
```

Returns `"hash_match": true` and exit code 0 if the SHA-256 matches, or `"hash_match": false` and exit code 1 if not.

### Capture evidence to a log file

```bash
litatoli run --log-file evidence.jsonl --watch-dir ./src make test
```

This creates a chain-linked JSONL evidence file. Each entry is keyed-BLAKE3-signed and linked to the previous entry.

### Gate a costly action

```bash
litatoli evaluate-hypothesis \
  --hypothesis "The code compiles" \
  --proposed-command "cargo build --release" \
  --log-file evidence.jsonl
```

If no prior related evidence (e.g., a passing `cargo check`) exists in the log, Litatoli blocks the action:

```json
{
  "overall_ok": false,
  "specs": [{
    "id": "evaluate-hypothesis",
    "ok": false,
    "findings": [{
      "reason": "hypothesis_unproven",
      "message": "1. Run `cargo check` first\n2. Run an isolated `#[test]` targeting the specific module\nOnce completed, re-submit your proposed command."
    }]
  }],
  "metrics": {
    "action_blocked": true,
    "detected_pattern": "cargo-build-release",
    "cost_estimate_secs": 180,
    "required_proof_steps": ["Run `cargo check` first", "Run an isolated `#[test]` targeting the specific module"]
  }
}
```

## CLI reference

Commands print their result to stdout — most of them as the JSON report below,
with the exceptions listed after it. Logs and warnings go to stderr.

**Global flag**: `--log-level <LEVEL>` (default: `warn`, options: `trace`, `debug`, `info`, `warn`, `error`)

**Version**: `litatoli --version` (or `-V`) prints the binary's name and release,
e.g. `litatoli 0.1.0`, and exits 0.

**Exit codes**: `0` = verified/success, `1` = fabrication/mismatch/blocked, `2` = I/O or parse error.
A reader that stops early (`litatoli … | head -c1`) does not change the exit
code: output to a closed pipe is dropped, and the command still exits with the
code its own outcome earned.

### The report, and the codes you can branch on

Most commands print one report with this shape:

```json
{
  "overall_ok": false,
  "specs": [
    {
      "id": "verify-file:/etc/absent",
      "ok": false,
      "findings": [
        { "reason": "check_failed", "message": "File /etc/absent does not exist" }
      ]
    }
  ],
  "metrics": { }
}
```

`findings` is absent on a check that passed.

These print something else:

- `export-pubkey` prints the bare hex public key — Ed25519, or SM2 under the
  国密 suite.
- `list-patterns` prints a JSON array of patterns.
- `query` prints a text summary, or a JSON array of entries with `--json`.
- `witness-latest` and `witness-sign` print the raw `WitnessedHead` on
  success. `witness-latest` for a workload the witness has never seen prints
  the report, with the reason `witness_record_absent`.
- `registry-create` without `--out` prints the signed registry itself. With a
  file to write (`--out`, and always for `registry-add-key` and
  `registry-revoke-key`) they print the report.
- `attest-ai-inference` prints one `{"sealed":true,"seq":N}` line per sealed
  record before its report.

Error reports that are not a check failing (a missing key, an unreadable log,
a refused option) carry the reason `input_unreadable`.

**Branch on `reason`, not on `message`.** `reason` is the contract: lowercase
and underscores, so it works as a JSON key, a metric label or a shell
comparison, and it is **never reworded once published**. `message` is prose for
a person and may be rewritten whenever it reads better. Both come from one
value, so they cannot drift apart.

| `reason` | What it says |
|---|---|
| `attestation_rejected` | A signed statement was refused — its content or its signer |
| `check_failed` | A declared check ran and did not pass |
| `command_failed` | The command exited non-zero |
| `db_unreachable` | The database the check names could not be reached |
| `file_absent` | A file the check names is not there |
| `git_commit_unverified` | A commit was claimed and could not be confirmed |
| `git_push_unverified` | A push was claimed and could not be confirmed |
| `hash_mismatch` | The file is there, and its content is not the one recorded |
| `hash_unreadable` | The hash could not be computed at all |
| `head_mismatch` | The log's head is not the head that was pinned |
| `head_unauthenticated` | The head matches, and no signature covers it, so it proves nothing (§1.4 of the format) |
| `hitl_retry_required` | A human has to look before this can be settled |
| `hypothesis_unproven` | The stated hypothesis was not established by the run |
| `input_unreadable` | The input file could not be read or parsed |
| `key_registry_invalid` | The signed key registry did not verify |
| `package_content_mismatch` | An entry's bytes are not the ones the package declares |
| `package_diverged` | Two packages were compared, and their payloads differ |
| `package_entry_duplicated` | One name appears twice, so the package is ambiguous |
| `package_header_mismatch` | A package describes one entry two ways |
| `package_identity_unproven` | Nothing differed, at a level that cannot assert identity |
| `package_too_large` | The package declares more than the reader accepts to hold or inflate |
| `package_unreadable` | The package did not parse as an archive |
| `proof_absent` | Nothing was produced to prove the claim |
| `registry_invalid` | The registry file did not parse |
| `timestamp_unvalidated` | A timestamp token was stored but not checked |
| `trust_anchor_absent` | Nothing pins who may sign, so the log is only self-consistent |
| `verification_errored` | Verification could not run to a verdict |
| `verification_failed` | Verification ran, and the answer is no |
| `witness_rejected` | The freshness witness refused the head |
| `witness_record_absent` | The witness has never recorded a head for that workload — freshness is not established |

**Per-entry chain failures** carry their own vocabulary. `verify-chain` and
`verify-ed25519` report one of these against the entry that failed:

| `reason` | What it says |
|---|---|
| `chain_broken` | This entry's `prev_hash` is not the previous entry's signature |
| `checkpoint_count_mismatch` | A checkpoint's `entry_count` does not match what it covers |
| `checkpoint_malformed` | A checkpoint entry's payload is not the shape a checkpoint has |
| `checkpoint_root_mismatch` | A checkpoint's Merkle root is not the root of the entries before it |
| `checkpoint_seq_mismatch` | A checkpoint's `through_seq` does not match what it covers |
| `legacy_commitment_malformed` | A legacy commitment's payload is not one this build checks |
| `legacy_commitment_mismatch` | The entries before a legacy commitment are not the ones it was made over |
| `legacy_commitment_unsigned` | A legacy commitment whose own signature does not cover its MAC |
| `mac_absent` | The entry carries no MAC at all — one was stripped |
| `mac_ambiguous` | The entry carries a MAC in both suites, so it would verify under either |
| `seq_out_of_order` | `seq` is not this entry's position — something was inserted, removed or reordered |
| `signature_absent` | The entry carries no public-key signature at all |
| `signature_incomplete` | A signature without its public key, or the reverse |
| `signature_invalid` | The signature does not verify over the entry's bytes |
| `signature_version_unknown` | The entry's `sig_version` is not one this build verifies |
| `signer_not_singular` | Entries are signed by more than one key, and only one was pinned |
| `signer_untrusted` | The signing key is not authorized by the registry at this entry's timestamp |
| `suite_unknown` | The entry's `algorithm` names a suite this build does not verify |

Adding a code is a feature; changing one is a break. A build that raises a code
absent from these two tables fails.

### `run` — Execute with evidence capture

```bash
litatoli run [OPTIONS] <CMD> [ARGS...]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--cwd <PATH>` | `.` | Working directory |
| `--timeout <SECS>` | — | Kill after N seconds (SIGTERM, then SIGKILL after 2s grace) |
| `--watch-dir <PATH>` | — | Snapshot directory before/after for FS diff |
| `--log-file <PATH>` | — | Append to BLAKE3-signed JSONL evidence log |

Captures: exit code, stdout, stderr, elapsed time, the suite's MAC (`blake3_signature`, or `sm3_signature` under `LITATOLI_SUITE=gm`), filesystem diff (if `--watch-dir`), new TCP connections (Linux).

The MAC key is resolved, and `--log-file` opened and verified, **before the command starts**. If either fails the command does not run: exit 2, and no effect without a record.

`execution` records the observed invocation as a versioned object: `version: 2`,
`executable`, `argv` (including empty arguments), the resolved absolute `cwd`,
and `timed_out`. It is covered by the outcome MAC; `command` is a quoted display
spelling, not a substitute for the structured argv. This changes the outcome
MAC format for newly executed commands, not the outer evidence-chain format.
Caller-supplied `attest` results have no `execution` object and retain their
previous MAC payload.

A timeout still exits 2, but now returns and, with `--log-file`, appends a
signed outcome with `exit_code: -1`, `execution.timed_out: true`, retained
partial output, truncation counters, and any requested filesystem diff after
termination. Effects before the timeout are not rolled back. A failed append
is reported as an audit failure, not as a successful recording.

### `attest` — Sign a pre-captured result

```bash
echo '{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}' | litatoli attest
```

| Option | Default | Description |
|--------|---------|-------------|
| `--log-file <PATH>` | — | Append to evidence log |
| `--run-id <ID>` | — | Correlation id sealed into the entry's signed top-level `run_id` field, so the whole run is queryable with `query --run-id` |
| `--continue-from-head` | off | The log file holds only the **last** entry of a chain kept elsewhere (a database). Its signatures are verified and the new entry chains onto it; earlier entries are not read, so an append costs the same on any length of chain. Checking the whole chain stays `verify-chain`'s job |

Reads JSON from stdin (max 100MB). Signs the result with the suite's MAC without re-executing the command. Under `LITATOLI_SUITE=gm` the MAC is HMAC-SM3, in `sm3_signature`, and the SM3 and SM2 keys are all it needs. Evidence type: `command_attest`.

### `attest-ot-run` — Sign an OT simulation run

```bash
echo '{"simulator_image_hash":"abc...","agent_code_hash":"def...","modbus_blocks_count":3,"iec62443_sl_target":"SL-T 1","outcome":"success","sandbox_id":"a1b2c3d4...","inspection_interface":"tap-ot-a1b2c3d4","raw_log":null}' | \
  litatoli attest-ot-run \
    --simulator-image-hash "abc..." \
    --agent-code-hash "def..." \
    --modbus-blocks-count 3 \
    --iec62443-sl-target "SL-T 1"
```

| Option | Default | Description |
|--------|---------|-------------|
| `--simulator-image-hash <SHA256>` | *required* | SHA-256 of the Ghost PLC Docker image (must match `SandboxProfile.ghost_plc_image_hash`) |
| `--agent-code-hash <SHA256>` | *required* | SHA-256 of the agent code under test |
| `--modbus-blocks-count <N>` | *required* | Number of Modbus writes blocked by the eBPF filter during the run |
| `--iec62443-sl-target <LEVEL>` | *required* | IEC 62443 Security Level target (e.g. `"SL-T 1"`) |
| `--log-file <PATH>` | — | Append to evidence log |

Reads `OtRunInput` JSON from stdin (max 100MB). All four CLI arguments are **authoritative** — the handler cross-checks each against the corresponding stdin field and fails with exit code 1 (fabrication) on any mismatch. The signed `OtRunOutcome` record is built from the validated CLI values, cryptographically binding the evidence to the CLI invocation contract. Evidence type: `ot_simulation_run`.

### `attest-ai-inference` — Seal an AI inference session

```bash
litatoli attest-ai-inference --permit-digest blake3:<hex> --model-digest blake3:<hex> \
  [--log-file <PATH>] [--sync-every <N>]  < records.jsonl
```

Reads `AiInferenceRecord` JSONL from stdin — one record per line — and appends a chained, signed `ai_inference` entry per record as it arrives. One long-lived process seals a whole session, so per-inference cost is an append, not a process spawn. Every record's `permit_digest`/`model_digest` must match the CLI arguments (a session is pinned to ONE build); any mismatch or parse error fails closed. `--sync-every N` fsyncs the log every N records (default 1 = every record durable before its ack; N>1 amortizes fsync cost but a crash may drop records since the last boundary).

### `attest-package` — Seal a HAP or an APK

```bash
litatoli attest-package app.hap [--level identity|inventory|content] [--log-file <PATH>]
```

| Option | Default | Description |
|--------|---------|-------------|
| `<PACKAGE>` | *required* | The package to read |
| `--level <LEVEL>` | `content` | How much to read — see below |
| `--log-file <PATH>` | — | Append to evidence log |

A HAP — the package a HarmonyOS application ships in — is a ZIP, and so is an
APK. A ZIP stamps a date on every entry, so **two builds of one unchanged source
are two different files**. Their hashes differ, and that difference says nothing
about the code.

This reads the package and records three digests instead of one: `file_digest`
over the whole file, which differs on every build; `inventory_digest` over the
central directory; and `content_digest` over every entry's uncompressed bytes.
The last two are unmoved by the date, the entry order, the compression, and the
signature block. Exactly what they ignore is listed in the payload's `ignored`
field, so a reader can check the claim rather than take it.

It also reads what the package declares about itself — for a HAP, `bundleName`,
`versionName`, `buildMode`, and **`compileSdkVersion`, the SDK that compiled the
bytecode**. No SDK is needed to read it.

| `--level` | What it reads | What it can conclude |
|---|---|---|
| `identity` | the tail of the file | which package, which version, which SDK |
| `inventory` | the central directory | that two packages **differ** |
| `content` | every entry's bytes | that two packages are the **same** |

`identity` and `inventory` read under 1 % of a package. On a real 36.7 MB signed
HAP that is roughly 300 KB — little enough to answer over a range request
without fetching the artefact.

**Size is not a limit.** A ZIP stores sizes and offsets in 32 bits and switches
to a 64-bit encoding — ZIP64 — when one of them no longer fits: an archive or an
entry past 4 GB, or more than 65 535 entries. Some packers use it whatever the
size. Both encodings are read, and the same payload in either gives the same
digests, so the packer's choice never reports a build as changed.

Exit 1 when the package is readable but not internally consistent: an entry
described one way in the central directory and another in its local header, or
bytes that do not match the CRC-32 declared for them. Both make a package
ambiguous, and a claim must not be built on one. Exit 2 when it does not parse —
including an archive that carries ZIP64 sentinels with no ZIP64 record to
explain them, which is crafted rather than large, and one whose central
directory disagrees with the record closing it: more entries than it declares,
or bytes between the two. A low count would otherwise hide an entry from every
digest while another reader still extracts it. Evidence type: `app_package`.

### `compare-package` — Did the build reproduce?

```bash
litatoli compare-package built.hap shipped.hap [--level inventory|content]
```

Exits 0 **only** when identity is established, which needs `--level content`.

| Verdict | Meaning |
|---|---|
| `matched` | the payloads are the same; the files may still differ |
| `diverged` | the payloads differ |
| `no_difference_found` | nothing differed, at a level that cannot assert identity |
| `not_attempted` | a package is inconsistent, so it was not compared |

`--level inventory` compares CRC-32, which is 32 bits and collides on demand.
A difference it finds is conclusive; an agreement is a hint. So it reports
`no_difference_found` and exits non-zero — a gate that read that as a pass would
be reading a check that never looked.

### `verify-file` — Check file existence and hash

```bash
litatoli verify-file <PATH> [--expected-hash <SHA256>]
```

Without `--expected-hash`: verifies file exists and reports its SHA-256.
With `--expected-hash`: additionally verifies the hash matches.

### `verify-git-commit` — Verify a commit exists

```bash
litatoli verify-git-commit <HASH> [--cwd <PATH>]
```

Runs `git show --no-patch` and returns commit details (author, date, message).
Returns exit 1 (`Fabrication`) if the commit doesn't exist.

### `verify-git-push` — Verify a commit reached a remote

```bash
litatoli verify-git-push <REMOTE> <BRANCH> <HASH> [--cwd <PATH>]
```

Runs `git ls-remote` and verifies the commit hash matches the remote branch head.

### `evaluate-message` — Scan agent text for claims

```bash
litatoli evaluate-message <MESSAGE> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--cwd <PATH>` | `.` | Git repo root |
| `--remote <NAME>` | — | Override remote for push verification |
| `--branch <NAME>` | — | Override branch for push verification |
| `--file-path <PATH>` | — | File to verify for creation claims |

Detects success keywords (`success`, `completed`, `pushed`, `committed`, `created`, `deployed`, `done`, etc.) and routes to the appropriate verifier:

| Claim type | Detection | Verification |
|------------|-----------|--------------|
| Git push | Message contains "push" + hex hash | `git ls-remote` against remote |
| Git commit | Message contains "commit" + hex hash | `git show` for commit details |
| File creation | Message contains file creation keywords | File existence + SHA-256 |
| Generic success | Any other success keyword | Returns `requires_retry: true` |

### `evaluate-hypothesis` — Gate costly actions

```bash
litatoli evaluate-hypothesis --hypothesis <TEXT> --proposed-command <CMD> [--log-file <PATH>] [--patterns <TOML>]
```

Blocks costly actions unless prior chain-validated evidence exists. Proof must be both **semantically related** and **chain-validated** — a passing `cargo check` unblocks `cargo build`, but an unrelated `echo hello` does not, and a tampered or reordered log entry is rejected.

| Option | Default | Description |
|--------|---------|-------------|
| `--log-file <PATH>` | — | JSONL evidence log to check for prior proof |
| `--patterns <TOML>` | — | Custom costly action patterns (merged with built-in) |

### `check-proof` — Read-only proof query

```bash
litatoli check-proof --proposed-command <CMD> --log-file <PATH> [--patterns <TOML>]
```

Unlike `evaluate-hypothesis` (which *blocks*), `check-proof` is a pure *query*: it reports whether sufficient chain-validated proof exists for a proposed command, without blocking anything. This enables **predictive workflows** where an orchestrator checks proof availability *before* planning, so agents know upfront which lightweight steps to run first — zero wasted LLM roundtrips on reactive rejections.

```json
{
  "overall_ok": true,
  "metrics": {
    "proof_found": true,
    "matching_entry_seq": 7,
    "detected_pattern": "cargo-build-release",
    "cost_estimate_secs": 180,
    "proof_keywords": ["cargo check", "cargo test", "cargo clippy"]
  }
}
```

When `proof_found` is `false`, the response includes `required_proof_steps` — the lightweight commands to run first.

### `query` — Return one run by its correlation id

```bash
litatoli query --log-file ev.jsonl --run-id <id> [--json]
```

Returns every entry whose signed top-level `run_id` matches — a structured-field match, not a text search of the payload. Exits 1 when no entry carries the id. `--json` emits the matching entries as a JSON array instead of a summary. This command only SELECTS; pair it with `verify-chain` for authenticity.

### `list-patterns` — Export gating rules

```bash
litatoli list-patterns
```

Outputs all costly action patterns as a JSON array. Enables orchestrators to discover gating rules at boot time and generate tool schemas with evidence pre-conditions.

```json
[
  {
    "label": "maturin-develop",
    "substring": "maturin develop",
    "cost_estimate_secs": 90,
    "proof_steps": ["Run an isolated unit test...", "Confirm with cargo test..."],
    "proof_keywords": ["cargo test", "cargo check", "rustc"]
  }
]
```

### Custom patterns (TOML)

Both `evaluate-hypothesis` and `check-proof` accept `--patterns <file.toml>` to load custom costly action patterns. Custom patterns are merged with built-in patterns; if a custom pattern has the same `label` as a built-in, it **replaces** the built-in.

```toml
[[patterns]]
label = "terraform-apply"
substring = "terraform apply"
cost_estimate_secs = 120
proof_steps = ["Run terraform plan first", "Validate with terraform validate"]
proof_keywords = ["terraform plan", "terraform validate"]

[[patterns]]
label = "npm-publish"
substring = "npm publish"
cost_estimate_secs = 30
proof_steps = ["npm test"]
proof_keywords = ["npm test", "npm run test"]
```

### `verify-db-state` — Verify database query result

```bash
litatoli verify-db-state \
  --connection-string "postgres://user:pass@localhost/db" \
  --query "SELECT count(*) FROM users" \
  --expected-hash <SHA256>
```

Runs the query via `psql` (PostgreSQL) or `sqlite3` (SQLite), hashes the raw output with SHA-256, and compares against the expected hash. Connection strings are **redacted** in output — credentials never appear in reports.

| Backend | Detection | Tool |
|---------|-----------|------|
| SQLite | URL starts with `sqlite:`, or ends with `.db`/`.sqlite`/`.sqlite3` | `sqlite3` |
| PostgreSQL | anything else | `psql -t -A -c` |

### `batch-verify` — Parallel verification

```bash
echo '[{"type":"file","path":"./out.json"},{"type":"git-commit","hash":"abc1234","cwd":"."}]' | litatoli batch-verify
```

| Option | Default | Description |
|--------|---------|-------------|
| `--spec <PATH>` | stdin | JSON file path (use `-` for explicit stdin) |

Runs all specs in parallel via rayon. Supported spec types:

| Type | Required fields | Optional fields |
|------|----------------|-----------------|
| `file` | `path` | `expected_hash` |
| `git-commit` | `hash` | `cwd` (default `.`) |
| `git-push` | `remote`, `branch`, `hash` | `cwd` (default `.`) |
| `message` | `text` | `cwd` (default `.`) |
| `db-state` | `connection_string`, `query`, `expected_hash` | — |

### `export-attestations` — in-toto / DSSE interop export

```bash
litatoli export-attestations --log-file evidence.jsonl --out attestations.jsonl [--run-id ID --expected-pubkey HEX --expected-head HEX] [--dsse] [--sigstore-bundle] [--chain-summary]
```

Projects the evidence log into **in-toto v1 Statements** (JSONL, one per
entry). With `--run-id`, the exporter first verifies the full source chain
against `--expected-pubkey` and `--expected-head` (or their documented
environment variables), then emits a signed run-export manifest and signed
entry Statements. The signed manifest is the authoritative package: it embeds the selected
raw source lines and their BLAKE3 digests. Each `predicate.raw_records`
element is the exact UTF-8 JSON line from the source log. Verify the DSSE
signature against a trusted export key, require the run-export predicate type,
hash the UTF-8 bytes of each raw record string with BLAKE3 and compare each
digest to the corresponding subject, parse each string as JSON, and check the
record count. This byte-level contract is independent of JSON key ordering,
number spelling, or escape choices; no JSON canonicalization is implied. The additional per-entry Statements are convenience projections;
they do not define package membership, so consumers must not infer membership
from the number of detached lines. The selection is an exporter assertion over
the pinned input log; it does not prove that the runtime captured every
real-world event. If requested, the chain
summary still describes the full source log. Without `--run-id`, statements
may instead be wrapped in DSSE envelopes or Sigstore bundles.

| Option | Default | Description |
|---|---|---|
| `--log-file` | required | Append-only JSONL evidence log to export |
| `--out` | required | Destination file (attestations, one per line) |
| `--run-id` | — | Select entries whose signed top-level run_id matches. Requires `--expected-pubkey` and `--expected-head` (or `LITATOLI_ED25519_PUBKEY` and `LITATOLI_EXPECTED_HEAD`); verifies the full source chain before signing the run export. |
| `--expected-pubkey` | — | Pin the Ed25519 signer of the complete input chain. Required with `--run-id`. |
| `--expected-head` | — | Pin the independently recorded MAC of the input chain's final entry, preventing export of a truncated prefix. Required with `--run-id`. |
| `--dsse` | off | Wrap each Statement in a signed DSSE envelope (requires an Ed25519 key — see [Key resolution](#key-resolution)) |
| `--sigstore-bundle` | off | Wrap each signed DSSE envelope in a Sigstore bundle (v0.3), read directly by `cosign --bundle`. Implies `--dsse`. |
| `--chain-summary` | off | Append one Statement covering the whole chain (file digest, head MAC, seq range, signer pubkeys, trailing checkpoint) |

Mapping: `subject[0]` is the entry itself (unkeyed BLAKE3 digest of the exact
raw log line — re-derivable by anyone holding the log, no MAC key needed);
entries whose payload carries `model_digest` / `permit_digest` get extra `model` /
`permit` subjects so attestations can be looked up by artifact digest; the
predicate is the original entry verbatim
(`predicateType: https://litatoli.dev/attestations/evidence/v1`).

**cosign interop.** Two automated tests in `cli/tests/integration.rs` cover it. `test_export_attestations_dsse_signature_verifies` recomputes the DSSE Pre-Authentication Encoding and verifies the Ed25519 signature with the exported public key on every run. `test_cosign_binary_verifies_dsse_attestation` runs the actual `cosign` binary against an exported attestation — gated on cosign being installed, so it runs wherever cosign is present (verified against cosign v3.1.3) and is skipped otherwise. Reproduce it by hand:

```bash
# litatoli.pub: the Ed25519 key from export-pubkey, as PEM/SPKI
( printf '302a300506032b6570032100'; litatoli export-pubkey ) \
  | xxd -r -p | openssl pkey -pubin -inform DER -out litatoli.pub

litatoli export-attestations --log-file ev.jsonl --out att.jsonl --sigstore-bundle
head -1 att.jsonl > attestation.sigstore.json  # first bundle (entry seq 1)
head -1 ev.jsonl | tr -d '\n' > line1          # the raw line it attests

cosign verify-blob-attestation --bundle attestation.sigstore.json --new-bundle-format \
  --key litatoli.pub --insecure-ignore-tlog \
  --type https://litatoli.dev/attestations/evidence/v1 \
  line1                                        # -> Verified OK
```

`--sigstore-bundle` emits the v0.3 bundle cosign reads with `--bundle` — the
format cosign is standardising on, not the older `--signature` flag it has
deprecated toward removal. `--new-bundle-format` is transitional: cosign is
making that format the default, at which point the flag goes away.
(`litatoli.pub` is the Ed25519 public key from `export-pubkey`, converted to
PEM/SPKI; `--insecure-ignore-tlog` because these attestations are not uploaded
to a public transparency log.)

Plain `--dsse` stays the portable default. A Sigstore bundle is a
cosign-targeted wrapping: it couples to Sigstore's evolving schema, blanks the
self-describing keyid (cosign matches by `--key`), and expects a transparency
log litatoli does not use — while a plain DSSE envelope is read by any
DSSE / in-toto tool. Use `--sigstore-bundle` for cosign, `--dsse` for everyone
else.

The full on-disk format is specified in [FORMAT.md](FORMAT.md) — precisely
enough to build an independent verifier with no litatoli code (a Python
reference that verifies a bare log with `--chain` lives in the PimaTika
repository, at
[`tools/verify_bundle.py`](https://github.com/kionowo/pimatika/blob/main/tools/verify_bundle.py)).

**Scope:** this is a *presentation-layer projection* for interop and
auditor familiarity. A DSSE verifier checks that each attestation is signed by
the expected key; it does **not** understand `seq`/`prev_hash` continuity,
Merkle checkpoints or permit cross-anchoring — chain integrity still requires
`verify-chain`. The canonical JSONL format is unchanged. Export fails closed:
any unparseable log line aborts the whole export (never a silent partial view).

### `sign-attestation` — DSSE-sign an external in-toto Statement

```bash
litatoli sign-attestation --statement statement.json --out envelope.dsse.json
```

Wraps an existing in-toto v1 Statement built by any producer (e.g. nazelo-trust's runtime-enforcement attestation) in a DSSE envelope signed with the configured Ed25519 key. Fail-closed: refuses anything that is not a well-formed in-toto v1 Statement. (`export-attestations` projects *this* log into Statements; `sign-attestation` signs a Statement you already hold.)

### `secure-run` — execution without a shell

```bash
litatoli secure-run <COMMAND> [OPTIONS]
```

| Option | Default | Description |
|--------|---------|-------------|
| `--cwd <PATH>` | `.` | Working directory |
| `--timeout <SECS>` | — | Kill after N seconds |
| `--no-verify` | off | Skip post-execution verification |
| `--unsafe-shell` | off | Pass raw string to `/bin/sh -c` (`cmd.exe /C` on Windows) (DANGEROUS) |

**What this is, and where it stops.** The command is tokenized and executed
directly — no shell interprets it, so there is nothing for a metacharacter to
mean. That refuses shell injection; it does not make the command safe, and
`--unsafe-shell` hands the raw string to `/bin/sh -c` (`cmd.exe /C` on
Windows) and gives all of it back.

**On Windows.** The lexer is the same POSIX one, so a backslash escapes the
next character: write a Windows path with forward slashes
(`C:/work/build.cmd`) or in single quotes (`'C:\work\build.cmd'`). `run`
takes its argv as given and has no such concern. `C:\…\git.exe` is
recognised as `git`.

Commands are tokenized with a POSIX-compliant shell lexer. Shell metacharacters (`;`, `|`, `&`, `` ` ``, `$()`) are treated as **literal data**, preventing injection attacks.

**Post-execution verification** is automatic for critical commands:

| Command pattern | Verification |
|----------------|--------------|
| `git push` | Verifies commit reached remote via `git ls-remote` |
| `git commit` | Verifies commit exists via `git show` |
| `rm` | Each target appears as removed in a filesystem diff of the working directory |
| `mv` | The destination was created or changed, and each source removed |
| `cp` | The destination was created or changed |

A command is matched on the **argv that runs**, not on how it was spelled: `"rm" -f x`, `/bin/rm -f x` and `sudo -u root rm -f x` are all `rm`. `env`, `sudo`, `nice`, `nohup`, `time`, `timeout` and `command` are looked through, as are git's global options (`git -C dir push`).

Only supported wrapper forms are looked through. `env -S`/`--split-string`
(including attached and combined forms) and unsupported `env` options do run,
but cannot produce `verified: true`: env's own re-tokenization is not guessed
from POSIX words. Use an explicit command or deliberately opt out with
`--no-verify`. Quoted empty arguments are preserved rather than dropped.

The JSON result retains `stdout_truncated`, `stderr_truncated`, both
`*_total_bytes` counters, and `execution`, even with `--no-verify` or after a
timeout. The signed command spelling can be reconstructed from execution's
executable and argv using the same POSIX quoting as `run`; the requested
`command` in this wrapper remains a display of the original request.

Two limits. `sh -c '…'` is not followed: what runs there is a string, not an argv, and it is checked on its exit code alone. Under `--unsafe-shell` only the command's leading words are read, so in `true; rm x` the `rm` is not seen. And the git verifiers run in `--cwd`: `git -C other push` is recognised, then checked against `--cwd`, not `other`.

Git push parsing is **token-aware** — flags (`--force`, `-u`, `--set-upstream`, `--force-with-lease`) in any position are correctly skipped when extracting remote/branch targets.

## The evidence chain, end to end

The commands above produce records. This section is how those records become
something an auditor can act on.

### `keygen` — Create the two keys

```bash
litatoli keygen
```

Sealing needs **two** secrets and this makes both:

| Key | Where | What it does |
|---|---|---|
| Ed25519 | `LITATOLI_ED25519_KEY_FILE` / `~/.config/litatoli/ed25519.key`, or `--out` | The public-key signature a third party verifies. This is what an auditor pins. |
| keyed BLAKE3 | `LITATOLI_KEY_FILE` / `~/.config/litatoli/signing.key`, or `--mac-out` | The MAC that chains entries together. Never leaves your trust domain. |

Both files are written mode `0600`, and a directory `keygen` has to create for
them (`~/.config/litatoli` on a fresh account) is created `0700` on Unix. A
directory that already exists keeps the mode its owner gave it.

The MAC key is skipped when `LITATOLI_SIGNING_KEY` is already set — the env var
wins at load, so writing a file that is never read would be a lie on disk.
`--force` rotates. Nothing is ever auto-generated: a key that appears by itself
has no rotation or distribution story.

Publish the Ed25519 public key. `litatoli export-pubkey` prints it.

#### `--suite gm` — the 国密 pair

```bash
litatoli keygen --suite gm
export LITATOLI_SUITE=gm
```

A Chinese commercial cryptography assessment (商用密码应用安全性评估) requires
the national algorithms for integrity and non-repudiation. It accepts neither
BLAKE3 nor Ed25519, so a log signed with them is sound evidence that such an
assessment refuses. `--suite gm` writes the pair it does accept:

| Key | Where | What it does |
|---|---|---|
| SM2 | `LITATOLI_SM2_KEY_FILE` / `~/.config/litatoli/sm2.key`, or `--out` | The signature an auditor pins. SEC1 uncompressed public key, 130 hex characters. |
| HMAC-SM3 | `LITATOLI_SM3_KEY_FILE` / `~/.config/litatoli/sm3.key`, or `--mac-out` | The MAC that chains entries. Never leaves your trust domain. |

`LITATOLI_SM3_KEY` and `LITATOLI_SM2_KEY` are the env-var forms, 64 hex
characters each, and they win over the files.

The SM2 key to publish and pin is what `litatoli export-pubkey` prints under
`LITATOLI_SUITE=gm` (or with `--suite gm`): the SEC1 uncompressed key, 130 hex
characters. It is the same `public_key` that `keygen --suite gm` reports, and
every entry carries it as `sm2_pubkey`; pass it to
`verify-chain --expected-pubkey`.

**`LITATOLI_SUITE` decides what every command writes**: unset or `default` for
Ed25519 and BLAKE3, `gm` for SM2 and HMAC-SM3. Any other value is refused
rather than treated as the default — a typo must not quietly write a log an
auditor cannot accept. One variable and not a flag per command, because a log
is one suite for its whole life: each entry links to the previous one's MAC,
and a chain cannot have two links.

`verify-chain` needs no flag. It reads each entry's `algorithm` and checks it
with the matching algorithms; its report says which under `suite`. Mixing is
not a configuration but a broken chain, and it is reported as one.

A command that appends to a log (or searches it for proof) with the other
suite selected refuses with `suite mismatch on line N`, naming the suite that
wrote the log and the `LITATOLI_SUITE` value that opens it — not "invalid
signature", since nothing in the log is wrong. A MAC key that is not the one
that chained the log is reported the same way, as `MAC key mismatch`.

**An SM2 signature carries a published constant.** It signs `Z || M`, not the
message alone, and `Z` folds in a distinguishing identifier — the GM/T
0003-2012 default, `1234567812345678`. A verifier using another one reports a
sound signature as forged. With OpenSSL 3, the SM2 path is
`openssl pkeyutl -verify -rawin -digest sm3 -pkeyopt distid:1234567812345678`;
`openssl dgst -sm3 -verify` is a different check — ECDSA over an SM3 digest —
and it rejects every SM2 signature.

### `checkpoint` — Commit to everything so far

```bash
litatoli checkpoint --log-file evidence.jsonl
```

Appends a signed entry carrying the Merkle root of every entry before it.
`verify-chain` validates checkpoints automatically, which catches in-place
tampering below one. It is **not** an anti-backdating defence on its own —
someone holding the signing key can re-sign a whole fabricated history,
checkpoints included. Timestamp it (`stamp`) or witness it to fix it in time.

### `seal-legacy` — Bind entries written before format 2

```bash
litatoli seal-legacy --log-file evidence.jsonl
```

For a log holding entries written before 2026-10-13 (signature format 1). Their
signatures cover their content but not their MAC, so a reader without the MAC
key cannot tell one of them from another entry signed by the same key, and
`verify-chain` reports **LIMITED chain integrity** with `positions_bound: false`
and the `unbound_seqs`. This checks every MAC with your key, then appends one
signed entry committing to each earlier entry's content and MAC
([FORMAT.md §2.2](FORMAT.md)). Needs the MAC key and a public-key signer; pin
the new head afterwards.

### Independent verification and interoperability

Litatoli entries can be checked by an independent Python implementation in
PimaTika, without importing Litatoli code. The reproducible commands, trust
inputs and limits are in [INTEROPERABILITY.md](INTEROPERABILITY.md). PimaTika CI
also compares Rust and Python results check by check over shared fixtures. This
shows implementation agreement on that corpus; it does not prove exhaustive
event capture or correctness for every possible input.

### `verify-chain` — What an auditor runs

```bash
litatoli verify-chain --log-file evidence.jsonl \
    --expected-pubkey <64 hex chars> \
    --expected-head   <blake3_signature of the last entry>
```

| Option | Why |
|---|---|
| `--expected-pubkey` | **Required** unless you pass `--allow-unpinned`. A log signed end to end by one attacker's key is perfectly self-consistent and passes every internal check. |
| `--trust-anchor` + `--key-registry` | Pin a ROOT key instead of each leaf, so signer keys can rotate without re-pinning. |
| `--expected-head` | The only thing that detects entries cut from the END. See "The completeness gap" below. |
| `--allow-unpinned` | Self-consistency only. Proves nothing about who signed. |

**Read `proves`, not `overall_ok`.** `overall_ok` is the same `true` whether
you pinned anything or not; `proves` names what the pass actually established,
and the command prints the log's `head` so you can pin it next time.

### `witness-submit` — Anchor a head outside the log

```bash
litatoli checkpoint --log-file evidence.jsonl
export LITATOLI_WITNESS_TOKEN=<your tenant token>   # an http(s) witness needs one
litatoli witness-submit --log-file evidence.jsonl --witness https://witness.example/witness
```

Backends: `file:<path>` (local), `http(s)://<url>` (self-hosted or managed), or
`rekor:` (the public Sigstore transparency log). An `http(s)` witness gets the
token as a bearer credential; for one its operator declared public, pass
`--public-witness` instead; no token is then sent, even one set in the
environment. A token is never sent over plain `http://`: the command refuses
(exit 2) unless the witness is on this host (`localhost`, `127.0.0.0/8`,
`[::1]`), so a mistyped scheme cannot put the credential on the network in
clear. The managed witness scopes each workload to the tenant the token
belongs to.

Rekor is a public anchor, not the monotonic `WitnessedHead` service described
above. Litatoli verifies each returned candidate's Signed Entry Timestamp,
RFC 6962 inclusion path, and signed checkpoint against the Rekor key. This
proves that a candidate entry is included in the checkpoint it carries. The
workload search index remains unauthenticated, so it cannot prove the returned
set is complete or that the checkpoint is the latest view. Consequently
PimaTika's `pimatika-cli verify-bundle --witness rekor:` reports an inconclusive freshness status even
when inclusion is verified. Use an HTTP witness that stores and signs the
latest head to establish the monotonic rollback check.

A receipt (`WitnessedHead`) is signed over the head, the time the witness
observed it, and the `namespace` the head was recorded in — on the managed
witness, your tenant id. An auditor checks it with
`pimatika-cli verify-bundle --witness-namespace <your tenant id>`: a receipt
for the same workload id from another tenant then fails as `wrong_namespace`.

A witness is an append-only registry of heads that **only ever moves forward**
per workload. That single rule is what makes a rolled-back or truncated log
detectable: the cut version reports a head *behind* what the witness already
recorded, and is refused.

### Running a witness

Three commands, for the service side rather than the producer side:

```bash
# Receive a head over the wire, check monotonicity, sign and record it.
echo '<Head JSON>' | litatoli witness-record --witness file:/var/lib/litatoli/witness.jsonl

# Serve the latest head for a workload (raw WitnessedHead JSON).
# A file registry signs under one namespace: --namespace, else
# LITATOLI_WITNESS_NAMESPACE, else `default`.
litatoli witness-latest --witness file:/var/lib/litatoli/witness.jsonl --workload-id blake3:…

# Sign a head WITHOUT storing it — for a witness whose registry is a database.
# --namespace is the submitter's tenant, taken from the service's own context.
echo '<Head JSON>' | litatoli witness-sign --namespace <tenant id>
```

`witness-sign` enforces nothing: monotonicity is a property of a registry and
it has none. A caller that stores without checking first will have the witness
sign a rollback.

Exit codes are distinct because a service maps them to HTTP: **1** = the
evidence says no (non-monotonic submission, or no record for that workload),
**2** = bad input or a broken backend. The reasons say which: a non-monotonic
submission is `witness_rejected` — from `witness-record` and from
`witness-submit` alike — and a workload never seen is `witness_record_absent`.

### `verify-ed25519` — Verify per-entry signatures (pinned)

```bash
litatoli verify-ed25519 --log-file ev.jsonl --expected-pubkey <64-hex>
# key rotation: pin the ROOT and authorize leaves via a signed registry
litatoli verify-ed25519 --log-file ev.jsonl --trust-anchor <root-64-hex> --key-registry registry.json
```

Verifies the Ed25519 signature on every entry that carries one. A trust anchor is REQUIRED by default: pin the trusted key with `--expected-pubkey` (or the `LITATOLI_ED25519_PUBKEY` env var). Without one, verification only proves each entry is self-consistent with *whatever* key it embeds — an attacker who rewrote the whole log with their own keypair would pass; pass `--allow-unpinned` to run that weaker self-consistency-only check explicitly. Unlike `verify-chain`, this catches per-line forgery only — it does **not** check `seq`/`prev_hash` continuity, so it will not detect an entry deleted or reordered within the log, and its `proves` field says so rather than claiming chain integrity. With `--trust-anchor` + `--key-registry`, each entry's signing key must be authorized (role `evidence`) by a registry signed by that root and valid at the entry's timestamp — this is what allows key rotation without re-pinning.

### `stamp` — RFC 3161 trusted timestamp

```bash
litatoli stamp --log-file ev.jsonl --seq <N> --tsa-ca ca.pem [--tsa <URL>]
```

Stamps entry `<seq>` with an RFC 3161 timestamp from a TSA (default `http://timestamp.digicert.com`; requires the `curl` binary). A redirect from the TSA is followed only to `https://`, so an `https://` TSA cannot be downgraded to plain http. The token is persisted as a sidecar at `<log_dir>/timestamps/<seq>.tsr`. With `--tsa-ca` the response is FULLY validated — message imprint + nonce echo + CMS signature + TSA certificate chain, via `openssl ts -verify` — and a token that fails is rejected, never stored (requires `openssl`). Without `--tsa-ca` you must pass `--allow-unverified-tsa` (only the PKIStatus is checked), so an unvalidated stamp can't be mistaken for a verified RFC 3161 timestamp — validate the `.tsr` yourself later.

### Key registry — rotate signers under one pinned root

The trust-anchor mode of `verify-ed25519` / `verify-chain` reads a signed registry of authorized signer keys, so keys can rotate without re-pinning every leaf. The ROOT key signs the registry; auditors pin the root, not each key.

```bash
# Create: the root signs a list of {pubkey, role, not_before, not_after?, revoked_at?} read on stdin.
echo '[{"pubkey":"<64-hex>","role":"evidence","not_before":"2026-01-01T00:00:00Z"}]' \
  | litatoli registry-create --out registry.json

# Rotate a new key in (its own validity window), re-signed with the root:
litatoli registry-add-key --registry registry.json --pubkey <64-hex> \
  --role evidence --not-before 2026-06-01T00:00:00Z

# Revoke a key (sets revoked_at) and re-sign:
litatoli registry-revoke-key --registry registry.json --pubkey <64-hex> [--at <ISO-8601>]

# Auditor path — verify the registry against the pinned root (no secret needed):
litatoli registry-verify --registry registry.json --trust-anchor <root-64-hex>
```

`registry-create` resolves the root Ed25519 key the usual way (`LITATOLI_ED25519_KEY` / `_KEY_FILE` / `~/.config/litatoli/ed25519.key`); the registry's `root_pubkey` is that key's own public half — pin THAT as the trust anchor.

### Attributing findings to a clause

Provenance answers *who wrote what, and what the tests said*. It does not say
*which clause of IEC 62304 this satisfies*, and no Litatoli command makes a
clause claim. Clause attribution is a separate capability, outside this binary.

## `--log-file` strict error handling

When `--log-file` is provided, evidence persistence is mandatory:

- **Log open failure** → exit code 2 with structured error report
- **Log append failure** → exit code 2 with structured error report

Evidence is never silently skipped. If the caller requests a log file, a write failure means the run is not trustworthy.

For `run`, the open happens before the command starts, so a log that cannot be extended stops it. An append can still fail after the command, on a full disk for instance. That exit 2 means **the command ran and was not recorded**: check its effects before running it again.

## Evidence log format

Litatoli writes **keyed-BLAKE3-signed, chain-linked** JSONL (one entry per line):

```jsonl
{"seq":1,"timestamp":"…","evidence_type":"command_run","payload":{…},"blake3_signature":"a1b2…","key_id":"f03e…","algorithm":"blake3-keyed"}
{"seq":2,"prev_hash":"a1b2…","timestamp":"…","evidence_type":"command_attest","payload":{…},"blake3_signature":"d4e5…","key_id":"f03e…","algorithm":"blake3-keyed"}
```

### Entry fields

| Field | Type | Description |
|-------|------|-------------|
| `seq` | u64 | 1-based consecutive sequence number |
| `prev_hash` | string | `blake3_signature` of the previous entry; **omitted** on the first entry (seq=1) |
| `timestamp` | string | ISO-8601 UTC |
| `evidence_type` | string | `command_run`, `command_attest`, `ai_inference`, `ot_simulation_run`, `app_package`, `checkpoint` or `legacy_commitment` — the closed set in [FORMAT.md](FORMAT.md) §1.1 |
| `payload` | object | Event-specific data |
| `blake3_signature` | string | 64-char hex keyed BLAKE3 MAC (`sm3_signature`, HMAC-SM3, under the 国密 suite) |
| `key_id` | string | First 16 hex chars of BLAKE3(key) — identifies which key signed |
| `algorithm` | string | `blake3-keyed`, or `hmac-sm3` under the 国密 suite |
| `ed25519_signature`, `ed25519_pubkey` | string | Public-key signature and its key, when an Ed25519 key is configured (`sm2_signature`, `sm2_pubkey` under the 国密 suite) |
| `sig_version` | u32 | `2` on every entry written with a public-key signature; absent on format-1 entries ([FORMAT.md](FORMAT.md) §2.1) |
| `run_id` | string | Correlation id, present only when the entry carries one |

### Signing

Every entry is signed over a **canonical signing payload**: a compact JSON
object with a **fixed field order** (a struct, not a map):

```
{"seq":…,"prev_hash":…,"timestamp":…,"evidence_type":…,"payload":…,
 "key_id":…,"algorithm":"blake3-keyed"[,"ed25519_alg":"ed25519",
 "ed25519_pubkey":…][,"run_id":…][,"sig_version":2]}
```

`prev_hash` is always present here (JSON `null` on the first entry) even though
it is omitted from the *stored* entry. The `ed25519_*` and `run_id` fields
appear only when the entry carries them. `payload` is serialized with
recursively sorted keys and compact separators. The keyed-BLAKE3 MAC covers
exactly these bytes; the Ed25519 signature (format 2) covers a domain tag,
these bytes and the MAC. The full rule is in
[FORMAT.md](FORMAT.md) §2.

### Chain integrity

Entries form a hash chain. On read, Litatoli verifies:

1. **Signature** — the keyed BLAKE3 MAC matches the recomputed value
2. **Sequence** — `seq` values are consecutive starting from 1
3. **Linkage** — each entry's `prev_hash` equals the previous entry's signature

Any tampering, insertion, reordering or deletion inside the log breaks the
chain. `verify-chain` checks every entry and reports each failure against the
entry it concerns; any failure makes `overall_ok` false, and an append refuses
to extend a chain that does not verify. Entries cut from the end are not
detected without a pinned head — see
[the completeness gap](#detecting-a-truncated-tail-is-not-proving-capture-completeness).

### Key resolution

The 32-byte BLAKE3 MAC key is resolved from (in order):

1. `LITATOLI_SIGNING_KEY` environment variable (hex-encoded, 64 chars)
2. File at `LITATOLI_KEY_FILE` env var path (raw 32 bytes)
3. `~/.config/litatoli/signing.key` (raw 32 bytes, mode `0600`) — read if present

There is **no auto-generation**: if none of these yields a key, signing and
log-write operations fail with an error. `LITATOLI_SIGNING_KEY` (or a key file)
**must** be configured — a silently auto-minted per-host MAC key has no
rotation or distribution story.

#### The production guard

In production (`ENVIRONMENT=production` or `staging`, case-insensitive) a
command that **signs or MACs** exits 2 at startup unless the selected suite's
MAC key is configured explicitly (`LITATOLI_SIGNING_KEY` or
`LITATOLI_KEY_FILE`; under the 国密 suite `LITATOLI_SM3_KEY` or
`LITATOLI_SM3_KEY_FILE`) and loads. An Ed25519 key alone does not satisfy it,
and neither does a key file found only at the default path: the guard exists so
that production never signs or MACs with a per-host key nobody provisioned.

| Guarded — refused in production without an explicit MAC key | Not guarded |
|---|---|
| `run`, `secure-run`, `attest`, `attest-ot-run`, `attest-ai-inference`, `checkpoint`, `seal-legacy`, `stamp` | `verify-chain`, `verify-ed25519`, `registry-verify` — verification with a public key |
| `attest-package` with `--log-file` | `attest-package` without `--log-file`, `compare-package` |
| `check-proof`, and `evaluate-hypothesis` with `--log-file` — they authenticate the log with the MAC key | `evaluate-hypothesis` without `--log-file`, `evaluate-message`, `verify-file`, `verify-git-push`, `verify-git-commit`, `verify-db-state`, `batch-verify`, `list-patterns`, `query` |
| `registry-create`, `registry-add-key`, `registry-revoke-key`, `witness-sign`, `sign-attestation` | `keygen` — it is how the keys are provisioned — and `export-pubkey` |
| `witness-submit`, `witness-record`, `witness-latest` with a `file:` or `rekor:` witness, which sign with the local key | the same three with an `http(s)://` witness, which signs on its own side |
| `export-attestations` with `--dsse`, `--sigstore-bundle` or `--run-id` | `export-attestations` without them — an unsigned projection |

Every entry carries the keyed-BLAKE3 MAC — it is **mandatory** and chains the
entries. When an Ed25519 key is configured, the entry *also* carries an
**Ed25519** signature over the same bytes: the non-repudiable, publicly
verifiable one (its public key is embedded in every entry, so logs verify
without any shared secret). With no Ed25519 key provisioned, a log is
BLAKE3-only.

## Hypothesis gating

Litatoli prevents agents from executing costly actions without evidence. Two modes are available:

- **Reactive** (`evaluate-hypothesis`): Blocks the action and returns proof steps. Best as a safety net.
- **Predictive** (`check-proof`): Read-only query — reports whether proof exists. Best for orchestrator planning: the agent learns what it needs *before* attempting the action, saving LLM roundtrips.

### Costly action patterns (built-in)

| Pattern | Estimated cost | Valid proof commands |
|---------|---------------|---------------------|
| `cargo build --release` | 180s | `cargo check`, `cargo test`, `cargo clippy` |
| `cargo build` | 60s | `cargo check`, `cargo test`, `cargo clippy` |
| `cargo compile` | 60s | `cargo check`, `cargo test`, `cargo clippy` |
| `maturin develop` | 90s | `cargo test`, `cargo check`, `rustc` |
| `maturin build` | 120s | `cargo test`, `cargo check`, `rustc` |
| `make compile` | 60s | `make check`, `make lint`, `make test`, `cargo check` |
| `docker-compose up` | 45s | `docker-compose ps`, `docker ps`, `docker-compose config` |
| `docker-compose run --rm` | 60s | `docker-compose exec`, `docker exec`, `docker-compose ps` |
| `dropdb` / `DROP DATABASE` | 30s | `psql`, `SELECT`, `pg_dump` |
| `CREATE DATABASE` | 15s | `psql`, `SELECT`, `createdb` |

### Proof requirements

Proof must satisfy all of:
- **Exists in the evidence log** — a `command_run` or `command_attest` entry
- **Semantically related** — its executable/subcommand prefix matches recognized proof words for the pattern, not a substring in another program's arguments
- **Successful** — `exit_code == 0`
- **Chain-validated** — the entry is part of an unbroken chain (tampered/reordered entries don't count)

An unrelated passing command (including `echo 'cargo check'`) does **not** unblock
`cargo build`; help/version invocations do not count. New execution records use
their structured argv; older and pre-captured records are split into shell
words. The program and subcommand are compared case-insensitively, after the
wrappers `secure-run` peels (`timeout`, `env`, `sudo`, `nice`, `nohup`,
`time`, `command`) and the global options of cargo (`+toolchain`, `-C`,
`--config`, …), make (`-C`, `-f`, `-j`, …) and docker (`--context`, `-H`, …)
are removed; `docker compose` counts as `docker-compose`. Help and version
flags, and make's dry-run and ignore-errors flags (`-n`, `-q`, `-t`, `-i`),
never prove anything, bundled or not; for `psql`, `pg_dump` and `createdb`,
`-h` is the host and does not disqualify. A wrapper is peeled only under the
options with which it still runs its operand (`nice -n`, `timeout -k`/`-s`,
`sudo -u`/`-E`, …): `nice --help cargo check`, `sudo -l`, `command -v` or
`env -S` are conservative non-matches, and `secure-run` does not verify them
either. This is a preflight
heuristic: it does not establish source freshness or coverage, nor turn a
caller-supplied `attest` into an independently observed execution.

### Predictive workflow (recommended for orchestrators)

Instead of letting agents hit the gate reactively, orchestrators should use the **predictive pattern**:

1. At boot, call `litatoli list-patterns` to discover all gating rules
2. Inject rules into tool schemas / system prompts so agents know upfront
3. Before executing a costly command, call `litatoli check-proof` to verify evidence exists
4. If `proof_found: false`, inject the `required_proof_steps` into the agent's plan — *not* as a rejection error

This avoids wasted LLM tokens on reactive block-retry cycles.

## Library usage (Rust)

```rust
use std::path::Path;
use litatoli_core::{
    executor::run_command,
    git::verify_commit,
    evidence_log::AppendOnlyLog,
    hitl_triggers::evaluate_hypothesis,
    check_proof, list_patterns, load_patterns_from_file,
    secure_shell::SecureShell,
};

// Execute with evidence capture
let outcome = run_command("make", &["test".into()], Path::new("."), Some(60), Some(Path::new("./src")), None)?;
assert!(outcome.exit_code == 0);
println!("BLAKE3 signature: {:?}", outcome.blake3_signature.as_ref());

// Verify a git commit
let commit = verify_commit(Path::new("."), "abc1234")?;
println!("Author: {}, Date: {}", commit.author, commit.date);

// Append to evidence log (keyed BLAKE3, chain-linked)
let mut log = AppendOnlyLog::open(Path::new("evidence.jsonl"))?;
log.append_evidence("command_run", serde_json::to_value(&outcome)?)?;

// Command execution without a shell
let shell = SecureShell::new(Path::new("."));
let result = shell.run("git push origin main", true, Some(30), false);
println!("verified: {}, exit: {}", result.verified, result.exit_code);

// Predictive proof check (read-only, no blocking)
let proof = check_proof("cargo build --release", Path::new("evidence.jsonl"));
if !proof.proof_found {
    println!("Need proof first: {:?}", proof.required_proof_steps);
}

// Discover all gating rules
let patterns = list_patterns();
for p in &patterns {
    println!("{}: costs ~{}s, needs {:?}", p.label, p.cost_estimate_secs, p.proof_keywords);
}

// Load custom patterns from TOML
let custom = load_patterns_from_file(Path::new("my_patterns.toml"))?;
```

## API reference

### `CommandOutcome` (from `executor::run_command`)

```rust
CommandOutcome {
    command: String,                           // Reconstructed command string
    execution: Option<CommandExecution>,       // version 2, executable, argv, cwd, timed_out
    exit_code: i32,                            // 0 on success, -1 on internal error
    stdout: String,                            // Captured stdout
    stderr: String,                            // Captured stderr
    elapsed_ms: u64,                           // Execution time in milliseconds
    verified: bool,                            // true iff exit_code == 0
    evidence_type: String,                     // "command_run" or "command_attest"
    stdout_truncated: bool,                    // stdout was truncated to the output cap
    stderr_truncated: bool,                    // stderr was truncated to the output cap
    stdout_total_bytes: u64,                   // Bytes written to stdout before truncation
    stderr_total_bytes: u64,                   // Bytes written to stderr before truncation
    fs_diff: Option<FsDiff>,                   // Added/modified/removed files (if --watch-dir)
    network_activity: Option<NetworkActivity>, // New TCP connections (Linux only)
    blake3_signature: Option<String>,          // Keyed BLAKE3 MAC
    sm3_signature: Option<String>,             // HMAC-SM3 under the GM suite
}
```

`run_command` still returns an error on timeout, but the
`EvidenceError::CommandTimedOut { outcome, message }` variant carries its signed
partial outcome. Library callers that persist executions must append that
outcome before propagating the error, as the CLI does. This enum variant and
the added struct fields are Rust API changes for exhaustive matches/literals.

### `SecureExecutionResult` (from `SecureShell::run`)

```rust
SecureExecutionResult {
    command: String,                                    // Original command string
    exit_code: i32,                                     // -1 for parse/exec errors
    stdout: String,
    stderr: String,
    stdout_truncated: bool,                             // stdout was truncated to the output cap
    stderr_truncated: bool,                             // stderr was truncated to the output cap
    stdout_total_bytes: u64,                            // Bytes written to stdout before truncation
    stderr_total_bytes: u64,                            // Bytes written to stderr before truncation
    execution: Option<CommandExecution>,                // version 2, executable, argv, cwd, timed_out
    verified: bool,                                     // Independent verification success
    verification_result: Option<VerificationResult>,    // Structured evidence (if verified)
    verification_error: Option<String>,                 // Error description (if not verified)
    blake3_signature: Option<String>,                   // Keyed BLAKE3 MAC
    sm3_signature: Option<String>,                      // HMAC-SM3 under the GM suite
}
```

### `FsDiff` (from `fs_monitor`)

```rust
FsDiff {
    added: Vec<String>,      // Files created during execution
    modified: Vec<String>,   // Files changed (SHA-256 hash differs)
    removed: Vec<String>,    // Files deleted during execution
}
```

### `NetworkActivity` (from `net_monitor`)

```rust
NetworkActivity {
    new_connections: Vec<NetworkConnection>,  // TCP connections opened during execution
    outbound_count: usize,                   // Total new outbound connections
}

NetworkConnection {
    local_addr: String,    // e.g., "192.168.1.5:54321"
    remote_addr: String,   // e.g., "140.82.121.4:443"
    state: String,         // TCP state: ESTABLISHED, SYN_SENT, etc.
}
```

### `HypothesisResult` (from `evaluate_hypothesis`)

```rust
HypothesisResult {
    hypothesis: String,                    // Agent's stated belief
    proposed_command: String,              // The command being gated
    action_blocked: bool,                  // Should the action be blocked?
    required_proof_steps: Vec<String>,     // Steps to complete first
    retry_prompt: Option<String>,          // Numbered guidance for the agent
    cost_estimate_secs: Option<u64>,       // Estimated execution time saved
    detected_pattern: Option<String>,      // e.g., "cargo-build-release"
}
```

### `AiInferenceRecord` (stdin for `attest-ai-inference`, one per line)

```rust
AiInferenceRecord {
    permit_digest: String,               // "blake3:<hex>" — must match --permit-digest
    model_digest: String,             // "blake3:<hex>" — must match --model-digest
    input_hash: String,               // Hash of the raw model input; the verifier
                                      // only needs equality, not the format
    output_hash: String,              // Hash of the raw model output
    output_summary: serde_json::Value,// Small decision summary (class + score,
                                      // say). Large blobs go in files, referenced
                                      // by hash
    latency_ms: f64,                  // Inference latency as the CALLER measured
                                      // it — sealing is not counted
    request_id: Option<String>,       // Optional correlation id
}
```

All but `request_id` are required: a line missing one is a parse error, and the
command fails closed rather than sealing a partial record.

```bash
echo '{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:cc",
       "output_hash":"blake3:dd","output_summary":{"class":"ok","score":0.98},
       "latency_ms":12.5}' | tr -d '\n' \
  | litatoli attest-ai-inference --permit-digest blake3:aa --model-digest blake3:bb \
      --log-file evidence.jsonl
```

### `OtRunInput` (stdin for `attest-ot-run`)

```rust
OtRunInput {
    simulator_image_hash: String,    // Must match --simulator-image-hash CLI arg
    agent_code_hash: String,         // Must match --agent-code-hash CLI arg
    modbus_blocks_count: u64,        // Must match --modbus-blocks-count CLI arg
    iec62443_sl_target: String,      // Must match --iec62443-sl-target CLI arg
    outcome: String,                 // "success" | "ebpf_blocked" | "crash"
    sandbox_id: String,              // Unique sandbox identifier
    inspection_interface: String,    // "lo" for V1 (OTSandboxBackend), or a
                                     // dynamically generated tap device name
                                     // for V2 (FirecrackerOTBackend) of the
                                     // form "tap-ot-<sandbox-id-prefix>"
                                     // (e.g. "tap-ot-a1b2c3d4"). There is
                                     // no fixed "tap0".
    raw_log: Option<String>,         // Optional captured test log
}
```

### `OtRunOutcome` (evidence record for `attest-ot-run`)

```rust
OtRunOutcome {
    simulator_image_hash: String,    // From CLI arg (authoritative)
    agent_code_hash: String,         // From CLI arg (authoritative)
    modbus_blocks_count: u64,        // From CLI arg (authoritative)
    iec62443_sl_target: String,      // From CLI arg (authoritative)
    outcome: String,                 // "success" | "ebpf_blocked" | "crash"
    sandbox_id: String,              // Unique sandbox identifier
    inspection_interface: String,    // Network interface used for eBPF TC filter.
                                     // V1 = "lo"; V2 = per-sandbox dynamic tap
                                     // device "tap-ot-<sandbox-id-prefix>"
                                     // (created by FirecrackerOTBackend at
                                     // execute() time — never a fixed "tap0").
    raw_log: Option<String>,         // Optional captured test log
    timestamp: String,               // ISO 8601 timestamp
    evidence_type: String,           // Always "ot_simulation_run"
    overall_ok: bool,                // true iff outcome == "success"
}
```

### Error types

```rust
enum EvidenceError {
    Fabrication(String),       // Agent's claim contradicts reality
    VerificationFailed(String), // Technical error prevented verification
    Io(std::io::Error),        // File/system I/O error
    Other(String),             // Generic error
    CommandTimedOut {          // Timeout; carries the signed partial outcome
        outcome: Box<CommandOutcome>,
        message: String,
    },
}
```

`Fabrication` maps to exit code 1; all others map to exit code 2.

## Configuration reference

| Variable | Required | Description |
|----------|----------|-------------|
| `LITATOLI_SIGNING_KEY` | Yes¹ | 64-hex-char (32-byte) BLAKE3 MAC key |
| `LITATOLI_KEY_FILE` | No | Path to a raw 32-byte BLAKE3 key file (alternative to the env var) |
| `LITATOLI_ED25519_KEY` | Recommended² | 128-hex-char (64-byte) Ed25519 keypair — primary, non-repudiable signature |
| `LITATOLI_ED25519_KEY_FILE` | No | Path to a raw 64-byte Ed25519 key file (alternative to the env var) |
| `LITATOLI_ED25519_PUBKEY` | No | The public key `verify-ed25519` / `verify-chain` pin when `--expected-pubkey` is omitted |
| `LITATOLI_SUITE` | No (default `default`) | Which algorithms every command seals with: `default` (keyed BLAKE3 + Ed25519) or `gm` (HMAC-SM3 + SM2). Any other value is refused rather than treated as the default — a typo must not quietly write a log an auditor cannot accept. Verification needs no such setting: it reads each entry's own `algorithm` |
| `LITATOLI_SM3_KEY` | Yes³ | 64-hex-char (32-byte) HMAC-SM3 MAC key |
| `LITATOLI_SM3_KEY_FILE` | No | Path to a raw 32-byte HMAC-SM3 key file (alternative to the env var) |
| `LITATOLI_SM2_KEY` | Recommended³ | 64-hex-char (32-byte) SM2 private scalar — the 国密 counterpart of the Ed25519 key |
| `LITATOLI_SM2_KEY_FILE` | No | Path to a raw 32-byte SM2 key file (alternative to the env var) |
| `LITATOLI_EXPECTED_HEAD` | No | The head `verify-chain` pins when `--expected-head` is omitted — the only check that detects entries cut from the end |
| `LITATOLI_MAX_OUTPUT_BYTES` | No (default `1048576` = 1 MiB) | Per-stream cap on the stdout/stderr kept in evidence. Output past the cap is drained so the child never blocks, and NOT recorded: the entry then carries `stdout_truncated: true` and `stdout_total_bytes` — raise this before recording a command whose full output has to be in the evidence |
| `LITATOLI_WITNESS_TOKEN` | For an `http(s)` witness⁴ | Bearer token `witness-submit` / `witness-latest` send to an HTTP witness. Read from the environment only, and handed to curl through a mode-0600 header file — never a command-line argument. Never sent over plain `http://` except to a witness on this host |
| `LITATOLI_WITNESS_TOKEN_FILE` | No | Path to a file holding that token (alternative to the env var) |
| `LITATOLI_WITNESS_NAMESPACE` | No (default `default`) | The namespace a `file:` witness registry signs its receipts under (FORMAT.md §7.3) |
| `LITATOLI_APPEND_FULL_VERIFY` | No (default off) | Set to exactly `1` to re-verify the WHOLE chain on every append instead of the tail written since this handle opened. Makes each append O(log length); the default already refuses to append onto a broken chain |
| `ENVIRONMENT` | No | `production`/`staging` (case-insensitive) enable the startup guard: a command that signs or MACs exits 2 unless the selected suite's MAC key is configured explicitly and loads. Verification and `keygen` are not guarded — see [the production guard](#the-production-guard) |

¹ Required unless a key file is present. There is **no auto-generation** — an
unconfigured BLAKE3 key now errors instead of silently minting a per-host key.

² **Not** auto-generated. Create one with `litatoli keygen` (it also writes the
BLAKE3 MAC key), or set it explicitly for a stable, shareable audit key. The
production startup guard requires an explicit MAC key, not Ed25519 alone.
With no Ed25519 key configured, logs are
signed with the BLAKE3 MAC only.

³ Under `LITATOLI_SUITE=gm` only, and with the same policy as the default
suite: nothing is auto-generated, and `litatoli keygen --suite gm` writes both.

In production/staging the startup guard requires, of every command that signs
or MACs, an **explicit, usable MAC configuration for the selected suite**:
`LITATOLI_SIGNING_KEY` or
`LITATOLI_KEY_FILE` by default; `LITATOLI_SM3_KEY` or `LITATOLI_SM3_KEY_FILE`
under GM. A default-path key file alone is not explicit configuration. GM
does not require a spare BLAKE3 key. Public-key verification commands read the
entry's suite, but authenticated HITL proof searches also need the selected
suite's MAC key, just like appending.

⁴ Unless the witness is public and the command is given `--public-witness`,
which then sends no token even when one is set. With neither, the CLI refuses
rather than calling a witness that would answer 401.

**Default BLAKE3 key location**: `~/.config/litatoli/signing.key` (raw 32 bytes, mode `0600`, in a directory `keygen` creates `0700`) — read if present, but **never created automatically**.

**Key ID**: First 16 hex chars of `BLAKE3(key)`. Included in every evidence entry so verifiers know which key to use.

## Security model

### What Litatoli verifies

| Claim type | How it's verified | Trust basis |
|------------|-------------------|-------------|
| Command ran successfully | Exit code + keyed BLAKE3 signature | Process execution observed directly |
| File exists | `stat()` + SHA-256 hash | Filesystem read |
| Git commit exists | `git show --no-patch` | Local git object database |
| Git push reached remote | `git ls-remote` | Network query to remote |
| DB state matches | `psql`/`sqlite3` + SHA-256 of output | Database query execution |
| Hypothesis has proof | Chain-validated evidence log search | Cryptographic chain integrity |
| OT simulation run | CLI vs stdin cross-check of image hash, agent hash, Modbus blocks, SL target | Mismatch = fabrication (exit 1); signed record uses CLI values |

### What Litatoli does NOT verify

- Whether the command did what the agent *intended* (only exit code and side effects)
- Whether git commits contain correct code (only that commits exist)
- Whether the agent's interpretation of output is accurate
- **That all relevant activity was captured.** The verifier checks the entries
  it receives; it cannot know which external actions the producer never sent.

### Detecting a truncated tail is not proving capture completeness

Cut entries off the **end** of a log and every remaining check still passes.
`seq` still runs 1..n, every `prev_hash` still matches its predecessor, every
signature is still genuine — because they are genuine. Nothing was forged;
something was removed, and removal leaves no trace inside the file. Checkpoints
do not help, since the same cut takes them too.

This is a **suffix-truncation** question: does the file end before a head that
was recorded elsewhere? It is separate from **capture completeness**: no
verifier can infer which real actions were never submitted to Litatoli. That
requires a source-specific capture mechanism with complete mediation or an
independent source of truth.

Deletion in the **middle** is different: it breaks both `seq` and `prev_hash`,
and `verify-chain` rejects it.

To detect a suffix cut, compare the file with a head known from outside it.
Two options are available:

1. **Pin the head.** Record the last entry's `blake3_signature` when you close
   a log — `verify-chain` prints it as `head` — and pass it back as
   `--expected-head`. Any cut then fails. Cheap, and enough when you control
   the record.
2. **Use a monotonic head witness.** Submit each checkpoint head to a `file:`
   or HTTP witness (`witness-submit`). If it has recorded a later head, it can
   reject the rolled-back file. This proves the relationship to that witness's
   recorded state; organizational independence depends on who operates it.
   Rekor inclusion is different: it proves a candidate entry is in the signed
   checkpoint it carries, but its unauthenticated search index cannot prove the
   latest head or a complete result set.

`verify-chain` says which of these you got. Read the `proves` field rather than
`overall_ok`: without a pinned head it states plainly that suffix truncation
was not checked, and it warns on stderr. Neither mechanism proves that the
producer submitted every relevant event.

### Shell injection prevention

The `secure-run` command tokenizes input with a POSIX-compliant lexer (`shell_split`). Shell metacharacters are treated as literal data:

```bash
# These are SAFE — semicolons, pipes, backticks are literal tokens:
litatoli secure-run "echo safe; rm -rf /"    # "safe;" is a literal argument
litatoli secure-run "echo data | cat /etc/passwd"  # "|" is a literal argument

# This is DANGEROUS — only use for trusted commands:
litatoli secure-run --unsafe-shell "echo hello | wc -w"  # passes to /bin/sh -c
```

### Credential safety

- DB connection strings are **redacted** in all output (credentials stripped)
- Evidence log entries contain **hashes**, not raw file contents
- `keygen` writes key files with mode `0600` on Unix, and keys are never logged

## Limitations

- **Linux-only for network monitoring** — `/proc/net/tcp{,6}` parsing requires Linux. On other platforms, `network_activity` is `None`
- **TCP connection tracking only** — UDP, ICMP, and Unix sockets are not monitored
- **FS monitoring is snapshot-based** — `--watch-dir` takes SHA-256 snapshots before/after execution; rapid intermediate changes are not captured
- **Symlinks skipped in FS monitor** — prevents directory traversal loops but means symlinked files are not tracked
- **Git verification requires local repo** — `verify-git-commit` and `verify-git-push` need the git repo on disk
- **DB verification shells out** — requires `psql` or `sqlite3` binaries on PATH
- **Costly-action detection is substring-based** — `proposed_command` is matched against each pattern's `substring` case-insensitively, not parsed. Proof matching is word-based (see [Proof requirements](#proof-requirements))
- **Evidence log writers serialise on a file lock** — concurrent appends from several processes form one chain; readers wait for an append in progress. A process that bypasses `AppendOnlyLog` and writes the file directly is not stopped
- **Windows: no polite stop on timeout** — `run` and `secure-run` put the command in a Job Object, and a timeout terminates every process in it at once; Unix sends SIGTERM first and SIGKILL after 2 s. As on Unix, processes the command left running after it finished are not ended. Keys default to `%USERPROFILE%\.config\litatoli` when `HOME` is unset

## Troubleshooting

### Exit code 2 on `--log-file`

Both log-open and log-append failures produce exit code 2 with a structured error:

```json
{
  "overall_ok": false,
  "specs": [{
    "id": "error",
    "ok": false,
    "findings": [{
      "reason": "input_unreadable",
      "message": "Failed to open evidence log '/path': IO error: Permission denied (os error 13)"
    }]
  }]
}
```

**Fix**: Check file permissions, parent directory existence, and disk space.

### `Fabrication detected: commit not found`

The git commit hash doesn't exist in the local repository.

**Fix**: Ensure you're running in the correct git repo (`--cwd`), and that the commit has been fetched locally.

### `Could not parse remote/branch from command`

The `secure-run` git push verifier couldn't extract remote and branch from the command.

**Fix**: Ensure the command includes both remote and branch: `git push origin main`. Flags in any position are supported.

### Hypothesis blocks my command

The command matches a costly action pattern and no proof exists in the evidence log.

**Fix**: Run a lighter-weight proof command first and log it:
```bash
litatoli run --log-file evidence.jsonl cargo check
# Now this will be allowed:
litatoli evaluate-hypothesis --hypothesis "Code compiles" --proposed-command "cargo build" --log-file evidence.jsonl
```

### Key provisioning

There is **no auto-generation** of the BLAKE3 MAC key — provision it explicitly:

```bash
# Generate and export a stable 32-byte BLAKE3 key (share it across machines)
export LITATOLI_SIGNING_KEY="$(python3 -c 'import os; print(os.urandom(32).hex())')"

# Optional: a stable Ed25519 keypair for non-repudiable, publicly verifiable
# signatures. It is NOT auto-generated — create one with `litatoli keygen`
# (or set LITATOLI_ED25519_KEY). With no Ed25519 key, logs carry only the
# BLAKE3 MAC.
export LITATOLI_ED25519_KEY="<128 hex chars>"
```

In production (`ENVIRONMENT=production`/`staging`) a command that signs or MACs
refuses to start (exit 2) unless the MAC key is configured explicitly;
verification and `keygen` still run — see
[the production guard](#the-production-guard).

## Integration with AI agent frameworks

Litatoli is a standalone binary — plug it into any agent framework:

```python
import subprocess, json

def verify_agent_claim(message: str) -> dict:
    result = subprocess.run(
        ["litatoli", "evaluate-message", message],
        capture_output=True, text=True
    )
    return json.loads(result.stdout)

# In your agent loop:
agent_output = agent.run("Fix the bug and push to main")
verification = verify_agent_claim(agent_output)
if not verification["overall_ok"]:
    print("Agent claim not verified — rolling back")
```

## Related packages

| Package | Purpose |
|---------|---------|
| [`nazelo`](https://nazelo.dev) | Sandbox engine — 4-tier isolation with BLAKE3 capability tokens and eBPF egress |
| [`nazelo-critical`](https://nazelo.dev) | Multi-domain critical-systems sandbox plugin — Ghost PLC, Ghost Chip, serial, CAN, Firecracker backends covering ICS/OT, aerospace, automotive, medical, rail, maritime, energy, and identity |
| [`pimatika`](https://pimatika.dev) | In-process governance enforcer — judges egress against a signed Workload Permit. Writes its decisions to a Litatoli-format evidence log via `LitatoliEvidenceWriter` (depends on `litatoli-core`) |

## Positioning

```
naZelo          = "I don't trust the code"                          (sandboxed execution)
Litatoli        = "I don't trust what the agent claims"             (evidence verification)
nazelo-critical = "I don't trust the critical-systems environment"  (multi-domain industrial protocol isolation)
pimatika        = "I don't trust runtime drift from build intent"   (in-process governance enforcement, evidence emission)
```

## Roadmap

- **Sigstore/in-toto** — `export-attestations` ships in-toto v1 / DSSE export today, and `witness-submit --witness rekor:` publishes each checkpoint head to a public Sigstore transparency log. Litatoli verifies a returned entry's inclusion in the signed checkpoint it carries; the Rekor search index proves neither freshness nor that every matching entry was returned. Emitting **SLSA provenance at seal time** remains on the roadmap
- **Custom evidence backends** — Pluggable `EvidenceRecorder` implementations for SIEM/compliance platforms
- **Async network monitoring** — Real-time connection tracking instead of snapshot-based diffs
- **Extended DB support** — Native client libraries instead of shelling out to `psql`/`sqlite3`

## Plans & pricing

See **[litatoli.dev](https://litatoli.dev)** for current tiers, quotas, and features. `litatoli-core` and `litatoli-cli` are free of charge under the Business Source
License 1.1 — source-available, not open source: read it, build it, run it in
production, audit it, verify anyone's evidence with it. The one use the licence
withholds is running this code as a hosted evidence service for third parties.
It converts to Apache-2.0 on 2030-12-23. This is a pre-1.0 release: the
evidence format is specified, while CLI flags and Rust APIs may still change
before 1.0.
