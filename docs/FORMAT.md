# Litatoli evidence format — specification (v1)

> **This specification is licensed under Apache License 2.0**, separately and
> deliberately, while the reference implementation is under the Business Source
> License (see `../LICENSE`).
>
> The reason is the point of the document. An auditor must be able to verify
> evidence without depending on us, and an independent implementation must be
> writable by anyone — including a competitor, including a certification body.
> Restricting the format would make the evidence worth less, not more.
>
> The restriction on the implementation is narrow and elsewhere: you may not
> run *our code* as a hosted evidence service for third parties. You may
> implement this specification and do exactly that.

This document specifies the on-disk evidence format precisely enough to build
an **independent verifier** with no litatoli code. A reference second
implementation (Python: `blake3`, `cryptography` and `pyyaml`) lives in the PimaTika
repository at
[`tools/verify_bundle.py`](https://github.com/kionowo/pimatika/blob/main/tools/verify_bundle.py).
It reproduces §1–§4 on a bare log — no key, no network, and none of our code:

```sh
python3 verify_bundle.py --chain evidence.jsonl \
  --expected-pubkey <hex64> --expected-head <hex64>
```

Its verdict is compared against the Rust one, case by case and check by check,
by `cli/tests/second_verifier_agrees.rs` in that repository. If the two
disagree, the bug is in one of them — **this spec is the contract**.

Everything is UTF-8 text: JSON Lines for the log, JSON for the registry.
Primitives: **BLAKE3** (keyed MAC + unkeyed digests) and **Ed25519**
(signatures, RFC 8032) by default; **HMAC-SM3** and **SM2** in the 国密 suite
(§1.3). No certificates, no server.

## 1. The evidence log — append-only JSON Lines

One JSON object per line. A writer ends every entry with `\n`. A reader accepts
`\r\n` too, and a last line with no terminator when it parses, verifies and
chains — a writer that already had the log open applies the same rule as a
fresh reader. A writer appending after such a line MUST first write the missing
`\n`; the separator, the entry and its own `\n` go out in one write, under the
same lock, whatever the entry's size. Fields of an entry:

| Field | Type | Notes |
|---|---|---|
| `seq` | u64 | strict 1-based, +1 per entry |
| `prev_hash` | string? | **absent** on the first entry; else = previous entry's `blake3_signature` |
| `timestamp` | string | `YYYY-MM-DDTHH:MM:SSZ` (UTC, exactly 20 chars — lexicographic order = chronological order) |
| `evidence_type` | string | one of the seven below |
| `payload` | object | type-specific content |
| `algorithm` | string | the entry's **suite**: `"blake3-keyed"` or `"hmac-sm3"` (§1.3) |
| `key_id` | string | first 16 hex chars of the suite's hash of the MAC key |
| `blake3_signature` | string (hex)? | keyed BLAKE3 MAC over the canonical signing payload (§2). Default suite only |
| `sm3_signature` | string (hex)? | HMAC-SM3 over the same payload. 国密 suite only |
| `ed25519_signature` | string (hex)? | Ed25519 over the **same** canonical signing payload |
| `ed25519_pubkey` | string (hex, 64)? | the signer's public key, self-contained |
| `sm2_signature` | string (hex, 128)? | SM2 (`r \|\| s`) over the same payload |
| `sm2_pubkey` | string (hex, 130)? | the SM2 public key, SEC1 uncompressed (`04 \|\| X \|\| Y`) |
| `run_id` | string? | correlation id, **present iff** `payload.run_id` is a non-empty string, lifted to the top level at append so a whole run is queryable without searching the payload |
| `sig_version` | u32? | what the public-key signature covers (§2.1). **Absent** = format 1, the canonical payload only; `2` = the payload **and** the entry's MAC. Every entry with a public-key signature is written with `2` |

### 1.1 `evidence_type` — the seven an entry can be

A log entry is one of these, and nothing else:

| `evidence_type` | Written by | Payload |
|---|---|---|
| `command_run` | `run` | The `CommandOutcome` of a command this tool executed |
| `command_attest` | `attest` | The same shape, for a result captured elsewhere and signed after the fact |
| `ai_inference` | `attest-ai-inference` | One inference record, pinned to one build |
| `ot_simulation_run` | `attest-ot-run` | An OT simulation run: image hash, agent code hash, block count, SL target |
| `app_package` | `attest-package` | §1.2 — an application package (HAP, APK), its declared identity and two digests its build date does not move |
| `checkpoint` | `checkpoint` | §4 — `merkle_root`, `through_seq`, `entry_count` |
| `legacy_commitment` | `seal-legacy` | §2.2 — binds every earlier entry's content to its position |

Verification (§1, §2, §3) does not read the payload, so a verifier needs none of
this. A **consumer** does, and this is the closed set to switch on.

#### 1.1.1 Observed command execution and the standalone outcome MAC

New `command_run` payloads carry `execution`, with fields in this order:
`version` (2), `executable` (string), `argv` (array of strings), `cwd` (resolved
absolute path), `timed_out` (boolean). Argument boundaries and empty arguments
are preserved. `command` is their POSIX-quoted display spelling, with no shell
expansion. A timeout has `exit_code: -1`, a false `verified`, and retains the
captured output, counters and any requested post-termination filesystem diff.

The standalone outcome MAC (inside `payload`, not the outer log-entry MAC)
covers compact UTF-8 JSON with fields **in this order**: `command`, `execution`,
`exit_code`, `stdout`, `stderr`, `stdout_truncated`, `stderr_truncated`,
`stdout_total_bytes`, `stderr_total_bytes`. The nested execution object uses
the order above. JSON escaping is the Rust serde_json serializer's spelling.
`elapsed_ms`, `verified`, filesystem and network observations are not covered
by this inner MAC; the outer evidence-entry signature covers the entire
payload when it is appended.

Older outcomes and caller-supplied `command_attest` have no `execution`; their
standalone MAC retains the same field order with that field omitted. Do not
invent an argv for these records. This versioning does not change the outer
evidence-entry signature format in §2. `secure-run` exposes execution and all
capture counters too; its `command` remains the original requested spelling,
so reconstruct the inner MAC's command from execution's executable and argv.

### 1.2 `app_package` — a package, without its envelope

A HAP (HarmonyOS) and an APK are ZIP archives, and a ZIP stamps a date on every
entry. Two builds of one unchanged source therefore produce two files with two
different hashes, and comparing the hashes teaches a reader nothing. The payload
carries three digests instead of one:

| Field | Over what |
|---|---|
| `file_digest` | the whole file. Differs on every build. |
| `inventory_digest` | the central directory only. Proves a **difference**. |
| `content_digest` | every entry's uncompressed bytes. Proves an **identity**. |

Both normalised digests are `blake3:<hex>` over a domain tag followed by one
line per entry, the lines sorted ascending as byte strings:

```
inventory   tag "litatoli:app_package:inventory:1\n"
            <name> NUL <crc32, 8 lowercase hex> NUL <uncompressed size, decimal> LF
content     tag "litatoli:app_package:content:1\n"
            <name> NUL "blake3:" <hex> NUL <uncompressed size, decimal> LF
```

`<name>` is the entry name exactly as the central directory holds it. NUL sorts
below every other byte, so ordering the lines orders them by name. The tags keep
the two digests in separate domains: one can never be mistaken for the other.

`ignored` lists what normalisation drops, and it travels **inside the payload**,
not only in this document. A claim that only the envelope differs is worth
nothing unless the reader can see which envelope was meant.

**`content_digest` is absent below the content level** — absent, not empty,
because nobody looked. And an agreement of `inventory_digest` alone is never an
identity: CRC-32 is 32 bits and collides on demand. A comparison reports
`no_difference_found` there, never `matched`.

### 1.3 Suites — a log is written with one, for its whole life

`algorithm` names the pair of algorithms that wrote the entry:

| `algorithm` | MAC | Signature | Why it exists |
|---|---|---|---|
| `blake3-keyed` | keyed BLAKE3 | Ed25519 | the default |
| `hmac-sm3` | HMAC-SM3 | SM2 with SM3 | 国密: a Chinese commercial cryptography assessment (商用密码应用安全性评估) requires the national algorithms for integrity and non-repudiation, and accepts neither BLAKE3 nor Ed25519 |

**A log does not mix them.** Each entry's `prev_hash` is the previous entry's
MAC, and a chain cannot have two links. Every entry in one file carries the
same `algorithm`.

**An entry carries exactly one suite's fields.** A 国密 entry has
`sm3_signature` and no `blake3_signature`; a default entry the reverse. A
reader that knows only one suite finds its field absent rather than a value in
an algorithm it did not expect. An entry carrying **both** MACs would verify
under either and chain under whichever a reader preferred, so it is refused
(`mac_ambiguous`), as is one carrying neither (`mac_absent`) and one naming an
`algorithm` this implementation does not know (`suite_unknown`).

**SM2 needs one published constant.** It does not sign the message alone: it
signs `Z || M`, where `Z = SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)`.
The distinguishing identifier `ID` is the GM/T 0003-2012 default,
**`1234567812345678`**. It cannot be recovered from the signature, and a
verifier using a different one reports a sound signature as forged.

Verifying with OpenSSL 3 takes the SM2 path explicitly:

```
openssl pkeyutl -verify -rawin -digest sm3 -pkeyopt distid:1234567812345678 \
  -pubin -inkey pub.pem -sigfile sig.der -in payload.json
```

`openssl dgst -sm3 -verify` on the same key is **not** the same check: it is
ECDSA over an SM3 digest, a different signature equation, and it rejects every
SM2 signature ever made.

**A report's `evidence_type` is a different vocabulary.** The JSON a command
prints to stdout also carries `metrics.evidence_type` — `file_existence`,
`git_commit`, `git_push`, `command_exit_code` — naming what was checked, not
what was logged. Those values never appear in a log entry, and the seven above
never appear in a report. Same field name, two vocabularies, no overlap.

Chain rules (verifiable **without any key**):
- `seq` at position *i* (0-based) must equal *i + 1*;
- first entry has no `prev_hash`; every later entry's `prev_hash` equals the
  previous entry's **MAC field** — `blake3_signature` or `sm3_signature`,
  whichever its suite writes — by string equality. This catches reordering and
  *middle* deletion.

**Tail truncation is not detectable from the file.** Dropping the last N
entries leaves a prefix in which `seq` still runs 1..n, every `prev_hash` still
matches, and every signature is still genuine — because nothing was forged.
Checkpoints (§4) do not close this on their own: a cut deep enough to matter
removes them too, and what remains is a shorter but perfectly valid log.

A verifier can only exclude truncation by comparing against something recorded
**outside** the file. Two anchors, and an implementation should support at
least one:

1. **A pinned head** — the last entry's MAC, recorded when the
   log was closed and supplied to the verifier out of band. Any cut changes it.
2. **A freshness witness** (§7) — an external registry that only ever moves a
   workload's head forward, so a truncated log presents a head *behind* what
   the witness already saw.

A verifier MUST report which of these it applied. Reporting only pass/fail
lets a reader conclude "nothing was removed" from a check that never looked.

**Both anchors compare the MAC of the last entry, so that MAC must be signed.**
A verifier without the MAC key cannot check a MAC; it can only check the
public-key signature. In format 1 (§2.1) that signature does not cover the MAC.
Cutting the end off a log and writing the old head into the new last entry's
MAC field then passes everything: every signature verifies, the chain links,
and the head matches the pin and the witness. A verifier MUST therefore accept
a head as an anchor only when the last entry's signature covers its MAC
(`sig_version: 2`) and verifies against a trusted key, and MUST refuse the
completeness claim otherwise (`head_unauthenticated`). A verifier holding the
MAC key checks the MAC itself and does not depend on this.

## 2. Canonical signing payload (what both signatures sign)

The MAC signs the UTF-8 bytes of one compact JSON object whose **field order
is fixed** (it is a struct, not a map). The public-key signature signs the same
bytes, followed by the MAC (§2.1):

```
{"seq":<u64>,"prev_hash":<null|string>,"timestamp":<string>,
 "evidence_type":<string>,"payload":<value>,"key_id":<string>,
 "algorithm":"blake3-keyed","ed25519_alg":"ed25519","ed25519_pubkey":<string>,
 "run_id":<string>,"sig_version":2}
```

and, for the 国密 suite, the same object with the SM2 pair in place of the
Ed25519 one — in the same position, so the two suites differ only in the names
and values of those two fields:

```
{… ,"algorithm":"hmac-sm3","sm2_alg":"sm2-sm3","sm2_pubkey":<string>,
 "run_id":<string>,"sig_version":2}
```

- `prev_hash` is **always present** here (JSON `null` on the first entry) even
  though it is omitted from the *stored* entry.
- The two `ed25519_*` fields are present **iff** the entry carries an Ed25519
  signature — so the MAC also authenticates the key binding (stripping
  `ed25519_pubkey` from a stored entry breaks verification). The `sm2_*` pair
  behaves identically, and the two pairs never appear together. A default-suite
  entry therefore signs the exact bytes it signed before the 国密 suite
  existed: **every log written until then still verifies, unchanged.**
- `run_id` comes **after the signature pair** and is present **iff** the entry carries one. An
  entry without it signs to exactly the same bytes as one written before the
  field existed, so older chains stay verifiable unchanged. When present it is
  authenticated like every other field: the verifier reads the entry's stored
  top-level `run_id`, so stripping or editing it breaks verification — it is
  not free-floating metadata.
- `key_id` and `algorithm` are **covered** by both signatures — the signing
  payload is the whole entry minus the two signature fields. Flipping either
  one's value *or renaming the field* breaks verification; only
  the entry's own MAC and signature fields are self-excluded.
- `payload` is serialized with **recursively sorted object keys** and compact
  separators (`,` and `:`, no spaces), UTF-8 (not ASCII-escaped).
- **Numbers** are rendered exactly as Rust `serde_json` (ryu): integers
  verbatim; a float uses its shortest round-tripping decimal, in **fixed**
  notation when its scientific exponent E is in `[-5, 15]` and **scientific**
  otherwise (`d.dddde±NN`, sign always present, exponent *not* zero-padded, e.g.
  `1e-7`, `0.00005`, `1e+20`). A naive `json.dumps`/`repr` does NOT match
  (`1e-07`, `5e-05`); an independent verifier must reproduce this rule (the
  Python reference does, validated on 200 000+ doubles). `.inf`/`.nan` cannot
  appear (not valid JSON).

- `sig_version` comes **last** and is present **iff** the stored entry carries
  it (§2.1). Because both the MAC and the signature cover it, removing it from
  a format-2 entry makes the signature fail; it cannot be stripped to present
  the entry as format 1.

### 2.1 What the public-key signature covers — two formats

The MAC always covers the canonical payload above, and only it. The public-key
signature covers:

| `sig_version` | Signed bytes |
|---|---|
| absent (format 1) | the canonical payload |
| `2` | `"litatoli:entry-signature:2\n"` ‖ canonical payload ‖ `"\n"` ‖ MAC |

`MAC` is the entry's `blake3_signature` or `sm3_signature`, as the ASCII hex
string stored in the entry. The canonical payload is compact JSON, which
escapes every newline, so the `\n` before the MAC is unambiguous. The MAC is
computed first, over the payload alone, and the signature after it — nothing
is circular.

Format 2 exists because a format-1 signature leaves the MAC unauthenticated to
anyone without the MAC key, and the MAC is the head that §1's anchors compare.
Middle entries were never exposed: each MAC is copied into the next entry's
`prev_hash`, which that entry's signature covers. Only the **last** entry's MAC
was free.

**Legacy logs.** A format-1 entry still verifies exactly as before, and a log
may hold format-1 entries followed by format-2 ones. Two things are lost on a
format-1 entry, and they are repaired differently:

- **Its MAC is not signed.** When it is the *last* entry, its head cannot
  anchor completeness: a verifier reports `head_unauthenticated`. Appending any
  format-2 entry gives the log a signed head again.
- **Its content is not bound to its position.** The chain links entries by MAC,
  and a format-1 signature covers the content without the MAC. Another entry
  signed by the same key, with the same `seq` and `prev_hash` — the first entry
  of a second log by that signer, for instance — can take its place under the
  original MAC, and every signature still verifies and every link still
  matches. A format-2 entry after it does **not** repair this: it signs the MAC
  string it follows, not the content that MAC was computed over. Only a legacy
  commitment (§2.2) does.

A verifier MUST therefore report a log holding format-1 entries that no legacy
commitment covers as **limited** integrity — each signature genuine, the
positions of those entries unproven — and MUST NOT report it as chain
integrity, whatever its head. This holds in every mode that verifies a chain,
a bundle included, and nothing about the head upgrades it: a pinned head, a
terminal checkpoint's root and a witness all compare MAC strings, which a
substitution keeps. A `sig_version` this implementation does not know
is refused (`signature_version_unknown`), never treated as format 1.

### 2.2 Legacy commitment — binding format-1 entries to their positions

Written by `seal-legacy`, which needs the MAC key and a public-key signer. It
reads every earlier entry and checks its MAC with the key — so a substitution
already made is refused, not committed to — then appends one format-2 entry:

```
evidence_type: "legacy_commitment"
payload: {"version":1,"commitment":"blake3:<hex>","through_seq":N,"entry_count":N}
```

`commitment` is the Merkle root of §4 over one leaf per earlier entry, in order:

```
"litatoli:legacy-entry:1\n" ‖ canonical signing payload (§2) ‖ "\n" ‖ MAC
```

The leaf carries the entry's **content** as well as its MAC. A checkpoint's
root (§4) covers MAC strings only, which is exactly what a substitution keeps,
so a checkpoint cannot stand in for this.

A verifier recomputes the root over the entries before the commitment and
requires `entry_count` and `through_seq` to describe them; any difference is
`legacy_commitment_mismatch`. The commitment itself must be format 2
(`legacy_commitment_unsigned` otherwise), and an unknown `version` is
`legacy_commitment_malformed`. Every entry before a verified commitment is then
bound to its position; format-1 entries after the last one are not.

Third-party verification checks the public-key signature over these bytes with
the entry's `ed25519_pubkey`, then authorizes that key via the registry (§3).
The keyed MAC is *not* third-party-verifiable by design (it needs the
operator's secret); it serves the writer's own tamper detection and the chain
linkage.

## 3. Signed key registry (trust anchor + rotation)

`registry.json`:

```json
{ "payload": { "registry_version": "1",
               "root_pubkey": "<hex64>",
               "issued_at": "YYYY-MM-DDTHH:MM:SSZ",
               "keys": [ { "pubkey": "<hex64>", "role": "evidence" | "permit",
                           "not_before": "…Z", "not_after": "…Z"?, "revoked_at": "…Z"? } ] },
  "signature": "<hex — Ed25519 by root_pubkey>" }
```

- Canonical bytes = the `payload` object as compact JSON with **recursively
  sorted keys**; `signature` is Ed25519 over those bytes by `root_pubkey`.
- The auditor pins `root_pubkey` **out of band** — a registry vouching for its
  own root proves nothing.
- A key authorizes an entry at time *t* (its `timestamp`) iff
  `not_before ≤ t`, `t ≤ not_after` (when set), and `t < revoked_at` (when
  set). All comparisons are plain string comparisons on the fixed 20-char form.
- A key may appear in several rows for one role. Every row is read: if any of
  them sets a `revoked_at` at or before *t*, the key does not authorize the
  entry, whatever the order of the rows.

## 4. Merkle checkpoints (`evidence_type: "checkpoint"`)

Payload: `{ "merkle_root": "blake3:<hex>", "through_seq": N, "entry_count": N }`.

The root commits to all prior entries' MAC **strings** — `blake3_signature`,
or `sm3_signature` on a 国密 log — as their ASCII bytes, in seq order, with
domain separation:

- leaf: `BLAKE3(0x00 ‖ leaf_bytes)`
- node: `BLAKE3(0x01 ‖ left ‖ right)`
- odd level: duplicate the last node;
- zero leaves: root = `BLAKE3(0x00)`.

`through_seq` and `entry_count` must both equal the number of covered entries
(everything before the checkpoint). A checkpoint can then be RFC 3161
timestamped (`stamp`, sidecar `timestamps/<seq>.tsr`, imprint =
`SHA-256(canonical signing payload)`), which prevents a later key compromise
from silently re-signing history.

## 5. Interop projections

`export-attestations` maps this format onto **in-toto v1 Statements** and
signed **DSSE envelopes** (see the [CLI reference](REFERENCE.md#export-attestations-in-toto-dsse-interop-export)). That is a
projection for Sigstore-family tooling: DSSE verifiers check the per-statement
signature; chain continuity (§1), registry windows (§3) and checkpoints (§4)
remain this spec's semantics and require a verifier that implements them.

## 6. Known equivalences an implementer must honour

- JSON: compact separators, UTF-8 output, object keys sorted **recursively**
  (the writer's maps are sorted; the signing struct of §2 is fixed-order).
- YAML (permit side, see `pimatika/docs/BUNDLE-FORMAT.md`): YAML 1.2 semantics —
  timestamps stay **strings** (a YAML 1.1 loader that produces datetime
  objects will diverge).
- Strings are NFC-normalized only where the permit canonicalization says so; log
  entries are used as-is.
- Hex is lowercase; pubkey comparisons are case-insensitive, trimmed.

## 7. Freshness witness — the external anchor

A witness is an **append-only, monotonic registry of heads**, keyed by
workload. It answers the one question a self-contained file cannot: *is this
the whole log, or a shortened version of it?*

It is also what gives an auditor a signature from something other than the tool
under review: the witness signs with its own key, which the producer does not
hold.

### 7.1 `Head` — what a producer submits

Six fields, fixed set:

| Field | Type | Notes |
|---|---|---|
| `workload_id` | string | What the chain belongs to. Monotonicity is enforced **per workload**. |
| `seq` | u64 | `seq` of the terminal checkpoint entry. |
| `merkle_root` | string | The checkpoint's Merkle root (§4). |
| `head_hash` | string (hex) | The checkpoint entry's own MAC (`blake3_signature`, or `sm3_signature` on a 国密 log). The checkpoint must be format 2 (§2.1): a witness records a head only a signed entry vouches for, and a verifier comparing against it MUST check that entry's signature. |
| `evidence_pubkey` | string (hex, 64) | Public key of the evidence signer. |
| `timestamp` | string | The checkpoint's timestamp, verbatim. |

### 7.2 Canonical bytes a witness signs

A witness signs a **receipt**: the head, the namespace it was recorded in, the
time the witness observed it, and the receipt version, as one **sorted-key**
compact JSON object — not a fixed-order struct like §2:

```
{"head":{"evidence_pubkey":…,"head_hash":…,"merkle_root":…,"seq":…,"timestamp":…,"workload_id":…},"namespace":…,"observed_at":…,"receipt_version":1}
```

Compact separators (`,` and `:`, no spaces), keys sorted lexicographically at
every level, UTF-8. In Python this is exactly
`json.dumps(receipt, sort_keys=True, separators=(",", ":")).encode()`.

An implementation that re-renders these values rather than reproducing them
byte-for-byte will produce a different signature. In particular `timestamp` and
`observed_at` are **strings** and must not be parsed into dates and
re-formatted.

### 7.3 `WitnessedHead` — what a witness returns

| Field | Type | Notes |
|---|---|---|
| `head` | object | The `Head` of §7.1, verbatim as submitted. |
| `witness_pubkey` | string (hex, 64) | The witness's own key. Pin this. |
| `witness_signature` | string (hex, 128) | Ed25519 by `witness_pubkey` over the receipt bytes of §7.2. |
| `observed_at` | string | `YYYY-MM-DDTHH:MM:SSZ` — when the witness signed. |
| `receipt_version` | u32 | `1`. |
| `namespace` | string | The timeline the head was recorded in. |

**The namespace.** One witness key may serve several tenants, each with its
own timeline per workload. Without the namespace in the signed bytes, tenant B
could record an old head under A's workload id in B's own timeline and show
the receipt as A's. The witness sets `namespace` from its own context — on the
managed witness, the tenant the submitter authenticated as; on a `file:`
registry, its configured namespace (`LITATOLI_WITNESS_NAMESPACE`, else
`default`) — never from the submitted head.

A verifier MUST compare `namespace` with a namespace it was given out of band,
and refuse the receipt when none was given (`namespace_unpinned`) or when they
differ (`wrong_namespace`). It MUST refuse a receipt with no
`receipt_version`, or one it does not know — never read it as another version.

### 7.4 The monotonicity rule

For a given `workload_id`, a witness MUST refuse any submission whose `seq` is
**at or below** the highest it has already recorded. That single rule is the
entire mechanism: a rolled-back or truncated log necessarily presents a lower
`seq`, and the refusal is what makes the cut visible.

A witness MUST NOT overwrite a recorded head, and SHOULD retain every
submission rather than only the newest — "what did you see, and when" is the
question an auditor brings, and the latest record alone cannot answer it.

Refusal is a distinct outcome from failure. An implementation must let a caller
tell apart: *the submission lost against a record* (refused), *this workload has
never been seen* (no record), and *the witness is unavailable* (failure). An
auditor draws opposite conclusions from the second and the third.

### 7.5 HTTP protocol

Two endpoints, relative to a base URL:

```
POST {base}/submit                      body: Head (§7.1)
     → 2xx      recorded
     → 409      refused (non-monotonic)
     → 5xx      witness unavailable

GET  {base}/latest?workload_id=<urlencoded>
     → 200      WitnessedHead (§7.3), bare — no envelope
     → 404      no record for this workload
     → 5xx      witness unavailable
```

`GET /latest` returns the `WitnessedHead` **unwrapped**. A response nested
inside a status envelope is not this protocol.

**Authentication.** A witness may require a credential on both endpoints; the
managed one does, and scopes every workload to the tenant the credential
belongs to. The client sends `Authorization: Bearer <token>`. The `litatoli`
CLI reads the token from `LITATOLI_WITNESS_TOKEN` (or the file
`LITATOLI_WITNESS_TOKEN_FILE`) and passes it to curl through a mode-0600 header
file, never on a command line. It refuses to send the credential over plain
`http://` unless the witness is on the same host (`localhost`, `127.0.0.0/8`,
`[::1]`). It refuses to contact an `http(s)` witness with
no credential unless `--public-witness` says the witness is public. With
`--public-witness` no credential is sent, even when one is set in the
environment: a token kept there for another witness must not reach a server
that did not ask for it.

### 7.6 Comparing a log against a witness

Given a log's terminal head and a `WitnessedHead` for the same workload:

| Condition | Verdict |
|---|---|
| witnessed `seq` **>** log `seq` | **rollback** — the log is behind what the witness saw. Reject. |
| witnessed `seq` **=** log `seq`, `head_hash` differs | **fork** — two different chains claim the same position. Reject. |
| witnessed `seq` **=** log `seq`, `head_hash` matches | **ok** |
| witnessed `seq` **<** log `seq` | **ok, log ahead** — not a rollback; the witness may simply be lagging. |
| no record | **unknown** — freshness was not established. Not a pass. |

A verifier MUST check `witness_signature` against a **pinned** `witness_pubkey`,
and its `namespace` against an expected one (§7.3),
before trusting any of this. A witness vouching for its own key proves nothing,
exactly as an unpinned log signed end to end by one key proves nothing.

### 7.7 A local file registry is not a countersignature

The `file:` backend signs at **read** time, with whatever key the reader holds.
Its `witness_signature` therefore attests that *this reader saw this file* — not
that some independent party recorded the head when it was submitted. Pinning
`witness_pubkey` against it is meaningless: it is the reader's own key.

A file registry is still useful for rollback detection on one host, because the
monotonicity rule (§7.4) is enforced at submission and the file is append-only.
What it does not provide is independence, which is the whole point of a
countersignature for an auditor.

An independent witness therefore requires a **remote** registry, signing at
submission with a key the producer does not hold. An implementation SHOULD
refuse `--witness-pubkey` against a `file:` backend rather than appear to
enforce a pin it cannot.

## 8. What a verification result must state

Three independent axes. A result that collapses them is misleading even when
every check passed:

| Axis | Established by | If absent |
|---|---|---|
| **Who signed** | A pinned `ed25519_pubkey`, or a registry (§3) rooted in a pinned trust anchor | The log is only self-consistent — which a log forged end to end by one key also is |
| **Whether anything is missing** | A pinned head, or a witness (§7) | Entries cut from the end are invisible |
| **Whether each entry is in its place** | Every entry format 2, or covered by a legacy commitment (§2.2) | A format-1 entry could be another one signed by the same key — limited integrity |

An implementation MUST report which axes a given run established, in the result
itself. A caveat that lives in documentation is not delivered: the reader of a
green check does not open the manual.
