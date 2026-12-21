//! CLI entry point for litatoli.
//!
//! Provides subcommands for secure command execution, file verification,
//! git push/commit verification, attestation of pre-captured results,
//! HITL message evaluation, and batch verification.
//!
//! **Output contract**: Every subcommand writes a single JSON object to stdout.
//! The required `overall_ok` field
//! maps to the verification outcome; detailed evidence data lives in `metrics`
//! and per-check results in `specs`. Logs go to stderr.
//!
//! Exit codes: 0 = success/verified, 1 = fabrication/mismatch, 2 = I/O or parse error.

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use clap::{Parser, Subcommand};
use tracing::error;

use litatoli_core::batch;
use litatoli_core::db_verifier;
use litatoli_core::evidence_log::{self, AppendOnlyLog};
use litatoli_core::executor;
use litatoli_core::git;
use litatoli_core::hasher::{sha256_file, Ed25519SigningKey, SigningKey};
use litatoli_core::hitl_triggers;
use litatoli_core::secure_shell::SecureShell;
use litatoli_core::types::{
    AiInferenceRecord, AttestInput, EvidenceError, OtRunInput, OtRunOutcome, SpecEntry,
    VerifyReport, VerifySpec,
};

/// `println!` for every command's stdout, minus the panic.
///
/// `println!` panics when the write fails, and the one failure a CLI meets
/// routinely is a reader that has gone away: `litatoli stamp … | head -c1`, a
/// pipeline cut short, a supervisor that stopped reading. The panic turned
/// that into exit 101 and a backtrace hint — after the command had already
/// done its work (a stamp stored, an entry appended), so the exit code lied
/// about the outcome too. Defined before the `mod` lines so every module of
/// the binary writes through it.
macro_rules! outln {
    ($($arg:tt)*) => {
        $crate::write_stdout_line(format_args!($($arg)*))
    };
}

/// Write one line to stdout. A closed reader (`BrokenPipe`) is not an error
/// this process can do anything about, so it is dropped silently and the
/// command keeps the exit code its own outcome earned. Any other write error
/// is said on stderr, which may still be open.
fn write_stdout_line(args: std::fmt::Arguments<'_>) {
    use std::io::Write;
    let mut out = std::io::stdout().lock();
    let written = out
        .write_fmt(args)
        .and_then(|()| out.write_all(b"\n"))
        .and_then(|()| out.flush());
    if let Err(e) = written {
        if e.kind() != std::io::ErrorKind::BrokenPipe {
            let _ = writeln!(
                std::io::stderr(),
                "litatoli: could not write to stdout: {e}"
            );
        }
    }
}

mod app_package;
mod export;

#[derive(Parser, Debug)]
#[command(
    name = "litatoli",
    // `--version` / `-V`: the workspace version this binary was built from, so
    // an operator — or a bug report — can say which release wrote a log.
    version,
    about = "Cryptographic evidence engine for AI agent verification"
)]
struct Cli {
    /// Log level (trace, debug, info, warn, error).
    #[arg(long, default_value = "warn")]
    log_level: String,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand, Debug)]
enum Commands {
    /// Execute a command with timing, FS/network monitoring, and BLAKE3-signed evidence.
    Run {
        /// The command to execute.
        cmd: String,

        /// Arguments for the command.
        #[arg(trailing_var_arg = true)]
        args: Vec<String>,

        /// Working directory for the command.
        #[arg(long, default_value = ".")]
        cwd: PathBuf,

        /// Timeout in seconds.
        #[arg(long)]
        timeout: Option<u64>,

        /// Directory to monitor for filesystem changes.
        #[arg(long)]
        watch_dir: Option<PathBuf>,

        /// Path to append-only BLAKE3-signed JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,
    },

    /// Sign and enrich a pre-captured command result without re-executing it.
    /// Reads JSON from stdin: {"command":"…","exit_code":0,"stdout":"…","stderr":"…"}
    Attest {
        /// Path to append-only BLAKE3-signed JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,

        /// Correlation id (ADR-0005) to seal into this entry's structured,
        /// signed top-level ``run_id`` field, so the whole run is queryable
        /// with ``query --run-id``. The subprocess caller (e.g. naZelo) passes
        /// the run's id here; an in-process caller (PimaTika) already carries
        /// it in the payload.
        #[arg(long)]
        run_id: Option<String>,

        /// The log file holds only the LAST entry of a chain kept elsewhere
        /// (a database), not the chain from seq 1. Its signatures are
        /// verified and the new entry chains onto it; the entries before it
        /// are not read, so an append costs the same on a chain of ten entries
        /// or ten million. Checking the whole chain stays `verify-chain`'s job.
        #[arg(long)]
        continue_from_head: bool,
    },

    /// Attest an OT simulation run: sign a BLAKE3-chained evidence record
    /// covering the simulator image hash, agent code hash, Modbus block count,
    /// and IEC 62443 SL target.
    /// Reads OtRunInput JSON from stdin.
    AttestOtRun {
        /// SHA-256 of the Ghost PLC Docker image (must match SandboxProfile.ghost_plc_image_hash).
        #[arg(long)]
        simulator_image_hash: String,

        /// SHA-256 of the agent code under test.
        #[arg(long)]
        agent_code_hash: String,

        /// Number of Modbus writes blocked by the eBPF filter during the run.
        #[arg(long)]
        modbus_blocks_count: u64,

        /// IEC 62443 Security Level target (e.g. "SL-T 1").
        #[arg(long)]
        iec62443_sl_target: String,

        /// Path to append-only BLAKE3-signed JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,
    },

    /// Seal AI inference records into the evidence log. Reads
    /// AiInferenceRecord JSONL from stdin (one record per line) and appends a
    /// chained, signed `ai_inference` entry per record as it arrives — one
    /// long-lived process seals a whole inference session, so per-inference
    /// cost is an append, not a process spawn. Every record's
    /// permit_digest/model_digest must match the CLI arguments (a session is
    /// pinned to ONE build); any mismatch or parse error fails closed.
    AttestAiInference {
        /// Digest (blake3:<hex>) of the signed permit governing this workload.
        #[arg(long)]
        permit_digest: String,

        /// Digest (blake3:<hex>) of the model artifact serving the session.
        #[arg(long)]
        model_digest: String,

        /// Path to append-only BLAKE3-signed JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,

        /// Group-commit interval: fsync the log every N records (and always
        /// at end of stream). Default 1 = every record is durable before its
        /// ack (fail-safe). N>1 amortizes fsync cost for high-frequency
        /// sealing: acks between sync points confirm chaining+signing, but a
        /// crash may drop records appended since the last boundary.
        #[arg(long, default_value_t = 1)]
        sync_every: u64,
    },

    /// Attest to an application package — a HarmonyOS HAP, or an APK by the
    /// same shape. Both are ZIPs, and a ZIP stamps a date on every entry, so
    /// two builds of one unchanged source are two different files. This records
    /// what the package declares about itself (including the SDK version that
    /// compiled it, read without any SDK) and a digest of its payload that the
    /// date does not move.
    AttestPackage {
        /// The package to read.
        package: PathBuf,

        /// How much to read. `identity` reads the tail only; `inventory` reads
        /// the central directory and can prove a difference but never an
        /// identity; `content` reads every entry's bytes.
        #[arg(long, value_enum, default_value = "content")]
        level: app_package::LevelArg,

        /// Path to append-only BLAKE3-signed JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,
    },

    /// Compare two application packages and say whether their payloads are the
    /// same. Exits 0 only when identity is established, which needs
    /// `--level content`.
    ComparePackage {
        /// The package built first, or the one already shipped.
        left: PathBuf,
        /// The package to compare against it.
        right: PathBuf,
        /// How much to read from each. See `attest-package`.
        #[arg(long, value_enum, default_value = "content")]
        level: app_package::LevelArg,
    },

    /// Verify that a file exists and optionally check its SHA-256 hash.
    VerifyFile {
        /// Path to the file to verify.
        path: PathBuf,

        /// Expected SHA-256 hash (optional).
        #[arg(long)]
        expected_hash: Option<String>,
    },

    /// Verify that a commit was pushed to a remote branch.
    VerifyGitPush {
        /// Git remote name (e.g., "origin").
        remote: String,

        /// Branch name (e.g., "main").
        branch: String,

        /// Expected commit hash on the remote.
        hash: String,

        /// Working directory (git repo root).
        #[arg(long, default_value = ".")]
        cwd: PathBuf,
    },

    /// Verify that a git commit exists and retrieve its details.
    VerifyGitCommit {
        /// The commit hash to verify.
        hash: String,

        /// Working directory (git repo root).
        #[arg(long, default_value = ".")]
        cwd: PathBuf,
    },

    /// Evaluate an agent message for HITL verification triggers.
    EvaluateMessage {
        /// The agent message text to evaluate.
        message: String,

        /// Working directory (git repo root / workspace).
        #[arg(long, default_value = ".")]
        cwd: PathBuf,

        /// Override remote name for git push verification.
        #[arg(long)]
        remote: Option<String>,

        /// Override branch name for git push verification.
        #[arg(long)]
        branch: Option<String>,

        /// File path to verify for file creation claims.
        #[arg(long)]
        file_path: Option<String>,
    },

    /// Evaluate a hypothesis gate: block a costly action until the agent proves
    /// its hypothesis with lighter-weight evidence.
    EvaluateHypothesis {
        /// The agent's stated belief.
        #[arg(long)]
        hypothesis: String,

        /// The action the agent wants to run next.
        #[arg(long)]
        proposed_command: String,

        /// Optional path to a JSONL evidence log.
        #[arg(long)]
        log_file: Option<PathBuf>,

        /// Optional TOML file with custom costly action patterns.
        /// Custom patterns are merged with (and can override) built-in patterns.
        #[arg(long)]
        patterns: Option<PathBuf>,
    },

    /// Assert a database query result matches a known SHA-256 hash.
    /// Use before/after migrations to prove DB identity.
    VerifyDbState {
        /// Connection string: postgres://user:pass@host:port/dbname or sqlite:///path.db
        #[arg(long)]
        connection_string: String,

        /// SQL query to run (e.g. "SELECT meta FROM my_table WHERE id='...'").
        #[arg(long)]
        query: String,

        /// Expected SHA-256 hex digest of the query's raw stdout output.
        #[arg(long)]
        expected_hash: String,
    },

    /// Run multiple verification checks in parallel.
    /// Reads a JSON array of specs from a file or stdin.
    BatchVerify {
        /// Path to JSON spec file. Use "-" or omit to read from stdin.
        #[arg(long)]
        spec: Option<PathBuf>,
    },

    /// Read-only proof check: does the evidence log contain chain-validated
    /// proof for a proposed command?
    ///
    /// Unlike `evaluate-hypothesis` (which blocks), this is a pure query.
    /// Enables predictive workflows: check proof availability *before*
    /// planning so agents know upfront which lightweight steps to run first.
    CheckProof {
        /// The command the agent wants to run.
        #[arg(long)]
        proposed_command: String,

        /// Path to the JSONL evidence log.
        #[arg(long)]
        log_file: PathBuf,

        /// Optional TOML file with custom costly action patterns.
        #[arg(long)]
        patterns: Option<PathBuf>,
    },

    /// List all built-in costly action patterns as JSON.
    ///
    /// Enables orchestrators to discover gating rules at boot time and
    /// generate tool schemas with evidence pre-conditions.
    ListPatterns,

    /// Stamp an evidence log entry with an RFC 3161 timestamp from a TSA.
    /// The TSA token is persisted as a sidecar file at `<log_dir>/timestamps/<seq>.tsr`.
    Stamp {
        /// Path to the JSONL evidence log.
        #[arg(long)]
        log_file: PathBuf,

        /// Sequence number of the entry to stamp.
        #[arg(long)]
        seq: u64,

        /// TSA URL (http:// or https://). Requires the `curl` binary at runtime.
        #[arg(long, default_value = "http://timestamp.digicert.com")]
        tsa: String,

        /// Path to the TSA trust anchor (issuing CA certificate, PEM). When
        /// set, the response is FULLY validated — message imprint + nonce echo +
        /// CMS signature + TSA certificate chain, via `openssl ts -verify` — and
        /// a token that fails validation is rejected, never stored. Requires the
        /// `openssl` binary at runtime.
        #[arg(long)]
        tsa_ca: Option<PathBuf>,

        /// Store the token WITHOUT cryptographic validation (only the PKIStatus
        /// is checked). Required when --tsa-ca is not given, so an unvalidated
        /// stamp can't be mistaken for a verified RFC 3161 timestamp; validate
        /// the .tsr yourself with `openssl ts -verify`.
        #[arg(long)]
        allow_unverified_tsa: bool,
    },

    /// Verify ed25519 signatures on every entry in the evidence log that
    /// carries one.
    ///
    /// SECURITY: a trust anchor is REQUIRED by default — pin the trusted key
    /// with ``--expected-pubkey`` (or the ``LITATOLI_ED25519_PUBKEY`` env var).
    /// Without one the command fails, because verification would then only
    /// prove each entry is self-consistent with *whatever* public key it
    /// embeds — an attacker who rewrites the whole log with their own keypair
    /// would pass. Pinning binds verification to a key shared out of band (see
    /// ``export-pubkey``). Pass ``--allow-unpinned`` to explicitly run a
    /// self-consistency-only check that does NOT prove signer identity.
    VerifyEd25519 {
        /// Path to the JSONL evidence log.
        #[arg(long)]
        log_file: PathBuf,

        /// Trusted ed25519 public key (64 hex chars). Every entry must embed
        /// exactly this key or verification fails. Falls back to the
        /// ``LITATOLI_ED25519_PUBKEY`` env var when omitted.
        #[arg(long)]
        expected_pubkey: Option<String>,

        /// Explicitly allow verification with NO trust anchor (self-consistency
        /// only — does not prove signer identity). Required to run without a
        /// pin; otherwise the command fails closed.
        #[arg(long)]
        allow_unpinned: bool,

        /// Trust-anchor mode: pin the ROOT public key (64 hex chars) instead of
        /// each leaf key. Requires ``--key-registry``. Every entry's signing
        /// key must then be authorized (for role ``evidence``) by a registry
        /// signed by this root, and valid at the entry's timestamp — this is
        /// what allows key rotation without re-pinning.
        #[arg(long)]
        trust_anchor: Option<String>,

        /// Signed key-registry file (see ``registry-create``). Used with
        /// ``--trust-anchor``.
        #[arg(long)]
        key_registry: Option<PathBuf>,
    },

    /// Verify the FULL chain integrity of an evidence log: every Ed25519
    /// signature, plus strict ``seq`` ordering (1, 2, 3, …) AND
    /// ``prev_hash`` continuity (each entry's ``prev_hash`` must equal
    /// the previous entry's ``blake3_signature``) — so unlike
    /// ``verify-ed25519``, which catches per-line forgery only, this also
    /// catches entries deleted or reordered WITHIN the log.
    ///
    /// SECURITY — two anchors, and a pass without both proves less than it
    /// reads:
    ///
    /// 1. WHO SIGNED. A trust anchor is REQUIRED by default — pin via
    ///    ``--expected-pubkey`` / ``LITATOLI_ED25519_PUBKEY``, or pass
    ///    ``--allow-unpinned`` for a self-consistency-only check. An unpinned
    ///    log signed entirely by an attacker's key is otherwise
    ///    self-consistent and would pass.
    ///
    /// 2. WHETHER ANYTHING IS MISSING. Deletion is caught in the MIDDLE of a
    ///    log, where it leaves a seq gap and a broken ``prev_hash``. Cutting
    ///    entries off the END leaves none: the remainder still runs 1..n and
    ///    still chains. Nothing inside the log can close this — the same cut
    ///    removes any checkpoint that would have betrayed it — so pin
    ///    ``--expected-head`` with the head you recorded when the log was
    ///    closed. Without it the report says so, and this command warns.
    VerifyChain {
        /// Path to the JSONL evidence log.
        #[arg(long)]
        log_file: PathBuf,

        /// Trusted ed25519 public key (64 hex chars). Every entry must embed
        /// exactly this key or verification fails. Falls back to the
        /// ``LITATOLI_ED25519_PUBKEY`` env var when omitted.
        #[arg(long)]
        expected_pubkey: Option<String>,

        /// Explicitly allow verification with NO trust anchor (self-consistency
        /// only — does not prove signer identity). Required to run without a
        /// pin; otherwise the command fails closed.
        #[arg(long)]
        allow_unpinned: bool,

        /// Trust-anchor mode: pin the ROOT public key (64 hex chars) instead of
        /// each leaf key. Requires ``--key-registry``. Every entry's signing
        /// key must then be authorized (for role ``evidence``) by a registry
        /// signed by this root, and valid at the entry's timestamp — enabling
        /// key rotation without re-pinning.
        #[arg(long)]
        trust_anchor: Option<String>,

        /// Signed key-registry file (see ``registry-create``). Used with
        /// ``--trust-anchor``.
        #[arg(long)]
        key_registry: Option<PathBuf>,

        /// Expected head of the log: the ``blake3_signature`` of its LAST
        /// entry, as recorded when the log was closed. This is the only check
        /// that excludes truncation — a log cut short at the end is internally
        /// consistent and passes every other check here. Falls back to the
        /// ``LITATOLI_EXPECTED_HEAD`` env var when omitted.
        #[arg(long)]
        expected_head: Option<String>,
    },

    /// Create a signed key registry. The ROOT key (ed25519 resolution:
    /// LITATOLI_ED25519_KEY / _KEY_FILE / ~/.config/litatoli/ed25519.key)
    /// signs a list of authorized signer keys read as JSON on stdin (an array
    /// of {pubkey, role, not_before, not_after?, revoked_at?}). The registry's
    /// root_pubkey is the root key's own public key; pin THAT as the trust
    /// anchor when verifying.
    RegistryCreate {
        /// Where to write the signed registry JSON (default: stdout).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Add (or replace) a key in an existing registry and re-sign it with the
    /// root key. Rotation: give the new key its own validity window.
    RegistryAddKey {
        #[arg(long)]
        registry: PathBuf,
        #[arg(long)]
        pubkey: String,
        #[arg(long, default_value = "evidence")]
        role: String,
        #[arg(long)]
        not_before: String,
        #[arg(long)]
        not_after: Option<String>,
        /// Write here (default: overwrite --registry in place).
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Revoke a key in an existing registry (sets revoked_at) and re-sign.
    RegistryRevokeKey {
        #[arg(long)]
        registry: PathBuf,
        #[arg(long)]
        pubkey: String,
        /// Revocation instant (ISO-8601 UTC). Defaults to now.
        #[arg(long)]
        at: Option<String>,
        #[arg(long)]
        role: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },

    /// Verify a signed key registry against a pinned trust anchor (root
    /// public key). No secret needed — the auditor path.
    RegistryVerify {
        #[arg(long)]
        registry: PathBuf,
        #[arg(long)]
        trust_anchor: String,
    },

    /// Append a Merkle checkpoint over the current evidence log: a signed
    /// `checkpoint` entry recording the Merkle root of every entry so far.
    /// Timestamp it afterwards (`stamp`) to anchor the root to real time —
    /// then a later full re-signing of a fabricated history cannot reproduce
    /// this checkpoint's root at its already-timestamped instant.
    /// `verify-chain` validates checkpoints automatically.
    Checkpoint {
        /// Path to the append-only evidence log to checkpoint.
        #[arg(long)]
        log_file: PathBuf,
    },

    /// Bind a log's format-1 entries to their positions (FORMAT.md §2.2).
    ///
    /// A format-1 entry's signature covers its content but not its MAC, so a
    /// reader without the MAC key cannot tell it from another entry signed by
    /// the same key. This checks every MAC with the key, then appends one
    /// format-2 entry committing to each earlier entry's content AND MAC.
    /// Needs the MAC key and a public-key signer.
    SealLegacy {
        /// Path to the evidence log.
        #[arg(long)]
        log_file: PathBuf,
    },

    /// Submit the evidence log's terminal checkpoint HEAD to an external anchor.
    /// HTTP/file witness registries enforce per-workload monotonicity. Rekor
    /// records a public entry, but its searchable index does not prove freshness.
    WitnessSubmit {
        /// Witness backend: `file:<path>`, `http(s)://<url>` (self-hosted /
        /// managed), or `rekor:[url]` (a public transparency log; bare `rekor:`
        /// = public Sigstore production).
        #[arg(long)]
        witness: String,
        /// Path to the append-only evidence log.
        #[arg(long)]
        log_file: PathBuf,
        /// Workload id (the signed permit digest). Defaults to the permit_digest on the
        /// log's ai_inference entries.
        #[arg(long)]
        workload_id: Option<String>,
        /// The HTTP witness is public and takes no credential. Without it, an
        /// `http(s)://` witness needs `LITATOLI_WITNESS_TOKEN` (or
        /// `LITATOLI_WITNESS_TOKEN_FILE`), sent as a bearer token — never on
        /// the command line, where every user of the host can read it.
        #[arg(long)]
        public_witness: bool,
    },

    /// Sign a head WITHOUT storing it. Reads one `Head` as JSON on stdin and
    /// prints the `WitnessedHead` — signature, witness public key, observed_at.
    ///
    /// For a witness whose registry is a database rather than a file. The store
    /// then belongs to the service (transactions, per-tenant rows, concurrent
    /// writers) while the signing key never leaves this process. Splitting them
    /// is what lets a Python gateway hold the records without ever holding the
    /// key.
    ///
    /// Enforces nothing: monotonicity is a property of a registry, and this
    /// command has none. The caller MUST check it before storing, or the
    /// witness will happily sign a rollback.
    WitnessSign {
        /// The timeline the head was recorded in, signed into the receipt —
        /// on a multi-tenant witness, the tenant the submitter authenticated
        /// as. The caller sets it from its own context, never from the head:
        /// it is what stops one tenant's receipt passing as another's.
        #[arg(long)]
        namespace: String,
    },

    /// Record a head SUBMITTED BY SOMEONE ELSE into a witness registry, and
    /// sign it. Reads one `Head` as JSON on stdin.
    ///
    /// `witness-submit` is the producer's side — it reads a head out of its own
    /// log and sends it away. This is the other side: what a witness SERVICE
    /// runs when a head arrives over the wire. Without it a witness can only be
    /// a local file, and `HttpWitness` has nothing to talk to.
    ///
    /// Monotonic per workload: a submission whose seq is at or below the
    /// recorded one is refused (exit 1). That refusal is the entire value — it
    /// is what makes a rolled-back or truncated log detectable, since the cut
    /// version is *behind* what the witness already saw.
    WitnessRecord {
        /// Witness backend to record into, e.g. `file:/var/lib/litatoli/witness.jsonl`.
        #[arg(long)]
        witness: String,
    },

    /// Report the latest head a witness holds for a workload, signed by the
    /// witness's own key. Prints a `WitnessedHead` as JSON, or exits 1 when the
    /// witness has never seen that workload.
    ///
    /// The read side of a witness service, and what an auditor compares a
    /// bundle against.
    WitnessLatest {
        /// Witness backend to read from, e.g. `file:/var/lib/litatoli/witness.jsonl`.
        #[arg(long)]
        witness: String,

        /// Workload id (the signed permit digest) to look up.
        #[arg(long)]
        workload_id: String,
        /// For a `file:` registry, the namespace its receipts are signed
        /// under. Defaults to `LITATOLI_WITNESS_NAMESPACE`, else `default`.
        /// An HTTP witness signs under its own and ignores this.
        #[arg(long)]
        namespace: Option<String>,
        /// The HTTP witness is public and takes no credential. Without it, an
        /// `http(s)://` witness needs `LITATOLI_WITNESS_TOKEN` (or
        /// `LITATOLI_WITNESS_TOKEN_FILE`), sent as a bearer token — never on
        /// the command line, where every user of the host can read it.
        #[arg(long)]
        public_witness: bool,
    },

    /// Generate BOTH secrets sealing needs, persisted at mode 0600, and print
    /// the public key (hex):
    ///
    /// 1. the ed25519 keypair a third party verifies against — at
    ///    ``LITATOLI_ED25519_KEY_FILE`` / ``$HOME/.config/litatoli/ed25519.key``
    ///    or ``--out``;
    /// 2. the keyed-BLAKE3 MAC key that chains the log — at
    ///    ``LITATOLI_KEY_FILE`` / ``$HOME/.config/litatoli/signing.key`` or
    ///    ``--mac-out``, and skipped when ``LITATOLI_SIGNING_KEY`` is already
    ///    set, because the env var wins at load.
    ///
    /// This is the ONLY command that creates key material — signing and
    /// verification never auto-generate. That refusal is deliberate (a key
    /// that appears by itself has no rotation or distribution story) and is
    /// exactly why this command has to produce both: generating one of the two
    /// left the next command failing on the other.
    Keygen {
        /// Destination key file. Defaults to the configured Ed25519 key path.
        #[arg(long)]
        out: Option<PathBuf>,

        /// Destination for the keyed-BLAKE3 MAC key. Defaults to
        /// ``LITATOLI_KEY_FILE`` / ``$HOME/.config/litatoli/signing.key``.
        /// Not written when ``LITATOLI_SIGNING_KEY`` is already set, since the
        /// env var wins at load.
        #[arg(long)]
        mac_out: Option<PathBuf>,

        /// Which suite to provision. `default` writes the Ed25519 and
        /// keyed-BLAKE3 pair; `gm` writes the SM2 and HMAC-SM3 pair, which is
        /// what a Chinese cryptographic assessment accepts.
        #[arg(long, value_enum, default_value = "default")]
        suite: SuiteArg,

        /// Overwrite an existing key file (rotation). Refuses otherwise.
        #[arg(long)]
        force: bool,
    },

    /// Export the evidence log as in-toto v1 Statements (JSONL), optionally
    /// wrapped in DSSE envelopes signed with the configured Ed25519 key —
    /// interop with Sigstore-family tooling (e.g. cosign). This is a
    /// projection: chain continuity still requires `verify-chain`.
    ExportAttestations {
        /// Path to the append-only JSONL evidence log to export.
        #[arg(long)]
        log_file: PathBuf,

        /// Destination file for the attestations (JSONL, one per line).
        #[arg(long)]
        out: PathBuf,

        /// Export entries carrying this recorded run_id. Requires the source
        /// signer's pinned public key and independently recorded chain head.
        /// The signed export still cannot prove real-world event capture.
        #[arg(long)]
        run_id: Option<String>,

        /// Trusted Ed25519 public key for the input chain. Required with
        /// --run-id; falls back to LITATOLI_ED25519_PUBKEY.
        #[arg(long)]
        expected_pubkey: Option<String>,

        /// Independently recorded MAC of the input chain's terminal entry.
        /// Required with --run-id; falls back to LITATOLI_EXPECTED_HEAD.
        #[arg(long)]
        expected_head: Option<String>,

        /// Wrap each Statement in a DSSE envelope signed with the configured
        /// Ed25519 key (requires `keygen` / LITATOLI_ED25519_KEY[_FILE]).
        #[arg(long)]
        dsse: bool,

        /// Wrap each signed DSSE envelope in a Sigstore bundle (v0.3), which
        /// `cosign verify-blob-attestation --bundle` reads directly. Implies
        /// `--dsse`. Without this, `--dsse` emits a plain, portable DSSE
        /// envelope that any DSSE / in-toto tool reads.
        #[arg(long)]
        sigstore_bundle: bool,

        /// Append one summary Statement covering the whole chain (file digest,
        /// head MAC, seq range, distinct signer pubkeys, trailing checkpoint).
        #[arg(long)]
        chain_summary: bool,
    },

    /// Wrap an existing in-toto v1 Statement (built by any producer — e.g.
    /// nazelo-trust's runtime-enforcement attestation) in a DSSE envelope
    /// signed with the configured Ed25519 key. Fail-closed: refuses anything
    /// that is not a well-formed in-toto v1 Statement.
    SignAttestation {
        /// Path to the in-toto v1 Statement JSON to sign.
        #[arg(long)]
        statement: PathBuf,

        /// Destination file for the signed DSSE envelope.
        #[arg(long)]
        out: PathBuf,
    },

    /// Print the active public key (hex) so it can be shared with auditors
    /// out of band: Ed25519 for the default suite, SM2 (SEC1 uncompressed,
    /// 130 hex chars) for `gm`. Requires a key to already be configured
    /// (run ``keygen`` first) — it does not generate one.
    ExportPubkey {
        /// Which suite's key to print. Defaults to `LITATOLI_SUITE`, so it is
        /// the key the log-writing commands sign with.
        #[arg(long, value_enum)]
        suite: Option<SuiteArg>,
    },

    /// Return every entry of one run, by its correlation id (ADR-0005).
    ///
    /// Matches the structured, signed top-level ``run_id`` field — not a text
    /// search of the payload. Exits 1 when no entry carries the id. Pair with
    /// ``verify-chain`` for authenticity; this command only selects.
    Query {
        /// Path to the JSONL evidence log.
        #[arg(long)]
        log_file: PathBuf,

        /// The run's correlation id to select.
        #[arg(long)]
        run_id: String,

        /// Emit the matching entries as a JSON array instead of a summary.
        #[arg(long)]
        json: bool,
    },

    /// Execute a command string securely with shell-injection prevention.
    ///
    /// The command is tokenised using a POSIX-compliant shell lexer (like
    /// shlex.split) and executed with NO shell involvement. Shell metacharacters
    /// (;, |, &, `, $()) are treated as literal data. Use --unsafe-shell only
    /// for trusted commands that require shell features.
    SecureRun {
        /// The command string to execute.
        command: String,

        /// Working directory.
        #[arg(long, default_value = ".")]
        cwd: PathBuf,

        /// Timeout in seconds.
        #[arg(long)]
        timeout: Option<u64>,

        /// Skip post-execution verification.
        #[arg(long)]
        no_verify: bool,

        /// Pass the raw string to /bin/sh -c (DANGEROUS — only for trusted commands).
        #[arg(long)]
        unsafe_shell: bool,
    },
}

/// The whole command runs on a thread with an 8 MiB stack, the Linux default.
/// Windows gives the main thread 1 MiB, and parsing and dispatching this many
/// subcommands overflowed it (`keygen` crashed before doing anything).
fn main() -> ExitCode {
    std::thread::Builder::new()
        .name("litatoli".into())
        .stack_size(8 << 20)
        .spawn(real_main)
        .expect("spawn the main thread")
        .join()
        .unwrap_or_else(|panic| std::panic::resume_unwind(panic))
}

fn real_main() -> ExitCode {
    let cli = Cli::parse();

    // Initialize tracing to stderr
    let filter = cli.log_level.parse().unwrap_or(tracing::Level::WARN);
    tracing_subscriber::fmt()
        .with_max_level(filter)
        .with_writer(std::io::stderr)
        .init();

    // Fail loudly at startup if running in production without an explicitly
    // configured MAC key — before dispatching — but only for a command that
    // signs or MACs. Verification needs no secret, and refusing it in
    // production refused the auditor the one thing the product promises them.
    if production_guard_applies(&cli.command) {
        if let Err(code) = enforce_startup_signing_key() {
            return ExitCode::from(code);
        }
    }

    match cli.command {
        Commands::Run {
            cmd,
            args,
            cwd,
            timeout,
            watch_dir,
            log_file,
        } => handle_run(cmd, args, cwd, timeout, watch_dir, log_file),

        Commands::Attest {
            log_file,
            run_id,
            continue_from_head,
        } => handle_attest(log_file, run_id, continue_from_head),

        Commands::AttestPackage {
            package,
            level,
            log_file,
        } => app_package::handle_attest(package, level, log_file),

        Commands::ComparePackage { left, right, level } => {
            app_package::handle_compare(left, right, level)
        }

        Commands::AttestOtRun {
            simulator_image_hash,
            agent_code_hash,
            modbus_blocks_count,
            iec62443_sl_target,
            log_file,
        } => handle_attest_ot_run(
            simulator_image_hash,
            agent_code_hash,
            modbus_blocks_count,
            iec62443_sl_target,
            log_file,
        ),

        Commands::AttestAiInference {
            permit_digest,
            model_digest,
            log_file,
            sync_every,
        } => handle_attest_ai_inference(permit_digest, model_digest, log_file, sync_every),

        Commands::VerifyFile {
            path,
            expected_hash,
        } => handle_verify_file(path, expected_hash),

        Commands::VerifyGitPush {
            remote,
            branch,
            hash,
            cwd,
        } => handle_verify_git_push(remote, branch, hash, cwd),

        Commands::VerifyGitCommit { hash, cwd } => handle_verify_git_commit(hash, cwd),

        Commands::EvaluateMessage {
            message,
            cwd,
            remote,
            branch,
            file_path,
        } => handle_evaluate_message(message, cwd, remote, branch, file_path),

        Commands::EvaluateHypothesis {
            hypothesis,
            proposed_command,
            log_file,
            patterns,
        } => handle_evaluate_hypothesis(hypothesis, proposed_command, log_file, patterns),

        Commands::VerifyDbState {
            connection_string,
            query,
            expected_hash,
        } => handle_verify_db_state(connection_string, query, expected_hash),

        Commands::BatchVerify { spec } => handle_batch_verify(spec),

        Commands::CheckProof {
            proposed_command,
            log_file,
            patterns,
        } => handle_check_proof(proposed_command, log_file, patterns),

        Commands::ListPatterns => handle_list_patterns(),

        Commands::SecureRun {
            command,
            cwd,
            timeout,
            no_verify,
            unsafe_shell,
        } => handle_secure_run(command, cwd, timeout, no_verify, unsafe_shell),

        Commands::Stamp {
            log_file,
            seq,
            tsa,
            tsa_ca,
            allow_unverified_tsa,
        } => handle_stamp(log_file, seq, tsa, tsa_ca, allow_unverified_tsa),

        Commands::VerifyEd25519 {
            log_file,
            expected_pubkey,
            allow_unpinned,
            trust_anchor,
            key_registry,
        } => handle_verify_ed25519(
            log_file,
            expected_pubkey,
            allow_unpinned,
            trust_anchor,
            key_registry,
        ),

        Commands::VerifyChain {
            log_file,
            expected_pubkey,
            allow_unpinned,
            trust_anchor,
            key_registry,
            expected_head,
        } => handle_verify_chain(
            log_file,
            expected_pubkey,
            allow_unpinned,
            trust_anchor,
            key_registry,
            expected_head,
        ),

        Commands::RegistryCreate { out } => handle_registry_create(out),

        Commands::RegistryAddKey {
            registry,
            pubkey,
            role,
            not_before,
            not_after,
            out,
        } => handle_registry_add_key(registry, pubkey, role, not_before, not_after, out),

        Commands::RegistryRevokeKey {
            registry,
            pubkey,
            at,
            role,
            out,
        } => handle_registry_revoke_key(registry, pubkey, at, role, out),

        Commands::RegistryVerify {
            registry,
            trust_anchor,
        } => handle_registry_verify(registry, trust_anchor),

        Commands::Checkpoint { log_file } => handle_checkpoint(log_file),
        Commands::SealLegacy { log_file } => handle_seal_legacy(log_file),
        Commands::WitnessSubmit {
            witness,
            log_file,
            workload_id,
            public_witness,
        } => handle_witness_submit(witness, log_file, workload_id, public_witness),

        Commands::WitnessSign { namespace } => handle_witness_sign(namespace),

        Commands::WitnessRecord { witness } => handle_witness_record(witness),

        Commands::WitnessLatest {
            witness,
            workload_id,
            namespace,
            public_witness,
        } => handle_witness_latest(witness, workload_id, namespace, public_witness),

        Commands::Keygen {
            out,
            mac_out,
            suite,
            force,
        } => handle_keygen(out, mac_out, suite, force),

        Commands::ExportAttestations {
            log_file,
            out,
            run_id,
            expected_pubkey,
            expected_head,
            dsse,
            sigstore_bundle,
            chain_summary,
        } => export::handle_export_attestations(
            log_file,
            out,
            run_id,
            expected_pubkey,
            expected_head,
            dsse,
            sigstore_bundle,
            chain_summary,
        ),

        Commands::SignAttestation { statement, out } => {
            export::handle_sign_attestation(statement, out)
        }

        Commands::ExportPubkey { suite } => handle_export_pubkey(suite),

        Commands::Query {
            log_file,
            run_id,
            json,
        } => handle_query(log_file, run_id, json),
    }
}

fn handle_query(log_file: PathBuf, run_id: String, as_json: bool) -> ExitCode {
    let entries = match evidence_log::read_entries_raw(&log_file) {
        Ok(entries) => entries,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let matched: Vec<_> = entries
        .into_iter()
        .filter(|e| e.run_id.as_deref() == Some(run_id.as_str()))
        .collect();

    if as_json {
        outln!(
            "{}",
            serde_json::to_string_pretty(&matched).unwrap_or_else(|_| "[]".to_string())
        );
    } else {
        for e in &matched {
            outln!("seq={} {} {}", e.seq, e.timestamp, e.evidence_type);
        }
        eprintln!(
            "{} entr{} with run_id={run_id}",
            matched.len(),
            if matched.len() == 1 { "y" } else { "ies" }
        );
    }
    if matched.is_empty() {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    }
}

use litatoli_core::verify::TrustPolicy;

/// Resolve the [`TrustPolicy`] from the mutually-constrained flags, or return a
/// failing exit code (fail-closed) with a report already printed. The
/// verification logic itself lives in `litatoli_core::verify`.
fn resolve_trust_mode(
    expected_pubkey: Option<String>,
    allow_unpinned: bool,
    trust_anchor: Option<String>,
    key_registry: Option<PathBuf>,
    role: &str,
) -> Result<TrustPolicy, ExitCode> {
    // Registry mode: both --trust-anchor and --key-registry, nothing else.
    match (trust_anchor, key_registry) {
        (Some(root), Some(path)) => {
            let text = match std::fs::read_to_string(&path) {
                Ok(t) => t,
                Err(e) => {
                    emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                        "read key registry '{}': {e}",
                        path.display()
                    )));
                    return Err(ExitCode::from(2));
                }
            };
            let registry: litatoli_core::trust::SignedKeyRegistry =
                match serde_json::from_str(&text) {
                    Ok(r) => r,
                    Err(e) => {
                        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                            "parse key registry '{}': {e}",
                            path.display()
                        )));
                        return Err(ExitCode::from(2));
                    }
                };
            if let Err(e) = registry.verify(root.trim()) {
                let report = VerifyReport {
                    overall_ok: false,
                    specs: Some(vec![SpecEntry {
                        id: "verify:key-registry".to_string(),
                        ok: false,
                        findings: Some(vec![litatoli_core::types::Finding::new(
                            "key_registry_invalid",
                            format!("registry does not verify under the pinned trust anchor: {e}"),
                        )]),
                    }]),
                    metrics: Some(
                        serde_json::json!({ "trust_mode": "registry", "pinned_root": root }),
                    ),
                };
                print_report(&report);
                return Err(ExitCode::from(1));
            }
            Ok(TrustPolicy::Registry {
                registry: Box::new(registry),
                role: role.to_string(),
            })
        }
        (Some(_), None) | (None, Some(_)) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(
                "--trust-anchor and --key-registry must be used together".to_string(),
            ));
            Err(ExitCode::from(2))
        }
        (None, None) => {
            let expected = resolve_expected_pubkey(expected_pubkey);
            if let Some(code) = require_trust_anchor_or_fail(expected.as_deref(), allow_unpinned) {
                return Err(code);
            }
            match expected {
                Some(pk) => Ok(TrustPolicy::Pinned(pk)),
                None => Ok(TrustPolicy::Unpinned),
            }
        }
    }
}

/// Map a core [`ChainReport`] to the CLI's `VerifyReport`, tagging spec ids
/// with `prefix`. A synthetic finding (seq 0 — the singular-signer rule) is
/// given a distinct id.
fn chain_report_to_verify(
    report: &litatoli_core::verify::ChainReport,
    prefix: &str,
    head_pinned: bool,
    signatures_only: bool,
) -> VerifyReport {
    let specs = report
        .findings
        .iter()
        .map(|f| SpecEntry {
            id: if f.seq == 0 {
                format!("{prefix}:distinct-pubkeys")
            } else {
                format!("{prefix}:{}", f.seq)
            },
            ok: f.ok,
            findings: if f.errors.is_empty() {
                None
            } else {
                Some(
                    f.errors
                        .iter()
                        .map(|e| litatoli_core::types::Finding {
                            reason: e.reason.to_string(),
                            message: e.message.clone(),
                        })
                        .collect(),
                )
            },
        })
        .collect();

    // Chain integrity is claimed only where every entry is bound to its
    // position. A format-1 entry's signature covers its content and not its
    // MAC, so another entry signed by the same key can take its place under
    // its original MAC and the chain still links; a format-2 entry at the end
    // does not change that for the entries before it.
    let integrity = if signatures_only {
        "per-entry signature authenticity".to_string()
    } else if report.unbound_seqs.is_empty() {
        "chain integrity".to_string()
    } else {
        format!(
            "LIMITED chain integrity — the format-1 entries (seq {}) are signed, but not bound \
             to their positions: another entry signed by the same key could stand in for one. \
             Run `seal-legacy` with the MAC key to bind them",
            seq_ranges(&report.unbound_seqs)
        )
    };
    let identity = match report.trust_label {
        "pinned-leaf" => format!("{integrity} AND signer identity"),
        "registry" => format!("{integrity} AND signer authorization at entry time"),
        _ => format!("{integrity} ONLY — signer identity NOT established"),
    };
    // Completeness is a SECOND axis, and omitting it overstated every pass.
    // Cutting entries off the END leaves a log that is still perfectly ordered
    // and perfectly signed: seq runs 1..n, every prev_hash matches, nothing
    // dangles. Measured — a chain truncated from 4 entries to 3 returned
    // overall_ok=true. No amount of internal evidence closes this, checkpoints
    // included, because the same cut removes them; only a head recorded
    // ELSEWHERE can. So say which of the two a reader actually got.
    let proves = if signatures_only {
        // No link between entries was read, so `unbound_seqs` is empty by
        // construction and says nothing about the chain.
        format!(
            "{identity} — for the entries PRESENT, each taken alone. Does NOT prove continuity, \
             order or completeness: entries removed, reordered or cut off still pass. Run \
             verify-chain to establish those."
        )
    } else if head_pinned {
        format!("{identity}, AND that no entry was removed from the end (head pinned)")
    } else {
        format!(
            "{identity} — for the entries PRESENT. Does NOT prove the log is complete: \
             entries cut from the end leave a chain that still passes. Pass --expected-head \
             to exclude that."
        )
    };

    VerifyReport {
        overall_ok: report.ok,
        specs: Some(specs),
        metrics: Some(serde_json::json!({
            "total_entries": report.total_entries,
            // `ed25519_signed` predates the second suite and counts public-key
            // signatures whatever made them. It keeps its name because a gate
            // reads it; `signed` is the same number, said without the lie, and
            // `suite` says which algorithms produced them.
            "ed25519_signed": report.ed25519_signed,
            "signed": report.ed25519_signed,
            "suite": report.suite,
            "distinct_pubkeys": report.distinct_pubkeys.len(),
            "trust_mode": report.trust_label,
            // WHICH anchor was applied, as a value and not only inside the
            // sentence below. The format says a verifier must report which of
            // the two it used; until now it did so in prose, so a consumer
            // could not branch on it — and one that guessed from `head`, which
            // is the head OBSERVED and is present either way, would report an
            // unpinned chain as complete. `proves` stays, for a person.
            "head_pinned": head_pinned,
            // Whether every entry is bound to its position (all format 2, or
            // covered by a legacy commitment), and which ones are not.
            "positions_bound": report.positions_bound,
            "unbound_seqs": report.unbound_seqs,
            // What a pass actually established. `overall_ok` alone is the same
            // `true` whether a trust anchor was pinned or not, and a reader —
            // human or script — takes it as "verified". Unpinned proves the log
            // agrees with ITSELF, which a log forged end to end by one attacker
            // key also does. Saying so in the report is the difference between
            // a caveat documented somewhere and a caveat delivered with the
            // result.
            "proves": proves,
        })),
    }
}

/// `1-3, 5` for `[1, 2, 3, 5]`.
fn seq_ranges(seqs: &[u64]) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut i = 0;
    while i < seqs.len() {
        let start = seqs[i];
        let mut end = start;
        while i + 1 < seqs.len() && seqs[i + 1] == end + 1 {
            i += 1;
            end = seqs[i];
        }
        out.push(if start == end {
            start.to_string()
        } else {
            format!("{start}-{end}")
        });
        i += 1;
    }
    out.join(", ")
}

fn handle_stamp(
    log_file: PathBuf,
    seq: u64,
    tsa: String,
    tsa_ca: Option<PathBuf>,
    allow_unverified_tsa: bool,
) -> ExitCode {
    // Fail closed: with no trust anchor the stored token is NOT cryptographically
    // validated, so require an explicit acknowledgement — mirrors the
    // `--allow-unpinned` gate on the verifiers. `--tsa-ca` turns on full
    // validation (imprint + nonce + signature + cert chain), so it needs no ack.
    if tsa_ca.is_none() && !allow_unverified_tsa {
        emit_error_report(&EvidenceError::Other(
            "RFC 3161 timestamping without --tsa-ca does not cryptographically \
             validate the token (message imprint, nonce, CMS signature and TSA \
             certificate chain). Pass --tsa-ca <ca.pem> for full validation, or \
             --allow-unverified-tsa to store an unvalidated token and check the \
             .tsr yourself with `openssl ts -verify`."
                .to_string(),
        ));
        return ExitCode::from(2);
    }
    let log = match AppendOnlyLog::open(&log_file) {
        Ok(l) => l,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    match log.stamp_entry(seq, &tsa, tsa_ca.as_deref()) {
        Ok(stamp) => {
            // Only a stamp validated against a trust anchor (--tsa-ca) is an
            // authoritative RFC 3161 timestamp. A transport-only stamp (stored
            // under --allow-unverified-tsa without cryptographic validation)
            // must NOT report overall_ok=true for audit-grade timestamping — it
            // is reported as an explicitly non-authoritative, transport-only
            // result.
            let authoritative = tsa_ca.is_some();
            let report = VerifyReport {
                overall_ok: authoritative,
                specs: Some(vec![SpecEntry {
                    id: format!("stamp:{seq}"),
                    ok: authoritative,
                    findings: if authoritative {
                        None
                    } else {
                        Some(vec![litatoli_core::types::Finding::new(
                            "timestamp_unvalidated",
                            "transport-only: token retrieved and stored but NOT \
                             cryptographically validated (no --tsa-ca); this is \
                             not an authoritative RFC 3161 timestamp",
                        )])
                    },
                }]),
                metrics: Some(serde_json::to_value(&stamp).unwrap_or_default()),
            };
            print_report(&report);
            if authoritative {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(1)
        }
    }
}

/// Resolve the trust anchor for a public-key verifier: the `--expected-pubkey`
/// flag if given, else the `LITATOLI_ED25519_PUBKEY` env var. Normalised to
/// lowercase (hex is compared case-insensitively). `None` means "not pinned".
fn resolve_expected_pubkey(flag: Option<String>) -> Option<String> {
    flag.or_else(|| std::env::var("LITATOLI_ED25519_PUBKEY").ok())
        .map(|s| s.trim().to_ascii_lowercase())
        .filter(|s| !s.is_empty())
}

/// Fail-closed trust-anchor gate. When no pin is configured and the caller did
/// not explicitly opt into an unpinned check, emit a failing report and return
/// the exit code — a single-key log fully re-signed by an attacker is
/// self-consistent, so verifying it without a trust anchor proves nothing.
/// Returns `None` when verification may proceed.
fn require_trust_anchor_or_fail(expected: Option<&str>, allow_unpinned: bool) -> Option<ExitCode> {
    if expected.is_some() || allow_unpinned {
        return None;
    }
    let report = VerifyReport {
        overall_ok: false,
        specs: Some(vec![SpecEntry {
            id: "verify:trust-anchor".to_string(),
            ok: false,
            findings: Some(vec![litatoli_core::types::Finding::new(
                "trust_anchor_absent",
                "no trust anchor: pass --expected-pubkey (or set \
                 LITATOLI_ED25519_PUBKEY) to pin the trusted signer. A log \
                 re-signed by an attacker's own single key is self-consistent \
                 and would otherwise pass. Use --allow-unpinned only for a \
                 self-consistency check that does NOT prove signer identity."
                    .to_string(),
            )]),
        }]),
        metrics: Some(serde_json::json!({ "pinned": false, "unpinned_allowed": false })),
    };
    print_report(&report);
    Some(ExitCode::from(1))
}

fn handle_verify_ed25519(
    log_file: PathBuf,
    expected_pubkey: Option<String>,
    allow_unpinned: bool,
    trust_anchor: Option<String>,
    key_registry: Option<PathBuf>,
) -> ExitCode {
    let trust = match resolve_trust_mode(
        expected_pubkey,
        allow_unpinned,
        trust_anchor,
        key_registry,
        litatoli_core::trust::ROLE_EVIDENCE,
    ) {
        Ok(t) => t,
        Err(code) => return code,
    };

    // Public-key verification must work for auditors who only hold the
    // Ed25519 public key — no BLAKE3 MAC key needed. Read entries raw and let
    // the core verifier recompute each canonical signing payload.
    let entries = match evidence_log::read_entries_raw(&log_file) {
        Ok(e) => e,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    let report = litatoli_core::verify::verify_ed25519_only(&entries, &trust);
    let verify = chain_report_to_verify(&report, "verify-ed25519", false, true);
    print_report(&verify);
    if report.ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_verify_chain(
    log_file: PathBuf,
    expected_pubkey: Option<String>,
    allow_unpinned: bool,
    trust_anchor: Option<String>,
    key_registry: Option<PathBuf>,
    expected_head: Option<String>,
) -> ExitCode {
    let expected_head = expected_head
        .or_else(|| std::env::var("LITATOLI_EXPECTED_HEAD").ok())
        .map(|h| h.trim().to_ascii_lowercase())
        .filter(|h| !h.is_empty());
    let trust = match resolve_trust_mode(
        expected_pubkey,
        allow_unpinned,
        trust_anchor,
        key_registry,
        litatoli_core::trust::ROLE_EVIDENCE,
    ) {
        Ok(t) => t,
        Err(code) => return code,
    };

    // Full-chain verification (per-entry Ed25519 + strict seq + prev_hash
    // continuity, which catches deletion and reordering) lives in
    // `litatoli_core::verify`. Read entries raw — no MAC key needed.
    let entries = match evidence_log::read_entries_raw(&log_file) {
        Ok(e) => e,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    let report = litatoli_core::verify::verify_chain(&entries, &trust);

    // The head check runs OUTSIDE `verify_chain` on purpose: every other check
    // there answers "is this log self-consistent", which a truncated log still
    // is. This one answers "is this the log I was told to expect", and only an
    // external record can supply that answer.
    let mut head_ok = true;
    let mut head_spec: Option<SpecEntry> = None;
    if let Some(want) = expected_head.as_deref() {
        let got = entries
            .last()
            .map(|e| e.mac_or_empty().to_ascii_lowercase())
            .unwrap_or_default();
        let finding =
            if got != want {
                Some(litatoli_core::types::Finding::new(
                    "head_mismatch",
                    format!(
                    "head mismatch: expected {want}, log ends at {} ({} entries). Entries have \
                     been removed from the end of this log, or it is not the log you pinned.",
                    if got.is_empty() { "nothing (empty log)" } else { &got },
                    entries.len()
                ),
                ))
            } else if report.ok && !report.head_authenticated {
                // A matching head is only worth something when no one could have
                // written it there. A format-1 entry's signature does not cover its
                // own MAC, so a log cut short can carry the old head in its new
                // last entry and every signature still verifies.
                Some(litatoli_core::types::Finding::new(
                "head_unauthenticated",
                "the head matches, but the last entry's signature does not cover it (signature \
                 format 1, or no public-key signature), so anyone able to edit the file could \
                 have written it there and completeness is NOT established. Append a checkpoint \
                 with this version of litatoli, which signs its own head, and pin that head.",
            ))
            } else {
                None
            };
        head_ok = finding.is_none();
        head_spec = Some(SpecEntry {
            id: "verify-chain:head".to_string(),
            ok: head_ok,
            findings: finding.map(|f| vec![f]),
        });
    }

    if report.ok && head_ok && expected_head.is_none() {
        // Same reasoning as the unpinned-key warning below: the caveat has to
        // travel WITH the result, not sit in documentation the reader of a
        // green check will never open.
        eprintln!(
            "WARNING: no --expected-head. Entries removed from the END of this log cannot be \
             detected — the remainder stays correctly ordered and correctly signed. Record the \
             head when you close a log, and pin it here."
        );
    }
    if report.ok && !report.unbound_seqs.is_empty() {
        eprintln!(
            "WARNING: {} entries are signature format 1 and no legacy commitment covers them. \
             Each signature is genuine, but nothing binds those entries to their positions: \
             another log's entry signed by the same key could stand in for one. Bind them with \
             `litatoli seal-legacy --log-file <log>` (needs the MAC key and the signer).",
            report.unbound_seqs.len()
        );
    }
    if report.ok && report.trust_label == "unpinned" {
        // On stderr: piping the JSON stays clean, and the person watching the
        // terminal is the one who can still go and pin a key.
        eprintln!(
            "WARNING: verified WITHOUT a trust anchor. This proves the log is \
             self-consistent, not who signed it — a log forged end to end by one \
             key passes this check. Pin --expected-pubkey, or --trust-anchor with \
             --key-registry, before treating this as evidence."
        );
    }
    // Completeness is claimed only for a head that matched AND is signed.
    let mut verify = chain_report_to_verify(
        &report,
        "verify-chain",
        expected_head.is_some() && head_ok && report.ok,
        false,
    );
    // Publish the head we observed, so "record the head when you close a log"
    // is something an operator can actually DO: run this once at close, copy
    // the value, pin it from then on. Without it the advice names a field the
    // reader would have to go and parse out of the JSONL by hand.
    if let Some(last) = entries.last() {
        if let Some(m) = verify.metrics.as_mut().and_then(|m| m.as_object_mut()) {
            m.insert("head".to_string(), serde_json::json!(last.mac()));
            // Whether that head may be pinned: a format-1 head is only a value
            // somebody could have written into the file.
            m.insert(
                "head_authenticated".to_string(),
                serde_json::json!(report.head_authenticated),
            );
        }
    }
    if let Some(spec) = head_spec {
        verify.overall_ok &= spec.ok;
        verify.specs.get_or_insert_with(Vec::new).push(spec);
    }
    print_report(&verify);
    if report.ok && head_ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Open an evidence log for writing. `AppendOnlyLog::open` loads the Ed25519
/// secondary signer whenever one is configured (env var or key file), and is
/// BLAKE3-only otherwise — the key is never auto-generated. `run` / `attest` /
/// `attest-ot-run` therefore emit `ed25519_signature` iff a key is provisioned.
/// Open the log every command writes to, in the suite `LITATOLI_SUITE` names.
///
/// One variable rather than a flag on each command: a log is one suite for its
/// whole life, so the choice belongs to the environment a pipeline runs in and
/// not to the individual call. An unrecognised value is refused rather than
/// treated as the default — a typo must not quietly write a log an auditor
/// cannot accept.
fn open_log_for_writing(path: &std::path::Path) -> Result<AppendOnlyLog, EvidenceError> {
    AppendOnlyLog::open_selected(path)
}

/// [`open_log_for_writing`], for a file holding only the chain's last entry.
fn open_log_continuing(path: &std::path::Path) -> Result<AppendOnlyLog, EvidenceError> {
    AppendOnlyLog::open_selected_continuing(path)
}

/// Provision the 国密 pair, with the same policy as the default suite: both
/// secrets in one command, and no file written for one the environment already
/// supplies — a file that will never be read is a lie on disk.
fn handle_keygen_gm(out: Option<PathBuf>, mac_out: Option<PathBuf>, force: bool) -> ExitCode {
    use litatoli_core::gm::{Sm2SigningKey, Sm3Mac};
    let path = out.unwrap_or_else(Sm2SigningKey::default_key_path);
    let key = match Sm2SigningKey::generate_and_persist(&path, force) {
        Ok(k) => k,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let mac_path = mac_out.unwrap_or_else(Sm3Mac::default_key_path);
    let mac_from_env = std::env::var("LITATOLI_SM3_KEY").is_ok();
    let mac = if mac_from_env {
        None
    } else {
        match Sm3Mac::generate_and_persist(&mac_path, force) {
            Ok(k) => Some(k),
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        }
    };
    print_report(&VerifyReport {
        overall_ok: true,
        specs: Some(vec![SpecEntry {
            id: "keygen".to_string(),
            ok: true,
            findings: None,
        }]),
        metrics: Some(serde_json::json!({
            "suite": "gm",
            "algorithms": { "mac": "hmac-sm3", "signature": "sm2-sm3" },
            "key_file": path.display().to_string(),
            "public_key": key.public_key_hex(),
            "key_id": key.key_id(),
            "sm2_dist_id": litatoli_core::gm::SM2_DIST_ID,
            "mac_key_file": mac.as_ref().map(|_| mac_path.display().to_string()),
            "mac_key_id": mac.as_ref().map(|k| k.key_id().to_string()),
            "mac_key_source": if mac_from_env {
                "LITATOLI_SM3_KEY (env var already set — no file written)"
            } else {
                "generated"
            },
            "next": "set LITATOLI_SUITE=gm so every command writes this suite",
        })),
    });
    ExitCode::SUCCESS
}

fn handle_witness_submit(
    witness: String,
    log_file: PathBuf,
    workload_id: Option<String>,
    public_witness: bool,
) -> ExitCode {
    let entries = match evidence_log::read_entries_raw(&log_file) {
        Ok(e) => e,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let Some(last) = entries.last() else {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(
            "evidence log has no entries".to_string(),
        ));
        return ExitCode::from(2);
    };
    if last.evidence_type != "checkpoint" {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(
            "log must end with a checkpoint before submitting a head (run `checkpoint` first)"
                .to_string(),
        ));
        return ExitCode::from(1);
    }
    // The witness will vouch for this head from now on. A head no signature
    // covers is one an editor of the file could have written; recording it
    // would let a later truncation present the same head and pass.
    if !last.signature_binds_mac() {
        print_report(&VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: "witness-submit:head".to_string(),
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "head_unauthenticated",
                    "the terminal checkpoint's signature does not cover its MAC (signature \
                     format 1, or no public-key signer), so the head is not authenticated. \
                     Provision a signer and run `checkpoint` again with this version of \
                     litatoli, then submit.",
                )]),
            }]),
            metrics: None,
        });
        return ExitCode::from(1);
    }
    let workload_id = match workload_id.or_else(|| {
        entries
            .iter()
            .find(|e| e.evidence_type == "ai_inference")
            .and_then(|e| {
                e.payload
                    .get("permit_digest")
                    .and_then(|v| v.as_str())
                    .map(String::from)
            })
    }) {
        Some(w) => w,
        None => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(
                "no --workload-id and no ai_inference permit_digest to derive it from".to_string(),
            ));
            return ExitCode::from(2);
        }
    };
    let head = litatoli_core::witness::Head {
        workload_id,
        seq: last.seq,
        merkle_root: last
            .payload
            .get("merkle_root")
            .and_then(|v| v.as_str())
            .unwrap_or("")
            .to_string(),
        head_hash: last.mac_or_empty().to_string(),
        // `public_key()`, not the Ed25519 field: a GM log signs with SM2 and
        // carries no `ed25519_pubkey`, so reading it directly hands the witness
        // an empty key — quietly, because the field is a String either way.
        evidence_pubkey: last.public_key().unwrap_or_default().to_string(),
        timestamp: last.timestamp.clone(),
    };
    // Public transparency log (Rekor) has a different proof model — dispatch it
    // separately: it publishes the head as a signed DSSE/in-toto entry and
    // returns the entry's logIndex.
    if witness.starts_with("rekor:") {
        let url = match litatoli_core::rekor::rekor_url_from_spec(&witness) {
            Ok(u) => u,
            Err(e) => {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
                return ExitCode::from(2);
            }
        };
        let key = match Ed25519SigningKey::load() {
            Ok(k) => k,
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        };
        return match litatoli_core::rekor::submit(&url, &head, &key) {
            Ok(log_index) => {
                print_report(&VerifyReport {
                    overall_ok: true,
                    specs: Some(vec![SpecEntry {
                        id: format!("witness-submit:{}", head.workload_id),
                        ok: true,
                        findings: None,
                    }]),
                    metrics: Some(serde_json::json!({
                        "witness": witness,
                        "rekor_url": url,
                        "workload_id": head.workload_id,
                        "seq": head.seq,
                        "merkle_root": head.merkle_root,
                        "rekor_log_index": log_index,
                    })),
                });
                ExitCode::SUCCESS
            }
            Err(e) => {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
                ExitCode::from(1)
            }
        };
    }

    let w = match open_witness_from_env(&witness, public_witness) {
        Ok(w) => w,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            return ExitCode::from(2);
        }
    };
    match w.submit(&head) {
        Ok(()) => {
            print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: format!("witness-submit:{}", head.workload_id),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "witness": witness,
                    "workload_id": head.workload_id,
                    "seq": head.seq,
                    "merkle_root": head.merkle_root,
                })),
            });
            ExitCode::SUCCESS
        }
        // The witness refused to move the workload backwards: the evidence
        // says no, reported exactly as `witness-record` reports it. It came
        // out as `input_unreadable`, the code for a file that would not parse.
        Err(litatoli_core::witness::WitnessError::NonMonotonic {
            submitted,
            recorded,
        }) => {
            print_report(&non_monotonic_report(
                format!("witness-submit:{}", head.workload_id),
                &head.workload_id,
                submitted,
                recorded,
            ));
            ExitCode::from(1)
        }
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            ExitCode::from(1)
        }
    }
}

/// Which pair of keys `keygen` writes, and whose public key `export-pubkey`
/// prints.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
enum SuiteArg {
    /// Ed25519 signature, keyed BLAKE3 MAC.
    Default,
    /// SM2 signature, HMAC-SM3 MAC. 国密.
    Gm,
}

impl SuiteArg {
    /// The suite `LITATOLI_SUITE` selects for every log-writing command, read
    /// with the same rule: unset or `default`, `gm`, and anything else refused
    /// rather than treated as the default.
    fn from_env() -> Result<Self, EvidenceError> {
        match std::env::var("LITATOLI_SUITE").unwrap_or_default().as_str() {
            "" | "default" => Ok(SuiteArg::Default),
            "gm" => Ok(SuiteArg::Gm),
            other => Err(EvidenceError::Other(format!(
                "LITATOLI_SUITE='{other}' is not a suite this build writes; use 'default' or 'gm'"
            ))),
        }
    }
}

fn handle_keygen(
    out: Option<PathBuf>,
    mac_out: Option<PathBuf>,
    suite: SuiteArg,
    force: bool,
) -> ExitCode {
    if suite == SuiteArg::Gm {
        return handle_keygen_gm(out, mac_out, force);
    }
    let path = out.unwrap_or_else(Ed25519SigningKey::default_key_path);
    let key = match Ed25519SigningKey::generate_and_persist(&path, force) {
        Ok(k) => k,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    // Sealing needs BOTH secrets: the Ed25519 key that a third party verifies,
    // and the keyed-BLAKE3 MAC key that chains the log. Generating only the
    // first sent every new operator into the same wall one command later —
    // "No signing key configured", about a different key, from a tool whose
    // keygen advertises itself as the only thing that makes key material.
    // Skipped when LITATOLI_SIGNING_KEY is set: the env var wins at load, so
    // writing a file that will never be read would be a lie on disk.
    let mac_path = mac_out.unwrap_or_else(SigningKey::default_key_path);
    let mac_from_env = std::env::var("LITATOLI_SIGNING_KEY").is_ok();
    let mac = if mac_from_env {
        None
    } else {
        match SigningKey::generate_and_persist(&mac_path, force) {
            Ok(k) => Some(k),
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        }
    };

    let report = VerifyReport {
        overall_ok: true,
        specs: Some(vec![SpecEntry {
            id: "keygen".to_string(),
            ok: true,
            findings: None,
        }]),
        metrics: Some(serde_json::json!({
            "key_file": path.display().to_string(),
            "public_key": key.public_key_hex(),
            "key_id": key.key_id(),
            "mac_key_file": mac.as_ref().map(|_| mac_path.display().to_string()),
            "mac_key_id": mac.as_ref().map(|k| k.key_id().to_string()),
            "mac_key_source": if mac_from_env {
                "LITATOLI_SIGNING_KEY (env var already set — no file written)"
            } else {
                "generated"
            },
        })),
    };
    print_report(&report);
    ExitCode::SUCCESS
}

/// The public key to publish, in the suite the log is written in. Under
/// `LITATOLI_SUITE=gm` this printed nothing but "No Ed25519 key configured",
/// leaving a 国密 operator to fish the SM2 key out of `keygen`'s report.
fn handle_export_pubkey(suite: Option<SuiteArg>) -> ExitCode {
    let suite = match suite.map(Ok).unwrap_or_else(SuiteArg::from_env) {
        Ok(s) => s,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let public_key = match suite {
        SuiteArg::Default => Ed25519SigningKey::load().map(|k| k.public_key_hex()),
        SuiteArg::Gm => {
            use litatoli_core::gm::Sm2SigningKey;
            Sm2SigningKey::load_optional().and_then(|key| {
                key.map(|k| k.public_key_hex()).ok_or_else(|| {
                    EvidenceError::Other(format!(
                        "No SM2 key configured: set LITATOLI_SM2_KEY (64 hex chars) or provide \
                         a 32-byte key file at {} (or LITATOLI_SM2_KEY_FILE). Generate one \
                         explicitly with `litatoli keygen --suite gm`.",
                        Sm2SigningKey::default_key_path().display()
                    ))
                })
            })
        }
    };
    match public_key {
        Ok(hex) => {
            outln!("{hex}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Key registry (trust anchor) management
// ---------------------------------------------------------------------------

use litatoli_core::trust::{KeyRegistryPayload, SignedKeyRegistry, SignerKey, REGISTRY_VERSION};

/// Write a signed registry to `out` as pretty JSON and report it on stdout, or,
/// with no `out`, print the registry itself on stdout (`registry-create` only).
fn emit_registry(command: &str, registry: &SignedKeyRegistry, out: Option<PathBuf>) -> ExitCode {
    let json = match serde_json::to_string_pretty(registry) {
        Ok(j) => j,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                "serialize registry: {e}"
            )));
            return ExitCode::from(2);
        }
    };
    match out {
        Some(path) => {
            if let Err(e) = std::fs::write(&path, json + "\n") {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                    "write registry '{}': {e}",
                    path.display()
                )));
                return ExitCode::from(2);
            }
            // The JSON report every command prints. This said
            // `wrote registry -> <path>` on stderr and nothing on stdout, so a
            // caller reading the contract got an empty stream.
            print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: command.to_string(),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "registry": path.display().to_string(),
                    "root_pubkey": registry.payload.root_pubkey,
                    "keys": registry.payload.keys.len(),
                    "issued_at": registry.payload.issued_at,
                })),
            });
        }
        None => outln!("{json}"),
    }
    ExitCode::SUCCESS
}

/// Load a signed registry from disk.
fn load_registry(path: &Path) -> Result<SignedKeyRegistry, ExitCode> {
    let text = std::fs::read_to_string(path).map_err(|e| {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
            "read registry '{}': {e}",
            path.display()
        )));
        ExitCode::from(2)
    })?;
    serde_json::from_str(&text).map_err(|e| {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
            "parse registry '{}': {e}",
            path.display()
        )));
        ExitCode::from(2)
    })
}

/// Re-sign a payload with the root key, requiring the root key's public key to
/// match the registry's declared root (so add/revoke can't silently change the
/// trust anchor).
fn resign_registry(mut payload: KeyRegistryPayload) -> Result<SignedKeyRegistry, ExitCode> {
    let root = Ed25519SigningKey::load().map_err(|e| {
        emit_error_report(&e);
        ExitCode::from(2)
    })?;
    if !payload
        .root_pubkey
        .eq_ignore_ascii_case(&root.public_key_hex())
    {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
            "the loaded Ed25519 root key ({}) is not this registry's root ({}); \
             refusing to re-sign under a different anchor",
            root.public_key_hex(),
            payload.root_pubkey
        )));
        return Err(ExitCode::from(2));
    }
    payload.issued_at = litatoli_core::utils::now_iso();
    SignedKeyRegistry::sign(payload, &root).map_err(|e| {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
            "sign registry: {e}"
        )));
        ExitCode::from(2)
    })
}

fn handle_registry_create(out: Option<PathBuf>) -> ExitCode {
    let root = match Ed25519SigningKey::load() {
        Ok(k) => k,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let buf = match read_stdin_capped(4 * 1024 * 1024) {
        Ok(s) => s,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    let keys: Vec<SignerKey> = if buf.trim().is_empty() {
        Vec::new()
    } else {
        match serde_json::from_str(&buf) {
            Ok(k) => k,
            Err(e) => {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                    "parse SignerKey array from stdin: {e}"
                )));
                return ExitCode::from(2);
            }
        }
    };
    let payload = KeyRegistryPayload {
        registry_version: REGISTRY_VERSION.to_string(),
        root_pubkey: root.public_key_hex(),
        issued_at: litatoli_core::utils::now_iso(),
        keys,
    };
    let registry = match SignedKeyRegistry::sign(payload, &root) {
        Ok(r) => r,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                "sign registry: {e}"
            )));
            return ExitCode::from(2);
        }
    };
    emit_registry("registry-create", &registry, out)
}

fn handle_registry_add_key(
    registry: PathBuf,
    pubkey: String,
    role: String,
    not_before: String,
    not_after: Option<String>,
    out: Option<PathBuf>,
) -> ExitCode {
    let existing = match load_registry(&registry) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let mut payload = existing.payload;
    let pk_norm = pubkey.trim().to_ascii_lowercase();
    // Replace an existing (pubkey, role) pair rather than duplicate it.
    payload
        .keys
        .retain(|k| !(k.pubkey.eq_ignore_ascii_case(&pk_norm) && k.role == role));
    payload.keys.push(SignerKey {
        pubkey: pk_norm,
        role,
        not_before,
        not_after,
        revoked_at: None,
    });
    match resign_registry(payload) {
        Ok(r) => emit_registry("registry-add-key", &r, out.or(Some(registry))),
        Err(code) => code,
    }
}

fn handle_registry_revoke_key(
    registry: PathBuf,
    pubkey: String,
    at: Option<String>,
    role: Option<String>,
    out: Option<PathBuf>,
) -> ExitCode {
    let existing = match load_registry(&registry) {
        Ok(r) => r,
        Err(code) => return code,
    };
    let mut payload = existing.payload;
    let pk_norm = pubkey.trim().to_ascii_lowercase();
    let at = at.unwrap_or_else(litatoli_core::utils::now_iso);
    let mut hit = false;
    for k in payload.keys.iter_mut() {
        if k.pubkey.eq_ignore_ascii_case(&pk_norm)
            && role.as_deref().map(|r| r == k.role).unwrap_or(true)
        {
            k.revoked_at = Some(at.clone());
            hit = true;
        }
    }
    if !hit {
        emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
            "no key {pk_norm} in registry to revoke"
        )));
        return ExitCode::from(2);
    }
    match resign_registry(payload) {
        Ok(r) => emit_registry("registry-revoke-key", &r, out.or(Some(registry))),
        Err(code) => code,
    }
}

fn handle_seal_legacy(log_file: PathBuf) -> ExitCode {
    let mut log = match open_log_for_writing(&log_file) {
        Ok(l) => l,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    match log.append_legacy_commitment() {
        Ok(entry) => {
            print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: format!("seal-legacy:{}", entry.seq),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "commitment_seq": entry.seq,
                    "commitment": entry.payload["commitment"],
                    "through_seq": entry.payload["through_seq"],
                    "entry_count": entry.payload["entry_count"],
                    "head": entry.mac(),
                    "note": "pin this head: the commitment is the log's new last entry",
                })),
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

fn handle_checkpoint(log_file: PathBuf) -> ExitCode {
    // The payload is computed by the log under its append lock.
    let mut log = match open_log_for_writing(&log_file) {
        Ok(l) => l,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    match log.append_checkpoint() {
        Ok(entry) => {
            let report = VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: format!("checkpoint:{}", entry.seq),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "checkpoint_seq": entry.seq,
                    "merkle_root": entry.payload["merkle_root"],
                    "through_seq": entry.payload["through_seq"],
                    "entry_count": entry.payload["entry_count"],
                    "note": "timestamp this entry with `stamp` to anchor the root to real time",
                })),
            };
            print_report(&report);
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_error_report(&EvidenceError::Other(format!(
                "append checkpoint to '{}': {e}",
                log_file.display()
            )));
            ExitCode::from(2)
        }
    }
}

fn handle_registry_verify(registry: PathBuf, trust_anchor: String) -> ExitCode {
    let reg = match load_registry(&registry) {
        Ok(r) => r,
        Err(code) => return code,
    };
    match reg.verify(trust_anchor.trim()) {
        Ok(()) => {
            let report = VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: "registry-verify".to_string(),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "root_pubkey": reg.payload.root_pubkey,
                    "keys": reg.payload.keys.len(),
                    "issued_at": reg.payload.issued_at,
                })),
            };
            print_report(&report);
            ExitCode::SUCCESS
        }
        Err(e) => {
            let report = VerifyReport {
                overall_ok: false,
                specs: Some(vec![SpecEntry {
                    id: "registry-verify".to_string(),
                    ok: false,
                    findings: Some(vec![litatoli_core::types::Finding::new(
                        "registry_invalid",
                        e.to_string(),
                    )]),
                }]),
                metrics: None,
            };
            print_report(&report);
            ExitCode::from(1)
        }
    }
}

// ---------------------------------------------------------------------------
// Subcommand handlers
// ---------------------------------------------------------------------------

fn handle_run(
    cmd: String,
    args: Vec<String>,
    cwd: PathBuf,
    timeout: Option<u64>,
    watch_dir: Option<PathBuf>,
    log_file: Option<PathBuf>,
) -> ExitCode {
    // Opened before the command runs: a log that cannot take the entry is known
    // now, while there is still no effect without a record. A failure AFTER the
    // command (a full disk) stays possible, and is reported as such below.
    let mut log = match log_file.as_ref().map(|p| (p, open_log_for_writing(p))) {
        None => None,
        Some((log_path, Ok(log))) => Some((log_path, log)),
        Some((log_path, Err(e))) => {
            let msg = format!("Failed to open evidence log '{}': {e}", log_path.display());
            error!("{msg}");
            emit_error_report(&EvidenceError::Other(msg));
            return ExitCode::from(2);
        }
    };
    match executor::run_command(&cmd, &args, &cwd, timeout, watch_dir.as_deref(), None) {
        Err(EvidenceError::CommandTimedOut { outcome, message }) => {
            if let Some((log_path, log)) = log.as_mut() {
                if let Err(e) = log.append_evidence(
                    &outcome.evidence_type,
                    serde_json::to_value(&outcome).expect("command outcome serializes"),
                ) {
                    emit_error_report(&EvidenceError::Other(format!(
                        "Command timed out and its outcome could not be appended to '{}': {e}",
                        log_path.display()
                    )));
                    return ExitCode::from(2);
                }
            }
            print_report(&VerifyReport {
                overall_ok: false,
                specs: Some(vec![SpecEntry::failed(
                    "run:timeout",
                    "command_failed",
                    message,
                )]),
                metrics: Some(serde_json::to_value(&outcome).expect("command outcome serializes")),
            });
            ExitCode::from(2)
        }
        Ok(outcome) => {
            // Optionally append to evidence log
            if let Some((log_path, log)) = log.as_mut() {
                if let Err(e) = log.append_evidence(
                    &outcome.evidence_type,
                    serde_json::to_value(&outcome).unwrap_or_default(),
                ) {
                    let msg = format!(
                        "Failed to append to evidence log '{}': {e}",
                        log_path.display()
                    );
                    error!("{msg}");
                    emit_error_report(&EvidenceError::Other(msg));
                    return ExitCode::from(2);
                }
            }

            let ok = outcome.exit_code == 0;
            let full_cmd = outcome.command.clone();
            let report = VerifyReport {
                overall_ok: ok,
                specs: Some(vec![SpecEntry {
                    id: format!("run:{full_cmd}"),
                    ok,
                    findings: if ok {
                        None
                    } else {
                        Some(vec![litatoli_core::types::Finding::new(
                            "command_failed",
                            format!("exit code {}", outcome.exit_code),
                        )])
                    },
                }]),
                metrics: Some(serde_json::to_value(&outcome).unwrap_or_default()),
            };
            print_report(&report);
            if ok {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

fn handle_attest(
    log_file: Option<PathBuf>,
    run_id: Option<String>,
    continue_from_head: bool,
) -> ExitCode {
    // Read pre-captured result from stdin
    let buf = match read_stdin_capped(100 * 1024 * 1024) {
        Ok(s) => s,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    let input: AttestInput = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            emit_error_report(&EvidenceError::Other(format!(
                "Invalid attest JSON on stdin: {e}"
            )));
            return ExitCode::from(2);
        }
    };

    let outcome = match executor::attest_command(
        &input.command,
        input.exit_code,
        &input.stdout,
        &input.stderr,
    ) {
        Ok(o) => o,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    // Optionally append to evidence log
    if let Some(log_path) = log_file {
        let opened = if continue_from_head {
            open_log_continuing(&log_path)
        } else {
            open_log_for_writing(&log_path)
        };
        let mut log = match opened {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("Failed to open evidence log '{}': {e}", log_path.display());
                error!("{msg}");
                emit_error_report(&EvidenceError::Other(msg));
                return ExitCode::from(2);
            }
        };
        let mut payload = serde_json::to_value(&outcome).unwrap_or_default();
        // Put the correlation id where append_evidence lifts it into the signed
        // top-level run_id field. A subprocess caller has no other channel.
        if let (Some(rid), Some(obj)) = (run_id.as_deref(), payload.as_object_mut()) {
            obj.insert(
                "run_id".to_string(),
                serde_json::Value::String(rid.to_string()),
            );
        }
        if let Err(e) = log.append_evidence(&outcome.evidence_type, payload) {
            let msg = format!(
                "Failed to append to evidence log '{}': {e}",
                log_path.display()
            );
            error!("{msg}");
            emit_error_report(&EvidenceError::Other(msg));
            return ExitCode::from(2);
        }
    }

    let ok = outcome.verified;
    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: format!("attest:{}", outcome.command),
            ok,
            findings: None,
        }]),
        metrics: Some(serde_json::to_value(&outcome).unwrap_or_default()),
    };
    print_report(&report);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Streaming sealer for AI inference sessions: one JSONL record per stdin
/// line, one chained+signed `ai_inference` evidence entry per record, all in
/// a single long-lived process (per-inference cost = an append, not a
/// spawn). Emits a `{"sealed":true,"seq":N}` ack line per record so the
/// producing wrapper can require durable sealing before serving the next
/// inference. Fails closed on the first malformed or mismatched record —
/// a partially sealed session must be visible, not papered over.
fn handle_attest_ai_inference(
    permit_digest: String,
    model_digest: String,
    log_file: Option<PathBuf>,
    sync_every: u64,
) -> ExitCode {
    use std::io::BufRead;

    let sync_every = sync_every.max(1);
    let log_path =
        log_file.unwrap_or_else(|| PathBuf::from(".litatoli/evidence/ai-inference.jsonl"));
    let mut log = match open_log_for_writing(&log_path) {
        Ok(l) => l,
        Err(e) => {
            let msg = format!("Failed to open evidence log '{}': {e}", log_path.display());
            error!("{msg}");
            emit_error_report(&EvidenceError::Other(msg));
            return ExitCode::from(2);
        }
    };

    let stdin = std::io::stdin();
    let mut sealed: u64 = 0;
    for (lineno, line) in stdin.lock().lines().enumerate() {
        let line = match line {
            Ok(l) => l,
            Err(e) => {
                emit_error_report(&EvidenceError::Other(format!(
                    "stdin read error at line {}: {e}",
                    lineno + 1
                )));
                return ExitCode::from(2);
            }
        };
        if line.trim().is_empty() {
            continue;
        }
        let record: AiInferenceRecord = match serde_json::from_str(&line) {
            Ok(r) => r,
            Err(e) => {
                emit_error_report(&EvidenceError::Other(format!(
                    "Invalid AiInferenceRecord JSONL at line {}: {e}",
                    lineno + 1
                )));
                return ExitCode::from(2);
            }
        };
        // Pin the whole session to ONE build: every record must name the permit
        // and the model artifact the sealer was started for.
        if record.permit_digest != permit_digest {
            emit_error_report(&EvidenceError::Other(format!(
                "permit_digest mismatch at line {}: record='{}' vs session='{}'",
                lineno + 1,
                record.permit_digest,
                permit_digest
            )));
            return ExitCode::from(2);
        }
        if record.model_digest != model_digest {
            emit_error_report(&EvidenceError::Other(format!(
                "model_digest mismatch at line {}: record='{}' vs session='{}'",
                lineno + 1,
                record.model_digest,
                model_digest
            )));
            return ExitCode::from(2);
        }
        let payload = match serde_json::to_value(&record) {
            Ok(v) => v,
            Err(e) => {
                emit_error_report(&EvidenceError::Other(format!(
                    "serialize record at line {}: {e}",
                    lineno + 1
                )));
                return ExitCode::from(2);
            }
        };
        // Group commit: fsync at every --sync-every boundary (and at EOF
        // below); appends in between are chained+signed but not yet durable.
        let sync_now = (sealed + 1).is_multiple_of(sync_every);
        let entry = match log.append_evidence_with_sync("ai_inference", payload, sync_now) {
            Ok(en) => en,
            Err(e) => {
                let msg = format!(
                    "Failed to append to evidence log '{}': {e}",
                    log_path.display()
                );
                error!("{msg}");
                emit_error_report(&EvidenceError::Other(msg));
                return ExitCode::from(2);
            }
        };
        sealed += 1;
        outln!(
            "{}",
            serde_json::json!({ "sealed": true, "seq": entry.seq })
        );
    }

    // End-of-stream durability: everything acked must survive a crash from
    // here on, whatever the group-commit interval was.
    if let Err(e) = log.sync() {
        let msg = format!(
            "Failed to sync evidence log '{}' at end of stream: {e}",
            log_path.display()
        );
        error!("{msg}");
        emit_error_report(&EvidenceError::Other(msg));
        return ExitCode::from(2);
    }

    let report = VerifyReport {
        overall_ok: true,
        specs: Some(vec![SpecEntry {
            id: format!("attest-ai-inference:{model_digest}"),
            ok: true,
            findings: None,
        }]),
        metrics: Some(serde_json::json!({
            "evidence_type": "ai_inference",
            "records_sealed": sealed,
            "permit_digest": permit_digest,
            "model_digest": model_digest,
            "log_file": log_path.display().to_string(),
        })),
    };
    print_report(&report);
    ExitCode::SUCCESS
}

fn handle_attest_ot_run(
    simulator_image_hash: String,
    agent_code_hash: String,
    modbus_blocks_count: u64,
    iec62443_sl_target: String,
    log_file: Option<PathBuf>,
) -> ExitCode {
    // Read OtRunInput from stdin
    let buf = match read_stdin_capped(100 * 1024 * 1024) {
        Ok(s) => s,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };

    let input: OtRunInput = match serde_json::from_str(&buf) {
        Ok(v) => v,
        Err(e) => {
            emit_error_report(&EvidenceError::Other(format!(
                "Invalid OtRunInput JSON on stdin: {e}"
            )));
            return ExitCode::from(2);
        }
    };

    // Cross-check: stdin values must match CLI args (ties seal to SandboxProfile)
    if input.simulator_image_hash != simulator_image_hash {
        let msg = format!(
            "simulator_image_hash mismatch: stdin='{}' vs cli='{}'",
            input.simulator_image_hash, simulator_image_hash
        );
        let report = VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: format!("attest-ot-run:{}", input.sandbox_id),
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "attestation_rejected",
                    msg.clone(),
                )]),
            }]),
            metrics: Some(serde_json::json!({
                "evidence_type": "ot_simulation_run",
                "error_message": msg,
                "timestamp": litatoli_core::utils::now_iso(),
            })),
        };
        print_report(&report);
        return ExitCode::from(1);
    }

    if input.agent_code_hash != agent_code_hash {
        let msg = format!(
            "agent_code_hash mismatch: stdin='{}' vs cli='{}'",
            input.agent_code_hash, agent_code_hash
        );
        let report = VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: format!("attest-ot-run:{}", input.sandbox_id),
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "attestation_rejected",
                    msg.clone(),
                )]),
            }]),
            metrics: Some(serde_json::json!({
                "evidence_type": "ot_simulation_run",
                "error_message": msg,
                "timestamp": litatoli_core::utils::now_iso(),
            })),
        };
        print_report(&report);
        return ExitCode::from(1);
    }

    if input.modbus_blocks_count != modbus_blocks_count {
        let msg = format!(
            "modbus_blocks_count mismatch: stdin='{}' vs cli='{}'",
            input.modbus_blocks_count, modbus_blocks_count
        );
        let report = VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: format!("attest-ot-run:{}", input.sandbox_id),
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "attestation_rejected",
                    msg.clone(),
                )]),
            }]),
            metrics: Some(serde_json::json!({
                "evidence_type": "ot_simulation_run",
                "error_message": msg,
                "timestamp": litatoli_core::utils::now_iso(),
            })),
        };
        print_report(&report);
        return ExitCode::from(1);
    }

    if input.iec62443_sl_target != iec62443_sl_target {
        let msg = format!(
            "iec62443_sl_target mismatch: stdin='{}' vs cli='{}'",
            input.iec62443_sl_target, iec62443_sl_target
        );
        let report = VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: format!("attest-ot-run:{}", input.sandbox_id),
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "attestation_rejected",
                    msg.clone(),
                )]),
            }]),
            metrics: Some(serde_json::json!({
                "evidence_type": "ot_simulation_run",
                "error_message": msg,
                "timestamp": litatoli_core::utils::now_iso(),
            })),
        };
        print_report(&report);
        return ExitCode::from(1);
    }

    // Build OtRunOutcome using CLI args as authoritative values
    let outcome = OtRunOutcome {
        overall_ok: input.outcome == "success",
        timestamp: litatoli_core::utils::now_iso(),
        evidence_type: "ot_simulation_run".to_string(),
        simulator_image_hash,
        agent_code_hash,
        modbus_blocks_count,
        iec62443_sl_target,
        outcome: input.outcome,
        sandbox_id: input.sandbox_id,
        inspection_interface: input.inspection_interface,
        raw_log: input.raw_log,
    };

    // Optionally append to evidence log
    if let Some(log_path) = log_file {
        let mut log = match open_log_for_writing(&log_path) {
            Ok(l) => l,
            Err(e) => {
                let msg = format!("Failed to open evidence log '{}': {e}", log_path.display());
                error!("{msg}");
                emit_error_report(&EvidenceError::Other(msg));
                return ExitCode::from(2);
            }
        };
        if let Err(e) = log.append_evidence(
            "ot_simulation_run",
            serde_json::to_value(&outcome).unwrap_or_default(),
        ) {
            let msg = format!(
                "Failed to append to evidence log '{}': {e}",
                log_path.display()
            );
            error!("{msg}");
            emit_error_report(&EvidenceError::Other(msg));
            return ExitCode::from(2);
        }
    }

    let ok = outcome.overall_ok;
    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: format!("attest-ot-run:{}", outcome.sandbox_id),
            ok,
            findings: if ok {
                None
            } else {
                Some(vec![litatoli_core::types::Finding::new(
                    "attestation_rejected",
                    format!("OT run outcome: {}", outcome.outcome),
                )])
            },
        }]),
        metrics: Some(serde_json::to_value(&outcome).unwrap_or_default()),
    };
    print_report(&report);
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_verify_file(path: PathBuf, expected_hash: Option<String>) -> ExitCode {
    let spec_id = format!("verify-file:{}", path.display());

    if !path.exists() {
        let msg = format!("File {} does not exist", path.display());
        let report = VerifyReport {
            overall_ok: false,
            specs: Some(vec![SpecEntry {
                id: spec_id,
                ok: false,
                findings: Some(vec![litatoli_core::types::Finding::new(
                    "check_failed",
                    msg.clone(),
                )]),
            }]),
            metrics: Some(serde_json::json!({
                "evidence_type": "file_existence",
                "details": { "path": path.display().to_string(), "exists": false },
                "timestamp": litatoli_core::utils::now_iso(),
                "error_message": msg,
            })),
        };
        print_report(&report);
        return ExitCode::from(1);
    }

    let size = path.metadata().map(|m| m.len()).unwrap_or(0);
    let content_hash = sha256_file(&path).ok();

    let verified = if let Some(ref expected) = expected_hash {
        content_hash.as_deref() == Some(expected.as_str())
    } else {
        true
    };

    let mut details = serde_json::json!({
        "path": path.display().to_string(),
        "exists": true,
        "size": size,
    });

    if let Some(ref hash) = content_hash {
        details["content_hash"] = serde_json::Value::String(hash.clone());
    }
    if let Some(ref expected) = expected_hash {
        details["expected_hash"] = serde_json::Value::String(expected.clone());
        details["hash_match"] = serde_json::Value::Bool(verified);
    }

    let error_message = if !verified {
        Some(format!(
            "File {} exists but content hash mismatch: expected {}, got {}",
            path.display(),
            expected_hash.as_deref().unwrap_or(""),
            content_hash.as_deref().unwrap_or("unknown"),
        ))
    } else {
        None
    };

    let findings = error_message
        .clone()
        .map(|m| vec![litatoli_core::types::Finding::new("check_failed", m)]);

    let report = VerifyReport {
        overall_ok: verified,
        specs: Some(vec![SpecEntry {
            id: spec_id,
            ok: verified,
            findings,
        }]),
        metrics: Some(serde_json::json!({
            "evidence_type": "file_existence",
            "details": details,
            "timestamp": litatoli_core::utils::now_iso(),
            "error_message": error_message,
        })),
    };
    print_report(&report);

    if verified {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_verify_git_push(remote: String, branch: String, hash: String, cwd: PathBuf) -> ExitCode {
    let spec_id = format!("verify-git-push:{remote}/{branch}:{hash}");

    match git::verify_push(&cwd, &remote, &branch, &hash) {
        Ok(result) => {
            let report = VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: spec_id,
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
            };
            print_report(&report);
            ExitCode::SUCCESS
        }
        Err(EvidenceError::Fabrication(msg)) => {
            let report = VerifyReport {
                overall_ok: false,
                specs: Some(vec![SpecEntry {
                    id: spec_id,
                    ok: false,
                    findings: Some(vec![litatoli_core::types::Finding::new(
                        "check_failed",
                        msg.clone(),
                    )]),
                }]),
                metrics: Some(serde_json::json!({
                    "evidence_type": "git_push",
                    "details": {
                        "remote": remote,
                        "branch": branch,
                        "commit_hash": hash,
                    },
                    "timestamp": litatoli_core::utils::now_iso(),
                    "error_message": msg,
                })),
            };
            print_report(&report);
            ExitCode::from(1)
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

fn handle_verify_git_commit(hash: String, cwd: PathBuf) -> ExitCode {
    let spec_id = format!("verify-git-commit:{hash}");

    match git::verify_commit(&cwd, &hash) {
        Ok(details) => {
            let report = VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: spec_id,
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "evidence_type": "git_commit",
                    "details": {
                        "commit_hash": details.commit_hash,
                        "author": details.author,
                        "date": details.date,
                        "message": details.message,
                    },
                    "timestamp": litatoli_core::utils::now_iso(),
                })),
            };
            print_report(&report);
            ExitCode::SUCCESS
        }
        Err(EvidenceError::Fabrication(msg)) => {
            let report = VerifyReport {
                overall_ok: false,
                specs: Some(vec![SpecEntry {
                    id: spec_id,
                    ok: false,
                    findings: Some(vec![litatoli_core::types::Finding::new(
                        "check_failed",
                        msg.clone(),
                    )]),
                }]),
                metrics: Some(serde_json::json!({
                    "evidence_type": "git_commit",
                    "details": { "commit_hash": hash },
                    "timestamp": litatoli_core::utils::now_iso(),
                    "error_message": msg,
                })),
            };
            print_report(&report);
            ExitCode::from(1)
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

fn handle_evaluate_message(
    message: String,
    cwd: PathBuf,
    remote: Option<String>,
    branch: Option<String>,
    file_path: Option<String>,
) -> ExitCode {
    let result = hitl_triggers::evaluate_message(
        &message,
        &cwd,
        remote.as_deref(),
        branch.as_deref(),
        file_path.as_deref(),
    );

    let ok = if result.triggered {
        result.evidence_verified
    } else {
        true // no trigger = nothing to verify = ok
    };

    let spec_id = "evaluate-message".to_string();

    let findings = if !ok && result.triggered {
        Some(vec![litatoli_core::types::Finding::new(
            "hitl_retry_required",
            result.reason.clone(),
        )])
    } else {
        None
    };

    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: spec_id,
            ok,
            findings,
        }]),
        metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
    };
    print_report(&report);

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_evaluate_hypothesis(
    hypothesis: String,
    proposed_command: String,
    log_file: Option<PathBuf>,
    patterns_file: Option<PathBuf>,
) -> ExitCode {
    let result = if let Some(ref pf) = patterns_file {
        match hitl_triggers::load_patterns_from_file(pf) {
            Ok(patterns) => hitl_triggers::evaluate_hypothesis_with_patterns(
                &hypothesis,
                &proposed_command,
                log_file.as_deref(),
                &patterns,
            ),
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        }
    } else {
        hitl_triggers::evaluate_hypothesis(&hypothesis, &proposed_command, log_file.as_deref())
    };

    let ok = !result.action_blocked;

    let findings = if result.action_blocked {
        result.retry_prompt.as_ref().map(|p| {
            vec![litatoli_core::types::Finding::new(
                "hypothesis_unproven",
                p.clone(),
            )]
        })
    } else {
        None
    };

    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: "evaluate-hypothesis".to_string(),
            ok,
            findings,
        }]),
        metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
    };
    print_report(&report);

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_verify_db_state(
    connection_string: String,
    query: String,
    expected_hash: String,
) -> ExitCode {
    let redacted = db_verifier::redact_connection_string(&connection_string);
    let spec_id = format!("verify-db-state:{redacted}");

    match db_verifier::run_db_query_and_hash(&connection_string, &query) {
        Ok(mut result) => {
            let hash_match = result.actual_hash == expected_hash;
            result.expected_hash = expected_hash.clone();
            result.hash_match = hash_match;

            let error_message = if !hash_match {
                Some(format!(
                    "DB query hash mismatch: expected {expected_hash}, got {}",
                    result.actual_hash
                ))
            } else {
                None
            };

            let findings = error_message
                .clone()
                .map(|m| vec![litatoli_core::types::Finding::new("check_failed", m)]);

            let report = VerifyReport {
                overall_ok: hash_match,
                specs: Some(vec![SpecEntry {
                    id: spec_id,
                    ok: hash_match,
                    findings,
                }]),
                metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
            };
            print_report(&report);

            if hash_match {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Err(e) => {
            emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

fn handle_batch_verify(spec_path: Option<PathBuf>) -> ExitCode {
    let json_str = match spec_path {
        Some(path) if path.to_str() != Some("-") => match std::fs::read_to_string(&path) {
            Ok(s) => s,
            Err(e) => {
                emit_error_report(&EvidenceError::Io(e));
                return ExitCode::from(2);
            }
        },
        _ => match read_stdin_capped(100 * 1024 * 1024) {
            Ok(s) => s,
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        },
    };

    let specs: Vec<VerifySpec> = match serde_json::from_str(&json_str) {
        Ok(v) => v,
        Err(e) => {
            emit_error_report(&EvidenceError::Other(format!(
                "Invalid batch spec JSON: {e}"
            )));
            return ExitCode::from(2);
        }
    };

    let report = batch::batch_verify(&specs);
    let ok = report.overall_ok;
    print_report(&report);

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_check_proof(
    proposed_command: String,
    log_file: PathBuf,
    patterns_file: Option<PathBuf>,
) -> ExitCode {
    let result = if let Some(ref pf) = patterns_file {
        match hitl_triggers::load_patterns_from_file(pf) {
            Ok(patterns) => {
                hitl_triggers::check_proof_with_patterns(&proposed_command, &log_file, &patterns)
            }
            Err(e) => {
                emit_error_report(&e);
                return ExitCode::from(2);
            }
        }
    } else {
        hitl_triggers::check_proof(&proposed_command, &log_file)
    };

    let ok = result.proof_found;

    let findings = if !ok {
        // One finding per missing step: each is a separate thing to do.
        Some(
            result
                .required_proof_steps
                .iter()
                .map(|s| litatoli_core::types::Finding::new("proof_absent", s.clone()))
                .collect(),
        )
    } else {
        None
    };

    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: format!(
                "check-proof:{}",
                result.detected_pattern.as_deref().unwrap_or("none")
            ),
            ok,
            findings,
        }]),
        metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
    };
    print_report(&report);

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn handle_list_patterns() -> ExitCode {
    let patterns = hitl_triggers::list_patterns();
    match serde_json::to_string_pretty(&patterns) {
        Ok(json) => {
            outln!("{json}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_error_report(&EvidenceError::Other(format!(
                "Failed to serialize patterns: {e}"
            )));
            ExitCode::from(2)
        }
    }
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

fn handle_secure_run(
    command: String,
    cwd: PathBuf,
    timeout: Option<u64>,
    no_verify: bool,
    unsafe_shell: bool,
) -> ExitCode {
    let shell = SecureShell::new(&cwd);
    let result = shell.run(&command, !no_verify, timeout, unsafe_shell);

    let ok = if no_verify {
        result.exit_code == 0
    } else {
        result.exit_code == 0 && result.verified
    };
    let spec_id = format!("secure-run:{command}");

    let report = VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id: spec_id,
            ok,
            findings: if ok {
                None
            } else {
                // Three different things, three codes: the command failed, the
                // verification could not run, the verification ran and said no.
                let mut errs = Vec::new();
                if result.exit_code != 0 {
                    errs.push(litatoli_core::types::Finding::new(
                        "command_failed",
                        format!("exit code {}", result.exit_code),
                    ));
                }
                if let Some(ref ve) = result.verification_error {
                    errs.push(litatoli_core::types::Finding::new(
                        "verification_errored",
                        ve.clone(),
                    ));
                }
                if !result.verified && !no_verify {
                    errs.push(litatoli_core::types::Finding::new(
                        "verification_failed",
                        "post-execution verification failed",
                    ));
                }
                Some(errs)
            },
        }]),
        metrics: Some(serde_json::to_value(&result).unwrap_or_default()),
    };
    print_report(&report);

    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Read stdin into a string, capped at `max_bytes` to prevent OOM.
fn read_stdin_capped(max_bytes: usize) -> Result<String, EvidenceError> {
    use std::io::Read;
    let mut buf = Vec::new();
    let stdin = std::io::stdin();
    let handle = stdin.lock();
    let n = handle
        .take(max_bytes as u64)
        .read_to_end(&mut buf)
        .map_err(EvidenceError::Io)?;
    if n >= max_bytes {
        return Err(EvidenceError::Other(format!(
            "stdin input exceeds {max_bytes} byte limit"
        )));
    }
    String::from_utf8(buf).map_err(|e| EvidenceError::Other(format!("Invalid UTF-8 on stdin: {e}")))
}

fn print_report(report: &VerifyReport) {
    match serde_json::to_string_pretty(report) {
        Ok(json) => outln!("{json}"),
        Err(e) => eprintln!("Error serializing report: {e}"),
    }
}

fn emit_error_report(e: &EvidenceError) {
    let report = VerifyReport {
        overall_ok: false,
        specs: Some(vec![SpecEntry {
            id: "error".to_string(),
            ok: false,
            findings: Some(vec![litatoli_core::types::Finding::new(
                "input_unreadable",
                e.to_string(),
            )]),
        }]),
        metrics: None,
    };
    print_report(&report);
}

/// Whether this invocation signs or MACs with a secret key — the commands the
/// production guard holds to an explicitly configured MAC key.
///
/// The guard exists so that production never signs or MACs with a key that
/// was picked up from the default per-host file. Applied to every command, it
/// also refused `verify-chain`, `registry-verify` and `keygen` — verification
/// that needs no secret, and the command that provisions the keys. The match
/// is exhaustive on purpose: a new command does not compile until someone
/// decides which side it is on. `docs/REFERENCE.md` lists the same split.
fn production_guard_applies(command: &Commands) -> bool {
    // An http(s) witness signs on the service's side; every other backend
    // (`file:`, `rekor:`) signs here, with the local key.
    let signs_locally =
        |witness: &str| !(witness.starts_with("http://") || witness.starts_with("https://"));
    match command {
        // Seal evidence: the MAC chains it, the public-key signer signs it.
        Commands::Run { .. }
        | Commands::SecureRun { .. }
        | Commands::Attest { .. }
        | Commands::AttestOtRun { .. }
        | Commands::AttestAiInference { .. }
        | Commands::Checkpoint { .. }
        | Commands::SealLegacy { .. }
        | Commands::Stamp { .. } => true,
        Commands::AttestPackage { log_file, .. } => log_file.is_some(),
        // Authenticate the log's entries with the MAC key itself, to find proof.
        Commands::CheckProof { .. } => true,
        Commands::EvaluateHypothesis { log_file, .. } => log_file.is_some(),
        // Sign with the Ed25519 key: registries, receipts, DSSE envelopes.
        Commands::RegistryCreate { .. }
        | Commands::RegistryAddKey { .. }
        | Commands::RegistryRevokeKey { .. }
        | Commands::WitnessSign { .. }
        | Commands::SignAttestation { .. } => true,
        Commands::WitnessSubmit { witness, .. }
        | Commands::WitnessRecord { witness }
        | Commands::WitnessLatest { witness, .. } => signs_locally(witness),
        Commands::ExportAttestations {
            dsse,
            sigstore_bundle,
            run_id,
            ..
        } => *dsse || *sigstore_bundle || run_id.is_some(),
        // Verify with a public key, or need no secret at all — and `keygen`,
        // which is how the keys the guard asks for get provisioned.
        Commands::Keygen { .. }
        | Commands::ExportPubkey { .. }
        | Commands::VerifyChain { .. }
        | Commands::VerifyEd25519 { .. }
        | Commands::RegistryVerify { .. }
        | Commands::VerifyFile { .. }
        | Commands::VerifyGitPush { .. }
        | Commands::VerifyGitCommit { .. }
        | Commands::VerifyDbState { .. }
        | Commands::EvaluateMessage { .. }
        | Commands::BatchVerify { .. }
        | Commands::ListPatterns
        | Commands::Query { .. }
        | Commands::ComparePackage { .. } => false,
    }
}

/// Startup guard: require an explicitly configured, usable MAC key for the
/// selected suite in production/staging (BLAKE3 or HMAC-SM3). On failure, emit
/// the structured JSON error report and signal exit code 2 (the I/O/config
/// error code). Returns `Ok(())` (no-op) in dev/test so local runs are not
/// blocked.
fn enforce_startup_signing_key() -> Result<(), u8> {
    if let Err(e) = litatoli_core::hasher::require_signing_key_in_production() {
        emit_error_report(&e);
        return Err(2);
    }
    Ok(())
}

/// A witness backend, with its HTTP credential taken from the environment.
fn open_witness_from_env(
    spec: &str,
    public: bool,
) -> Result<Box<dyn litatoli_core::witness::Witness>, litatoli_core::witness::WitnessError> {
    let auth = litatoli_core::witness::WitnessAuth::from_env(public)?;
    litatoli_core::witness::open_witness(spec, auth)
}

fn handle_witness_record(witness: String) -> ExitCode {
    use std::io::Read;

    let mut raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        emit_error_report(&litatoli_core::types::EvidenceError::Io(e));
        return ExitCode::from(2);
    }
    let head: litatoli_core::witness::Head = match serde_json::from_str(&raw) {
        Ok(h) => h,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                "could not parse a Head from stdin: {e}"
            )));
            return ExitCode::from(2);
        }
    };
    let backend = match open_witness_from_env(&witness, false) {
        Ok(b) => b,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            return ExitCode::from(2);
        }
    };
    match backend.submit(&head) {
        Ok(()) => {
            print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: format!("witness-record:{}", head.workload_id),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(serde_json::json!({
                    "workload_id": head.workload_id,
                    "seq": head.seq,
                    "head_hash": head.head_hash,
                })),
            });
            ExitCode::SUCCESS
        }
        // A non-monotonic submission is a REFUSAL, not a malfunction: exit 1,
        // the same code every other "the evidence says no" path uses, so a
        // caller can tell it apart from a broken backend (exit 2).
        Err(litatoli_core::witness::WitnessError::NonMonotonic {
            submitted,
            recorded,
        }) => {
            print_report(&non_monotonic_report(
                format!("witness-record:{}", head.workload_id),
                &head.workload_id,
                submitted,
                recorded,
            ));
            ExitCode::from(1)
        }
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            ExitCode::from(2)
        }
    }
}

/// A witness refusing to move a workload backwards, as both the producer
/// (`witness-submit`) and the service (`witness-record`) report it.
fn non_monotonic_report(
    id: String,
    workload_id: &str,
    submitted: u64,
    recorded: u64,
) -> VerifyReport {
    VerifyReport {
        overall_ok: false,
        specs: Some(vec![SpecEntry {
            id,
            ok: false,
            findings: Some(vec![litatoli_core::types::Finding::new(
                "witness_rejected",
                format!(
                    "non-monotonic submission: seq {submitted} is at or below the recorded \
                     seq {recorded}. A witness never moves a workload backwards — that is \
                     what makes a rolled-back or truncated log detectable."
                ),
            )]),
        }]),
        metrics: Some(serde_json::json!({
            "workload_id": workload_id,
            "submitted_seq": submitted,
            "recorded_seq": recorded,
        })),
    }
}

fn handle_witness_latest(
    witness: String,
    workload_id: String,
    namespace: Option<String>,
    public_witness: bool,
) -> ExitCode {
    let backend =
        match litatoli_core::witness::WitnessAuth::from_env(public_witness).and_then(|auth| {
            litatoli_core::witness::open_witness_in(&witness, auth, namespace.as_deref())
        }) {
            Ok(b) => b,
            Err(e) => {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
                return ExitCode::from(2);
            }
        };
    match backend.latest(&workload_id) {
        // Printed RAW, not wrapped in a VerifyReport: this output is consumed
        // by `HttpWitness::latest`, which parses a bare WitnessedHead. Wrapping
        // it would make the witness service unable to serve its own client.
        Ok(Some(head)) => match serde_json::to_string_pretty(&head) {
            Ok(s) => {
                outln!("{s}");
                ExitCode::SUCCESS
            }
            Err(e) => {
                emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
                ExitCode::from(2)
            }
        },
        // "Never seen" is an answer, and the caller must be able to tell it
        // from a failure — an auditor treats no_record differently from a
        // witness that is down. Its own code: `input_unreadable`, which it
        // used to carry, is the code of a broken backend's report.
        Ok(None) => {
            print_report(&VerifyReport {
                overall_ok: false,
                specs: Some(vec![SpecEntry {
                    id: format!("witness-latest:{workload_id}"),
                    ok: false,
                    findings: Some(vec![litatoli_core::types::Finding::new(
                        "witness_record_absent",
                        format!(
                            "no record for workload {workload_id:?}: this witness has never \
                             recorded a head for it, so freshness is not established"
                        ),
                    )]),
                }]),
                metrics: Some(serde_json::json!({
                    "witness": witness,
                    "workload_id": workload_id,
                })),
            });
            ExitCode::from(1)
        }
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            ExitCode::from(2)
        }
    }
}

fn handle_witness_sign(namespace: String) -> ExitCode {
    use std::io::Read;

    let mut raw = String::new();
    if let Err(e) = std::io::stdin().read_to_string(&mut raw) {
        emit_error_report(&litatoli_core::types::EvidenceError::Io(e));
        return ExitCode::from(2);
    }
    let head: litatoli_core::witness::Head = match serde_json::from_str(&raw) {
        Ok(h) => h,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(format!(
                "could not parse a Head from stdin: {e}"
            )));
            return ExitCode::from(2);
        }
    };
    let key = match Ed25519SigningKey::load() {
        Ok(k) => k,
        Err(e) => {
            emit_error_report(&e);
            return ExitCode::from(2);
        }
    };
    // The receipt: the signature covers the time and the namespace as
    // well as the head.
    let witnessed = match litatoli_core::witness::WitnessedHead::sign(head, &key, &namespace) {
        Ok(w) => w,
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            return ExitCode::from(2);
        }
    };
    // Raw, like witness-latest: the caller stores this verbatim and later
    // serves it to `HttpWitness`, which parses a bare WitnessedHead.
    match serde_json::to_string(&witnessed) {
        Ok(s) => {
            outln!("{s}");
            ExitCode::SUCCESS
        }
        Err(e) => {
            emit_error_report(&litatoli_core::types::EvidenceError::Other(e.to_string()));
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_without_signing_key_exits_nonzero() {
        // Production mode with no signing key of any kind must make the
        // startup guard fail with the non-zero I/O/config exit code (2).
        // Env mutation is process-global; this is the only test in the binary
        // crate's unit-test target that reads or writes the environment, so
        // there is no parallel reader to race.
        // SAFETY: single-threaded test target; env is restored before the
        // assertion so a panic cannot leak ENVIRONMENT=production.
        unsafe {
            std::env::set_var("ENVIRONMENT", "production");
            std::env::remove_var("LITATOLI_SIGNING_KEY");
            std::env::remove_var("LITATOLI_KEY_FILE");
            std::env::remove_var("LITATOLI_ED25519_KEY");
            std::env::remove_var("LITATOLI_ED25519_KEY_FILE");
        }
        let result = enforce_startup_signing_key();
        assert_eq!(
            result,
            Err(2),
            "production mode without any signing key must exit non-zero (code 2)",
        );

        // Regression (review comment 6): an Ed25519-only production config
        // must ALSO fail the startup guard.  Ed25519 is a secondary signer;
        // every signing path still needs the BLAKE3 key via SigningKey::load(),
        // so accepting Ed25519-only here would defer the failure to the first
        // `attest`/`append` with a confusing deep error.  Kept in this single
        // env-mutating test to avoid racing ENVIRONMENT across parallel tests.
        unsafe {
            std::env::set_var(
                "LITATOLI_ED25519_KEY",
                // 128 hex chars (64-byte keypair) — value is irrelevant; the
                // guard only checks presence.
                "aa".repeat(64),
            );
        }
        let ed25519_only = enforce_startup_signing_key();
        unsafe {
            std::env::remove_var("LITATOLI_ED25519_KEY");
            std::env::remove_var("ENVIRONMENT");
        }
        assert_eq!(
            ed25519_only,
            Err(2),
            "production mode with only an Ed25519 key (no BLAKE3) must still \
             fail the startup guard — there is no Ed25519-only signing path",
        );
    }

    fn parse(args: &[&str]) -> Commands {
        Cli::try_parse_from(std::iter::once("litatoli").chain(args.iter().copied()))
            .unwrap_or_else(|e| panic!("{args:?}: {e}"))
            .command
    }

    #[test]
    fn the_production_guard_covers_what_signs_and_nothing_that_only_verifies() {
        // The split REFERENCE documents, one invocation per row. Verification
        // and provisioning must run in production with no MAC key; anything
        // that signs or MACs must still be held to an explicit one.
        let exempt: &[&[&str]] = &[
            &["keygen"],
            &["keygen", "--suite", "gm"],
            &["export-pubkey"],
            &["verify-chain", "--log-file", "l"],
            &["verify-ed25519", "--log-file", "l"],
            &["registry-verify", "--registry", "r", "--trust-anchor", "t"],
            &["verify-file", "f"],
            &["verify-git-push", "origin", "main", "abc"],
            &["verify-git-commit", "abc"],
            &[
                "verify-db-state",
                "--connection-string",
                "c",
                "--query",
                "q",
                "--expected-hash",
                "h",
            ],
            &["evaluate-message", "done"],
            &[
                "evaluate-hypothesis",
                "--hypothesis",
                "h",
                "--proposed-command",
                "c",
            ],
            &["batch-verify"],
            &["list-patterns"],
            &["query", "--log-file", "l", "--run-id", "r"],
            &["compare-package", "a", "b"],
            &["attest-package", "p"],
            &["export-attestations", "--log-file", "l", "--out", "o"],
            &[
                "witness-submit",
                "--witness",
                "https://w",
                "--log-file",
                "l",
            ],
            &["witness-record", "--witness", "https://w"],
            &[
                "witness-latest",
                "--witness",
                "https://w",
                "--workload-id",
                "w",
            ],
        ];
        let guarded: &[&[&str]] = &[
            &["run", "true"],
            &["secure-run", "true"],
            &["attest"],
            &[
                "attest-ot-run",
                "--simulator-image-hash",
                "a",
                "--agent-code-hash",
                "b",
                "--modbus-blocks-count",
                "0",
                "--iec62443-sl-target",
                "SL-T 1",
            ],
            &[
                "attest-ai-inference",
                "--permit-digest",
                "p",
                "--model-digest",
                "m",
            ],
            &["attest-package", "p", "--log-file", "l"],
            &["checkpoint", "--log-file", "l"],
            &["seal-legacy", "--log-file", "l"],
            &["stamp", "--log-file", "l", "--seq", "1"],
            &["check-proof", "--proposed-command", "c", "--log-file", "l"],
            &[
                "evaluate-hypothesis",
                "--hypothesis",
                "h",
                "--proposed-command",
                "c",
                "--log-file",
                "l",
            ],
            &["registry-create"],
            &[
                "registry-add-key",
                "--registry",
                "r",
                "--pubkey",
                "p",
                "--not-before",
                "n",
            ],
            &["registry-revoke-key", "--registry", "r", "--pubkey", "p"],
            &["witness-sign", "--namespace", "n"],
            &["witness-record", "--witness", "file:w"],
            &[
                "witness-latest",
                "--witness",
                "file:w",
                "--workload-id",
                "w",
            ],
            &["witness-submit", "--witness", "file:w", "--log-file", "l"],
            &["witness-submit", "--witness", "rekor:", "--log-file", "l"],
            &["sign-attestation", "--statement", "s", "--out", "o"],
            &[
                "export-attestations",
                "--log-file",
                "l",
                "--out",
                "o",
                "--dsse",
            ],
            &[
                "export-attestations",
                "--log-file",
                "l",
                "--out",
                "o",
                "--sigstore-bundle",
            ],
            &[
                "export-attestations",
                "--log-file",
                "l",
                "--out",
                "o",
                "--run-id",
                "r",
            ],
        ];
        for args in exempt {
            assert!(
                !production_guard_applies(&parse(args)),
                "{args:?} is guarded"
            );
        }
        for args in guarded {
            assert!(
                production_guard_applies(&parse(args)),
                "{args:?} is not guarded"
            );
        }
    }

    /// Every help text this binary can print: the top level and each
    /// subcommand's, short and long.
    fn every_help_text() -> Vec<(String, String)> {
        use clap::CommandFactory;
        let mut root = Cli::command();
        root.build();
        let mut out = vec![
            ("litatoli".to_string(), root.render_help().to_string()),
            ("litatoli".to_string(), root.render_long_help().to_string()),
        ];
        for sub in root.get_subcommands_mut() {
            let name = sub.get_name().to_string();
            out.push((name.clone(), sub.render_help().to_string()));
            out.push((name, sub.render_long_help().to_string()));
        }
        out
    }

    #[test]
    fn no_help_text_names_another_products_command() {
        // `verify-bundle` is PimaTika's verifier, not a Litatoli command. The
        // `checkpoint` help named it as if it were one, and a user who tried it
        // here got "unrecognized subcommand" from the tool that suggested it.
        let helps = every_help_text();
        assert!(helps.len() > 40, "only {} help texts rendered", helps.len());
        for (name, text) in helps {
            assert!(
                !text.contains("verify-bundle"),
                "`{name}` help names verify-bundle, which this binary does not have:\n{text}"
            );
        }
    }
}
