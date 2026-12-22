//! Core verification types for the Litatoli evidence engine.
//!
//! These structs serialize to JSON for seamless interop.

use serde::{Deserialize, Serialize};

/// Error types specific to the evidence engine.
#[derive(Debug, thiserror::Error)]
pub enum EvidenceError {
    #[error("Fabrication detected: {0}")]
    Fabrication(String),

    #[error("Verification failed: {0}")]
    VerificationFailed(String),

    #[error("IO error: {0}")]
    Io(#[from] std::io::Error),

    #[error("{0}")]
    Other(String),

    /// The command ran and had effects: callers must preserve its signed outcome.
    #[error("{message}")]
    CommandTimedOut {
        outcome: Box<CommandOutcome>,
        message: String,
    },
}

// ---------------------------------------------------------------------------
// Report envelope
// ---------------------------------------------------------------------------

/// Top-level verification report.
/// `overall_ok` is required; everything else is optional.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub overall_ok: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub specs: Option<Vec<SpecEntry>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub metrics: Option<serde_json::Value>,
}

/// A single spec entry inside `specs`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SpecEntry {
    pub id: String,
    pub ok: bool,
    /// What went wrong: each failure as `{reason, message}`.
    ///
    /// **One object, not two arrays.** This was briefly `errors: [String]` for
    /// a person and `reasons: [String]` for a machine, in the same order — and
    /// two arrays that must stay aligned are two places to get it wrong. The
    /// pairing is the data, so the data carries it.
    ///
    /// `reason` is stable and never reworded once published; `message` is prose
    /// and may be rewritten whenever it reads better.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub findings: Option<Vec<Finding>>,
}

/// One thing that is wrong, said twice: for a machine and for a person.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Finding {
    /// Stable, machine-readable, lowercase with underscores. Never reworded.
    pub reason: String,
    /// For a person. Says what happened and, where it can, what to do.
    pub message: String,
}

impl Finding {
    pub fn new(reason: &str, message: impl Into<String>) -> Self {
        Self {
            reason: reason.to_string(),
            message: message.into(),
        }
    }
}

impl SpecEntry {
    /// A check that passed.
    pub fn passed(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: true,
            findings: None,
        }
    }

    /// A check that failed, for one stated reason.
    ///
    /// A constructor rather than a literal because a literal lets somebody
    /// write a message and leave the reason out — which is the whole defect
    /// this type exists to prevent.
    pub fn failed(id: impl Into<String>, reason: &str, message: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            ok: false,
            findings: Some(vec![Finding::new(reason, message)]),
        }
    }
}

// ---------------------------------------------------------------------------
// Internal evidence types
// ---------------------------------------------------------------------------

/// Result of an evidence verification check.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerificationResult {
    pub verified: bool,
    pub evidence_type: String,
    pub details: serde_json::Value,
    pub timestamp: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Details of a verified git commit.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommitDetails {
    pub commit_hash: String,
    pub author: String,
    pub date: String,
    pub message: String,
    pub verified: bool,
}

/// Outcome of a command execution with optional FS diff and signature.
///
/// `stdout`/`stderr` hold the **retained** output, which is bounded by a
/// configurable byte cap (see `executor::run_command`). When a stream exceeds
/// the cap, the corresponding `*_truncated` flag is set and `*_total_bytes`
/// records the full pre-truncation length. All four fields are covered by the
/// BLAKE3 signature so truncation cannot be silently rewritten.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandOutcome {
    pub command: String,
    /// Structured execution identity (MAC format 2). Absent for caller-supplied attestations.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<CommandExecution>,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    pub elapsed_ms: u64,
    pub verified: bool,
    pub evidence_type: String,
    /// Whether `stdout` was truncated to the output cap.
    #[serde(default)]
    pub stdout_truncated: bool,
    /// Whether `stderr` was truncated to the output cap.
    #[serde(default)]
    pub stderr_truncated: bool,
    /// Total bytes the child wrote to stdout before any truncation.
    #[serde(default)]
    pub stdout_total_bytes: u64,
    /// Total bytes the child wrote to stderr before any truncation.
    #[serde(default)]
    pub stderr_total_bytes: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fs_diff: Option<FsDiff>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub network_activity: Option<NetworkActivity>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3_signature: Option<String>,
    /// The same MAC under the 国密 suite. Only one of the two is ever present,
    /// as on an evidence entry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sm3_signature: Option<String>,
}

/// The exact process invocation, rather than an ambiguous display string.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CommandExecution {
    pub version: u32,
    pub executable: String,
    pub argv: Vec<String>,
    pub cwd: String,
    pub timed_out: bool,
}

/// Filesystem diff between two snapshots.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FsDiff {
    pub added: Vec<String>,
    pub modified: Vec<String>,
    pub removed: Vec<String>,
}

/// Captured network activity during command execution.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkActivity {
    /// Connections that appeared during execution (not present before).
    pub new_connections: Vec<NetworkConnection>,
    /// Total new outbound connections observed.
    pub outbound_count: usize,
}

/// A single observed network connection.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct NetworkConnection {
    /// Local address (ip:port).
    pub local_addr: String,
    /// Remote address (ip:port).
    pub remote_addr: String,
    /// TCP state (e.g. "ESTABLISHED", "SYN_SENT").
    pub state: String,
}

/// Which set of algorithms wrote a log.
///
/// A log is written with one of them and never a mix: the chain links each
/// entry to the previous one's MAC, and a chain cannot have two links.
///
/// [`Suite::Gm`] exists because a Chinese commercial cryptography assessment
/// (商用密码应用安全性评估) requires the national algorithms for integrity and
/// non-repudiation. A log signed with BLAKE3 and Ed25519 is sound and is
/// evidence such an assessment cannot accept.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Suite {
    /// Keyed BLAKE3 for the MAC, Ed25519 for the signature.
    Default,
    /// HMAC-SM3 for the MAC, SM2-with-SM3 for the signature. 国密.
    Gm,
}

impl Suite {
    /// The value written to an entry's `algorithm` field.
    pub fn algorithm(self) -> &'static str {
        match self {
            Suite::Default => "blake3-keyed",
            Suite::Gm => "hmac-sm3",
        }
    }

    /// The value `LITATOLI_SUITE` takes to select this suite.
    pub fn name(self) -> &'static str {
        match self {
            Suite::Default => "default",
            Suite::Gm => "gm",
        }
    }

    /// Read a suite back off an entry. `None` for an algorithm this build does
    /// not know — which is a refusal to guess, not a default.
    pub fn from_algorithm(algorithm: &str) -> Option<Self> {
        match algorithm {
            "blake3-keyed" => Some(Suite::Default),
            "hmac-sm3" => Some(Suite::Gm),
            _ => None,
        }
    }
}

/// A single evidence log entry: a MAC over its own content, and a link to the
/// entry before it.
///
/// Each entry is signed over `seq:prev_hash:timestamp:evidence_type:payload`
/// so that tampering, deletion and reordering are all detectable. Which
/// algorithms do the signing is the entry's [`Suite`], read off `algorithm`.
///
/// **The MAC and signature fields are named after their algorithm**, and only
/// one suite's fields are ever present. A reader that finds `blake3_signature`
/// absent and `sm3_signature` present is holding a 国密 entry, and a reader
/// that looks only for the field it knows gets nothing rather than a value in
/// an algorithm it did not expect.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EvidenceEntry {
    /// 1-based sequence number within the log.
    pub seq: u64,
    /// BLAKE3 signature of the immediately preceding entry (`None` for the first).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub prev_hash: Option<String>,
    pub timestamp: String,
    pub evidence_type: String,
    pub payload: serde_json::Value,
    /// Keyed BLAKE3 MAC over the canonical signing payload. Present on a
    /// [`Suite::Default`] entry, absent on a 国密 one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub blake3_signature: Option<String>,
    /// HMAC-SM3 over the same canonical signing payload. Present on a
    /// [`Suite::Gm`] entry, absent otherwise.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sm3_signature: Option<String>,
    /// Identifies which key produced the signature (first 16 hex chars of BLAKE3(key)).
    pub key_id: String,
    /// The suite that wrote this entry: `"blake3-keyed"` or `"hmac-sm3"`.
    pub algorithm: String,
    /// Optional ed25519 signature (hex) over the same canonical signing payload.
    /// Present only when the log was opened with a secondary ed25519 signer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<String>,
    /// Hex-encoded ed25519 public key (32 bytes / 64 chars) that produced
    /// `ed25519_signature`.  Travels with the entry so verification is
    /// fully self-contained.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_pubkey: Option<String>,
    /// SM2 signature (hex, `r || s`) over the same canonical signing payload.
    /// The 国密 counterpart of `ed25519_signature`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sm2_signature: Option<String>,
    /// The SM2 public key that produced `sm2_signature`, SEC1 uncompressed
    /// (`04 || X || Y`, 130 hex characters). Travels with the entry, like the
    /// Ed25519 one, so verification needs nothing else.
    ///
    /// The distinguishing identifier folded into every SM2 signature is
    /// [`crate::gm::SM2_DIST_ID`]; without it this key verifies nothing.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sm2_pubkey: Option<String>,
    /// Correlation id (ADR-0005), lifted from `payload["run_id"]` at append so a
    /// whole run is queryable by one structured field instead of a text search
    /// of the payload. Authenticated in the chain signature when present;
    /// absent (and unsigned) on any entry that carries no run_id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub run_id: Option<String>,
    /// What the public-key signature covers. Absent (format 1, every entry
    /// written before 2026-10-13): the canonical payload alone, which leaves
    /// the entry's own MAC — the value a pinned head or a witness compares —
    /// outside every signature a third party can check. `2`: the canonical
    /// payload **and** the MAC, so the head is authenticated by the public key.
    /// Covered by both signatures when present, so it cannot be stripped to
    /// pass a format-2 entry off as a format-1 one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sig_version: Option<u32>,
}

impl EvidenceEntry {
    /// The suite this entry was written with, or `None` for an `algorithm`
    /// this build does not know.
    pub fn suite(&self) -> Option<Suite> {
        Suite::from_algorithm(&self.algorithm)
    }

    /// The MAC over this entry's canonical payload, whichever suite wrote it.
    ///
    /// `None` when the entry carries neither — and also when it carries
    /// **both**, which is not an entry any writer produces. Two MACs would let
    /// one record verify under two suites and chain under whichever the reader
    /// happened to prefer, so it is refused rather than resolved.
    pub fn mac(&self) -> Option<&str> {
        match (&self.blake3_signature, &self.sm3_signature) {
            (Some(b), None) => Some(b.as_str()),
            (None, Some(s)) => Some(s.as_str()),
            _ => None,
        }
    }

    /// The MAC, or the empty string — for a caller building a message about an
    /// entry it has already refused.
    pub fn mac_or_empty(&self) -> &str {
        self.mac().unwrap_or("")
    }

    /// The public-key signature and the key that made it, under either suite.
    ///
    /// `None` when the entry carries none, or carries both: the same reason as
    /// [`Self::mac`].
    pub fn public_signature(&self) -> Option<(&str, &str)> {
        match (
            self.ed25519_signature.as_deref(),
            self.ed25519_pubkey.as_deref(),
            self.sm2_signature.as_deref(),
            self.sm2_pubkey.as_deref(),
        ) {
            (Some(sig), Some(pk), None, None) => Some((sig, pk)),
            (None, None, Some(sig), Some(pk)) => Some((sig, pk)),
            _ => None,
        }
    }

    /// The public key alone, for an entry whose signature is being checked
    /// against a pinned signer.
    pub fn public_key(&self) -> Option<&str> {
        self.public_signature().map(|(_, pk)| pk)
    }

    /// Whether this entry's public-key signature covers its own MAC (format 2),
    /// which is what lets a reader without the MAC key trust it as a head.
    pub fn signature_binds_mac(&self) -> bool {
        self.sig_version == Some(crate::evidence_log::SIG_VERSION_MAC_BOUND)
            && self.public_signature().is_some()
    }
}

/// RFC 3161 timestamp record covering a single evidence-log entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Rfc3161Timestamp {
    /// Sequence number of the stamped entry.
    pub seq: u64,
    /// TSA URL the request was sent to.
    pub tsa_url: String,
    /// Hex-encoded DER `TimeStampResp` token returned by the TSA.
    pub token: String,
    /// ISO-8601 timestamp of when the stamp was requested.
    pub stamped_at: String,
    /// Assurance level of this stamp, so a consumer never mistakes a token for
    /// more than it is. Either "fully validated" (message imprint + nonce + CMS
    /// signature + TSA certificate chain were checked against a trust anchor —
    /// when `stamp` was given `--tsa-ca`) or "granted only" (just the structural
    /// PKIStatus — the operator opted into an unvalidated token via
    /// `--allow-unverified-tsa`).
    pub validation: String,
}

/// Pre-captured command result submitted to the `attest` subcommand.
/// Accepted on stdin as JSON.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AttestInput {
    pub command: String,
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
}

/// Input for `attest-ot-run`: JSON read from stdin, matching the fields that
/// `OTSandboxBackend.execute()` emits at teardown.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtRunInput {
    /// Must match `SandboxProfile.ghost_plc_image_hash`.
    pub simulator_image_hash: String,
    pub agent_code_hash: String,
    pub modbus_blocks_count: u64,
    pub iec62443_sl_target: String,
    /// `"success"` | `"ebpf_blocked"` | `"crash"`
    pub outcome: String,
    pub sandbox_id: String,
    /// Name of the network interface used for eBPF TC filter attachment.
    /// `"lo"` for V1 (OTSandboxBackend — loopback inside the anchor netns).
    /// For V2 (FirecrackerOTBackend), a dynamically generated tap device
    /// of the form `"tap-ot-<sandbox-id-prefix>"` (e.g. `"tap-ot-a1b2c3d4"`),
    /// created per sandbox by the Firecracker OT backend — not a fixed
    /// `"tap0"`.
    pub inspection_interface: String,
    /// Optional captured test log.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_log: Option<String>,
}

/// One sealed AI inference: input for `attest-ai-inference`, read as JSONL
/// from stdin (one record per line, appended to the evidence log in order by
/// a single long-lived process so per-inference sealing does not pay a
/// process spawn).
///
/// The record anchors the runtime decision to the build:
/// `permit_digest` names the signed build-intent manifest governing the
/// workload and `model_digest` the exact model artifact — both are
/// cross-checked against the CLI arguments so a session cannot silently mix
/// builds, and both end up inside the chained, signed evidence entry.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AiInferenceRecord {
    /// Digest (`blake3:<hex>`) of the signed permit governing this workload.
    /// Must match the `--permit-digest` CLI argument.
    pub permit_digest: String,
    /// Digest (`blake3:<hex>`) of the model artifact that produced the
    /// output. Must match the `--model-digest` CLI argument.
    pub model_digest: String,
    /// Hash of the raw model input (e.g. `blake3:<hex>` of the input tensor
    /// bytes). The verifier only needs equality, not the format.
    pub input_hash: String,
    /// Hash of the raw model output.
    pub output_hash: String,
    /// Small human-readable decision summary (e.g. class label + score).
    /// Kept as JSON so domains can shape it; large blobs belong in files,
    /// referenced by hash.
    pub output_summary: serde_json::Value,
    /// Wall-clock inference latency in milliseconds (as measured by the
    /// caller, excludes sealing).
    pub latency_ms: f64,
    /// Optional caller-supplied correlation id.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request_id: Option<String>,
}

/// Signed evidence record written to the append-only log for an OT simulation run.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OtRunOutcome {
    pub simulator_image_hash: String,
    pub agent_code_hash: String,
    pub modbus_blocks_count: u64,
    pub iec62443_sl_target: String,
    pub outcome: String,
    pub sandbox_id: String,
    pub inspection_interface: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub raw_log: Option<String>,
    pub timestamp: String,
    pub evidence_type: String,
    pub overall_ok: bool,
}

// ---------------------------------------------------------------------------
// HITL trigger types
// ---------------------------------------------------------------------------

/// Type of trigger that was activated.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum TriggerType {
    VerificationRequired,
}

/// A claim extracted from an agent message.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claim {
    /// What type of claim: "git_push", "git_commit", "file_creation", "generic_success"
    pub claim_type: String,
    /// Human-readable description of the claim.
    pub description: String,
    /// Optional extracted evidence (e.g. commit hash, file path).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub extracted_evidence: Option<String>,
}

/// Verification result for a single claim.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClaimVerification {
    pub claim: Claim,
    pub verified: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error_message: Option<String>,
}

/// Result of evaluating an agent message for HITL triggers.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TriggerResult {
    /// Whether the message triggered any verification.
    pub triggered: bool,
    /// Type of trigger activated.
    pub trigger_type: TriggerType,
    /// Human-readable reason.
    pub reason: String,
    /// Whether the agent should retry with better evidence.
    pub requires_retry: bool,
    /// Optional prompt to guide the agent's retry.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_prompt: Option<String>,
    /// Whether the claimed evidence was verified.
    pub evidence_verified: bool,
    /// Claims extracted from the message.
    #[serde(default)]
    pub claims: Vec<Claim>,
    /// Verification results for each claim.
    #[serde(default)]
    pub verifications: Vec<ClaimVerification>,
}

/// Result of a hypothesis gate evaluation.
/// Determines whether a costly action should be blocked until the agent proves
/// its hypothesis with lighter-weight evidence first.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HypothesisResult {
    /// The agent's stated belief.
    pub hypothesis: String,
    /// The full command the agent wants to run.
    pub proposed_command: String,
    /// Whether the gate blocked the action.
    pub action_blocked: bool,
    /// Ordered list of proof steps to complete first.
    pub required_proof_steps: Vec<String>,
    /// Human-readable prompt to guide the agent.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry_prompt: Option<String>,
    /// Estimated cost of the blocked command in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_estimate_secs: Option<u64>,
    /// Which costly pattern was matched (e.g. "maturin-develop").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_pattern: Option<String>,
}

/// Result of a read-only proof check.
///
/// Unlike [`HypothesisResult`] which is a *gate* (blocks the action),
/// `CheckProofResult` is a *query*: it reports whether sufficient proof
/// exists in the evidence log for a proposed command, without blocking
/// anything.  This enables **predictive** workflows where an orchestrator
/// checks proof availability *before* planning, avoiding wasted LLM
/// roundtrips on reactive rejections.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CheckProofResult {
    /// The command that was checked.
    pub proposed_command: String,
    /// Whether chain-validated proof was found.
    pub proof_found: bool,
    /// Sequence number of the matching evidence entry (if found).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub matching_entry_seq: Option<u64>,
    /// Which costly pattern was matched (e.g. "maturin-develop").
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detected_pattern: Option<String>,
    /// Estimated cost of the proposed command in seconds.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub cost_estimate_secs: Option<u64>,
    /// Proof steps required (empty when proof is found).
    pub required_proof_steps: Vec<String>,
    /// Proof keywords that would satisfy the requirement.
    pub proof_keywords: Vec<String>,
}

// ---------------------------------------------------------------------------
// Batch verification types
// ---------------------------------------------------------------------------

/// A single verification spec for batch processing.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "kebab-case")]
pub enum VerifySpec {
    /// Verify file existence + optional hash.
    File {
        path: String,
        #[serde(skip_serializing_if = "Option::is_none")]
        expected_hash: Option<String>,
    },
    /// Verify a git commit exists.
    GitCommit {
        hash: String,
        #[serde(default = "default_cwd")]
        cwd: String,
    },
    /// Verify a git push reached a remote.
    GitPush {
        remote: String,
        branch: String,
        hash: String,
        #[serde(default = "default_cwd")]
        cwd: String,
    },
    /// Evaluate an agent message for HITL triggers.
    Message {
        text: String,
        #[serde(default = "default_cwd")]
        cwd: String,
    },
    /// Assert a database query result matches a known SHA-256 hash.
    DbState {
        connection_string: String,
        query: String,
        expected_hash: String,
    },
}

/// Result of a database state verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DbStateResult {
    /// Redacted connection identifier — must never contain credentials.
    #[serde(rename = "connection_string")]
    pub connection_string_redacted: String,
    pub query: String,
    pub expected_hash: String,
    pub actual_hash: String,
    pub hash_match: bool,
    /// First 200 chars of psql/sqlite3 stdout.
    pub raw_output_preview: String,
    /// "psql" or "sqlite3".
    pub db_backend: String,
}

fn default_cwd() -> String {
    ".".to_string()
}
