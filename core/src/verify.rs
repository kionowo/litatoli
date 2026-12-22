//! Reusable evidence-chain verification.
//!
//! The per-entry Ed25519 check, `seq`/`prev_hash` continuity, and trust-anchor
//! resolution are library concerns — an auditor tool, a bundle verifier, or a
//! SaaS mirror all need the same logic — so they live here and the CLI is a
//! thin front-end.
//!
//! [`TrustPolicy`] expresses how signer identity is established:
//! - `Pinned` — one leaf key (`--expected-pubkey`); more than one
//!   distinct signer in a log is a forgery signal.
//! - `Unpinned` — self-consistency only; proves the log is internally
//!   coherent but NOT who signed it.
//! - `Registry` — pin a root; each entry's key must be authorized by the
//!   root-signed [`crate::trust::SignedKeyRegistry`] for its role and valid at
//!   the entry's timestamp. Rotation-friendly: several signer keys are
//!   legitimate.

use std::collections::BTreeSet;

use crate::evidence_log::public_signature_message;
use crate::hasher::Ed25519SigningKey;
use crate::merkle::{merkle_root, CheckpointPayload};
use crate::trust::SignedKeyRegistry;
use crate::types::{EvidenceEntry, Suite};

/// Merkle root over `entries` (their MAC values in order) — the
/// commitment a checkpoint records. Kept here so the CLI `checkpoint` command
/// and the verifier compute it identically.
pub fn checkpoint_root(entries: &[EvidenceEntry]) -> String {
    let leaves: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| e.mac_or_empty().as_bytes().to_vec())
        .collect();
    merkle_root(&leaves)
}

/// Domain tag of one leaf of a legacy commitment (FORMAT.md §2.2).
pub const LEGACY_LEAF_DOMAIN: &[u8] = b"litatoli:legacy-entry:1\n";
/// The payload `version` of a legacy commitment this build writes and checks.
pub const LEGACY_COMMITMENT_VERSION: u64 = 1;

/// The commitment over `entries`: a Merkle root whose leaves are each entry's
/// canonical signing payload AND its MAC — not the MAC alone, which is what a
/// checkpoint commits to and which says nothing about a format-1 entry's
/// content to someone without the MAC key.
pub fn legacy_commitment(entries: &[EvidenceEntry]) -> String {
    let leaves: Vec<Vec<u8>> = entries
        .iter()
        .map(|e| {
            let mut leaf = LEGACY_LEAF_DOMAIN.to_vec();
            leaf.extend_from_slice(crate::evidence_log::entry_signing_payload(e).as_bytes());
            leaf.push(b'\n');
            leaf.extend_from_slice(e.mac_or_empty().as_bytes());
            leaf
        })
        .collect();
    merkle_root(&leaves)
}

/// The payload of a legacy commitment over `entries`.
pub fn legacy_commitment_payload(entries: &[EvidenceEntry]) -> serde_json::Value {
    serde_json::json!({
        "version": LEGACY_COMMITMENT_VERSION,
        "commitment": legacy_commitment(entries),
        "through_seq": entries.last().map(|e| e.seq).unwrap_or(0),
        "entry_count": entries.len() as u64,
    })
}

/// Check a legacy commitment at `idx` against the entries before it. Its own
/// signature must cover its MAC (format 2): a commitment that could itself be
/// substituted would bind nothing.
pub(crate) fn check_legacy_commitment(entries: &[EvidenceEntry], idx: usize) -> Vec<Failure> {
    let entry = &entries[idx];
    let covered = &entries[..idx];
    let p = &entry.payload;
    let mut errors = Vec::new();
    if !entry.signature_binds_mac() {
        errors.push(Failure::new(
            "legacy_commitment_unsigned",
            "a legacy commitment must be a format-2 entry: its signature has to cover its MAC",
        ));
    }
    if p.get("version").and_then(|v| v.as_u64()) != Some(LEGACY_COMMITMENT_VERSION) {
        errors.push(Failure::new(
            "legacy_commitment_malformed",
            format!(
                "legacy commitment version {:?} is not one this build checks",
                p.get("version")
            ),
        ));
        return errors;
    }
    let count = p.get("entry_count").and_then(|v| v.as_u64());
    let through = p.get("through_seq").and_then(|v| v.as_u64());
    let want_through = covered.last().map(|e| e.seq).unwrap_or(0);
    if count != Some(covered.len() as u64) || through != Some(want_through) {
        errors.push(Failure::new(
            "legacy_commitment_mismatch",
            format!(
                "the commitment covers {count:?} entries through seq {through:?}; {} entries \
                 through seq {want_through} precede it",
                covered.len()
            ),
        ));
    }
    let recomputed = legacy_commitment(covered);
    if p.get("commitment").and_then(|v| v.as_str()) != Some(recomputed.as_str()) {
        errors.push(Failure::new(
            "legacy_commitment_mismatch",
            "the entries before this commitment are not the entries it was made over: one \
             was replaced, edited or moved",
        ));
    }
    errors
}

/// Validate a `checkpoint` entry at position `idx` against the entries it
/// claims to cover (all entries strictly before it). Returns errors to attach
/// to that entry's finding. Signature checks are the caller's job; this only
/// recomputes the Merkle commitment.
pub(crate) fn check_checkpoint(entries: &[EvidenceEntry], idx: usize) -> Vec<Failure> {
    let entry = &entries[idx];
    let payload: CheckpointPayload = match serde_json::from_value(entry.payload.clone()) {
        Ok(p) => p,
        Err(e) => {
            return vec![Failure::new(
                "checkpoint_malformed",
                format!("malformed checkpoint payload: {e}"),
            )]
        }
    };
    let covered = &entries[..idx];
    let mut errors = Vec::new();
    if payload.entry_count as usize != covered.len() {
        errors.push(Failure::new(
            "checkpoint_count_mismatch",
            format!(
                "checkpoint entry_count {} != {} entries before it",
                payload.entry_count,
                covered.len()
            ),
        ));
    }
    if let Some(last) = covered.last() {
        if payload.through_seq != last.seq {
            errors.push(Failure::new(
                "checkpoint_seq_mismatch",
                format!(
                    "checkpoint through_seq {} != preceding entry seq {}",
                    payload.through_seq, last.seq
                ),
            ));
        }
    } else if payload.through_seq != 0 {
        errors.push(Failure::new(
            "checkpoint_seq_mismatch",
            format!(
                "checkpoint through_seq {} but no entries precede it",
                payload.through_seq
            ),
        ));
    }
    let computed = checkpoint_root(covered);
    if computed != payload.merkle_root {
        errors.push(Failure::new(
            "checkpoint_root_mismatch",
            format!(
                "checkpoint merkle_root mismatch: recorded {}, recomputed {computed}",
                payload.merkle_root
            ),
        ));
    }
    errors
}

/// How signer identity is established during verification.
pub enum TrustPolicy {
    /// Pin a single leaf public key (hex, normalised lowercase).
    Pinned(String),
    /// Self-consistency only — does not prove signer identity.
    Unpinned,
    /// Pin a root; authorize each entry key via the signed registry for
    /// `role`, valid at the entry timestamp.
    Registry {
        registry: Box<SignedKeyRegistry>,
        role: String,
    },
}

impl TrustPolicy {
    /// `Ok(())` if the key (normalised hex) is trusted at `timestamp`,
    /// else `Err(reason)`.
    pub fn check_key(&self, pk_norm: &str, timestamp: &str) -> Result<(), String> {
        match self {
            TrustPolicy::Unpinned => Ok(()),
            TrustPolicy::Pinned(exp) => {
                if exp == pk_norm {
                    Ok(())
                } else {
                    Err(format!(
                        "entry signed by untrusted pubkey {pk_norm} (expected pinned key {exp})"
                    ))
                }
            }
            TrustPolicy::Registry { registry, role } => registry
                .authorizes_at(pk_norm, role, timestamp)
                .map_err(|e| e.to_string()),
        }
    }

    /// In registry mode several signer keys are legitimate (rotation), so the
    /// single-signer rule must not fire.
    pub fn allows_multiple_keys(&self) -> bool {
        matches!(self, TrustPolicy::Registry { .. })
    }

    pub fn label(&self) -> &'static str {
        match self {
            TrustPolicy::Pinned(_) => "pinned-leaf",
            TrustPolicy::Unpinned => "unpinned",
            TrustPolicy::Registry { .. } => "registry",
        }
    }
}

/// One thing that is wrong with an entry.
///
/// **Why a code and not only a sentence.** The messages here are detailed and
/// they were the only thing a caller had — so a CI gate, an auditor's tool or a
/// dashboard that wants to tell a truncated chain from a bad signature had to
/// match on English prose, which this file is free to reword at any time. The
/// sentence is for a person; `reason` is what a machine reads, and it never
/// changes once published.
///
/// Both come from one value, so they cannot drift apart — the shape the sibling
/// licensing engine settled on for the same problem, under the same field name.
#[derive(Debug, Clone)]
pub struct Failure {
    /// Stable, machine-readable. Never reworded.
    pub reason: &'static str,
    /// For a person. Says what happened and, where it can, what to do.
    pub message: String,
}

impl Failure {
    pub fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }
}

/// One entry's verdict.
#[derive(Debug, Clone)]
pub struct EntryFinding {
    pub seq: u64,
    pub ok: bool,
    pub errors: Vec<Failure>,
}

/// Aggregate verification result.
#[derive(Debug, Clone)]
pub struct ChainReport {
    /// The suite that wrote the entries, as the `algorithm` field spells it.
    /// `None` for an empty log, or one whose entries disagree — which is
    /// itself reported per entry.
    pub suite: Option<String>,
    pub ok: bool,
    pub total_entries: usize,
    pub ed25519_signed: usize,
    pub distinct_pubkeys: BTreeSet<String>,
    pub findings: Vec<EntryFinding>,
    pub trust_label: &'static str,
    /// Whether the last entry's MAC — the head a pinned value or a witness is
    /// compared with — is covered by a public-key signature that verified.
    /// `false` on an empty log, on a failing one, and on a log whose last
    /// entry is format 1: there a head can be rewritten by anyone who can edit
    /// the file, and a matching head proves nothing about completeness.
    pub head_authenticated: bool,
    /// Whether EVERY entry's content is bound to its position for a reader
    /// without the MAC key. A format-2 entry binds itself: its signature covers
    /// its MAC, and the next entry's signed `prev_hash` is that MAC. A format-1
    /// entry does not — its signature covers its content, not its MAC — so
    /// another entry signed by the same key, with the same `seq` and
    /// `prev_hash`, can take its place under its original MAC, and the chain
    /// still links. Such an entry is bound only by a later verified legacy
    /// commitment. `false` means the signatures were checked entry by entry,
    /// and nothing more about the format-1 ones.
    pub positions_bound: bool,
    /// Seqs of the format-1 entries no legacy commitment covers.
    pub unbound_seqs: Vec<u64>,
}

/// Format-1 entries not covered by a verified legacy commitment after them.
fn unbound_entries(entries: &[EvidenceEntry]) -> Vec<u64> {
    // The furthest position a legacy commitment vouches for. Only consulted
    // when the whole chain passed, so every commitment here verified.
    let covered_upto = entries
        .iter()
        .enumerate()
        .filter(|(_, e)| e.evidence_type == crate::evidence_log::LEGACY_COMMITMENT)
        .map(|(i, _)| i)
        .max()
        .unwrap_or(0);
    entries
        .iter()
        .enumerate()
        .filter(|(i, e)| !e.signature_binds_mac() && *i >= covered_upto)
        .map(|(_, e)| e.seq)
        .collect()
}

/// An entry whose `sig_version` this build does not know: refused, because
/// guessing which bytes were signed is guessing whether the entry is genuine.
fn signature_version_unknown(entry: &EvidenceEntry) -> Failure {
    Failure::new(
        "signature_version_unknown",
        format!(
            "signature format {:?} is not one this build verifies, or the entry has no MAC \
             for it to cover",
            entry.sig_version
        ),
    )
}

/// The head is authenticated when the whole chain passed and the last entry's
/// signature covers its MAC.
fn head_authenticated(entries: &[EvidenceEntry], ok: bool) -> bool {
    ok && entries
        .last()
        .is_some_and(EvidenceEntry::signature_binds_mac)
}

/// Multiple distinct signer keys outside registry mode is a forgery signal
/// (a mid-log key switch is exactly what a forger who cannot recover the
/// original key produces). Returns an extra synthetic finding when violated.
fn singular_signer_finding(
    distinct: &BTreeSet<String>,
    policy: &TrustPolicy,
) -> Option<EntryFinding> {
    if policy.allows_multiple_keys() || distinct.len() <= 1 {
        return None;
    }
    Some(EntryFinding {
        seq: 0,
        ok: false,
        errors: vec![Failure::new(
            "signer_not_singular",
            format!(
                "log is signed under {} distinct ed25519 public keys; the signer identity must be \
                 singular (a key switch mid-log indicates forgery). Use \
                 --trust-anchor/--key-registry for legitimate key rotation.",
                distinct.len()
            ),
        )],
    })
}

/// Verify Ed25519 signatures only (no chain continuity). Every entry MUST
/// carry a valid Ed25519 signature by a trusted key.
pub fn verify_ed25519_only(entries: &[EvidenceEntry], policy: &TrustPolicy) -> ChainReport {
    let mut findings = Vec::with_capacity(entries.len());
    let mut distinct = BTreeSet::new();
    let mut signed = 0usize;
    let mut all_ok = true;

    for entry in entries {
        let mut errors = Vec::new();
        match (
            entry.ed25519_signature.as_deref(),
            entry.ed25519_pubkey.as_deref(),
        ) {
            (Some(sig), Some(pk)) => {
                signed += 1;
                let pk_norm = pk.trim().to_ascii_lowercase();
                distinct.insert(pk_norm.clone());
                match public_signature_message(entry) {
                    Some(data) if Ed25519SigningKey::verify(&data, sig, pk) => {}
                    Some(_) => errors.push(Failure::new(
                        "signature_invalid",
                        "ed25519 signature verification failed",
                    )),
                    None => errors.push(signature_version_unknown(entry)),
                }
                if let Err(msg) = policy.check_key(&pk_norm, &entry.timestamp) {
                    errors.push(Failure::new("signer_untrusted", msg));
                }
            }
            (None, None) => errors.push(Failure::new(
                "signature_absent",
                "missing ed25519 signature and pubkey",
            )),
            (Some(_), None) => errors.push(Failure::new(
                "signature_incomplete",
                "ed25519 signature present but pubkey missing",
            )),
            (None, Some(_)) => errors.push(Failure::new(
                "signature_incomplete",
                "ed25519 pubkey present but signature missing",
            )),
        }
        let ok = errors.is_empty();
        all_ok &= ok;
        findings.push(EntryFinding {
            seq: entry.seq,
            ok,
            errors,
        });
    }

    if let Some(f) = singular_signer_finding(&distinct, policy) {
        all_ok = false;
        findings.push(f);
    }

    let suites: std::collections::BTreeSet<&str> =
        entries.iter().map(|e| e.algorithm.as_str()).collect();
    ChainReport {
        suite: (suites.len() == 1)
            .then(|| suites.iter().next().map(|s| s.to_string()))
            .flatten(),
        ok: all_ok,
        total_entries: entries.len(),
        ed25519_signed: signed,
        // Signatures alone, with no continuity check, say nothing about whether
        // the entries before the last one are all there.
        head_authenticated: false,
        positions_bound: false,
        unbound_seqs: Vec::new(),
        distinct_pubkeys: distinct,
        findings,
        trust_label: policy.label(),
    }
}

/// Full chain verification: per-entry Ed25519 (as above) plus strict 1-based
/// `seq` ordering and `prev_hash` continuity (each entry's `prev_hash` equals
/// the previous entry's `blake3_signature`). This is what catches deletion and
/// reordering, which per-signature checks alone miss.
pub fn verify_chain(entries: &[EvidenceEntry], policy: &TrustPolicy) -> ChainReport {
    let mut findings = Vec::with_capacity(entries.len());
    let mut distinct = BTreeSet::new();
    let mut signed = 0usize;
    let mut all_ok = true;

    for (idx, entry) in entries.iter().enumerate() {
        let mut errors = Vec::new();

        // (1) 1-based strict sequence.
        let expected_seq = (idx as u64) + 1;
        if entry.seq != expected_seq {
            errors.push(Failure::new(
                "seq_out_of_order",
                format!(
                    "seq out of order: position {idx} carries seq {} (expected {expected_seq})",
                    entry.seq
                ),
            ));
        }

        // (2) prev_hash continuity.
        if idx == 0 {
            if entry.prev_hash.is_some() {
                errors.push(Failure::new(
                    "chain_broken",
                    "first entry must not carry prev_hash",
                ));
            }
        } else {
            let actual = entry.prev_hash.as_deref().unwrap_or("");
            let expected_prev = entries[idx - 1].mac_or_empty();
            if actual.is_empty() {
                errors.push(Failure::new(
                    "chain_broken",
                    "missing prev_hash on non-first entry",
                ));
            } else if actual != expected_prev {
                errors.push(Failure::new(
                    "chain_broken",
                    format!("prev_hash mismatch: expected {expected_prev}, got {actual}"),
                ));
            }
        }

        // (3) The entry must say which suite wrote it, and carry exactly one
        // MAC. Two MACs would let one record verify under two algorithms and
        // chain under whichever a reader preferred.
        let suite = entry.suite();
        if suite.is_none() {
            errors.push(Failure::new(
                "suite_unknown",
                format!(
                    "algorithm '{}' is not one this build verifies",
                    entry.algorithm
                ),
            ));
        }
        match (
            entry.blake3_signature.is_some(),
            entry.sm3_signature.is_some(),
        ) {
            (true, true) => errors.push(Failure::new(
                "mac_ambiguous",
                "the entry carries a MAC in both suites",
            )),
            (false, false) => errors.push(Failure::new(
                "mac_absent",
                "the entry carries no MAC at all",
            )),
            _ => {}
        }

        // (4) The public-key signature, in whichever suite, plus trust.
        let gm = suite == Some(Suite::Gm);
        let name = if gm { "sm2" } else { "ed25519" };
        let halves = if gm {
            (entry.sm2_signature.as_deref(), entry.sm2_pubkey.as_deref())
        } else {
            (
                entry.ed25519_signature.as_deref(),
                entry.ed25519_pubkey.as_deref(),
            )
        };
        match halves {
            (Some(sig), Some(pk)) => {
                signed += 1;
                let pk_norm = pk.trim().to_ascii_lowercase();
                distinct.insert(pk_norm.clone());
                match public_signature_message(entry) {
                    Some(data) => {
                        let ok = if gm {
                            crate::gm::Sm2SigningKey::verify(&data, sig, pk)
                        } else {
                            Ed25519SigningKey::verify(&data, sig, pk)
                        };
                        if !ok {
                            errors.push(Failure::new(
                                "signature_invalid",
                                format!("{name} signature verification failed"),
                            ));
                        }
                    }
                    None => errors.push(signature_version_unknown(entry)),
                }
                if let Err(msg) = policy.check_key(&pk_norm, &entry.timestamp) {
                    errors.push(Failure::new("signer_untrusted", msg));
                }
            }
            (None, None) => errors.push(Failure::new(
                "signature_absent",
                format!("missing {name} signature and pubkey"),
            )),
            (Some(_), None) => errors.push(Failure::new(
                "signature_incomplete",
                format!("{name} signature present but pubkey missing"),
            )),
            (None, Some(_)) => errors.push(Failure::new(
                "signature_incomplete",
                format!("{name} pubkey present but signature missing"),
            )),
        }

        // (5) Merkle checkpoint: recompute the root over the entries this
        // checkpoint commits to, catching in-place tampering below an existing
        // checkpoint. This is NOT an anti-backdating defense on its own: a
        // holder of the signing key can re-sign the whole log, checkpoints
        // included. An RFC 3161 timestamp can anchor a checkpoint in time; a
        // monotonic HTTP/file witness can detect rollback. Rekor's searchable
        // index is unauthenticated and does not establish freshness or exclude
        // rollback (see crate::rekor::check_freshness).
        if entry.evidence_type == "checkpoint" {
            errors.extend(check_checkpoint(entries, idx));
        }
        if entry.evidence_type == crate::evidence_log::LEGACY_COMMITMENT {
            errors.extend(check_legacy_commitment(entries, idx));
        }

        let ok = errors.is_empty();
        all_ok &= ok;
        findings.push(EntryFinding {
            seq: entry.seq,
            ok,
            errors,
        });
    }

    if let Some(f) = singular_signer_finding(&distinct, policy) {
        all_ok = false;
        findings.push(f);
    }

    let suites: std::collections::BTreeSet<&str> =
        entries.iter().map(|e| e.algorithm.as_str()).collect();
    ChainReport {
        suite: (suites.len() == 1)
            .then(|| suites.iter().next().map(|s| s.to_string()))
            .flatten(),
        ok: all_ok,
        total_entries: entries.len(),
        ed25519_signed: signed,
        head_authenticated: head_authenticated(entries, all_ok),
        unbound_seqs: unbound_entries(entries),
        positions_bound: all_ok && unbound_entries(entries).is_empty(),
        distinct_pubkeys: distinct,
        findings,
        trust_label: policy.label(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::evidence_log::AppendOnlyLog;
    use crate::hasher::{Ed25519SigningKey, SigningKey};
    use crate::trust::{KeyRegistryPayload, SignerKey, REGISTRY_VERSION, ROLE_EVIDENCE};

    fn seed_log(dir: &str, ed: Ed25519SigningKey, n: u64) -> Vec<EvidenceEntry> {
        let d = std::env::temp_dir().join(dir);
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("e.jsonl");
        {
            let mut log = AppendOnlyLog::open_mode_full(
                &path,
                crate::evidence_log::LogKeys::Default {
                    mac: SigningKey::from_bytes([0xAA; 32]),
                    signer: Some(ed),
                },
                crate::evidence_log::OpenMode::Strict,
            )
            .unwrap();
            for i in 0..n {
                log.append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
        }
        crate::evidence_log::read_entries_raw(&path).unwrap()
    }

    /// Two logs signed by different keys, spliced into one entry list. Every
    /// entry is genuinely signed; only the SIGNER changes part-way.
    fn two_signer_log(dir: &str) -> Vec<EvidenceEntry> {
        let mut a = seed_log(
            &format!("{dir}_a"),
            Ed25519SigningKey::from_seed([0x11; 32]),
            2,
        );
        let b = seed_log(
            &format!("{dir}_b"),
            Ed25519SigningKey::from_seed([0x22; 32]),
            2,
        );
        a.extend(b);
        a
    }

    #[test]
    fn a_key_switch_mid_log_is_reported_as_forgery() {
        // The check this file describes as the forgery signal: a forger who
        // cannot recover the original key signs the rest of the log with their
        // own. Every entry then verifies on its own, and only the CHANGE of
        // signer gives it away.
        //
        // `singular_signer_finding` could be replaced with `None` outright and
        // no test noticed — the detection could be deleted and the suite stayed
        // green.
        let entries = two_signer_log("litatoli_two_signers");
        let pinned = Ed25519SigningKey::from_seed([0x11; 32]).public_key_hex();
        let report = verify_chain(&entries, &TrustPolicy::Pinned(pinned));

        assert!(!report.ok, "a mid-log key switch was accepted");
        assert_eq!(report.distinct_pubkeys.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|f| f.errors.iter().any(|e| e.reason == "signer_not_singular")),
            "no finding named the key switch: {:?}",
            report.findings
        );
    }

    #[test]
    fn rotation_under_a_registry_is_not_a_key_switch() {
        // The counterpart: several signers ARE legitimate when a signed
        // registry authorises them. Firing the singular-signer rule there
        // rejects every workload that rotates keys — which is the reason
        // registry mode exists.
        let root = Ed25519SigningKey::from_seed([0x01; 32]);
        let key = |ed: &Ed25519SigningKey| SignerKey {
            pubkey: ed.public_key_hex(),
            role: ROLE_EVIDENCE.to_string(),
            not_before: "2020-01-01T00:00:00Z".to_string(),
            not_after: None,
            revoked_at: None,
        };
        let registry = crate::trust::SignedKeyRegistry::sign(
            KeyRegistryPayload {
                registry_version: REGISTRY_VERSION.to_string(),
                root_pubkey: root.public_key_hex(),
                issued_at: "2020-01-01T00:00:00Z".to_string(),
                keys: vec![
                    key(&Ed25519SigningKey::from_seed([0x11; 32])),
                    key(&Ed25519SigningKey::from_seed([0x22; 32])),
                ],
            },
            &root,
        )
        .unwrap();

        let entries = two_signer_log("litatoli_rotation_ok");
        let report = verify_chain(
            &entries,
            &TrustPolicy::Registry {
                registry: Box::new(registry),
                role: ROLE_EVIDENCE.to_string(),
            },
        );
        assert_eq!(report.distinct_pubkeys.len(), 2);
        assert!(
            !report
                .findings
                .iter()
                .any(|f| f.errors.iter().any(|e| e.reason == "signer_not_singular")),
            "legitimate rotation was reported as a key switch: {:?}",
            report.findings
        );
    }

    #[test]
    fn one_bad_entry_condemns_the_whole_report() {
        // The verdict is an AND across every entry. Turned into an OR, a log
        // with one good entry and a hundred forged ones comes back `ok: true` —
        // and `ok` is the only line most callers read.
        let mut entries = seed_log(
            "litatoli_one_bad",
            Ed25519SigningKey::from_seed([0x42; 32]),
            3,
        );
        entries[1].ed25519_signature = Some("00".repeat(64));
        let pk = Ed25519SigningKey::from_seed([0x42; 32]).public_key_hex();

        let report = verify_chain(&entries, &TrustPolicy::Pinned(pk.clone()));
        assert!(!report.ok, "a forged entry did not condemn the report");
        assert_eq!(report.findings.iter().filter(|f| !f.ok).count(), 1);

        // Same rule in the signatures-only verifier, which has its own loop.
        let sig_only = verify_ed25519_only(&entries, &TrustPolicy::Pinned(pk));
        assert!(
            !sig_only.ok,
            "the signature-only verifier accepted a forgery"
        );
    }

    #[test]
    fn the_signed_count_is_the_number_of_entries_carrying_a_signature() {
        // `ed25519_signed` is what a reader checks to know the log is
        // auditor-grade at all. A miscount says a MAC-only log is signed.
        let mut entries = seed_log(
            "litatoli_signed_count",
            Ed25519SigningKey::from_seed([0x42; 32]),
            3,
        );
        let pk = Ed25519SigningKey::from_seed([0x42; 32]).public_key_hex();
        let chain = verify_chain(&entries, &TrustPolicy::Pinned(pk.clone()));
        let sig_only = verify_ed25519_only(&entries, &TrustPolicy::Pinned(pk.clone()));
        assert_eq!(chain.ed25519_signed, 3);
        assert_eq!(sig_only.ed25519_signed, 3);
        // A genuine log must PASS. Without this the signature check can be
        // inverted — valid signatures rejected, forged ones accepted — and a
        // suite that only feeds it forgeries still fails on every one of them,
        // for the wrong reason.
        assert!(
            chain.ok,
            "an untouched log was rejected: {:?}",
            chain.findings
        );
        assert!(
            sig_only.ok,
            "an untouched log was rejected: {:?}",
            sig_only.findings
        );

        // Strip one signature: the count drops and the entry is flagged.
        entries[0].ed25519_signature = None;
        entries[0].ed25519_pubkey = None;
        let report = verify_chain(&entries, &TrustPolicy::Pinned(pk));
        assert_eq!(report.ed25519_signed, 2);
        assert!(!report.ok, "an unsigned entry must not pass");
    }

    #[test]
    fn the_trust_mode_is_reported_by_its_own_name() {
        // The label goes into the report an auditor reads; it is how they know
        // WHICH question was answered. An empty or wrong label makes a
        // self-consistency check look like a pinned one.
        assert_eq!(TrustPolicy::Pinned("ab".into()).label(), "pinned-leaf");
        assert_eq!(TrustPolicy::Unpinned.label(), "unpinned");
        let labels = [
            TrustPolicy::Pinned("ab".into()).label(),
            TrustPolicy::Unpinned.label(),
        ];
        assert_eq!(
            labels
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len(),
            2,
            "two trust modes must not share a label"
        );
    }

    #[test]
    fn a_checkpoint_must_name_the_entry_it_follows() {
        // `through_seq` ties the checkpoint to the entries it commits to.
        // Accepting a mismatch lets a checkpoint be lifted from one log and
        // dropped into another that happens to have the same Merkle root.
        let ed = Ed25519SigningKey::from_seed([0x42; 32]);
        let d = crate::test_scratch::unique("litatoli_ckpt_seq");
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(&d).unwrap();
        let path = d.join("e.jsonl");
        {
            let mut log = AppendOnlyLog::open_mode_full(
                &path,
                crate::evidence_log::LogKeys::Default {
                    mac: SigningKey::from_bytes([0xAA; 32]),
                    signer: Some(ed),
                },
                crate::evidence_log::OpenMode::Strict,
            )
            .unwrap();
            log.append_evidence("ai_inference", serde_json::json!({ "i": 0 }))
                .unwrap();
            let seen = log.read_entries();
            log.append_evidence(
                "checkpoint",
                serde_json::json!({
                    "merkle_root": checkpoint_root(&seen),
                    "through_seq": seen.last().unwrap().seq,
                    "entry_count": seen.len() as u64,
                }),
            )
            .unwrap();
        }
        let mut entries = crate::evidence_log::read_entries_raw(&path).unwrap();
        let _ = std::fs::remove_dir_all(&d);
        assert!(
            check_checkpoint(&entries, 1).is_empty(),
            "the fixture must start valid"
        );

        // Point it at a different entry: same root, wrong claim.
        entries[1].payload["through_seq"] = serde_json::json!(99);
        let errors = check_checkpoint(&entries, 1);
        assert!(
            errors.iter().any(|e| e.reason == "checkpoint_seq_mismatch"),
            "a checkpoint naming the wrong entry was accepted: {errors:?}"
        );
    }

    #[test]
    fn a_checkpoint_at_the_head_of_a_log_must_cover_nothing() {
        // A checkpoint with no entries before it commits to zero entries, so
        // `through_seq` must be 0. Claiming otherwise is a checkpoint lifted
        // from a longer log and dropped at the head of an empty one — where
        // there is nothing left to contradict it.
        //
        // This is a different branch from the one the previous test reaches:
        // there, entries precede the checkpoint and it is compared against the
        // last of them. Here there are none, and only the literal 0 is right.
        let entry = |through: u64| {
            let mut e = seed_log(
                "litatoli_head_ckpt",
                Ed25519SigningKey::from_seed([0x42; 32]),
                1,
            )
            .remove(0);
            e.evidence_type = "checkpoint".to_string();
            e.payload = serde_json::json!({
                "merkle_root": checkpoint_root(&[]),
                "through_seq": through,
                "entry_count": 0u64,
            });
            e
        };

        assert!(
            check_checkpoint(&[entry(0)], 0).is_empty(),
            "a head checkpoint covering nothing is valid"
        );
        let errors = check_checkpoint(&[entry(7)], 0);
        assert!(
            errors.iter().any(|e| e.reason == "checkpoint_seq_mismatch"),
            "a head checkpoint claiming to cover entry 7 was accepted: {errors:?}"
        );
    }

    #[test]
    fn pinned_ok_and_wrong_pin_fails() {
        let ed = Ed25519SigningKey::from_seed([0x42; 32]);
        let entries = seed_log("litatoli_verify_pinned", ed, 3);
        let pk = Ed25519SigningKey::from_seed([0x42; 32]).public_key_hex();
        let good = verify_chain(&entries, &TrustPolicy::Pinned(pk));
        assert!(good.ok, "{:?}", good.findings);
        let bad = verify_chain(&entries, &TrustPolicy::Pinned("00".repeat(32)));
        assert!(!bad.ok);
    }

    fn entry(
        seq: u64,
        sig: &str,
        evidence_type: &str,
        payload: serde_json::Value,
    ) -> EvidenceEntry {
        EvidenceEntry {
            seq,
            prev_hash: if seq == 1 {
                None
            } else {
                Some(format!("sig-{}", seq - 1))
            },
            timestamp: "2026-01-01T00:00:00Z".to_string(),
            evidence_type: evidence_type.to_string(),
            payload,
            blake3_signature: Some(sig.to_string()),
            sm3_signature: None,
            sm2_signature: None,
            sm2_pubkey: None,
            key_id: "k".to_string(),
            algorithm: "blake3-keyed".to_string(),
            ed25519_signature: None,
            ed25519_pubkey: None,
            run_id: None,
            sig_version: None,
        }
    }

    #[test]
    fn checkpoint_matches_then_detects_mutation() {
        // Two covered entries + a checkpoint committing their Merkle root.
        let covered = vec![
            entry(1, "sig-1", "ai_inference", serde_json::json!({"i": 1})),
            entry(2, "sig-2", "ai_inference", serde_json::json!({"i": 2})),
        ];
        let root = checkpoint_root(&covered);
        let cp = entry(
            3,
            "sig-3",
            "checkpoint",
            serde_json::json!({ "merkle_root": root, "through_seq": 2, "entry_count": 2 }),
        );
        let mut all = covered.clone();
        all.push(cp.clone());
        assert!(check_checkpoint(&all, 2).is_empty(), "valid checkpoint");

        // Mutate a covered entry's committed content (its blake3_signature):
        // the recomputed root no longer matches the recorded one.
        let mut mutated = all.clone();
        mutated[1].blake3_signature = Some("sig-2-TAMPERED".to_string());
        let errs = check_checkpoint(&mutated, 2);
        assert!(
            errs.iter().any(|e| e.reason == "checkpoint_root_mismatch"),
            "expected merkle mismatch, got {errs:?}"
        );

        // Wrong through_seq / entry_count are also caught.
        let mut wrong_count = all.clone();
        wrong_count[2].payload =
            serde_json::json!({ "merkle_root": root, "through_seq": 2, "entry_count": 99 });
        assert!(check_checkpoint(&wrong_count, 2)
            .iter()
            .any(|e| e.reason == "checkpoint_count_mismatch"));
    }

    #[test]
    fn registry_authorizes_rotation() {
        let ed = Ed25519SigningKey::from_seed([0x42; 32]);
        let entries = seed_log("litatoli_verify_registry", ed, 2);
        let root = Ed25519SigningKey::from_seed([0x01; 32]);
        let leaf = Ed25519SigningKey::from_seed([0x42; 32]).public_key_hex();
        let payload = KeyRegistryPayload {
            registry_version: REGISTRY_VERSION.to_string(),
            root_pubkey: root.public_key_hex(),
            issued_at: "2020-01-01T00:00:00Z".to_string(),
            keys: vec![SignerKey {
                pubkey: leaf,
                role: ROLE_EVIDENCE.to_string(),
                not_before: "2020-01-01T00:00:00Z".to_string(),
                not_after: None,
                revoked_at: None,
            }],
        };
        let reg = SignedKeyRegistry::sign(payload, &root).unwrap();
        let report = verify_chain(
            &entries,
            &TrustPolicy::Registry {
                registry: Box::new(reg),
                role: ROLE_EVIDENCE.to_string(),
            },
        );
        assert!(report.ok, "{:?}", report.findings);
    }
}

#[cfg(test)]
mod reason_contract {
    use super::*;

    /// Every code this crate can publish. A caller branches on these, so the
    /// list is the contract: adding one is a feature, changing one is a break.
    const PUBLISHED: &[&str] = &[
        "chain_broken",
        "checkpoint_count_mismatch",
        "checkpoint_malformed",
        "checkpoint_root_mismatch",
        "checkpoint_seq_mismatch",
        "legacy_commitment_malformed",
        "legacy_commitment_mismatch",
        "legacy_commitment_unsigned",
        "mac_absent",
        "mac_ambiguous",
        "seq_out_of_order",
        "signature_absent",
        "signature_incomplete",
        "signature_invalid",
        "signature_version_unknown",
        "signer_not_singular",
        "signer_untrusted",
        "suite_unknown",
    ];

    #[test]
    fn every_code_in_the_source_is_published() {
        // The failure this catches: somebody adds a check with a new code and
        // nobody writes it down, so a caller reading the list branches on a set
        // that is already incomplete — and finds out from a chain that failed
        // for a reason their gate did not know about.
        // Production code only: this module writes `Failure::new(` inside a
        // string literal to do the scanning, and a scanner that finds itself
        // reports its own scaffolding as a missing code.
        let whole = include_str!("verify.rs");
        let src = &whole[..whole.find("mod reason_contract").unwrap_or(whole.len())];
        let mut found: Vec<&str> = Vec::new();
        for (i, _) in src.match_indices("Failure::new(") {
            let rest = &src[i..];
            if let Some(open) = rest.find('"') {
                if let Some(close) = rest[open + 1..].find('"') {
                    found.push(&rest[open + 1..open + 1 + close]);
                }
            }
        }
        found.sort();
        found.dedup();
        for code in &found {
            assert!(
                PUBLISHED.contains(code),
                "{code:?} is raised but not in PUBLISHED — write it down"
            );
        }
        assert!(
            !found.is_empty(),
            "the scan found nothing; it has stopped working"
        );
    }

    #[test]
    fn codes_are_machine_readable_and_stay_that_way() {
        // Lowercase, underscores, no spaces — so a code can be a JSON key, a
        // metric label or a shell comparison without quoting rules getting in
        // the way. Same shape as the sibling licensing engine's, deliberately.
        for code in PUBLISHED {
            assert!(
                code.chars().all(|c| c.is_ascii_lowercase() || c == '_') && !code.is_empty(),
                "{code:?} is not a usable machine code"
            );
        }
    }

    #[test]
    fn a_message_never_stands_alone() {
        // The point of the change: a caller must never be forced back to
        // matching prose. Anything carrying a message carries a code.
        let f = Failure::new("chain_broken", "prev_hash mismatch");
        assert!(!f.reason.is_empty());
        assert!(!f.message.is_empty());
    }
}
