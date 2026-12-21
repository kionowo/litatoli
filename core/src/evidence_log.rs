//! Append-only, chain-linked, keyed-BLAKE3-signed JSONL evidence log.
//!
//! Every entry carries a sequence number and the signature of the preceding
//! entry so that deletions, insertions, and reordering are detectable on read.

use std::fs::OpenOptions;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom, Write};
use std::path::{Path, PathBuf};

use sha2::{Digest, Sha256};
use tracing::warn;

use crate::hasher::{Ed25519SigningKey, SigningKey, ALGORITHM_ED25519};
use crate::types::{EvidenceEntry, EvidenceError, Rfc3161Timestamp, Suite};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OpenMode {
    Strict,
    Repair,
    /// The file holds the LAST entry of a chain kept elsewhere (a database),
    /// followed by anything appended since. That entry's signatures are
    /// verified and the chain continues from its `seq` and MAC; the entries
    /// before it are not read. Fails closed like `Strict`. Verifying the whole
    /// chain stays `verify-chain`'s job.
    ContinueFromHead,
}

/// RAII exclusive or shared advisory lock over an open evidence-log file.
///
/// Serialises the open-verify-append cycle across processes and threads that
/// share the same log path. The lock is released on drop (and, as a backstop,
/// when the file is closed). Advisory locking is sufficient here because every
/// writer goes through this code path; it is not a defence against a process
/// that bypasses `AppendOnlyLog`.
///
/// The standard library's file lock: `flock` on Unix, exactly what this called
/// before, and `LockFileEx` on Windows — which `flock` through `nix` could not
/// reach, so the evidence engine did not build there at all.
pub(crate) struct FileLock<'a> {
    file: &'a std::fs::File,
}

impl<'a> FileLock<'a> {
    pub(crate) fn acquire_exclusive(file: &'a std::fs::File) -> Result<Self, EvidenceError> {
        Self::acquire(file, std::fs::File::lock)
    }

    /// Shared: any number of readers, and no writer while one holds it.
    pub(crate) fn acquire_shared(file: &'a std::fs::File) -> Result<Self, EvidenceError> {
        Self::acquire(file, std::fs::File::lock_shared)
    }

    fn acquire(
        file: &'a std::fs::File,
        lock: fn(&std::fs::File) -> std::io::Result<()>,
    ) -> Result<Self, EvidenceError> {
        loop {
            match lock(file) {
                Ok(()) => return Ok(FileLock { file }),
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(e) => return Err(EvidenceError::Io(e)),
            }
        }
    }
}

impl Drop for FileLock<'_> {
    fn drop(&mut self) {
        // Errors on unlock are not actionable: closing the file releases the
        // lock regardless.
        let _ = self.file.unlock();
    }
}

/// Best-effort fsync of a directory so a freshly-created file's directory
/// entry is durable across a crash. Opening a directory read-only and calling
/// `sync_all` is the portable way to flush directory metadata on Unix.
fn sync_parent_dir(path: &Path) {
    if let Some(parent) = path.parent() {
        let parent = if parent.as_os_str().is_empty() {
            Path::new(".")
        } else {
            parent
        };
        if let Ok(dir) = std::fs::File::open(parent) {
            let _ = dir.sync_all();
        }
    }
}

/// Structured, length-delimited signing payload for an evidence entry.
///
/// Colon-delimited concatenation is injection-prone: any field whose textual
/// representation can contain `:` (e.g. the JSON `payload`, `timestamp`, or
/// an `ed25519_pubkey`) could shift field boundaries and forge a different
/// entry's signature. Serializing this struct with `serde_json::to_vec`
/// length-delimits every field, so the signed bytes are unambiguous.
///
/// When an entry carries an Ed25519 secondary signature, `ed25519_alg` and
/// `ed25519_pubkey` are included so the chained BLAKE3 MAC authenticates the
/// public-key binding. Stripping `ed25519_pubkey` from a written entry causes
/// verification to fail because the verifier recomputes the payload using the
/// entry's stored field. Entries without Ed25519 omit those fields entirely.
#[derive(serde::Serialize)]
struct EntrySigningPayload<'a> {
    seq: u64,
    prev_hash: Option<&'a str>,
    timestamp: &'a str,
    evidence_type: &'a str,
    payload: &'a serde_json::Value,
    key_id: &'a str,
    algorithm: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ed25519_alg: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ed25519_pubkey: Option<&'a str>,
    /// The 国密 counterparts. Placed after the Ed25519 pair and skipped when
    /// absent, so a [`Suite::Default`] entry signs the exact bytes it signed
    /// before this suite existed — every log written until now still verifies.
    #[serde(skip_serializing_if = "Option::is_none")]
    sm2_alg: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    sm2_pubkey: Option<&'a str>,
    /// Correlation id (ADR-0005), lifted from `payload["run_id"]` at append.
    /// Skipped when absent, so an entry with no run_id signs to the exact same
    /// bytes as one from a chain that never used the field — the chain stays
    /// verifiable. When present it is authenticated like every other field:
    /// tampering the top-level `run_id` breaks the signature.
    #[serde(skip_serializing_if = "Option::is_none")]
    run_id: Option<&'a str>,
    /// [`SIG_VERSION_MAC_BOUND`] on an entry whose public signature covers its
    /// MAC; skipped otherwise, so a format-1 entry signs the bytes it always
    /// signed. Inside the payload both signatures cover, so neither a MAC
    /// holder nor anyone else can move an entry from one format to the other.
    #[serde(skip_serializing_if = "Option::is_none")]
    sig_version: Option<u32>,
}

/// The format of a public-key signature that covers the entry's MAC as well as
/// its content (`sig_version: 2`).
///
/// Format 1 signed the canonical payload only. The MAC is computed over that
/// same payload, so the two were parallel and neither covered the other — and
/// the MAC is the value a pinned head and a witness compare. Someone without
/// the MAC key could cut the end off a log and write the old head into the new
/// last entry's MAC field: every signature still verified and the head matched.
/// Format 2 signs [`public_signature_message`]: the payload, then the MAC.
/// The MAC is still computed over the payload alone, so nothing is circular.
pub const SIG_VERSION_MAC_BOUND: u32 = 2;

/// The `evidence_type` of a legacy commitment (FORMAT.md §2.2): a format-2
/// entry, written by the MAC holder, committing to the canonical content AND
/// the MAC of every entry before it — which binds a format-1 entry's content to
/// its position, something its own signature never did.
pub const LEGACY_COMMITMENT: &str = "legacy_commitment";

/// Domain tag opening a format-2 public-signature message.
pub const SIG_V2_DOMAIN: &str = "litatoli:entry-signature:2\n";

/// The exact bytes a public-key signature covers, for an entry of either
/// format. `None` for a `sig_version` this build does not know, or a format-2
/// entry with no MAC to bind — both are refused, never guessed.
pub fn public_signature_message(entry: &EvidenceEntry) -> Option<Vec<u8>> {
    let canonical = entry_signing_payload(entry);
    match entry.sig_version {
        None => Some(canonical.into_bytes()),
        Some(SIG_VERSION_MAC_BOUND) => Some(mac_bound_message(&canonical, entry.mac()?)),
        Some(_) => None,
    }
}

/// `SIG_V2_DOMAIN || canonical payload || LF || MAC (hex, as stored)`. The
/// canonical payload is compact JSON, which escapes every newline, so the LF
/// separates the two parts unambiguously.
fn mac_bound_message(canonical: &str, mac: &str) -> Vec<u8> {
    let mut m = Vec::with_capacity(SIG_V2_DOMAIN.len() + canonical.len() + 1 + mac.len());
    m.extend_from_slice(SIG_V2_DOMAIN.as_bytes());
    m.extend_from_slice(canonical.as_bytes());
    m.push(b'\n');
    m.extend_from_slice(mac.as_bytes());
    m
}

#[allow(clippy::too_many_arguments)]
fn signing_payload(
    seq: u64,
    prev_hash: Option<&str>,
    timestamp: &str,
    evidence_type: &str,
    payload: &serde_json::Value,
    key_id: &str,
    algorithm: &str,
    signature_pubkey: Option<&str>,
    run_id: Option<&str>,
    sig_version: Option<u32>,
) -> String {
    let suite = Suite::from_algorithm(algorithm);
    let gm = suite == Some(Suite::Gm);
    let payload = EntrySigningPayload {
        seq,
        prev_hash,
        timestamp,
        evidence_type,
        payload,
        key_id,
        algorithm,
        ed25519_alg: signature_pubkey.filter(|_| !gm).map(|_| ALGORITHM_ED25519),
        ed25519_pubkey: signature_pubkey.filter(|_| !gm),
        sm2_alg: signature_pubkey
            .filter(|_| gm)
            .map(|_| crate::gm::ALGORITHM_SM2),
        sm2_pubkey: signature_pubkey.filter(|_| gm),
        run_id,
        sig_version,
    };
    // serde_json serialization of this fully-owned struct cannot fail; fall
    // back to a structurally-distinct sentinel that will never match a valid
    // signature rather than panicking in the signing/verification hot path.
    serde_json::to_string(&payload)
        .unwrap_or_else(|_| "\u{0}signing_payload_serialization_error\u{0}".to_string())
}

/// The keys a log writes with.
///
/// A log holds one variant for its whole life. The chain links each entry to
/// the previous one's MAC, and a chain cannot have two links — so mixing
/// suites inside one log is not a configuration, it is a broken chain.
pub enum LogKeys {
    /// Keyed BLAKE3, and Ed25519 when one is provisioned.
    Default {
        mac: SigningKey,
        signer: Option<Ed25519SigningKey>,
    },
    /// HMAC-SM3, and SM2 when one is provisioned. 国密.
    Gm {
        mac: crate::gm::Sm3Mac,
        signer: Option<crate::gm::Sm2SigningKey>,
    },
}

impl LogKeys {
    /// Resolve the selected suite once for every writer and authenticated reader.
    pub fn load() -> Result<Self, EvidenceError> {
        match std::env::var("LITATOLI_SUITE").unwrap_or_default().as_str() {
            "" | "default" => Ok(Self::Default {
                mac: SigningKey::load()?,
                signer: Ed25519SigningKey::load_optional()?,
            }),
            "gm" => Ok(Self::Gm {
                mac: crate::gm::Sm3Mac::load()?,
                signer: crate::gm::Sm2SigningKey::load_optional()?,
            }),
            other => Err(EvidenceError::Other(format!(
                "LITATOLI_SUITE='{other}' is not a suite this build writes; use 'default' or 'gm'"
            ))),
        }
    }

    /// The ordinary pair, with no public-key signer.
    pub fn default_mac(mac: SigningKey) -> Self {
        LogKeys::Default { mac, signer: None }
    }

    pub fn suite(&self) -> Suite {
        match self {
            LogKeys::Default { .. } => Suite::Default,
            LogKeys::Gm { .. } => Suite::Gm,
        }
    }

    /// Which MAC key wrote an entry — the first 16 hex characters of the
    /// suite's own hash of the key.
    pub fn key_id(&self) -> &str {
        match self {
            LogKeys::Default { mac, .. } => mac.key_id(),
            LogKeys::Gm { mac, .. } => mac.key_id(),
        }
    }

    /// The public key that will travel with each entry, when a public-key
    /// signer is provisioned.
    pub fn signature_pubkey(&self) -> Option<String> {
        match self {
            LogKeys::Default { signer, .. } => signer.as_ref().map(|k| k.public_key_hex()),
            LogKeys::Gm { signer, .. } => signer.as_ref().map(|k| k.public_key_hex()),
        }
    }

    pub fn sign_mac(&self, data: &[u8]) -> String {
        match self {
            LogKeys::Default { mac, .. } => mac.sign(data),
            LogKeys::Gm { mac, .. } => mac.sign(data),
        }
    }

    pub fn verify_mac(&self, data: &[u8], signature: &str) -> bool {
        match self {
            LogKeys::Default { mac, .. } => mac.verify(data, signature),
            LogKeys::Gm { mac, .. } => mac.verify(data, signature),
        }
    }

    pub fn sign_public(&self, data: &[u8]) -> Option<String> {
        match self {
            LogKeys::Default { signer, .. } => signer.as_ref().map(|k| k.sign(data)),
            LogKeys::Gm { signer, .. } => signer.as_ref().map(|k| k.sign(data)),
        }
    }

    pub fn has_public_signer(&self) -> bool {
        match self {
            LogKeys::Default { signer, .. } => signer.is_some(),
            LogKeys::Gm { signer, .. } => signer.is_some(),
        }
    }
}

pub struct AppendOnlyLog {
    path: PathBuf,
    keys: LogKeys,
    next_seq: u64,
    last_signature: Option<String>,
    /// Opened with [`OpenMode::ContinueFromHead`]: the file's first entry is a
    /// trusted head, not seq 1.
    from_head: bool,
    /// Byte offset up to which this handle has VERIFIED the on-disk chain
    /// (full verification at open, then incrementally per append). Appends
    /// only re-verify the tail written by other writers past this offset —
    /// see `append_evidence` — so a long-lived writer is O(1) per append
    /// instead of O(log length).
    verified_offset: u64,
}

impl AppendOnlyLog {
    /// Open using the configured suite, without assuming BLAKE3.
    pub fn open_selected(path: &Path) -> Result<Self, EvidenceError> {
        Self::open_mode_full(path, LogKeys::load()?, OpenMode::Strict)
    }

    pub fn open_selected_continuing(path: &Path) -> Result<Self, EvidenceError> {
        Self::open_mode_full(path, LogKeys::load()?, OpenMode::ContinueFromHead)
    }

    /// Default open: strict (fail-closed) mode.
    ///
    /// Ed25519 is the **default** signing path for new entries: the
    /// non-repudiable public-key signature is the primary signature, with the
    /// keyed-BLAKE3 MAC kept as a secondary integrity check on the chain.
    /// The Ed25519 signer is loaded via [`Ed25519SigningKey::load`].
    pub fn open(path: &Path) -> Result<Self, EvidenceError> {
        let key = SigningKey::load()?;
        let ed = Ed25519SigningKey::load_optional()?;
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed,
            },
            OpenMode::Strict,
        )
    }

    pub fn open_strict(path: &Path) -> Result<Self, EvidenceError> {
        let key = SigningKey::load()?;
        let ed = Ed25519SigningKey::load_optional()?;
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed,
            },
            OpenMode::Strict,
        )
    }

    pub fn open_repair(path: &Path) -> Result<Self, EvidenceError> {
        let key = SigningKey::load()?;
        let ed = Ed25519SigningKey::load_optional()?;
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed,
            },
            OpenMode::Repair,
        )
    }

    /// Open with BLAKE3 and, when an Ed25519 key is configured, the secondary
    /// ed25519 signer.  Each new entry then carries an ed25519 signature plus
    /// the public key for self-contained audit; existing entries without an
    /// ed25519 signature still load without error (the field is optional in
    /// the on-disk format).  When no Ed25519 key is provisioned, the log is
    /// BLAKE3-only — the key is never auto-generated.
    pub fn open_with_ed25519(path: &Path) -> Result<Self, EvidenceError> {
        Self::open(path)
    }

    /// Open with an explicit key — strict mode.
    pub fn open_with_key(path: &Path, key: SigningKey) -> Result<Self, EvidenceError> {
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: None,
            },
            OpenMode::Strict,
        )
    }

    /// Open with explicit BLAKE3 and (optional) Ed25519 keys — strict mode.
    /// Bypasses env/file key resolution; the caller supplies the keypair. New
    /// entries carry the Ed25519 secondary signature when `ed25519_key` is
    /// `Some`. Useful for embedders (and tests) that manage keys directly.
    pub fn open_with_keys(
        path: &Path,
        key: SigningKey,
        ed25519_key: Option<Ed25519SigningKey>,
    ) -> Result<Self, EvidenceError> {
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed25519_key,
            },
            OpenMode::Strict,
        )
    }

    /// Open a 国密 log: HMAC-SM3 for the MAC, SM2 for the signature.
    ///
    /// A log is one suite or the other for its whole life. Opening an existing
    /// log with the wrong suite fails at the first entry, because its MAC does
    /// not verify under an algorithm that did not write it.
    pub fn open_with_gm_keys(
        path: &Path,
        mac: crate::gm::Sm3Mac,
        signer: Option<crate::gm::Sm2SigningKey>,
    ) -> Result<Self, EvidenceError> {
        Self::open_mode_full(path, LogKeys::Gm { mac, signer }, OpenMode::Strict)
    }

    /// Continue a chain whose LAST entry is the file's first line — see
    /// [`OpenMode::ContinueFromHead`]. Keys resolve as in [`Self::open`].
    pub fn open_continuing(path: &Path) -> Result<Self, EvidenceError> {
        let key = SigningKey::load()?;
        let ed = Ed25519SigningKey::load_optional()?;
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed,
            },
            OpenMode::ContinueFromHead,
        )
    }

    /// [`Self::open_continuing`] with explicit keys.
    pub fn open_continuing_with_keys(
        path: &Path,
        key: SigningKey,
        ed25519_key: Option<Ed25519SigningKey>,
    ) -> Result<Self, EvidenceError> {
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: ed25519_key,
            },
            OpenMode::ContinueFromHead,
        )
    }

    /// [`Self::open_continuing`] for a 国密 log.
    pub fn open_continuing_with_gm_keys(
        path: &Path,
        mac: crate::gm::Sm3Mac,
        signer: Option<crate::gm::Sm2SigningKey>,
    ) -> Result<Self, EvidenceError> {
        Self::open_mode_full(
            path,
            LogKeys::Gm { mac, signer },
            OpenMode::ContinueFromHead,
        )
    }

    /// Open with an explicit key in repair mode: truncate to last valid offset.
    pub fn open_with_key_repair(path: &Path, key: SigningKey) -> Result<Self, EvidenceError> {
        Self::open_mode_full(
            path,
            LogKeys::Default {
                mac: key,
                signer: None,
            },
            OpenMode::Repair,
        )
    }

    pub(crate) fn open_mode_full(
        path: &Path,
        keys: LogKeys,
        mode: OpenMode,
    ) -> Result<Self, EvidenceError> {
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        let existed = path.exists();
        OpenOptions::new().create(true).append(true).open(path)?;
        if !existed {
            // Make the new file's directory entry durable so a crash right
            // after the first append cannot lose the whole log.
            sync_parent_dir(path);
        }

        let from_head = mode == OpenMode::ContinueFromHead;
        let (entries, valid_offset, break_err) = read_and_verify_chain_from(path, &keys, from_head);
        match (mode, break_err.as_ref()) {
            (OpenMode::Strict | OpenMode::ContinueFromHead, Some(msg)) => {
                return Err(EvidenceError::Other(format!(
                    "chain break at line {}: {msg}",
                    entries.len() + 1
                )));
            }
            (OpenMode::Repair, Some(_msg)) => {
                if let Some(off) = valid_offset {
                    let file = OpenOptions::new().write(true).open(path)?;
                    file.set_len(off)?;
                }
            }
            _ => {}
        }

        let (next_seq, last_signature) = match entries.last() {
            Some(e) => (e.seq + 1, e.mac().map(str::to_string)),
            None => (1, None),
        };

        // Everything up to `valid_offset` has just been fully verified.
        let verified_offset = valid_offset.unwrap_or(0);

        Ok(Self {
            path: path.to_path_buf(),
            keys,
            next_seq,
            last_signature,
            from_head,
            verified_offset,
        })
    }

    pub fn append_evidence(
        &mut self,
        evidence_type: &str,
        payload: serde_json::Value,
    ) -> Result<EvidenceEntry, EvidenceError> {
        self.append_evidence_with_sync(evidence_type, payload, true)
    }

    /// Append with an explicit durability choice. `sync == true` is
    /// `append_evidence`: the entry is pushed to stable storage before
    /// returning. `sync == false` skips the per-entry `fsync` so
    /// high-frequency writers (e.g. per-inference sealing) can group-commit:
    /// the entry is fully chained and signed, but a crash may drop it (and
    /// any unsynced predecessors) until the next [`AppendOnlyLog::sync`] —
    /// callers own that boundary and must sync at session end.
    pub fn append_evidence_with_sync(
        &mut self,
        evidence_type: &str,
        payload: serde_json::Value,
        sync: bool,
    ) -> Result<EvidenceEntry, EvidenceError> {
        self.append_computed(evidence_type, sync, |_, _| Ok(payload))
    }

    /// Append a [`LEGACY_COMMITMENT`] entry over every entry before it.
    ///
    /// The entries are read through the authenticated reader — every MAC is
    /// checked with this log's key — under the same lock as the append, so the
    /// commitment covers exactly the entries it follows. Needs a public-key
    /// signer: the point is a commitment a third party can check.
    pub fn append_legacy_commitment(&mut self) -> Result<EvidenceEntry, EvidenceError> {
        if !self.keys.has_public_signer() {
            return Err(EvidenceError::Other(
                "a legacy commitment needs a public-key signer: without one nobody but the \
                 MAC holder can check it"
                    .to_string(),
            ));
        }
        self.append_computed(LEGACY_COMMITMENT, true, |log, file| {
            let (entries, _, broken) = verify_chain_in(file, &log.keys, false);
            if let Some(msg) = broken {
                return Err(EvidenceError::Other(format!(
                    "refusing to commit to entries whose MACs do not verify: {msg}"
                )));
            }
            if entries.len() as u64 + 1 != log.next_seq {
                return Err(EvidenceError::Other(
                    "the log changed while it was being read; run again".to_string(),
                ));
            }
            Ok(crate::verify::legacy_commitment_payload(&entries))
        })
    }

    /// Compute the commitment and append it under the same exclusive lock.
    pub fn append_checkpoint(&mut self) -> Result<EvidenceEntry, EvidenceError> {
        self.append_computed("checkpoint", true, |log, file| {
            let (entries, _, broken) = verify_chain_in(file, &log.keys, false);
            if let Some(msg) = broken {
                return Err(EvidenceError::Other(format!(
                    "cannot checkpoint a broken chain: {msg}"
                )));
            }
            if entries.len() as u64 + 1 != log.next_seq {
                return Err(EvidenceError::Other(
                    "the log changed while computing its checkpoint".into(),
                ));
            }
            Ok(serde_json::json!({
                "merkle_root": crate::verify::checkpoint_root(&entries),
                "through_seq": entries.last().map(|e| e.seq).unwrap_or(0),
                "entry_count": entries.len() as u64,
            }))
        })
    }

    /// The append itself: `payload` is computed under the lock, after the head
    /// has been re-derived, so it may depend on exactly the entries it follows.
    fn append_computed(
        &mut self,
        evidence_type: &str,
        sync: bool,
        payload: impl FnOnce(&Self, &std::fs::File) -> Result<serde_json::Value, EvidenceError>,
    ) -> Result<EvidenceEntry, EvidenceError> {
        // Take an exclusive advisory lock for the whole read-head → compute →
        // append cycle. `next_seq`/`last_signature` were snapshotted at open
        // time; without a lock, two processes appending to the same log both
        // write the same seq/prev_hash and permanently break the chain (and a
        // later repair truncates the other writer's valid entry). Under the
        // lock we re-read the committed tail so the entry we sign chains onto
        // whatever another writer committed since we opened.
        let file = OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(&self.path)?;
        let _guard = FileLock::acquire_exclusive(&file)?;

        // Re-derive the chain head under the lock (another appender may have
        // advanced it since our last append). Fast path: the file has not
        // grown past what this handle already verified, so the cached head is
        // authoritative and nothing is re-read. Otherwise verify ONLY the
        // tail committed since — O(entries appended by other writers), not
        // O(log length); the prefix was fully verified at open (and audit-time
        // `verify-chain` still checks the whole file end to end).
        // LITATOLI_APPEND_FULL_VERIFY=1 restores the historical full
        // re-verification of the entire log on every append.
        let full_verify = std::env::var("LITATOLI_APPEND_FULL_VERIFY")
            .map(|v| v == "1")
            .unwrap_or(false);
        if full_verify {
            let (entries, valid_off, break_err) =
                verify_chain_in(&file, &self.keys, self.from_head);
            if let Some(msg) = break_err {
                return Err(EvidenceError::Other(format!(
                    "refusing to append onto a broken chain in {}: {msg}",
                    self.path.display()
                )));
            }
            let (next_seq, last_sig) = match entries.last() {
                Some(e) => (e.seq + 1, Some(e.mac_or_empty().to_string())),
                None => (1, None),
            };
            self.next_seq = next_seq;
            self.last_signature = last_sig;
            self.verified_offset = valid_off.unwrap_or(0);
        } else {
            let len = file.metadata()?.len();
            if len < self.verified_offset {
                return Err(EvidenceError::Other(format!(
                    "evidence log {} shrank below the verified offset ({len} < {}): \
                     truncated or rotated underneath an open writer — refusing to append",
                    self.path.display(),
                    self.verified_offset
                )));
            }
            if len > self.verified_offset {
                let (next_seq, last_sig, new_off) = verify_tail_from(
                    &file,
                    &self.keys,
                    self.verified_offset,
                    self.next_seq,
                    self.last_signature.clone(),
                )
                .map_err(|msg| {
                    EvidenceError::Other(format!(
                        "refusing to append onto a broken chain in {}: {msg}",
                        self.path.display()
                    ))
                })?;
                self.next_seq = next_seq;
                self.last_signature = last_sig;
                self.verified_offset = new_off;
            }
        }
        let payload = payload(self, &file)?;
        let (seq, prev_hash) = (self.next_seq, self.last_signature.clone());

        let timestamp = crate::utils::now_iso();

        // Resolve the public key first so it can be folded into the canonical
        // MAC-authenticated payload. Without this, the signature and its key
        // would be unauthenticated optional metadata that an attacker could
        // strip without breaking the chained MAC.
        let signature_pubkey: Option<String> = self.keys.signature_pubkey();

        // Lift the correlation id (ADR-0005) out of the payload into a
        // structured, signed top-level field so a whole run is queryable
        // without a text search of the payload.
        let run_id_lifted: Option<String> = payload
            .get("run_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());

        let suite = self.keys.suite();
        // Every entry with a public signer is written in format 2: the
        // signature covers the MAC, so the head is authenticated too.
        let sig_version = signature_pubkey.as_ref().map(|_| SIG_VERSION_MAC_BOUND);
        let sig_data = signing_payload(
            seq,
            prev_hash.as_deref(),
            &timestamp,
            evidence_type,
            &payload,
            self.keys.key_id(),
            suite.algorithm(),
            signature_pubkey.as_deref(),
            run_id_lifted.as_deref(),
            sig_version,
        );
        let signature = self.keys.sign_mac(sig_data.as_bytes());
        let public = self
            .keys
            .sign_public(&mac_bound_message(&sig_data, &signature));

        // Only the suite's own fields are written. A reader looking for the
        // one it knows finds nothing rather than a value in an algorithm it
        // did not expect.
        let gm = suite == Suite::Gm;
        let entry = EvidenceEntry {
            seq,
            prev_hash,
            timestamp,
            evidence_type: evidence_type.to_string(),
            payload,
            blake3_signature: (!gm).then(|| signature.clone()),
            sm3_signature: gm.then(|| signature.clone()),
            key_id: self.keys.key_id().to_string(),
            algorithm: suite.algorithm().to_string(),
            ed25519_signature: public.clone().filter(|_| !gm),
            ed25519_pubkey: signature_pubkey.clone().filter(|_| !gm),
            sm2_signature: public.filter(|_| gm),
            sm2_pubkey: signature_pubkey.filter(|_| gm),
            run_id: run_id_lifted,
            sig_version,
        };

        let json = serde_json::to_string(&entry)
            .map_err(|e| EvidenceError::Other(format!("JSON serialization error: {e}")))?;
        // A verified last line can arrive without its '\n' (the reader accepts
        // it; an editor or a copy can strip it). Writing straight after it would
        // put two objects on one line and lose both, so the separator goes out
        // in the same write as the entry, under the lock. One buffer, one
        // write_all: a BufWriter hands an entry over its 8 KiB buffer to the
        // OS directly and its '\n' in a second write.
        let unterminated = last_byte(&file)?.is_some_and(|b| b != b'\n');
        let mut record = Vec::with_capacity(json.len() + 2);
        if unterminated {
            record.push(b'\n');
        }
        record.extend_from_slice(json.as_bytes());
        record.push(b'\n');
        (&file).write_all(&record)?;
        // Durability: push the just-signed entry to stable storage before
        // returning success. Without this the caller (and any RFC3161 stamp or
        // SaaS mirror keyed off this seq) can reference an entry that a crash
        // or power loss silently drops, and a strict reopen may find a torn
        // half-line and refuse to open. Group-committing callers
        // (`append_evidence_with_sync(.., false)`) defer this to their own
        // sync boundary — see [`AppendOnlyLog::sync`].
        if sync {
            file.sync_data().map_err(EvidenceError::Io)?;
        }

        self.next_seq = seq + 1;
        self.last_signature = Some(signature);
        // Under the exclusive lock nothing else appended: the file now ends
        // exactly with our entry, all of it verified by construction.
        self.verified_offset = file.metadata()?.len();

        Ok(entry)
    }

    /// Push all previously appended (possibly unsynced) entries to stable
    /// storage. The group-commit boundary for
    /// [`AppendOnlyLog::append_evidence_with_sync`] callers.
    pub fn sync(&self) -> Result<(), EvidenceError> {
        // Write access: Windows' FlushFileBuffers refuses a read-only handle.
        // Append mode never truncates.
        let file = OpenOptions::new().append(true).open(&self.path)?;
        file.sync_data().map_err(EvidenceError::Io)
    }

    pub fn read_entries(&self) -> Vec<EvidenceEntry> {
        read_and_verify_chain(&self.path, &self.keys)
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn keys(&self) -> &LogKeys {
        &self.keys
    }

    /// Whether this log was opened with a secondary ed25519 signer.
    pub fn has_ed25519(&self) -> bool {
        self.keys.has_public_signer()
    }

    /// Public key (hex) of the active public-key signer, if any.
    ///
    /// The name predates the second suite and is kept because callers read it;
    /// it returns the SM2 key on a GM log, not nothing.
    pub fn ed25519_pubkey_hex(&self) -> Option<String> {
        self.keys.signature_pubkey()
    }

    /// Stamp an existing entry with an RFC 3161 timestamp from `tsa_url`.
    ///
    /// The hash submitted to the TSA is `SHA-256(canonical_signing_payload)`
    /// of the entry at `seq` — this binds the timestamp to the exact bytes the
    /// entry's own signatures cover, under whichever suite wrote it: keyed
    /// BLAKE3 with Ed25519, or HMAC-SM3 with SM2.  The DER `TimeStampResp`
    /// token returned by the TSA is persisted as a sidecar file at
    /// `<log_dir>/timestamps/<seq>.tsr`.
    ///
    /// **Stub implementation**: builds a minimal `TimeStampReq` (SHA-256
    /// hashAlgorithm, 8-byte nonce, certReq = true) and POSTs it via raw
    /// HTTP/1.1.  Plain-HTTP TSA endpoints only — HTTPS TSAs are out of
    /// scope for the stub.
    /// Stamp entry `seq` with an RFC 3161 timestamp from `tsa_url`.
    ///
    /// When `ca_path` is `Some`, the response is **fully validated** against
    /// that trust anchor (message imprint + nonce echo + CMS signature + TSA
    /// certificate chain) before it is persisted — a failing token is rejected,
    /// never stored. When `ca_path` is `None`, only the structural PKIStatus is
    /// checked (the caller must have opted into an unverified stamp).
    pub fn stamp_entry(
        &self,
        seq: u64,
        tsa_url: &str,
        ca_path: Option<&Path>,
    ) -> Result<Rfc3161Timestamp, EvidenceError> {
        let entry = entry_with_seq(&self.read_entries(), seq).ok_or_else(|| {
            EvidenceError::Other(format!(
                "no entry with seq {seq} in {}",
                self.path.display()
            ))
        })?;

        let hash = entry_imprint(&entry);

        let sidecar_dir = self
            .path
            .parent()
            .map(|p| p.join("timestamps"))
            .unwrap_or_else(|| PathBuf::from("timestamps"));
        std::fs::create_dir_all(&sidecar_dir)?;

        // Delegate to the generic RFC 3161 core (also used by pimatika): it builds
        // the request, rejects a non-granted/malformed response, and — with
        // `ca_path` — fully validates the token before returning it.
        let token = request_timestamp(&hash, tsa_url, ca_path, &sidecar_dir)?;
        // Persist the token as a per-entry sidecar next to the log.
        std::fs::write(sidecar_dir.join(format!("{seq}.tsr")), &token.token_der)?;

        Ok(Rfc3161Timestamp {
            seq,
            tsa_url: token.tsa_url,
            token: token.token,
            stamped_at: token.stamped_at,
            validation: token.validation,
        })
    }
}

/// A trusted-timestamp token obtained from a TSA — the generic result of
/// [`request_timestamp`], reusable by any signing product (evidence log, pimatika
/// permit/overlay, …).
#[derive(Debug, Clone, serde::Serialize)]
pub struct TimestampToken {
    /// TSA the request was sent to.
    pub tsa_url: String,
    /// Hex-encoded DER `TimeStampResp` token.
    pub token: String,
    /// Raw DER bytes the caller should persist as a `.tsr` sidecar.
    #[serde(skip)]
    pub token_der: Vec<u8>,
    /// ISO-8601 time the stamp was requested.
    pub stamped_at: String,
    /// Assurance level (fully validated vs granted-only) — see `--tsa-ca`.
    pub validation: String,
}

/// Obtain an RFC 3161 timestamp for a 32-byte imprint from `tsa_url`.
///
/// The generic core shared across signing products. Builds the request, POSTs
/// it, rejects a non-granted or malformed response, and — when `ca_path` is
/// `Some` — FULLY validates the token (message imprint + nonce echo + CMS
/// signature + TSA certificate chain, via `openssl ts -verify`) before
/// returning it. `work_dir` holds transient files during validation. The
/// returned `token_der` is the raw DER to persist as a `.tsr` sidecar.
pub fn request_timestamp(
    hash: &[u8; 32],
    tsa_url: &str,
    ca_path: Option<&Path>,
    work_dir: &Path,
) -> Result<TimestampToken, EvidenceError> {
    let req_der = build_rfc3161_request(hash)?;
    let token_bytes = http_post_tsa(tsa_url, &req_der)?;

    // Fast structural pre-check: reject anything that is not a well-formed
    // TimeStampResp the TSA actually GRANTED.
    ensure_granted(tsa_response_status(&token_bytes)?)?;

    let validation = match ca_path {
        Some(ca) => {
            std::fs::create_dir_all(work_dir)?;
            let resp_path = work_dir.join(format!(".tsa-resp-{}.tsr", std::process::id()));
            std::fs::write(&resp_path, &token_bytes)?;
            let verdict = verify_timestamp_response(&req_der, &resp_path, ca, work_dir);
            let _ = std::fs::remove_file(&resp_path);
            verdict?;
            "verified via `openssl ts -verify`: message-imprint + nonce + CMS \
             signature + TSA certificate chain"
                .to_string()
        }
        None => "pkistatus-granted only; imprint/nonce/CMS-signature/cert-chain \
                 NOT verified — pass a trust anchor or validate the .tsr yourself \
                 with `openssl ts -verify`"
            .to_string(),
    };

    let token_hex: String = token_bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(TimestampToken {
        tsa_url: tsa_url.to_string(),
        token: token_hex,
        token_der: token_bytes,
        stamped_at: crate::utils::now_iso(),
        validation,
    })
}

/// As [`request_timestamp`], hashing `data` with SHA-256 to form the imprint.
/// Lets a caller without its own SHA-256 dependency (e.g. pimatika) timestamp
/// arbitrary bytes such as a signature value.
pub fn request_timestamp_over(
    data: &[u8],
    tsa_url: &str,
    ca_path: Option<&Path>,
    work_dir: &Path,
) -> Result<TimestampToken, EvidenceError> {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let hash: [u8; 32] = hasher.finalize().into();
    request_timestamp(&hash, tsa_url, ca_path, work_dir)
}

/// Fully validate an RFC 3161 `TimeStampResp` against a trust anchor.
///
/// Delegates to `openssl ts -verify`, the reference implementation, rather than
/// re-implementing CMS SignedData signature verification and X.509 path
/// validation in Rust — subtle bugs there would risk accepting forged tokens,
/// and this crate already executes external tools for its evidence. With the
/// original request supplied via `-queryfile`, openssl checks the message
/// imprint + nonce echo, the CMS signature, and the TSA certificate chain
/// (incl. the timeStamping EKU) against `ca_path`.
///
/// Requires the `openssl` binary at runtime; only invoked when the operator
/// passes a trust anchor.
fn verify_timestamp_response(
    req_der: &[u8],
    response_path: &Path,
    ca_path: &Path,
    work_dir: &Path,
) -> Result<(), EvidenceError> {
    let req_path = work_dir.join(format!(".tsa-request-{}.tsq", std::process::id()));
    std::fs::write(&req_path, req_der)?;
    let result = std::process::Command::new("openssl")
        .arg("ts")
        .arg("-verify")
        .arg("-queryfile")
        .arg(&req_path)
        .arg("-in")
        .arg(response_path)
        .arg("-CAfile")
        .arg(ca_path)
        .output();
    let _ = std::fs::remove_file(&req_path);
    let output = result.map_err(|e| {
        EvidenceError::Other(format!(
            "could not run `openssl ts -verify` (is the openssl binary installed?): {e}"
        ))
    })?;
    if output.status.success() {
        Ok(())
    } else {
        let stderr = String::from_utf8_lossy(&output.stderr);
        Err(EvidenceError::Other(format!(
            "RFC 3161 timestamp failed validation against the trust anchor {}: {}",
            ca_path.display(),
            stderr.trim()
        )))
    }
}

/// Wrapper preserving the old contract: valid entries only.
pub fn read_and_verify_chain(path: &Path, keys: &LogKeys) -> Vec<EvidenceEntry> {
    read_and_verify_chain_with_offset(path, keys).0
}

/// Read every well-formed JSONL entry from `path` without consulting the
/// symmetric BLAKE3 MAC key.  Intended for auditors who only hold the
/// Ed25519 public key: lets them parse the log and run public-key
/// verification without needing the local environment's signing key.
///
/// Empty lines are skipped.  The first unparseable line stops parsing
/// (consistent with the chain reader) and is surfaced as an error so the
/// caller can decide whether to treat it as tampering.
pub fn read_entries_raw(path: &Path) -> Result<Vec<EvidenceEntry>, EvidenceError> {
    let file = std::fs::File::open(path).map_err(EvidenceError::Io)?;
    // Behind any append in progress, as in `read_and_verify_chain_from`.
    let _shared = FileLock::acquire_shared(&file)?;
    let reader = BufReader::new(&file);
    let mut entries = Vec::new();
    for (i, line) in reader.lines().enumerate() {
        let line = line.map_err(EvidenceError::Io)?;
        if line.trim().is_empty() {
            continue;
        }
        let entry: EvidenceEntry = serde_json::from_str(&line)
            .map_err(|e| EvidenceError::Other(format!("unparseable line {}: {e}", i + 1)))?;
        entries.push(entry);
    }
    Ok(entries)
}

/// Recompute the canonical signing payload for a parsed entry.  Exposed so
/// public-key-only auditors can verify Ed25519 signatures without going
/// through the BLAKE3 chain reader.
/// The RFC 3161 message imprint for an entry: SHA-256 over the exact payload
/// the entry was signed over.
///
/// Split out of `stamp_entry` so it can be tested without a TSA. What a
/// timestamp covers has to be what was signed, and the way to get that wrong
/// is to rebuild the payload by hand from one suite's fields — which is what
/// `stamp_entry` did until 2026-09-20, producing an imprint over bytes nobody
/// had signed on any GM log, with no error at any point.
fn entry_imprint(entry: &EvidenceEntry) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(entry_signing_payload(entry).as_bytes());
    hasher.finalize().into()
}

pub fn entry_signing_payload(entry: &EvidenceEntry) -> String {
    signing_payload(
        entry.seq,
        entry.prev_hash.as_deref(),
        &entry.timestamp,
        &entry.evidence_type,
        &entry.payload,
        &entry.key_id,
        &entry.algorithm,
        entry.public_key(),
        entry.run_id.as_deref(),
        entry.sig_version,
    )
}

/// Extended variant returning the byte offset past the last valid entry and
/// an error message describing the first broken link, if any.
pub fn read_and_verify_chain_with_offset(
    path: &Path,
    keys: &LogKeys,
) -> (Vec<EvidenceEntry>, Option<u64>, Option<String>) {
    read_and_verify_chain_from(path, keys, false)
}

/// [`read_and_verify_chain_with_offset`], where `from_head` lets the first
/// entry be any seq with any `prev_hash` — the head of a chain whose earlier
/// entries are kept elsewhere. Its signatures are still verified, and every
/// entry after it must chain onto it.
fn read_and_verify_chain_from(
    path: &Path,
    keys: &LogKeys,
    from_head: bool,
) -> (Vec<EvidenceEntry>, Option<u64>, Option<String>) {
    let file = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) => {
            warn!("Could not open evidence log at {}: {e}", path.display());
            return (Vec::new(), Some(0), None);
        }
    };
    // Wait for an append in progress rather than read under it: Windows
    // refuses the read of a range another process has locked (os error 33),
    // which would report a sound log as broken. Never called while this
    // process holds the writer's lock — those reads use the locked handle.
    let _shared = match FileLock::acquire_shared(&file) {
        Ok(lock) => lock,
        Err(e) => return (Vec::new(), Some(0), Some(format!("io error: {e}"))),
    };
    verify_chain_in(&file, keys, from_head)
}

/// The chain check over an open handle, read from the start. Under the
/// writer's lock this must be the locked handle: Windows locks are mandatory,
/// and a second handle to the same file cannot read the locked range.
fn verify_chain_in(
    file: &std::fs::File,
    keys: &LogKeys,
    from_head: bool,
) -> (Vec<EvidenceEntry>, Option<u64>, Option<String>) {
    let mut reader = BufReader::new(file);
    if let Err(e) = reader.seek(SeekFrom::Start(0)) {
        return (Vec::new(), Some(0), Some(format!("io error: {e}")));
    }
    let mut entries = Vec::new();
    let mut expected_seq: u64 = 1;
    let mut expected_prev: Option<String> = None;
    let mut valid_bytes: u64 = 0;
    let mut break_msg: Option<String> = None;

    let mut raw = String::new();
    let mut next_line = 0usize;
    loop {
        raw.clear();
        // `consumed` is what the file holds for this line. The offset cannot be
        // rebuilt from the text: a line may end in "\r\n", "\n" or nothing, and
        // a resumed read that starts inside an entry refuses a healthy log.
        let consumed = match reader.read_line(&mut raw) {
            Ok(0) => break,
            Ok(n) => n as u64,
            Err(e) => {
                break_msg = Some(format!("io error: {e}"));
                break;
            }
        };
        let i = next_line;
        next_line += 1;
        let line = raw.trim_end_matches(['\r', '\n']);
        if line.trim().is_empty() {
            valid_bytes += consumed;
            continue;
        }

        let entry: EvidenceEntry = match serde_json::from_str(line) {
            Ok(e) => e,
            Err(e) => {
                let msg = format!("unparseable line {}: {e}", i + 1);
                warn!("{msg}");
                break_msg = Some(msg);
                break;
            }
        };

        if let Err(msg) = verify_entry_full(&entry, keys, &format!("line {}", i + 1)) {
            warn!("{msg}");
            break_msg = Some(msg);
            break;
        }

        if from_head && entries.is_empty() && entry.seq >= 1 {
            expected_seq = entry.seq;
            expected_prev = entry.prev_hash.clone();
        }

        if entry.seq != expected_seq {
            let msg = format!(
                "chain break on line {}: expected seq {}, got {}",
                i + 1,
                expected_seq,
                entry.seq
            );
            warn!("{msg}");
            break_msg = Some(msg);
            break;
        }

        if entry.prev_hash != expected_prev {
            let msg = format!("chain break on line {}: prev_hash mismatch", i + 1);
            warn!("{msg}");
            break_msg = Some(msg);
            break;
        }

        valid_bytes += consumed;
        expected_seq = entry.seq + 1;
        expected_prev = entry.mac().map(str::to_string);
        entries.push(entry);
    }
    (entries, Some(valid_bytes), break_msg)
}

/// Entry-level integrity: the BLAKE3 MAC plus Ed25519 consistency.
///
/// If the entry was written with Ed25519 enabled, both `ed25519_signature`
/// and `ed25519_pubkey` must be present and the signature must verify.
/// Partial metadata (one set, the other missing) is treated as a
/// verification failure because it indicates tampering — the BLAKE3 MAC
/// already authenticates the pubkey, but cleanly stripping both fields would
/// leave a subtly different state, and we want any inconsistency to break
/// the chain regardless. Chain-level checks (seq ordering, prev_hash
/// continuity) are the caller's job. `context` names the entry's location
/// in error messages (e.g. `line 3`).
fn verify_entry_full(entry: &EvidenceEntry, keys: &LogKeys, context: &str) -> Result<(), String> {
    if let Some(why) = keys_cannot_check(entry, keys, context) {
        return Err(why);
    }
    if !verify_entry_signature_with_key(entry, keys) {
        return Err(format!("invalid signature on {context}"));
    }
    let suite = entry.suite();
    let halves = match suite {
        Some(Suite::Gm) => (entry.sm2_signature.as_deref(), entry.sm2_pubkey.as_deref()),
        _ => (
            entry.ed25519_signature.as_deref(),
            entry.ed25519_pubkey.as_deref(),
        ),
    };
    match halves {
        (Some(sig), Some(pubkey)) => {
            let Some(data) = public_signature_message(entry) else {
                return Err(format!(
                    "{context} carries a signature format this build does not know \
                     (sig_version {:?}), or one with no MAC to bind",
                    entry.sig_version
                ));
            };
            let ok = match suite {
                Some(Suite::Gm) => crate::gm::Sm2SigningKey::verify(&data, sig, pubkey),
                _ => Ed25519SigningKey::verify(&data, sig, pubkey),
            };
            if !ok {
                return Err(format!("invalid public-key signature on {context}"));
            }
        }
        (None, None) => { /* entry carries no public-key signature — ok */ }
        _ => {
            return Err(format!(
                "incomplete signature metadata on {context}: signature and pubkey must both be present or both absent"
            ));
        }
    }
    // A record carrying the other suite's fields as well would verify under
    // two algorithms and chain under whichever a reader preferred.
    if entry.mac().is_none() {
        return Err(format!(
            "{context} carries no MAC, or carries one in both suites"
        ));
    }
    Ok(())
}

/// Incrementally verify the entries appended between `start_offset` and EOF,
/// chaining from the caller's cached head (`expected_seq`, `expected_prev`).
/// Used by `append_evidence` so a long-lived writer pays O(entries appended
/// by OTHER writers since its last append) per append instead of re-reading
/// and re-verifying the whole log (O(n²) over a session). Returns the new
/// head `(next_seq, last_signature, verified_offset)`. Any torn line, parse
/// failure, signature failure, or continuity break is an error — the caller
/// must refuse to append.
/// The file's last byte, or `None` when it is empty.
fn last_byte(file: &std::fs::File) -> std::io::Result<Option<u8>> {
    let mut reader = file;
    if file.metadata()?.len() == 0 {
        return Ok(None);
    }
    reader.seek(SeekFrom::End(-1))?;
    let mut byte = [0u8];
    reader.read_exact(&mut byte)?;
    Ok(Some(byte[0]))
}

fn verify_tail_from(
    file: &std::fs::File,
    keys: &LogKeys,
    start_offset: u64,
    mut expected_seq: u64,
    mut expected_prev: Option<String>,
) -> Result<(u64, Option<String>, u64), String> {
    let mut reader = BufReader::new(file);
    reader
        .seek(SeekFrom::Start(start_offset))
        .map_err(|e| format!("seek to offset {start_offset}: {e}"))?;

    let mut offset = start_offset;
    let mut line = String::new();
    loop {
        line.clear();
        let n = reader
            .read_line(&mut line)
            .map_err(|e| format!("io error at offset {offset}: {e}"))?;
        if n == 0 {
            break;
        }
        // An unterminated last line that parses, verifies and chains is a
        // whole entry whose '\n' is missing — the same rule as a full read, so
        // an open writer and a fresh one agree. The append then writes the
        // separator first. Anything else unterminated is a torn write.
        let terminated = line.ends_with('\n');
        let trimmed = line.trim();
        if !trimmed.is_empty() {
            let entry: EvidenceEntry = serde_json::from_str(trimmed).map_err(|e| {
                if terminated {
                    format!("unparseable entry at offset {offset}: {e}")
                } else {
                    format!("torn (unterminated) line at offset {offset}")
                }
            })?;
            verify_entry_full(&entry, keys, &format!("entry at offset {offset}"))?;
            if entry.seq != expected_seq {
                return Err(format!(
                    "chain break at offset {offset}: expected seq {expected_seq}, got {}",
                    entry.seq
                ));
            }
            if entry.prev_hash != expected_prev {
                return Err(format!(
                    "chain break at offset {offset}: prev_hash mismatch (seq {})",
                    entry.seq
                ));
            }
            expected_seq = entry.seq + 1;
            expected_prev = entry.mac().map(str::to_string);
        }
        offset += n as u64;
    }
    Ok((expected_seq, expected_prev, offset))
}

/// Why `keys` cannot check `entry` at all, when that is the reason — said
/// before the MAC is even tried.
///
/// Opening a 国密 log with the default suite's keys reported "invalid
/// signature on line 1": true, and useless. Nothing about the entry is wrong;
/// the process is configured for the other suite, and the one line that fixes
/// it (`LITATOLI_SUITE=gm`) is what the operator needs to read. A key that is
/// simply not the one that chained the log is the same kind of mistake. A MAC
/// that fails under the right suite and the right key stays "invalid
/// signature", because that one IS about the entry.
fn keys_cannot_check(entry: &EvidenceEntry, keys: &LogKeys, context: &str) -> Option<String> {
    let configured = keys.suite();
    match entry.suite() {
        None => Some(format!(
            "{context} names algorithm {:?}, which is not a suite this build verifies",
            entry.algorithm
        )),
        Some(written) if written != configured => Some(format!(
            "suite mismatch on {context}: the entry was written by the {} suite (algorithm {}), \
             and this process is configured for the {} suite (algorithm {}). A log is one suite \
             for its whole life; set LITATOLI_SUITE={} to open it",
            written.name(),
            written.algorithm(),
            configured.name(),
            configured.algorithm(),
            written.name(),
        )),
        Some(_) if entry.key_id != keys.key_id() => Some(format!(
            "MAC key mismatch on {context}: the entry was chained with key id {}, and the \
             configured {} key is {}. This is not the key that wrote this log",
            entry.key_id,
            configured.name(),
            keys.key_id()
        )),
        Some(_) => None,
    }
}

pub fn verify_entry_signature_with_key(entry: &EvidenceEntry, keys: &LogKeys) -> bool {
    // An entry written by another suite is not "invalid" so much as not ours
    // to check; either way these keys cannot confirm it.
    if entry.suite() != Some(keys.suite()) {
        return false;
    }
    if entry.key_id != keys.key_id() {
        return false;
    }
    let Some(mac) = entry.mac() else {
        return false;
    };
    let data = signing_payload(
        entry.seq,
        entry.prev_hash.as_deref(),
        &entry.timestamp,
        &entry.evidence_type,
        &entry.payload,
        &entry.key_id,
        &entry.algorithm,
        entry.public_key(),
        entry.run_id.as_deref(),
        entry.sig_version,
    );
    keys.verify_mac(data.as_bytes(), mac)
}

/// The one entry bearing `seq`, if the log has it.
///
/// A timestamp names the entry it covers. Picking a neighbour instead binds the
/// TSA's signature to the wrong evidence: both the entry and the token verify,
/// and the pair means nothing.
pub(crate) fn entry_with_seq(entries: &[EvidenceEntry], seq: u64) -> Option<EvidenceEntry> {
    entries.iter().find(|e| e.seq == seq).cloned()
}

pub fn find_entry<F>(path: &Path, predicate: F) -> Option<EvidenceEntry>
where
    F: Fn(&EvidenceEntry) -> bool,
{
    let log = match AppendOnlyLog::open(path) {
        Ok(l) => l,
        Err(_) => return None,
    };
    log.read_entries().into_iter().find(|e| predicate(e))
}

// ---------------------------------------------------------------------------
// RFC 3161 helpers — minimal DER builder + raw HTTP/1.1 POST
// ---------------------------------------------------------------------------

/// Build a DER-encoded `TimeStampReq` with SHA-256 hashAlgorithm, the given
/// 32-byte hash, an 8-byte nonce, and `certReq = TRUE`.
fn build_rfc3161_request(hash: &[u8; 32]) -> Result<Vec<u8>, EvidenceError> {
    // SHA-256 OID 2.16.840.1.101.3.4.2.1 -> 06 09 60 86 48 01 65 03 04 02 01
    const SHA256_OID: &[u8] = &[
        0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
    ];

    // AlgorithmIdentifier ::= SEQUENCE { OID, NULL }
    let mut alg_id = Vec::new();
    alg_id.extend_from_slice(SHA256_OID);
    alg_id.extend_from_slice(&[0x05, 0x00]);
    let alg_id = der_seq(&alg_id);

    // OCTET STRING (hash bytes)
    let mut hashed_msg = vec![0x04];
    hashed_msg.extend(der_len(hash.len()));
    hashed_msg.extend_from_slice(hash);

    // MessageImprint ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
    let mut imprint_inner = Vec::new();
    imprint_inner.extend_from_slice(&alg_id);
    imprint_inner.extend_from_slice(&hashed_msg);
    let imprint = der_seq(&imprint_inner);

    // version INTEGER (1)
    let version = vec![0x02, 0x01, 0x01];

    // nonce INTEGER — 8 random bytes, force MSB clear so it's positive
    let mut nonce = [0u8; 8];
    getrandom::getrandom(&mut nonce)
        .map_err(|e| EvidenceError::Other(format!("no OS entropy for the TSA nonce: {e}")))?;
    nonce[0] &= 0x7f;
    if nonce[0] == 0 {
        nonce[0] = 1;
    }
    let mut nonce_der = vec![0x02, nonce.len() as u8];
    nonce_der.extend_from_slice(&nonce);

    // certReq BOOLEAN TRUE
    let cert_req = vec![0x01, 0x01, 0xff];

    // TimeStampReq ::= SEQUENCE { version, messageImprint, nonce, certReq }
    let mut body = Vec::new();
    body.extend_from_slice(&version);
    body.extend_from_slice(&imprint);
    body.extend_from_slice(&nonce_der);
    body.extend_from_slice(&cert_req);
    Ok(der_seq(&body))
}

fn der_seq(content: &[u8]) -> Vec<u8> {
    let mut out = vec![0x30];
    out.extend(der_len(content.len()));
    out.extend_from_slice(content);
    out
}

fn der_len(len: usize) -> Vec<u8> {
    if len < 0x80 {
        vec![len as u8]
    } else if len <= 0xff {
        vec![0x81, len as u8]
    } else if len <= 0xffff {
        vec![0x82, (len >> 8) as u8, (len & 0xff) as u8]
    } else {
        vec![
            0x83,
            ((len >> 16) & 0xff) as u8,
            ((len >> 8) & 0xff) as u8,
            (len & 0xff) as u8,
        ]
    }
}

/// Read one DER TLV at `pos`, returning `(tag, content_start, content_len)`.
/// Handles short- and long-form lengths (up to 4 length bytes); rejects
/// truncation. A minimal reader — enough to walk the outer TimeStampResp
/// structure without pulling in an ASN.1 dependency.
fn read_der_tlv(buf: &[u8], pos: usize) -> Result<(u8, usize, usize), EvidenceError> {
    let bad = |m: &str| EvidenceError::Other(format!("malformed TSA response DER: {m}"));
    if pos + 2 > buf.len() {
        return Err(bad("truncated tag/length"));
    }
    let tag = buf[pos];
    let len_byte = buf[pos + 1];
    let (content_len, header_len) = if len_byte < 0x80 {
        (len_byte as usize, 2usize)
    } else {
        let num = (len_byte & 0x7f) as usize;
        if num == 0 || num > 4 {
            return Err(bad("unsupported length encoding"));
        }
        if pos + 2 + num > buf.len() {
            return Err(bad("truncated long-form length"));
        }
        let mut l = 0usize;
        for i in 0..num {
            l = (l << 8) | buf[pos + 2 + i] as usize;
        }
        (l, 2 + num)
    };
    let content_start = pos + header_len;
    if content_start + content_len > buf.len() {
        return Err(bad("length exceeds buffer"));
    }
    Ok((tag, content_start, content_len))
}

/// Extract the RFC 3161 `PKIStatus` (an integer) from a DER `TimeStampResp`.
///
/// `TimeStampResp ::= SEQUENCE { status PKIStatusInfo, ... }` and
/// `PKIStatusInfo ::= SEQUENCE { status PKIStatus (INTEGER), ... }`, so the
/// value is the first INTEGER two SEQUENCEs deep. 0 = granted, 1 =
/// grantedWithMods; anything else is a rejection/failure.
/// Accept only a PKIStatus the TSA actually granted (RFC 3161 §2.4.2):
/// `0 = granted`, `1 = grantedWithMods`. Everything else — `2 = rejection`,
/// `3 = waiting`, `4 = revocationWarning`, `5 = revocationNotification` — comes
/// with **no token**, so storing it would leave an entry claiming a timestamp
/// that no authority ever issued.
fn ensure_granted(status: u64) -> Result<(), EvidenceError> {
    if status != 0 && status != 1 {
        return Err(EvidenceError::Other(format!(
            "TSA did not grant the timestamp (PKIStatus={status}); no token issued"
        )));
    }
    Ok(())
}

fn tsa_response_status(der: &[u8]) -> Result<u64, EvidenceError> {
    let bad = |m: &str| EvidenceError::Other(format!("invalid TSA TimeStampResp: {m}"));
    let (tag, cs, _) = read_der_tlv(der, 0)?;
    if tag != 0x30 {
        return Err(bad("outer is not a SEQUENCE"));
    }
    let (tag2, cs2, _) = read_der_tlv(der, cs)?;
    if tag2 != 0x30 {
        return Err(bad("PKIStatusInfo is not a SEQUENCE"));
    }
    let (tag3, cs3, cl3) = read_der_tlv(der, cs2)?;
    if tag3 != 0x02 {
        return Err(bad("PKIStatus is not an INTEGER"));
    }
    if cl3 == 0 || cl3 > 8 {
        return Err(bad("PKIStatus integer out of range"));
    }
    let mut v = 0u64;
    for i in 0..cl3 {
        v = (v << 8) | der[cs3 + i] as u64;
    }
    Ok(v)
}

/// POST a TSA request body and return the response body.
///
/// Delegates transport to `curl`, so both `http://` and `https://` TSAs work
/// (and redirects + chunked transfer-encoding, which the previous hand-rolled
/// HTTP/1.1 client did not support, are handled). The response is not *trusted*
/// because of the transport: an RFC 3161 token authenticates via the TSA's CMS
/// signature, which [`verify_timestamp_response`] checks against a trust anchor.
/// HTTPS still adds real value — confidentiality of the imprint being stamped,
/// defense-in-depth against tampering, and access to HTTPS-only TSAs. Requires
/// the `curl` binary at runtime.
///
/// A redirect may only lead to `https://`: following one to plain http would
/// let whoever answers the first request downgrade an https TSA to clear text.
/// A TSA reached over http in the first place is unaffected unless it redirects.
fn http_post_tsa(url: &str, body: &[u8]) -> Result<Vec<u8>, EvidenceError> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};

    // Guard against curl option-injection: a `--tsa` value starting with '-'
    // (e.g. `-o/etc/cron.d/x`, `-K<file>`) would be parsed by curl as an
    // option. Require an explicit http(s) scheme, which also rejects leading '-'.
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(EvidenceError::Other(format!(
            "TSA URL must start with http:// or https:// (got {url:?})"
        )));
    }

    let mut child = Command::new("curl")
        .args([
            "-sS",        // quiet, but surface errors on stderr
            "--fail",     // non-zero exit on HTTP >= 400
            "--location", // follow redirects…
            "--proto-redir",
            "=https", // …but never to anything other than https
            "--max-time",
            "45",
            "-H",
            "Content-Type: application/timestamp-query",
            "-H",
            "Accept: application/timestamp-reply",
            "--data-binary",
            "@-", // request body from stdin
            url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| {
            EvidenceError::Other(format!(
                "could not run curl for the TSA request (is the curl binary installed?): {e}"
            ))
        })?;

    {
        let mut stdin = child
            .stdin
            .take()
            .ok_or_else(|| EvidenceError::Other("curl stdin unavailable".to_string()))?;
        stdin.write_all(body).map_err(EvidenceError::Io)?;
    } // stdin dropped → EOF, so curl finishes reading the request

    let output = child.wait_with_output().map_err(EvidenceError::Io)?;
    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(EvidenceError::Other(format!(
            "TSA request to {url} failed: {}",
            stderr.trim()
        )));
    }
    if output.stdout.is_empty() {
        return Err(EvidenceError::Other(format!(
            "TSA {url} returned an empty response"
        )));
    }
    Ok(output.stdout)
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::test_scratch::dir as scratch;

    #[test]
    fn a_log_reports_whether_it_has_a_public_key_signer_and_which_one() {
        // `has_ed25519` is how a caller knows the log is auditor-grade at all —
        // a MAC-only log cannot be verified by anyone outside the trust domain.
        // Saying yes when there is no key, or naming the wrong key, sends a
        // verifier to check a signature that was never made.
        let dir = std::env::temp_dir().join(format!("litatoli_signer_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let mac_only = AppendOnlyLog::open_with_key(
            &dir.join("mac.jsonl"),
            SigningKey::from_bytes([0xAA; 32]),
        )
        .unwrap();
        assert!(
            !mac_only.has_ed25519(),
            "a MAC-only log claimed a public-key signer"
        );
        assert_eq!(mac_only.ed25519_pubkey_hex(), None);

        let ed = Ed25519SigningKey::from_seed([0x42; 32]);
        let expected = ed.public_key_hex();
        let signed = AppendOnlyLog::open_with_keys(
            &dir.join("ed.jsonl"),
            SigningKey::from_bytes([0xAA; 32]),
            Some(ed),
        )
        .unwrap();
        assert!(signed.has_ed25519());
        assert_eq!(
            signed.ed25519_pubkey_hex().as_deref(),
            Some(expected.as_str()),
            "the log named a different key from the one it signs with"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn finding_an_entry_returns_the_matching_one_and_nothing_when_there_is_none() {
        // A lookup that always answers "not found" makes every caller behave as
        // if the evidence were absent — which reads as a missing record rather
        // than a broken search.
        //
        // `find_entry` opens through the env key resolution, so the deterministic
        // test key has to be installed first.
        crate::hasher::ensure_test_signing_key();
        let dir = std::env::temp_dir().join(format!("litatoli_find_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("e.jsonl");
        {
            let mut log =
                AppendOnlyLog::open_with_key(&path, SigningKey::from_bytes([0xAA; 32])).unwrap();
            for i in 0..3 {
                log.append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
        }

        let found = find_entry(&path, |e| e.payload["i"] == serde_json::json!(1))
            .expect("the entry is in the log");
        assert_eq!(found.seq, 2, "the wrong entry came back");
        assert!(find_entry(&path, |e| e.payload["i"] == serde_json::json!(99)).is_none());
        // A path that is not a log answers None rather than panicking.
        assert!(find_entry(&dir.join("absent.jsonl"), |_| true).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn the_full_verify_switch_rereads_the_whole_log_and_still_numbers_entries_in_order() {
        // `LITATOLI_APPEND_FULL_VERIFY=1` is the documented escape hatch back to
        // re-checking the entire log on every append. Two things must hold, and
        // neither is exercised by the default path:
        //   1. exactly "1" turns it on — a knob that fires on any value at all
        //      would silently make every append O(log length);
        //   2. the sequence continues from the last entry. This branch computes
        //      the next number itself, so it can drift from the fast path and
        //      hand two entries the same seq.
        let dir = scratch("litatoli_fullverify");
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAA; 32]);
        {
            let mut log = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
            log.append_evidence("ai_inference", serde_json::json!({ "i": 0 }))
                .unwrap();
        }

        // On, and appending twice: the numbering has to keep counting.
        crate::hasher::with_env_vars(&[("LITATOLI_APPEND_FULL_VERIFY", Some("1"))], || {
            let mut log = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
            let a = log
                .append_evidence("ai_inference", serde_json::json!({ "i": 1 }))
                .unwrap();
            let b = log
                .append_evidence("ai_inference", serde_json::json!({ "i": 2 }))
                .unwrap();
            assert_eq!(a.seq, 2, "the second entry is not seq 2");
            assert_eq!(b.seq, 3, "the third entry is not seq 3");
            assert_eq!(
                a.prev_hash.as_deref(),
                Some(
                    AppendOnlyLog::open_with_key(&path, key.clone())
                        .unwrap()
                        .read_entries()[0]
                        .mac_or_empty()
                ),
                "the chain does not link back to the entry before it"
            );
        });

        let (entries, _, err) =
            read_and_verify_chain_with_offset(&path, &LogKeys::default_mac(key.clone()));
        assert!(
            err.is_none(),
            "the log full-verify wrote is broken: {err:?}"
        );
        assert_eq!(
            entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3],
            "duplicate or skipped sequence numbers"
        );

        // The case the switch exists for: the log is tampered with *while* a
        // writer holds it open, so the break is in the prefix this handle
        // already verified and the fast path will never look at it again.
        // Opening is strict, so the corruption has to happen after the open.
        let seed_two = |p: &Path| {
            let mut log = AppendOnlyLog::open_with_key(p, key.clone()).unwrap();
            for i in 0..2 {
                log.append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
            log
        };
        let tamper = |p: &Path| {
            let text = std::fs::read_to_string(p).unwrap();
            assert!(
                text.contains("\"i\":0"),
                "the payload to corrupt is not there"
            );
            std::fs::write(p, text.replacen("\"i\":0", "\"i\":7", 1)).unwrap();
        };

        let strict_path = dir.join("broken_strict.jsonl");
        let mut held = seed_two(&strict_path);
        tamper(&strict_path);
        crate::hasher::with_env_vars(&[("LITATOLI_APPEND_FULL_VERIFY", Some("1"))], || {
            let err = held
                .append_evidence("ai_inference", serde_json::json!({ "i": 9 }))
                .expect_err("full verification appended onto a broken chain");
            assert!(err.to_string().contains("broken chain"), "{err}");
        });

        // Off for anything that is not exactly "1": the same corruption goes
        // unnoticed, because the fast path only re-reads the tail. That is the
        // trade the switch reverses — and the proof that it really is off.
        for off in [Some("0"), Some(""), Some("true"), Some("yes"), None] {
            let p = dir.join(format!("lenient_{}.jsonl", off.unwrap_or("unset")));
            let mut held = seed_two(&p);
            tamper(&p);
            let out = crate::hasher::with_env_vars(&[("LITATOLI_APPEND_FULL_VERIFY", off)], || {
                held.append_evidence("ai_inference", serde_json::json!({ "i": 9 }))
            });
            assert!(
                out.is_ok(),
                "{off:?} turned full verification on: {:?}",
                out.err()
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// The other process of `a_reader_during_another_process_append_sees_the_whole_chain`:
    /// a no-op unless that test spawned this binary to hold the writer's lock.
    #[test]
    fn hold_the_log_lock_for_another_process() {
        let Ok(path) = std::env::var("EVIDENCE_LOG_TEST_HOLD_LOG") else {
            return;
        };
        let ready = std::env::var("EVIDENCE_LOG_TEST_HOLD_READY").unwrap();
        let release = std::env::var("EVIDENCE_LOG_TEST_HOLD_RELEASE").unwrap();
        let file = OpenOptions::new()
            .read(true)
            .append(true)
            .open(&path)
            .unwrap();
        let _guard = FileLock::acquire_exclusive(&file).unwrap();
        std::fs::write(&ready, b"locked").unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !Path::new(&release).exists() && std::time::Instant::now() < deadline {
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
    }

    #[test]
    fn a_reader_during_another_process_append_sees_the_whole_chain() {
        // Windows locks are mandatory: while another process holds the
        // writer's exclusive lock, a plain read of the locked range fails
        // (os error 33). Opening, verifying or listing a log must wait for
        // the append to finish, not report a broken chain.
        let dir = scratch("litatoli_concurrent_read");
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAD; 32]);
        let mut log = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
        for n in 0..2 {
            log.append_evidence("ai_inference", serde_json::json!({ "n": n }))
                .unwrap();
        }
        let ready = dir.join("ready");
        let release = dir.join("release");
        let mut holder = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "evidence_log::tests::hold_the_log_lock_for_another_process",
                "--nocapture",
                "--test-threads=1",
            ])
            .env("EVIDENCE_LOG_TEST_HOLD_LOG", &path)
            .env("EVIDENCE_LOG_TEST_HOLD_READY", &ready)
            .env("EVIDENCE_LOG_TEST_HOLD_RELEASE", &release)
            .stdout(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        while !ready.exists() {
            assert!(
                std::time::Instant::now() < deadline,
                "the other process never took the lock"
            );
            std::thread::sleep(std::time::Duration::from_millis(20));
        }
        // The "append" ends a moment later, while this process is reading.
        let releaser = {
            let release = release.clone();
            std::thread::spawn(move || {
                std::thread::sleep(std::time::Duration::from_millis(300));
                std::fs::write(release, b"").unwrap();
            })
        };

        let keys = LogKeys::default_mac(key.clone());
        let (entries, _, err) = read_and_verify_chain_with_offset(&path, &keys);
        let raw = read_entries_raw(&path).map(|e| e.len());
        let reopened = AppendOnlyLog::open_with_key(&path, key).map(|l| l.read_entries().len());

        releaser.join().unwrap();
        let _ = std::fs::write(&release, b"");
        assert!(holder.wait().unwrap().success());
        let _ = std::fs::remove_dir_all(&dir);
        assert!(err.is_none(), "verification during the append: {err:?}");
        assert_eq!(entries.len(), 2);
        assert_eq!(raw.unwrap(), 2);
        assert_eq!(reopened.unwrap(), 2);
    }

    #[test]
    fn group_commit_reaches_its_sync_boundary() {
        // Windows' FlushFileBuffers needs write access; a read-only reopen
        // failed with os error 5 and the boundary was never reached.
        let dir = scratch("litatoli_group_sync");
        let path = dir.join("e.jsonl");
        let mut log =
            AppendOnlyLog::open_with_key(&path, SigningKey::from_bytes([0xAB; 32])).unwrap();
        for i in 0..2 {
            log.append_evidence_with_sync("ai_inference", serde_json::json!({ "i": i }), false)
                .unwrap();
        }
        log.sync().unwrap();
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_open_writer_accepts_a_whole_entry_that_lost_its_newline() {
        // A large entry whose '\n' is missing (a writer dead between two
        // writes, or an editor) is accepted by a fresh reader. A writer that
        // was already open must agree, and close the line before appending.
        let dir = scratch("litatoli_open_unterminated");
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAC; 32]);
        let mut a = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
        a.append_evidence("ai_inference", serde_json::json!({ "n": 1 }))
            .unwrap();
        let mut b = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
        b.append_evidence(
            "ai_inference",
            serde_json::json!({ "big": "x".repeat(20_000) }),
        )
        .unwrap();
        let mut bytes = std::fs::read(&path).unwrap();
        assert_eq!(bytes.pop(), Some(b'\n'));
        std::fs::write(&path, &bytes).unwrap();

        let e = a
            .append_evidence("ai_inference", serde_json::json!({ "n": 3 }))
            .unwrap();
        assert_eq!(e.seq, 3);
        let (entries, _, err) =
            read_and_verify_chain_with_offset(&path, &LogKeys::default_mac(key));
        assert!(err.is_none(), "{err:?}");
        assert_eq!(entries.len(), 3);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn two_writers_taking_turns_keep_one_unbroken_chain() {
        // Each handle remembers how far it has verified and, on the next
        // append, checks only what other writers added since. That offset is
        // counted byte by byte as the tail is read. Counted wrong, the handle
        // re-reads a prefix it already accepted, compares it against the
        // sequence number it expects NEXT, and reports a chain break in a log
        // that is perfectly sound — the product accusing its own evidence.
        let dir = scratch("litatoli_turns");
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAA; 32]);
        let mut a = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
        let mut b = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();

        // Alternate often enough that each handle repeatedly meets a tail
        // written by the other, starting from a non-zero offset.
        let mut seqs = Vec::new();
        for round in 0..4 {
            for (who, log) in [("a", &mut a), ("b", &mut b)] {
                let e = log
                    .append_evidence(
                        "ai_inference",
                        serde_json::json!({ "who": who, "round": round }),
                    )
                    .unwrap_or_else(|e| panic!("{who} refused to append in round {round}: {e}"));
                seqs.push(e.seq);
            }
        }

        assert_eq!(
            seqs,
            (1..=8).collect::<Vec<u64>>(),
            "the turns did not number 1..8"
        );
        let (entries, offset, err) =
            read_and_verify_chain_with_offset(&path, &LogKeys::default_mac(key.clone()));
        assert!(
            err.is_none(),
            "the interleaved log does not verify: {err:?}"
        );
        assert_eq!(entries.len(), 8);
        assert_eq!(
            offset,
            Some(std::fs::metadata(&path).unwrap().len()),
            "the verified offset does not reach the end of the file"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_break_in_the_tail_names_the_byte_it_starts_at() {
        // The tail check counts bytes as it reads, and that running count is
        // what the refusal reports. It is the only thing telling an operator
        // WHICH line of a large log went wrong; pointing at the wrong byte
        // sends them to an intact entry and makes the tool look wrong about a
        // log that really is corrupt.
        let dir = scratch("litatoli_tailoffset");
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAA; 32]);
        // `writer` starts at offset 0 and will meet the whole file as a tail.
        let mut writer = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
        {
            let mut other = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
            for i in 0..3 {
                other
                    .append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
        }

        // Corrupt the SECOND line, so the reported offset is the length of the
        // first one — not 0, and not the length of the file.
        let text = std::fs::read_to_string(&path).unwrap();
        let lines: Vec<&str> = text.lines().collect();
        let first_line_bytes = lines[0].len() as u64 + 1; // + '\n'
        let corrupted = lines[1].replacen("\"i\":1", "\"i\":9", 1);
        assert_ne!(corrupted, lines[1], "the payload to corrupt is not there");
        std::fs::write(
            &path,
            format!("{}\n{}\n{}\n", lines[0], corrupted, lines[2]),
        )
        .unwrap();

        let err = writer
            .append_evidence("ai_inference", serde_json::json!({ "i": 3 }))
            .expect_err("appending onto a corrupted tail must refuse");
        let msg = err.to_string();
        assert!(
            msg.contains(&format!("offset {first_line_bytes}")),
            "the refusal points at the wrong byte (expected {first_line_bytes}): {msg}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_tsa_url_that_is_not_http_is_refused_before_curl_sees_it() {
        // The URL is handed to `curl` as an argument. A value starting with
        // '-' is read by curl as an OPTION, so `-o/etc/cron.d/x` turns a
        // timestamp request into an arbitrary file write, and `-K<file>` makes
        // curl read a config the caller chose. Requiring an explicit http(s)
        // scheme is what closes that, and it has to run BEFORE curl is spawned.
        for hostile in [
            "-o/tmp/litatoli_should_not_exist",
            "-K/etc/passwd",
            "--output=/tmp/x",
            "file:///etc/passwd",
            "ftp://example.invalid/",
            "",
        ] {
            let err = match http_post_tsa(hostile, b"x") {
                Ok(_) => panic!("{hostile:?} reached curl as an argument"),
                Err(e) => e,
            };
            let msg = err.to_string();
            assert!(
                msg.contains("must start with http:// or https://"),
                "{hostile:?} was refused for the wrong reason: {msg}"
            );
        }
        assert!(
            !Path::new("/tmp/litatoli_should_not_exist").exists(),
            "curl was given the option and wrote the file"
        );

        // And the guard must not refuse everything: a plain http URL gets
        // past it (it fails later, on the connection, which is a different
        // message).
        let err = http_post_tsa("http://127.0.0.1:1/tsa", b"x")
            .expect_err("nothing is listening on port 1");
        assert!(
            !err.to_string().contains("must start with http"),
            "a valid http URL was rejected by the scheme guard: {err}"
        );
    }

    #[test]
    fn the_tsa_answer_is_returned_byte_for_byte_and_an_empty_one_is_refused() {
        // Whatever comes back is the timestamp token that gets stored next to
        // the entry. A transport that returns something OTHER than what the
        // authority sent — a constant, a truncation, an empty body treated as
        // success — seals evidence against a token no TSA ever issued.
        let body: Vec<u8> = (0..=255u8).chain(0..=255u8).collect();
        let (url, join) = serve_once(Some(body.clone()));
        let got = http_post_tsa(&url, b"request").expect("the local TSA answered");
        join.join().unwrap();
        assert_eq!(got, body, "the response was not passed through unchanged");

        // An empty 200 is not a token. Storing it would leave an entry
        // claiming a timestamp with nothing behind it.
        let (url, join) = serve_once(Some(Vec::new()));
        let err = http_post_tsa(&url, b"request").expect_err("an empty response is not a token");
        join.join().unwrap();
        assert!(err.to_string().contains("empty response"), "{err}");
    }

    /// Serve at most one HTTP/1.1 request on loopback, answering `200 OK` with
    /// `body` (or `500` when `None`), then stop. Returns the URL and the
    /// server thread's handle.
    ///
    /// The wait for a connection is **bounded**. A caller that refuses the URL
    /// before dialling — which is what several mutations of the scheme guard
    /// do — would otherwise leave this thread blocked in `accept` forever, and
    /// the whole suite hangs instead of failing. A hang in CI burns the job
    /// timeout and says nothing; a failure names the test.
    fn serve_once(body: Option<Vec<u8>>) -> (String, std::thread::JoinHandle<()>) {
        let response = match body {
            Some(b) => {
                let mut r = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/timestamp-reply\r\n\
                     Content-Length: {}\r\nConnection: close\r\n\r\n",
                    b.len()
                )
                .into_bytes();
                r.extend_from_slice(&b);
                r
            }
            None => b"HTTP/1.1 500 Internal Server Error\r\nContent-Length: 0\r\n\
                      Connection: close\r\n\r\n"
                .to_vec(),
        };
        serve_bytes_once(response)
    }

    /// [`serve_once`], answering with `response` verbatim.
    fn serve_bytes_once(response: Vec<u8>) -> (String, std::thread::JoinHandle<()>) {
        use std::io::{Read as _, Write as _};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").expect("bind loopback");
        let url = format!("http://{}/tsa", listener.local_addr().unwrap());
        listener
            .set_nonblocking(true)
            .expect("non-blocking listener");
        let join = std::thread::spawn(move || {
            let deadline = std::time::Instant::now() + std::time::Duration::from_secs(20);
            let mut sock = loop {
                match listener.accept() {
                    Ok((s, _)) => break s,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        if std::time::Instant::now() >= deadline {
                            return; // nobody dialled; let the test's assertion speak
                        }
                        std::thread::sleep(std::time::Duration::from_millis(5));
                    }
                    Err(e) => panic!("accept failed: {e}"),
                }
            };
            sock.set_nonblocking(false).expect("blocking socket");
            // Read the request head; the body length does not matter here.
            let mut buf = [0u8; 4096];
            let _ = sock.read(&mut buf);
            let _ = sock.write_all(&response);
            let _ = sock.flush();
        });
        (url, join)
    }

    #[test]
    fn a_tsa_redirect_to_plain_http_is_not_followed() {
        // The server redirects to plain http. Followed, the request — and the
        // imprint in it — would go out in clear; from an https TSA that is a
        // downgrade chosen by whoever answers. Nothing listens on port 1, so a
        // curl that followed would fail on the connection instead: the two
        // failures say different things.
        let redirect = b"HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/tsa\r\n\
                         Content-Length: 0\r\nConnection: close\r\n\r\n";
        let (url, join) = serve_bytes_once(redirect.to_vec());
        let err = http_post_tsa(&url, b"request").expect_err("the redirect must not be followed");
        join.join().unwrap();
        let msg = err.to_string().to_ascii_lowercase();
        assert!(
            msg.contains("protocol"),
            "refused for another reason: {msg}"
        );
        assert!(!msg.contains("connect"), "the redirect was followed: {msg}");
    }

    #[test]
    fn a_failing_tsa_is_an_error_not_a_silent_empty_token() {
        // curl --fail exits non-zero on HTTP >= 400. If that were ignored, the
        // error page's body would be stored as the timestamp token.
        let (url, join) = serve_once(None);
        let err = http_post_tsa(&url, b"request").expect_err("HTTP 500 is not a token");
        join.join().unwrap();
        let msg = err.to_string();
        assert!(
            msg.contains("failed"),
            "the failure is not reported as one: {msg}"
        );
    }

    #[test]
    fn blank_lines_do_not_shift_the_verified_offset() {
        // The chain reader counts bytes as it goes, and a blank line advances
        // the offset by its own length plus the newline. Counting it wrong
        // desynchronises every later entry's position, so an append that trusts
        // the offset writes over or after the wrong place.
        let dir = std::env::temp_dir().join(format!("litatoli_blank_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("e.jsonl");
        let key = SigningKey::from_bytes([0xAA; 32]);
        {
            let mut log = AppendOnlyLog::open_with_key(&path, key.clone()).unwrap();
            for i in 0..2 {
                log.append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
        }
        let clean = std::fs::read_to_string(&path).unwrap();
        let (entries, offset, err) =
            read_and_verify_chain_with_offset(&path, &LogKeys::default_mac(key.clone()));
        assert_eq!(entries.len(), 2);
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            offset,
            Some(clean.len() as u64),
            "the offset must reach the end of a clean log"
        );

        // The same log with a blank line between entries reads identically, and
        // the offset still lands on the end of the file.
        let mut with_blank = String::new();
        for (i, line) in clean.lines().enumerate() {
            if i == 1 {
                with_blank.push('\n');
            }
            with_blank.push_str(line);
            with_blank.push('\n');
        }
        std::fs::write(&path, &with_blank).unwrap();
        let (entries, offset, err) =
            read_and_verify_chain_with_offset(&path, &LogKeys::default_mac(key.clone()));
        assert_eq!(entries.len(), 2, "a blank line lost an entry");
        assert!(err.is_none(), "{err:?}");
        assert_eq!(
            offset,
            Some(with_blank.len() as u64),
            "the blank line was not counted into the verified offset"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_timestamp_request_carries_the_hash_it_asks_to_have_stamped() {
        // This request is what the TSA signs over. If the hash inside it is not
        // the one we meant, the returned token proves the existence of
        // something else at that time — a timestamp that verifies perfectly and
        // attests to nothing.
        let hash = [0x5Au8; 32];
        let req = build_rfc3161_request(&hash).unwrap();

        // Outer TimeStampReq ::= SEQUENCE
        let (tag, mut pos, len) = read_der_tlv(&req, 0).expect("the request is well-formed DER");
        assert_eq!(tag, 0x30, "the request is not a SEQUENCE");
        assert_eq!(
            pos + len,
            req.len(),
            "the outer length does not frame the body"
        );

        // version INTEGER 1
        let (tag, vs, vl) = read_der_tlv(&req, pos).unwrap();
        assert_eq!((tag, vl), (0x02, 1), "version is not a 1-byte INTEGER");
        assert_eq!(req[vs], 1, "version must be 1");
        pos = vs + vl;

        // messageImprint ::= SEQUENCE { AlgorithmIdentifier, OCTET STRING }
        let (tag, is, il) = read_der_tlv(&req, pos).unwrap();
        assert_eq!(tag, 0x30, "messageImprint is not a SEQUENCE");
        let imprint = &req[is..is + il];
        const SHA256_OID: &[u8] = &[
            0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01,
        ];
        assert!(
            imprint.windows(SHA256_OID.len()).any(|w| w == SHA256_OID),
            "the request does not name SHA-256 as the hash algorithm"
        );
        assert!(
            imprint.windows(32).any(|w| w == hash),
            "the request does not carry the hash it was given"
        );
        pos = is + il;

        // nonce INTEGER — positive, so the top bit is clear and it is non-zero.
        let (tag, ns, nl) = read_der_tlv(&req, pos).unwrap();
        assert_eq!(tag, 0x02, "nonce is not an INTEGER");
        assert!(nl > 0, "an empty nonce is no nonce");
        assert_eq!(
            req[ns] & 0x80,
            0,
            "the nonce must be positive (DER integers are signed)"
        );
        assert_ne!(
            req[ns], 0,
            "a leading zero byte is not valid DER for a positive integer"
        );
        pos = ns + nl;

        // certReq BOOLEAN TRUE — the token must come back with the TSA's cert,
        // or an offline verifier has no chain to check the signature against.
        let (tag, cs, cl) = read_der_tlv(&req, pos).unwrap();
        assert_eq!((tag, cl), (0x01, 1), "certReq is not a BOOLEAN");
        assert_eq!(req[cs], 0xff, "certReq must be TRUE");
    }

    #[test]
    fn two_requests_for_the_same_hash_carry_different_nonces() {
        // The nonce is what ties a response to THIS request. Reused, a recorded
        // response from an earlier exchange can be replayed as the answer to a
        // later one.
        let hash = [0x11u8; 32];
        let a = build_rfc3161_request(&hash).unwrap();
        let b = build_rfc3161_request(&hash).unwrap();
        assert_ne!(a, b, "two requests for the same hash are byte-identical");
    }

    #[test]
    fn every_nonce_is_a_positive_der_integer() {
        // DER INTEGER is signed two's-complement: a leading byte ≥ 0x80 makes
        // the nonce negative, and a TSA that parses it as such answers with a
        // different value than the one we will compare against. One request
        // proves nothing here — the top bit is clear half the time by luck, so
        // a check that only clears it *sometimes* passes most runs and fails
        // in production. Look at enough of them that luck is not an answer.
        let hash = [0x22u8; 32];
        for i in 0..64 {
            let req = build_rfc3161_request(&hash).unwrap();
            let start = nonce_offset(&req);
            let (tag, content, len) = read_der_tlv(&req, start).expect("nonce is a TLV");
            assert_eq!(tag, 0x02, "the nonce is not an INTEGER (request {i})");
            assert_eq!(len, 8, "the nonce is not 8 bytes (request {i})");
            let first = req[content];
            assert_eq!(
                first & 0x80,
                0,
                "nonce {i} is negative: leading byte {first:#04x}"
            );
            assert_ne!(first, 0, "nonce {i} has a redundant leading zero byte");
        }
    }

    /// Offset of the nonce TLV inside a built `TimeStampReq`: it is the third
    /// field, after `version` and `messageImprint`.
    fn nonce_offset(req: &[u8]) -> usize {
        let (_, body, _) = read_der_tlv(req, 0).expect("outer SEQUENCE");
        let (_, version_content, version_len) = read_der_tlv(req, body).expect("version");
        let (_, imprint_content, imprint_len) =
            read_der_tlv(req, version_content + version_len).expect("messageImprint");
        imprint_content + imprint_len
    }

    #[test]
    fn only_a_granted_status_yields_a_stored_timestamp() {
        // PKIStatus 2..5 come back with NO token. Accepting them would store an
        // entry that claims a timestamp no authority ever issued — the exact
        // claim the product exists to make good on.
        for granted in [0u64, 1] {
            ensure_granted(granted).unwrap_or_else(|e| panic!("status {granted} is granted: {e}"));
        }
        for refused in [2u64, 3, 4, 5, 99] {
            let err =
                ensure_granted(refused).expect_err(&format!("status {refused} is not a grant"));
            let msg = err.to_string();
            assert!(
                msg.contains(&refused.to_string()),
                "the status is not reported: {msg}"
            );
            assert!(
                msg.contains("no token"),
                "the consequence is not stated: {msg}"
            );
        }
    }

    #[test]
    fn a_timestamp_covers_the_entry_it_names_and_no_other() {
        // The seq is how a stamp is bound to its evidence. Off by one, both the
        // entry and the token still verify — and the pair proves nothing.
        let dir = scratch("litatoli_seqpick");
        let path = dir.join("e.jsonl");
        {
            let mut log =
                AppendOnlyLog::open_with_key(&path, SigningKey::from_bytes([0xAA; 32])).unwrap();
            for i in 0..3 {
                log.append_evidence("ai_inference", serde_json::json!({ "i": i }))
                    .unwrap();
            }
        }
        let entries = AppendOnlyLog::open_with_key(&path, SigningKey::from_bytes([0xAA; 32]))
            .unwrap()
            .read_entries();
        assert_eq!(entries.len(), 3);

        for seq in 1..=3u64 {
            let found =
                entry_with_seq(&entries, seq).unwrap_or_else(|| panic!("seq {seq} missing"));
            assert_eq!(found.seq, seq, "asked for {seq}, got {}", found.seq);
            assert_eq!(found.payload, entries[(seq - 1) as usize].payload);
        }
        assert!(
            entry_with_seq(&entries, 0).is_none(),
            "seq 0 does not exist"
        );
        assert!(
            entry_with_seq(&entries, 4).is_none(),
            "a stamp for a missing entry must refuse"
        );
        assert!(entry_with_seq(&[], 1).is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_der_sequence_frames_exactly_what_it_was_given() {
        // `der_seq` is the writer that `read_der_tlv` reads back. An empty
        // body, a short one and one past the short-form boundary all have to
        // frame correctly, or every structure built on it is off.
        for content in [
            vec![],
            vec![0xAA],
            vec![0xBBu8; 0x7f],
            vec![0xCCu8; 0x80],
            vec![0xDDu8; 300],
        ] {
            let seq = der_seq(&content);
            let (tag, start, len) = read_der_tlv(&seq, 0)
                .unwrap_or_else(|e| panic!("{} bytes did not frame: {e}", content.len()));
            assert_eq!(tag, 0x30, "not a SEQUENCE");
            assert_eq!(
                len,
                content.len(),
                "{} bytes framed as {len}",
                content.len()
            );
            assert_eq!(
                &seq[start..start + len],
                &content[..],
                "the content changed"
            );
            assert_eq!(start + len, seq.len(), "trailing bytes after the content");
        }
    }

    // ── DER, on bytes that arrive over the network ──────────────────────────
    //
    // A TimeStampResp comes from a remote TSA, so this parser reads input it
    // does not control. Twenty-six mutants survived in it: every length-form
    // branch, every bound check, and the shift that assembles a long-form
    // length could be changed without a test noticing.

    #[test]
    fn a_short_form_length_is_read_as_itself() {
        // Lengths under 0x80 are the byte itself, header 2 bytes.
        let der = [0x04, 0x03, 0xAA, 0xBB, 0xCC];
        assert_eq!(read_der_tlv(&der, 0).unwrap(), (0x04, 2, 3));
        // Zero-length content is legal and must not be mistaken for an error.
        assert_eq!(read_der_tlv(&[0x05, 0x00], 0).unwrap(), (0x05, 2, 0));
    }

    #[test]
    fn a_long_form_length_is_assembled_big_endian() {
        // `0x81 nn` is one length byte, `0x82 hh ll` two, and the bytes are
        // most-significant first. Assembling them the other way round, or with
        // the wrong shift, reads a 258-byte value as 513 — and then either
        // over-reads the buffer or silently truncates the token.
        let mut der = vec![0x04, 0x81, 0x80];
        der.extend(std::iter::repeat_n(0u8, 0x80));
        assert_eq!(read_der_tlv(&der, 0).unwrap(), (0x04, 3, 0x80));

        let mut der = vec![0x04, 0x82, 0x01, 0x02];
        der.extend(std::iter::repeat_n(0u8, 0x102));
        assert_eq!(read_der_tlv(&der, 0).unwrap(), (0x04, 4, 0x102));

        let mut der = vec![0x04, 0x83, 0x01, 0x00, 0x01];
        der.extend(std::iter::repeat_n(0u8, 0x10001));
        assert_eq!(read_der_tlv(&der, 0).unwrap(), (0x04, 5, 0x10001));
    }

    #[test]
    fn a_length_encoding_the_reader_does_not_support_is_refused() {
        // `0x80` is the indefinite form and `0x85`+ needs five or more length
        // bytes. Both are refused rather than guessed at — a parser that
        // guesses on a remote input is the whole problem.
        assert!(
            read_der_tlv(&[0x04, 0x80, 0x00, 0x00], 0).is_err(),
            "indefinite form"
        );
        assert!(
            read_der_tlv(&[0x04, 0x85, 1, 1, 1, 1, 1], 0).is_err(),
            "five length bytes"
        );
        // Four is the documented maximum and must still work.
        let mut der = vec![0x04, 0x84, 0x00, 0x00, 0x00, 0x01];
        der.push(0xEE);
        assert_eq!(read_der_tlv(&der, 0).unwrap(), (0x04, 6, 1));
    }

    #[test]
    fn a_truncated_response_is_refused_at_every_stage() {
        // Three separate bound checks, each one the difference between an error
        // and a panic on a slice index — on bytes a remote host chose.
        assert!(read_der_tlv(&[], 0).is_err(), "no tag at all");
        assert!(read_der_tlv(&[0x04], 0).is_err(), "tag with no length byte");
        assert!(
            read_der_tlv(&[0x04, 0x82, 0x01], 0).is_err(),
            "long form cut mid-length"
        );
        assert!(
            read_der_tlv(&[0x04, 0x05, 0xAA], 0).is_err(),
            "length exceeds the buffer"
        );
        // And a content run that ends exactly at the last byte is fine.
        assert_eq!(
            read_der_tlv(&[0x04, 0x02, 0xAA, 0xBB], 0).unwrap(),
            (0x04, 2, 2)
        );
    }

    #[test]
    fn the_short_form_stops_below_0x80_even_when_the_buffer_is_long_enough() {
        // `0x80` is the indefinite-length marker, not a length of 128. Reading
        // it as short form only shows up when the buffer is big enough to hold
        // 128 bytes — otherwise the bound check refuses it for the wrong
        // reason and the mistake stays hidden.
        let mut der = vec![0x04, 0x80];
        der.extend(std::iter::repeat_n(0u8, 200));
        assert!(
            read_der_tlv(&der, 0).is_err(),
            "0x80 was read as a length of 128 rather than the indefinite form"
        );
    }

    #[test]
    fn a_long_form_length_may_end_exactly_at_the_last_byte() {
        // `04 81 00` is a zero-length OCTET STRING written in long form: the
        // length bytes finish at the end of the buffer and there is no content
        // to follow. Refusing it turns a legal, if unusual, encoding into a
        // malformed-response error.
        assert_eq!(read_der_tlv(&[0x04, 0x81, 0x00], 0).unwrap(), (0x04, 3, 0));
    }

    #[test]
    fn a_tlv_can_be_read_from_a_position_other_than_zero() {
        // The status walk reads nested structures by offset. An off-by-one in
        // the position arithmetic reads the neighbouring byte as a tag.
        let der = [0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x07];
        assert_eq!(read_der_tlv(&der, 2).unwrap(), (0x30, 4, 3));
        assert_eq!(read_der_tlv(&der, 4).unwrap(), (0x02, 6, 1));
    }

    #[test]
    fn the_length_encoder_and_the_reader_agree_on_every_boundary() {
        // `der_len` writes what `read_der_tlv` reads. They are separate
        // implementations of one format, so the boundaries between forms —
        // 0x7f/0x80, 0xff/0x100, 0xffff/0x10000 — are where they can drift
        // apart without either looking wrong on its own.
        for len in [0usize, 1, 0x7f, 0x80, 0xff, 0x100, 0xffff, 0x10000] {
            let mut der = vec![0x04];
            der.extend(der_len(len));
            der.extend(std::iter::repeat_n(0u8, len));
            let (tag, start, content_len) = read_der_tlv(&der, 0)
                .unwrap_or_else(|e| panic!("length {len} did not round-trip: {e}"));
            assert_eq!(tag, 0x04);
            assert_eq!(content_len, len, "length {len} read back wrong");
            assert_eq!(start + content_len, der.len(), "length {len} framed wrong");
        }
    }

    #[test]
    fn a_status_that_is_not_a_granted_one_is_reported_as_it_is() {
        // 0 granted, 1 grantedWithMods, anything else a refusal. The caller
        // decides what to do; this must report the number it was given rather
        // than collapse it.
        let resp = |status: u8| vec![0x30, 0x05, 0x30, 0x03, 0x02, 0x01, status];
        for s in [0u8, 1, 2, 5] {
            assert_eq!(tsa_response_status(&resp(s)).unwrap(), s as u64);
        }
        // A multi-byte status is assembled big-endian, like any other integer.
        assert_eq!(
            tsa_response_status(&[0x30, 0x06, 0x30, 0x04, 0x02, 0x02, 0x01, 0x02]).unwrap(),
            0x0102
        );
    }

    #[test]
    fn a_response_that_is_not_a_timestamp_response_is_refused() {
        // Each structural expectation is a separate check, and each is the
        // difference between reading a status and reading whatever byte
        // happens to sit at that offset.
        assert!(
            tsa_response_status(&[0x04, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00]).is_err(),
            "outer not a SEQUENCE"
        );
        assert!(
            tsa_response_status(&[0x30, 0x05, 0x04, 0x03, 0x02, 0x01, 0x00]).is_err(),
            "inner not a SEQUENCE"
        );
        assert!(
            tsa_response_status(&[0x30, 0x05, 0x30, 0x03, 0x04, 0x01, 0x00]).is_err(),
            "status not an INTEGER"
        );
        assert!(
            tsa_response_status(&[0x30, 0x04, 0x30, 0x02, 0x02, 0x00]).is_err(),
            "empty INTEGER"
        );
        // An integer wider than u64 must be refused, not truncated.
        let wide = [
            0x30, 0x0d, 0x30, 0x0b, 0x02, 0x09, 1, 2, 3, 4, 5, 6, 7, 8, 9,
        ];
        assert!(tsa_response_status(&wide).is_err(), "9-byte integer");
        // Eight bytes is the documented maximum and must still parse.
        let max = [0x30, 0x0c, 0x30, 0x0a, 0x02, 0x08, 0, 0, 0, 0, 0, 0, 0, 42];
        assert_eq!(tsa_response_status(&max).unwrap(), 42);
    }

    #[test]
    fn test_tsa_response_status_granted_and_rejection() {
        // TimeStampResp SEQ { PKIStatusInfo SEQ { INTEGER status } }
        assert_eq!(
            tsa_response_status(&[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x00]).unwrap(),
            0, // granted
        );
        assert_eq!(
            tsa_response_status(&[0x30, 0x05, 0x30, 0x03, 0x02, 0x01, 0x02]).unwrap(),
            2, // rejection
        );
    }

    #[test]
    fn test_tsa_response_status_rejects_malformed() {
        assert!(tsa_response_status(&[0x02, 0x01, 0x00]).is_err()); // not a SEQUENCE
        assert!(tsa_response_status(&[0x30, 0x03, 0x02, 0x01]).is_err()); // truncated INTEGER
        assert!(tsa_response_status(&[]).is_err()); // empty
    }

    #[test]
    fn test_verify_timestamp_response_against_fixtures() {
        // Real, signed TimeStampResp blobs from a throwaway openssl TSA
        // (core/tests/fixtures/rfc3161). Full RFC 3161 validation must accept
        // only the genuine granted response against its own CA.
        if std::process::Command::new("openssl")
            .arg("version")
            .output()
            .is_err()
        {
            eprintln!("skipping: openssl binary not available");
            return;
        }
        let fx = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/rfc3161");
        let req = std::fs::read(fx.join("req.tsq")).unwrap();
        let ca = fx.join("ca.crt");
        let other_ca = fx.join("other_ca.crt");
        let work = std::env::temp_dir().join(format!("litatoli-tsa-{}", std::process::id()));
        std::fs::create_dir_all(&work).unwrap();

        // Genuine granted response against its own CA → accepted.
        verify_timestamp_response(&req, &fx.join("granted.tsr"), &ca, &work)
            .expect("granted response must validate against its CA");
        // Response for a DIFFERENT imprint/nonce → rejected.
        assert!(
            verify_timestamp_response(&req, &fx.join("mismatch.tsr"), &ca, &work).is_err(),
            "a response for a different imprint must be rejected"
        );
        // Tampered signature → rejected.
        assert!(
            verify_timestamp_response(&req, &fx.join("tampered.tsr"), &ca, &work).is_err(),
            "a tampered token must be rejected"
        );
        // Genuine response but WRONG trust anchor → rejected.
        assert!(
            verify_timestamp_response(&req, &fx.join("granted.tsr"), &other_ca, &work).is_err(),
            "validation against the wrong CA must fail"
        );

        std::fs::remove_dir_all(&work).ok();
    }

    fn test_key() -> SigningKey {
        SigningKey::from_bytes([0xAA; 32])
    }

    #[test]
    fn append_and_read_back() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_log_v2");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entry = log
            .append_evidence("test", serde_json::json!({"key": "value"}))
            .unwrap();

        assert_eq!(entry.seq, 1);
        assert!(entry.prev_hash.is_none());
        assert_eq!(entry.algorithm, Suite::Default.algorithm());
        assert_eq!(entry.key_id, test_key().key_id());
        assert!(!entry.mac_or_empty().is_empty());

        let entries = log.read_entries();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].evidence_type, "test");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn run_id_is_lifted_from_payload_signed_and_tamper_evident() {
        let dir = crate::test_scratch::unique("litatoli_run_id_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        // A payload carrying run_id lifts it to the structured top-level field.
        let e1 = log
            .append_evidence(
                "egress",
                serde_json::json!({"run_id": "RUN-42", "target": "x"}),
            )
            .unwrap();
        assert_eq!(e1.run_id.as_deref(), Some("RUN-42"));
        // A payload without run_id leaves it absent — old entries are unaffected.
        let e2 = log
            .append_evidence("plain", serde_json::json!({"no": "corr"}))
            .unwrap();
        assert_eq!(e2.run_id, None);

        // Reopening re-verifies the whole chain: the signed bytes are consistent.
        let reopened = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = reopened.read_entries();
        assert_eq!(entries[0].run_id.as_deref(), Some("RUN-42"));
        assert!(verify_entry_signature_with_key(
            &entries[0],
            &LogKeys::default_mac(test_key())
        ));

        // The lifted run_id is SIGNED: tampering it breaks verification.
        let mut tampered = entries[0].clone();
        tampered.run_id = Some("RUN-EVIL".to_string());
        assert!(!verify_entry_signature_with_key(
            &tampered,
            &LogKeys::default_mac(test_key())
        ));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn chain_linkage_across_entries() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_chain");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();

        let e1 = log
            .append_evidence("first", serde_json::json!({"i": 1}))
            .unwrap();
        let e2 = log
            .append_evidence("second", serde_json::json!({"i": 2}))
            .unwrap();
        let e3 = log
            .append_evidence("third", serde_json::json!({"i": 3}))
            .unwrap();

        assert_eq!(e1.seq, 1);
        assert_eq!(e2.seq, 2);
        assert_eq!(e3.seq, 3);
        assert!(e1.prev_hash.is_none());
        assert_eq!(e2.prev_hash.as_deref(), Some(e1.mac_or_empty()));
        assert_eq!(e3.prev_hash.as_deref(), Some(e2.mac_or_empty()));

        let entries = log.read_entries();
        assert_eq!(entries.len(), 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn tampered_entry_breaks_chain() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_tamper_v2");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        log.append_evidence("test", serde_json::json!({"key": "value"}))
            .unwrap();
        log.append_evidence("test2", serde_json::json!({"key": "value2"}))
            .unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let tampered = contents.replace(r#""key":"value"#, r#""key":"TAMPERED"#);
        std::fs::write(&log_path, tampered).unwrap();

        let log2 = AppendOnlyLog::open_with_key_repair(&log_path, test_key()).unwrap();
        let entries = log2.read_entries();
        assert_eq!(entries.len(), 0, "tampered entry should break the chain");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn deleted_entry_breaks_chain() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_delete");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        log.append_evidence("a", serde_json::json!(1)).unwrap();
        log.append_evidence("b", serde_json::json!(2)).unwrap();
        log.append_evidence("c", serde_json::json!(3)).unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        let without_middle = format!("{}\n{}\n", lines[0], lines[2]);
        std::fs::write(&log_path, without_middle).unwrap();

        let log2 = AppendOnlyLog::open_with_key_repair(&log_path, test_key()).unwrap();
        let entries = log2.read_entries();
        assert_eq!(entries.len(), 1);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn reordered_entries_detected() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_reorder");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        log.append_evidence("a", serde_json::json!(1)).unwrap();
        log.append_evidence("b", serde_json::json!(2)).unwrap();

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        let swapped = format!("{}\n{}\n", lines[1], lines[0]);
        std::fs::write(&log_path, swapped).unwrap();

        let log2 = AppendOnlyLog::open_with_key_repair(&log_path, test_key()).unwrap();
        let entries = log2.read_entries();
        assert_eq!(entries.len(), 0);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn wrong_key_rejects_all_entries() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_wrongkey");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        log.append_evidence("test", serde_json::json!({"x": 1}))
            .unwrap();

        let other_key = SigningKey::from_bytes([0xBB; 32]);
        let log2 = AppendOnlyLog::open_with_key_repair(&log_path, other_key).unwrap();
        let entries = log2.read_entries();
        assert_eq!(entries.len(), 0, "wrong key should reject all entries");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn signature_deterministic() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_determ");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        let p1 = dir.join("a.jsonl");
        let p2 = dir.join("b.jsonl");
        let mut l1 = AppendOnlyLog::open_with_key(&p1, test_key()).unwrap();
        let mut l2 = AppendOnlyLog::open_with_key(&p2, test_key()).unwrap();

        let payload = serde_json::json!({"k": "v"});
        let e1 = l1.append_evidence("t", payload.clone()).unwrap();
        let e2 = l2.append_evidence("t", payload).unwrap();

        assert_eq!(e1.key_id, e2.key_id);
        assert_eq!(e1.algorithm, e2.algorithm);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn resume_after_reopen() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_resume");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
            log.append_evidence("a", serde_json::json!(1)).unwrap();
            log.append_evidence("b", serde_json::json!(2)).unwrap();
        }
        {
            let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
            let e3 = log.append_evidence("c", serde_json::json!(3)).unwrap();
            assert_eq!(e3.seq, 3);
            assert!(e3.prev_hash.is_some());
        }

        let log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = log.read_entries();
        assert_eq!(entries.len(), 3);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn strict_open_fails_on_corrupted_middle() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_strict");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
            log.append_evidence("a", serde_json::json!(1)).unwrap();
            log.append_evidence("b", serde_json::json!(2)).unwrap();
            log.append_evidence("c", serde_json::json!(3)).unwrap();
        }
        // Corrupt middle line
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        let tampered = format!("{}\n{}\n{}\n", lines[0], "not-json-at-all", lines[2]);
        std::fs::write(&log_path, tampered).unwrap();

        let result = AppendOnlyLog::open_with_key(&log_path, test_key());
        assert!(result.is_err(), "strict open must fail on chain break");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn repair_mode_truncates_and_allows_append() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_repair");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
            log.append_evidence("a", serde_json::json!(1)).unwrap();
            log.append_evidence("b", serde_json::json!(2)).unwrap();
            log.append_evidence("c", serde_json::json!(3)).unwrap();
        }
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        let tampered = format!("{}\n{}\n{}\n", lines[0], "not-json", lines[2]);
        std::fs::write(&log_path, tampered).unwrap();

        let mut log = AppendOnlyLog::open_with_key_repair(&log_path, test_key()).unwrap();
        let entries = log.read_entries();
        assert_eq!(entries.len(), 1);
        log.append_evidence("d", serde_json::json!(4)).unwrap();
        drop(log);

        let log2 = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = log2.read_entries();
        assert_eq!(entries.len(), 2);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn interleaved_writers_share_one_chain() {
        // Two long-lived handles on the same log alternate appends. Each
        // append must re-derive the head from the tail the OTHER writer
        // committed (incremental verify path) and keep one unbroken chain.
        let dir = crate::test_scratch::unique("litatoli_evidence_test_interleave");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut a = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let mut b = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();

        for i in 0..4u64 {
            let ea = a
                .append_evidence("from_a", serde_json::json!({ "i": i }))
                .unwrap();
            assert_eq!(ea.seq, i * 2 + 1);
            let eb = b
                .append_evidence("from_b", serde_json::json!({ "i": i }))
                .unwrap();
            assert_eq!(eb.seq, i * 2 + 2);
        }

        // The full chain must verify end to end.
        let (entries, _off, break_err) =
            read_and_verify_chain_with_offset(&log_path, &LogKeys::default_mac(test_key()));
        assert!(break_err.is_none(), "chain broken: {break_err:?}");
        assert_eq!(entries.len(), 8);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn append_refuses_truncated_log() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_truncated");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        log.append_evidence("a", serde_json::json!(1)).unwrap();
        log.append_evidence("b", serde_json::json!(2)).unwrap();

        // Truncate below the writer's verified offset (rotation/tamper).
        let len = std::fs::metadata(&log_path).unwrap().len();
        let f = OpenOptions::new().write(true).open(&log_path).unwrap();
        f.set_len(len / 2).unwrap();

        let err = log.append_evidence("c", serde_json::json!(3)).unwrap_err();
        assert!(
            format!("{err}").contains("shrank below the verified offset"),
            "got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn append_refuses_corrupted_foreign_tail() {
        // Writer A appends, then the tail written after A's verified offset
        // is corrupted in place (same length). A's next append must verify
        // that foreign tail and refuse.
        let dir = crate::test_scratch::unique("litatoli_evidence_test_foreign_tail");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut a = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        a.append_evidence("a", serde_json::json!(1)).unwrap();

        // Another writer appends one entry…
        let mut b = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        b.append_evidence("b", serde_json::json!(2)).unwrap();

        // …which is then corrupted in place, keeping the byte length equal so
        // only verification (not a length check) can catch it.
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let corrupted = contents.replacen("\"from\":", "\"fro m\":", 1); // no-op if absent
        let corrupted = if corrupted == contents {
            // Flip one hex char inside the LAST entry's signature.
            let mut lines: Vec<String> = contents.lines().map(String::from).collect();
            let last = lines.last_mut().unwrap();
            let pos = last.rfind("\"blake3_signature\":\"").unwrap() + 20;
            let ch = if &last[pos..pos + 1] == "a" { "b" } else { "a" };
            last.replace_range(pos..pos + 1, ch);
            lines.join("\n") + "\n"
        } else {
            corrupted
        };
        assert_eq!(
            corrupted.len(),
            contents.len(),
            "corruption must preserve length"
        );
        std::fs::write(&log_path, corrupted).unwrap();

        let err = a.append_evidence("c", serde_json::json!(3)).unwrap_err();
        assert!(
            format!("{err}").contains("refusing to append onto a broken chain"),
            "got: {err}"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    /// A writer that keeps its chain elsewhere hands over only the last entry,
    /// and the entry it gets back chains onto the whole chain.
    #[test]
    fn continuing_from_the_head_extends_the_whole_chain() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_continue_head");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let full = dir.join("full.jsonl");
        let mut log = open_with_test_keys(&full);
        for i in 0..5 {
            log.append_evidence("e", serde_json::json!(i)).unwrap();
        }
        let lines: Vec<String> = std::fs::read_to_string(&full)
            .unwrap()
            .lines()
            .map(str::to_string)
            .collect();

        let head = dir.join("head.jsonl");
        std::fs::write(&head, format!("{}\n", lines.last().unwrap())).unwrap();
        let ed = Ed25519SigningKey::from_seed([0x55; 32]);
        let mut cont =
            AppendOnlyLog::open_continuing_with_keys(&head, test_key(), Some(ed)).unwrap();
        let next = cont.append_evidence("e", serde_json::json!(5)).unwrap();
        assert_eq!(next.seq, 6);

        // The new line, put after the five, is a chain that verifies whole.
        let new_line = std::fs::read_to_string(&head)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .to_string();
        std::fs::write(&full, format!("{}\n{new_line}\n", lines.join("\n"))).unwrap();
        let (entries, _, broken) = read_and_verify_chain_with_offset(
            &full,
            &LogKeys::Default {
                mac: test_key(),
                signer: None,
            },
        );
        assert!(broken.is_none(), "{broken:?}");
        assert_eq!(entries.len(), 6);
        std::fs::remove_dir_all(&dir).ok();
    }

    /// The head is not taken on trust: its signatures are checked.
    #[test]
    fn a_tampered_head_is_refused() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_bad_head");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let full = dir.join("full.jsonl");
        let mut log = open_with_test_keys(&full);
        for i in 0..3 {
            log.append_evidence("e", serde_json::json!(i)).unwrap();
        }
        let last = std::fs::read_to_string(&full)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .replace("\"seq\":3", "\"seq\":30");
        assert!(last.contains("\"seq\":30"), "{last}");
        let head = dir.join("head.jsonl");
        std::fs::write(&head, format!("{last}\n")).unwrap();
        let ed = Ed25519SigningKey::from_seed([0x55; 32]);
        assert!(AppendOnlyLog::open_continuing_with_keys(&head, test_key(), Some(ed)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Without the mode, a lone head is still a broken chain.
    #[test]
    fn a_lone_head_is_refused_by_the_ordinary_open() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_lone_head");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let full = dir.join("full.jsonl");
        let mut log = open_with_test_keys(&full);
        for i in 0..3 {
            log.append_evidence("e", serde_json::json!(i)).unwrap();
        }
        let last = std::fs::read_to_string(&full)
            .unwrap()
            .lines()
            .last()
            .unwrap()
            .to_string();
        let head = dir.join("head.jsonl");
        std::fs::write(&head, format!("{last}\n")).unwrap();
        let ed = Ed25519SigningKey::from_seed([0x55; 32]);
        assert!(AppendOnlyLog::open_with_keys(&head, test_key(), Some(ed)).is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Build an `AppendOnlyLog` opened with both BLAKE3 and a deterministic
    /// Ed25519 signer, bypassing env/file resolution.
    fn open_with_test_keys(path: &Path) -> AppendOnlyLog {
        let ed = Ed25519SigningKey::from_seed([0x55; 32]);
        AppendOnlyLog::open_mode_full(
            path,
            LogKeys::Default {
                mac: test_key(),
                signer: Some(ed),
            },
            OpenMode::Strict,
        )
        .unwrap()
    }

    #[test]
    fn stripped_ed25519_pubkey_breaks_chain() {
        // Removing `ed25519_pubkey` from a written entry must fail
        // verification — the public key is part of the BLAKE3-authenticated
        // payload, so dropping it makes the recomputed payload diverge.
        let dir = crate::test_scratch::unique("litatoli_evidence_test_strip_pubkey");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = open_with_test_keys(&log_path);
            log.append_evidence("a", serde_json::json!(1)).unwrap();
        }

        // Strip the ed25519_pubkey field from the line.
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let mut entry: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        entry.as_object_mut().unwrap().remove("ed25519_pubkey");
        let tampered = format!("{}\n", serde_json::to_string(&entry).unwrap());
        std::fs::write(&log_path, tampered).unwrap();

        let result = AppendOnlyLog::open_with_key(&log_path, test_key());
        assert!(
            result.is_err(),
            "stripping ed25519_pubkey must invalidate the chained BLAKE3 MAC"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn stripped_ed25519_signature_breaks_chain() {
        // Removing only the `ed25519_signature` (leaving `ed25519_pubkey`
        // in place) must also fail — partial Ed25519 metadata indicates
        // tampering and is treated as a verification error.
        let dir = crate::test_scratch::unique("litatoli_evidence_test_strip_sig");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = open_with_test_keys(&log_path);
            log.append_evidence("a", serde_json::json!(1)).unwrap();
        }

        let contents = std::fs::read_to_string(&log_path).unwrap();
        let mut entry: serde_json::Value = serde_json::from_str(contents.trim()).unwrap();
        entry.as_object_mut().unwrap().remove("ed25519_signature");
        let tampered = format!("{}\n", serde_json::to_string(&entry).unwrap());
        std::fs::write(&log_path, tampered).unwrap();

        let result = AppendOnlyLog::open_with_key(&log_path, test_key());
        assert!(result.is_err(), "partial ed25519 metadata must be rejected");

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn concurrent_appends_keep_chain_intact() {
        // C4 regression: multiple writers appending to the same log under the
        // exclusive flock must serialise and produce ONE valid chain with no
        // duplicated seq / prev_hash. Without locking, writers snapshot the
        // same head at open and each write seq=N, permanently breaking it.
        let dir = crate::test_scratch::unique("litatoli_evidence_test_concurrent");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        // Ensure the file exists so every handle opens cleanly, then build the
        // handles sequentially (no open-time contention — we are exercising
        // append serialisation specifically).
        let n_threads = 8;
        let per_thread = 5;
        let mut handles: Vec<AppendOnlyLog> = (0..n_threads)
            .map(|_| AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap())
            .collect();

        std::thread::scope(|scope| {
            for (t, mut log) in handles.drain(..).enumerate() {
                scope.spawn(move || {
                    for i in 0..per_thread {
                        log.append_evidence("concurrent", serde_json::json!({"thread": t, "i": i}))
                            .unwrap();
                    }
                });
            }
        });

        // Strict reopen must succeed (no chain break) and see every entry with
        // strictly increasing, gap-free seqs.
        let log = AppendOnlyLog::open_with_key(&log_path, test_key()).unwrap();
        let entries = log.read_entries();
        assert_eq!(entries.len(), n_threads * per_thread);
        for (idx, entry) in entries.iter().enumerate() {
            assert_eq!(entry.seq, (idx as u64) + 1, "seq must be gap-free");
        }

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn read_entries_raw_does_not_need_blake3_key() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_raw_read");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        {
            let mut log = open_with_test_keys(&log_path);
            log.append_evidence("a", serde_json::json!(1)).unwrap();
            log.append_evidence("b", serde_json::json!(2)).unwrap();
        }

        let entries = read_entries_raw(&log_path).unwrap();
        assert_eq!(entries.len(), 2);
        assert!(entries[0].ed25519_signature.is_some());
        assert!(entries[0].ed25519_pubkey.is_some());

        // Public-key verification works using only the embedded pubkey.
        for entry in &entries {
            let data = public_signature_message(entry).expect("a known format");
            assert!(Ed25519SigningKey::verify(
                &data,
                entry.ed25519_signature.as_deref().unwrap(),
                entry.ed25519_pubkey.as_deref().unwrap(),
            ));
        }

        std::fs::remove_dir_all(&dir).ok();
    }
}

/// A 国密 log, end to end: written, chained, verified, and refused where it
/// should be.
#[cfg(test)]
mod gm_log {
    use super::*;
    use crate::gm::{Sm2SigningKey, Sm3Mac};
    use crate::verify::{verify_chain, TrustPolicy};

    fn scratch(name: &str) -> std::path::PathBuf {
        let d = crate::test_scratch::dir(&format!("gm_log_{name}"));
        d.join("evidence.jsonl")
    }

    fn write(path: &std::path::Path, n: u64) {
        let mut log = AppendOnlyLog::open_with_gm_keys(
            path,
            Sm3Mac::from_bytes([0x11; 32]),
            Some(Sm2SigningKey::from_bytes(&[0x22; 32]).unwrap()),
        )
        .expect("open");
        for i in 0..n {
            log.append_evidence("test", serde_json::json!({ "i": i }))
                .expect("append");
        }
    }

    /// What a timestamp covers must be what the entry was signed over.
    ///
    /// `stamp_entry` hashes the entry's signing payload and sends that imprint
    /// to the TSA. It used to build the payload by passing
    /// `entry.ed25519_pubkey`, which a GM entry does not have: the payload came
    /// back carrying neither key, so the TSA stamped bytes nobody had signed,
    /// and the token could never be tied back to the entry. Nothing failed —
    /// the stamp was issued and stored — which is why this is a test and not a
    /// panic.
    #[test]
    fn a_gm_entry_is_stamped_over_the_payload_it_was_signed_over() {
        let p = scratch("stamp_payload");
        write(&p, 1);
        let entry = &read_entries_raw(&p).expect("read")[0];

        let canonical = entry_signing_payload(entry);
        assert!(
            canonical.contains("\"sm2_pubkey\""),
            "a GM entry signs over its SM2 key: {canonical}"
        );

        // The shape the defect produced: the Ed25519 field read directly, which
        // is None on a GM entry, so neither key reaches the payload.
        let defective = signing_payload(
            entry.seq,
            entry.prev_hash.as_deref(),
            &entry.timestamp,
            &entry.evidence_type,
            &entry.payload,
            &entry.key_id,
            &entry.algorithm,
            entry.ed25519_pubkey.as_deref(),
            entry.run_id.as_deref(),
            entry.sig_version,
        );
        assert!(!defective.contains("\"sm2_pubkey\""));
        assert_ne!(
            canonical, defective,
            "the two payloads must differ, or this test proves nothing"
        );

        // The assertion that bites: the imprint stamp_entry sends is the one
        // over the signed payload, not the one over the rebuilt payload.
        let mut wrong = Sha256::new();
        wrong.update(defective.as_bytes());
        let wrong: [u8; 32] = wrong.finalize().into();
        let mut right = Sha256::new();
        right.update(canonical.as_bytes());
        let right: [u8; 32] = right.finalize().into();

        assert_eq!(entry_imprint(entry), right);
        assert_ne!(entry_imprint(entry), wrong);
    }

    #[test]
    fn a_gm_log_carries_only_its_own_suite_s_fields() {
        let p = scratch("fields");
        write(&p, 2);
        let entries = read_entries_raw(&p).expect("read");
        assert_eq!(entries.len(), 2);
        for e in &entries {
            assert_eq!(e.algorithm, "hmac-sm3");
            assert_eq!(e.suite(), Some(Suite::Gm));
            assert!(e.sm3_signature.is_some());
            assert!(e.sm2_signature.is_some());
            assert!(e.sm2_pubkey.is_some());
            // A reader looking for the field it knows gets nothing, rather
            // than a value in an algorithm it did not expect.
            assert!(e.blake3_signature.is_none());
            assert!(e.ed25519_signature.is_none());
            assert!(e.ed25519_pubkey.is_none());
        }
        // The chain links on the SM3 MAC, because that is this log's MAC.
        assert_eq!(entries[1].prev_hash.as_deref(), entries[0].mac());
    }

    #[test]
    fn a_gm_log_verifies_against_its_pinned_sm2_signer() {
        let p = scratch("verify");
        write(&p, 3);
        let entries = read_entries_raw(&p).expect("read");
        let pk = Sm2SigningKey::from_bytes(&[0x22; 32])
            .unwrap()
            .public_key_hex();
        let report = verify_chain(&entries, &TrustPolicy::Pinned(pk));
        assert!(report.ok, "{:?}", report.findings);
        assert_eq!(report.ed25519_signed, 3, "three signed entries");
    }

    #[test]
    fn an_edited_payload_breaks_a_gm_entry() {
        let p = scratch("tamper");
        write(&p, 2);
        let mut entries = read_entries_raw(&p).expect("read");
        entries[0].payload = serde_json::json!({ "i": 99 });
        let pk = Sm2SigningKey::from_bytes(&[0x22; 32])
            .unwrap()
            .public_key_hex();
        let report = verify_chain(&entries, &TrustPolicy::Pinned(pk));
        assert!(!report.ok);
        assert!(report.findings[0]
            .errors
            .iter()
            .any(|f| f.reason == "signature_invalid"));
    }

    /// The reason a log is one suite for its whole life: reopening it with the
    /// other suite's keys cannot continue the chain, and must say so rather
    /// than append a link nothing joins.
    #[test]
    fn a_gm_log_cannot_be_continued_with_the_other_suite() {
        let p = scratch("mixing");
        write(&p, 1);
        let opened =
            AppendOnlyLog::open_with_key(&p, crate::hasher::SigningKey::from_bytes([9; 32]));
        let err = match opened {
            Ok(_) => panic!("a default-suite writer must refuse this log"),
            Err(e) => format!("{e}"),
        };
        assert!(err.contains("chain break"), "unexpected message: {err}");
    }

    #[test]
    fn an_entry_carrying_both_macs_is_refused() {
        let p = scratch("both");
        write(&p, 1);
        let mut entries = read_entries_raw(&p).expect("read");
        entries[0].blake3_signature = Some("whatever".to_string());
        assert!(entries[0].mac().is_none(), "two MACs name no single value");
        let report = verify_chain(&entries, &TrustPolicy::Unpinned);
        assert!(!report.ok);
        assert!(report.findings[0]
            .errors
            .iter()
            .any(|f| f.reason == "mac_ambiguous"));
    }

    #[test]
    fn an_algorithm_this_build_does_not_know_is_named_not_guessed() {
        let p = scratch("unknown");
        write(&p, 1);
        let mut entries = read_entries_raw(&p).expect("read");
        entries[0].algorithm = "sm9-whatever".to_string();
        let report = verify_chain(&entries, &TrustPolicy::Unpinned);
        assert!(!report.ok);
        assert!(report.findings[0]
            .errors
            .iter()
            .any(|f| f.reason == "suite_unknown"));
    }

    #[test]
    fn a_gm_checkpoint_uses_the_head_advanced_by_another_writer() {
        let p = scratch("checkpoint_interleaving");
        let open = || {
            AppendOnlyLog::open_with_gm_keys(
                &p,
                crate::gm::Sm3Mac::from_bytes([0x11; 32]),
                Some(Sm2SigningKey::from_bytes(&[0x22; 32]).unwrap()),
            )
            .unwrap()
        };
        let mut first = open();
        let mut second = open();
        second
            .append_evidence("test", serde_json::json!({}))
            .unwrap();
        let checkpoint = first.append_checkpoint().unwrap();
        assert_eq!(checkpoint.payload["entry_count"], 1);
        assert_eq!(checkpoint.payload["through_seq"], 1);
        let entries = read_entries_raw(&p).unwrap();
        let report = verify_chain(
            &entries,
            &TrustPolicy::Pinned(
                Sm2SigningKey::from_bytes(&[0x22; 32])
                    .unwrap()
                    .public_key_hex(),
            ),
        );
        assert!(report.ok, "{:?}", report.findings);
    }
}
