//! Trust anchor + signed key registry.
//!
//! v1 pins the auditor to a single leaf Ed25519 key (`--expected-pubkey`).
//! That does not survive key rotation and forces every relying party to track
//! every signer key. This module adds one level of indirection: a **root**
//! key (the trust anchor, e.g. `litatoli-root-ed25519`) signs a **registry**
//! that lists the authorized signer keys, each with a validity window. An
//! auditor then pins only the root; the verifier accepts an entry iff its
//! signing key is present in a registry signed by that root AND was valid at
//! the entry's timestamp.
//!
//! No new crypto: the registry is signed with the same Ed25519 primitive as
//! evidence entries and permits (`crate::hasher::Ed25519SigningKey`). The
//! canonical bytes are sorted-key JSON of the payload, so the signature is
//! independent of field/serialization order.
//!
//! Time handling: all timestamps are the ISO-8601 UTC form produced by
//! [`crate::utils::now_iso`] (`YYYY-MM-DDTHH:MM:SSZ`), for which lexicographic
//! comparison equals chronological comparison. Malformed timestamps are
//! rejected (fail-closed) rather than silently treated as min/max.

use serde::{Deserialize, Serialize};

use crate::hasher::Ed25519SigningKey;

/// Registry schema version.
pub const REGISTRY_VERSION: &str = "1";

/// Default role string for keys that sign evidence-log entries.
pub const ROLE_EVIDENCE: &str = "evidence";
/// Default role string for keys that sign permits.
pub const ROLE_PERMIT: &str = "permit";

#[derive(Debug, thiserror::Error)]
pub enum TrustError {
    #[error("registry signature invalid")]
    RegistrySignatureInvalid,
    #[error("registry root {found} does not match pinned trust anchor {pinned}")]
    RootMismatch { found: String, pinned: String },
    #[error("registry schema: {0}")]
    Schema(String),
    #[error("malformed timestamp '{0}' (expected YYYY-MM-DDTHH:MM:SSZ)")]
    BadTimestamp(String),
    #[error("key {pubkey} not authorized by the registry for role '{role}'")]
    KeyNotAuthorized { pubkey: String, role: String },
    #[error("key {pubkey} was not valid at {at}: {reason}")]
    KeyNotValidAt {
        pubkey: String,
        at: String,
        reason: String,
    },
    #[error("serialize registry: {0}")]
    Serialize(String),
}

/// One authorized signer key with its validity window.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct SignerKey {
    /// Compressed Ed25519 public key, hex (64 chars).
    pub pubkey: String,
    /// What this key is authorized to sign (`evidence`, `permit`, …). A key may
    /// appear more than once with different roles if it signs several kinds.
    pub role: String,
    /// Inclusive start of validity (ISO-8601 UTC).
    pub not_before: String,
    /// Inclusive end of validity (ISO-8601 UTC). `None` = no expiry.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub not_after: Option<String>,
    /// Revocation instant (ISO-8601 UTC). Entries signed at or after this are
    /// rejected even if within `[not_before, not_after]`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub revoked_at: Option<String>,
}

/// The signed part of a registry.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct KeyRegistryPayload {
    pub registry_version: String,
    /// The trust anchor: the root public key that signs this registry. It is
    /// self-declared here so the document is self-describing, but an auditor
    /// MUST compare it against an out-of-band pinned value — a registry that
    /// vouches for its own root proves nothing on its own.
    pub root_pubkey: String,
    pub issued_at: String,
    pub keys: Vec<SignerKey>,
}

/// A registry plus the root's signature over its canonical bytes.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedKeyRegistry {
    pub payload: KeyRegistryPayload,
    /// Ed25519 signature (hex) by `payload.root_pubkey` over the canonical
    /// bytes of `payload`.
    pub signature: String,
}

/// Validate that `ts` is the exact `YYYY-MM-DDTHH:MM:SSZ` UTC form. Only this
/// shape is produced by the stack; anything else is rejected so a malformed
/// window can't silently pass a comparison.
fn valid_iso(ts: &str) -> bool {
    let b = ts.as_bytes();
    if b.len() != 20 {
        return false;
    }
    // positions of separators
    for (i, &c) in b.iter().enumerate() {
        let ok = match i {
            4 | 7 => c == b'-',
            10 => c == b'T',
            13 | 16 => c == b':',
            19 => c == b'Z',
            _ => c.is_ascii_digit(),
        };
        if !ok {
            return false;
        }
    }
    true
}

/// Chronological `a <= b` for two same-format ISO-8601 UTC timestamps.
/// Lexicographic comparison is chronological for this fixed shape.
fn iso_le(a: &str, b: &str) -> Result<bool, TrustError> {
    if !valid_iso(a) {
        return Err(TrustError::BadTimestamp(a.to_string()));
    }
    if !valid_iso(b) {
        return Err(TrustError::BadTimestamp(b.to_string()));
    }
    Ok(a <= b)
}

impl KeyRegistryPayload {
    /// Canonical signing bytes: sorted-key JSON of the payload. `serde_json`'s
    /// object map is sorted by default (no `preserve_order`), so round-tripping
    /// through `Value` yields deterministic, order-independent bytes.
    pub fn canonical_bytes(&self) -> Result<Vec<u8>, TrustError> {
        let value = serde_json::to_value(self).map_err(|e| TrustError::Serialize(e.to_string()))?;
        serde_json::to_vec(&value).map_err(|e| TrustError::Serialize(e.to_string()))
    }

    fn validate_schema(&self) -> Result<(), TrustError> {
        if self.registry_version != REGISTRY_VERSION {
            return Err(TrustError::Schema(format!(
                "registry_version must be '{REGISTRY_VERSION}', got '{}'",
                self.registry_version
            )));
        }
        if self.root_pubkey.trim().len() != 64 {
            return Err(TrustError::Schema(
                "root_pubkey must be 64 hex chars".into(),
            ));
        }
        if !valid_iso(&self.issued_at) {
            return Err(TrustError::BadTimestamp(self.issued_at.clone()));
        }
        for k in &self.keys {
            if k.pubkey.trim().len() != 64 {
                return Err(TrustError::Schema(format!(
                    "key pubkey must be 64 hex chars: '{}'",
                    k.pubkey
                )));
            }
            if k.role.trim().is_empty() {
                return Err(TrustError::Schema("key role must be non-empty".into()));
            }
            if !valid_iso(&k.not_before) {
                return Err(TrustError::BadTimestamp(k.not_before.clone()));
            }
            if let Some(na) = &k.not_after {
                if !valid_iso(na) {
                    return Err(TrustError::BadTimestamp(na.clone()));
                }
                // not_before must not be after not_after.
                if !iso_le(&k.not_before, na)? {
                    return Err(TrustError::Schema(format!(
                        "key {} has not_before {} after not_after {}",
                        k.pubkey, k.not_before, na
                    )));
                }
            }
            if let Some(rv) = &k.revoked_at {
                if !valid_iso(rv) {
                    return Err(TrustError::BadTimestamp(rv.clone()));
                }
            }
        }
        Ok(())
    }
}

impl SignedKeyRegistry {
    /// Sign a payload with the root key. The payload's `root_pubkey` MUST equal
    /// the signing key's public key — a registry that names a different root
    /// than the one signing it is a configuration error, refused here.
    pub fn sign(
        payload: KeyRegistryPayload,
        root_key: &Ed25519SigningKey,
    ) -> Result<Self, TrustError> {
        payload.validate_schema()?;
        let root_hex = root_key.public_key_hex();
        if !payload.root_pubkey.eq_ignore_ascii_case(&root_hex) {
            return Err(TrustError::Schema(format!(
                "payload.root_pubkey ({}) != signing root key ({root_hex})",
                payload.root_pubkey
            )));
        }
        let bytes = payload.canonical_bytes()?;
        let signature = root_key.sign(&bytes);
        Ok(Self { payload, signature })
    }

    /// Verify the registry against a pinned trust anchor (root public key,
    /// hex). Checks schema, that the declared root matches the pin, and that
    /// the signature verifies under the root. This does NOT consult any key
    /// material beyond the pinned root — it is the auditor path.
    pub fn verify(&self, pinned_root: &str) -> Result<(), TrustError> {
        self.payload.validate_schema()?;
        let pinned = pinned_root.trim();
        if !self.payload.root_pubkey.eq_ignore_ascii_case(pinned) {
            return Err(TrustError::RootMismatch {
                found: self.payload.root_pubkey.clone(),
                pinned: pinned.to_string(),
            });
        }
        let bytes = self.payload.canonical_bytes()?;
        if !Ed25519SigningKey::verify(&bytes, &self.signature, &self.payload.root_pubkey) {
            return Err(TrustError::RegistrySignatureInvalid);
        }
        Ok(())
    }

    /// After [`SignedKeyRegistry::verify`], check that `leaf_pubkey` is
    /// authorized for `role` and was valid at instant `at` (ISO-8601 UTC).
    /// Rotation is expressed here: several keys with the same role and
    /// non-overlapping (or overlapping) windows all authorize entries within
    /// their own validity.
    pub fn authorizes_at(&self, leaf_pubkey: &str, role: &str, at: &str) -> Result<(), TrustError> {
        let leaf = leaf_pubkey.trim().to_ascii_lowercase();
        let rows: Vec<&SignerKey> = self
            .payload
            .keys
            .iter()
            .filter(|k| k.pubkey.eq_ignore_ascii_case(&leaf) && k.role == role)
            .collect();
        if rows.is_empty() {
            return Err(TrustError::KeyNotAuthorized {
                pubkey: leaf,
                role: role.to_string(),
            });
        }
        // A revocation belongs to the key in this role, not to one row of it.
        // Every row is read before any window is accepted: when this returned
        // on the first row whose window held, a key listed twice — a valid row,
        // then the same key revoked — stayed authorised, and the outcome
        // depended on the order of the rows. The earliest revocation at or
        // before `at` decides.
        let mut revoked: Option<&str> = None;
        for k in &rows {
            if let Some(rv) = &k.revoked_at {
                if iso_le(rv, at)? && revoked.is_none_or(|r| rv.as_str() < r) {
                    revoked = Some(rv);
                }
            }
        }
        if let Some(rv) = revoked {
            return Err(TrustError::KeyNotValidAt {
                pubkey: leaf,
                at: at.to_string(),
                reason: format!("key revoked at {rv}"),
            });
        }
        for k in &rows {
            // not_before <= at
            if !iso_le(&k.not_before, at)? {
                continue;
            }
            // at <= not_after (if set)
            if let Some(na) = &k.not_after {
                if !iso_le(at, na)? {
                    continue;
                }
            }
            return Ok(());
        }
        Err(TrustError::KeyNotValidAt {
            pubkey: leaf,
            at: at.to_string(),
            reason: "outside every validity window for this role".into(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn root() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([0x01; 32])
    }

    fn leaf_a() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([0x0a; 32])
    }

    fn leaf_b() -> Ed25519SigningKey {
        Ed25519SigningKey::from_seed([0x0b; 32])
    }

    fn base_payload(keys: Vec<SignerKey>) -> KeyRegistryPayload {
        KeyRegistryPayload {
            registry_version: REGISTRY_VERSION.to_string(),
            root_pubkey: root().public_key_hex(),
            issued_at: "2026-01-01T00:00:00Z".to_string(),
            keys,
        }
    }

    #[test]
    fn sign_verify_roundtrip_and_pin() {
        let reg = SignedKeyRegistry::sign(
            base_payload(vec![SignerKey {
                pubkey: leaf_a().public_key_hex(),
                role: ROLE_EVIDENCE.to_string(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: None,
                revoked_at: None,
            }]),
            &root(),
        )
        .unwrap();
        // Correct pin.
        reg.verify(&root().public_key_hex()).unwrap();
        // Wrong pin fails.
        let err = reg.verify(&leaf_b().public_key_hex()).unwrap_err();
        assert!(matches!(err, TrustError::RootMismatch { .. }), "{err:?}");
    }

    #[test]
    fn sign_rejects_root_mismatch() {
        // payload.root_pubkey names leaf_b but we sign with root -> refused.
        let mut p = base_payload(vec![]);
        p.root_pubkey = leaf_b().public_key_hex();
        let err = SignedKeyRegistry::sign(p, &root()).unwrap_err();
        assert!(matches!(err, TrustError::Schema(_)), "{err:?}");
    }

    #[test]
    fn tampered_registry_fails_signature() {
        let mut reg = SignedKeyRegistry::sign(
            base_payload(vec![SignerKey {
                pubkey: leaf_a().public_key_hex(),
                role: ROLE_EVIDENCE.to_string(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: None,
                revoked_at: None,
            }]),
            &root(),
        )
        .unwrap();
        // Add a key AFTER signing (privilege escalation attempt).
        reg.payload.keys.push(SignerKey {
            pubkey: leaf_b().public_key_hex(),
            role: ROLE_EVIDENCE.to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: None,
            revoked_at: None,
        });
        let err = reg.verify(&root().public_key_hex()).unwrap_err();
        assert!(
            matches!(err, TrustError::RegistrySignatureInvalid),
            "{err:?}"
        );
    }

    #[test]
    fn authorizes_within_window_only() {
        let reg = SignedKeyRegistry::sign(
            base_payload(vec![SignerKey {
                pubkey: leaf_a().public_key_hex(),
                role: ROLE_EVIDENCE.to_string(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: Some("2026-06-30T23:59:59Z".to_string()),
                revoked_at: None,
            }]),
            &root(),
        )
        .unwrap();
        reg.verify(&root().public_key_hex()).unwrap();
        let pk = leaf_a().public_key_hex();
        // inside
        reg.authorizes_at(&pk, ROLE_EVIDENCE, "2026-03-15T12:00:00Z")
            .unwrap();
        // before not_before
        assert!(reg
            .authorizes_at(&pk, ROLE_EVIDENCE, "2025-12-31T23:59:59Z")
            .is_err());
        // after not_after
        assert!(reg
            .authorizes_at(&pk, ROLE_EVIDENCE, "2026-07-01T00:00:00Z")
            .is_err());
        // wrong role
        assert!(reg
            .authorizes_at(&pk, ROLE_PERMIT, "2026-03-15T12:00:00Z")
            .is_err());
        // unknown key
        assert!(reg
            .authorizes_at(
                &leaf_b().public_key_hex(),
                ROLE_EVIDENCE,
                "2026-03-15T12:00:00Z"
            )
            .is_err());
    }

    #[test]
    fn rotation_overlapping_windows() {
        // Key A valid Jan–Jun, key B valid Jun onward (overlap in June).
        let reg = SignedKeyRegistry::sign(
            base_payload(vec![
                SignerKey {
                    pubkey: leaf_a().public_key_hex(),
                    role: ROLE_EVIDENCE.to_string(),
                    not_before: "2026-01-01T00:00:00Z".to_string(),
                    not_after: Some("2026-06-30T23:59:59Z".to_string()),
                    revoked_at: None,
                },
                SignerKey {
                    pubkey: leaf_b().public_key_hex(),
                    role: ROLE_EVIDENCE.to_string(),
                    not_before: "2026-06-01T00:00:00Z".to_string(),
                    not_after: None,
                    revoked_at: None,
                },
            ]),
            &root(),
        )
        .unwrap();
        reg.verify(&root().public_key_hex()).unwrap();
        let a = leaf_a().public_key_hex();
        let b = leaf_b().public_key_hex();
        // March: only A
        reg.authorizes_at(&a, ROLE_EVIDENCE, "2026-03-01T00:00:00Z")
            .unwrap();
        assert!(reg
            .authorizes_at(&b, ROLE_EVIDENCE, "2026-03-01T00:00:00Z")
            .is_err());
        // June (overlap): both
        reg.authorizes_at(&a, ROLE_EVIDENCE, "2026-06-15T00:00:00Z")
            .unwrap();
        reg.authorizes_at(&b, ROLE_EVIDENCE, "2026-06-15T00:00:00Z")
            .unwrap();
        // August: only B
        assert!(reg
            .authorizes_at(&a, ROLE_EVIDENCE, "2026-08-01T00:00:00Z")
            .is_err());
        reg.authorizes_at(&b, ROLE_EVIDENCE, "2026-08-01T00:00:00Z")
            .unwrap();
    }

    #[test]
    fn revocation_rejects_after_instant() {
        let reg = SignedKeyRegistry::sign(
            base_payload(vec![SignerKey {
                pubkey: leaf_a().public_key_hex(),
                role: ROLE_EVIDENCE.to_string(),
                not_before: "2026-01-01T00:00:00Z".to_string(),
                not_after: None,
                revoked_at: Some("2026-05-01T00:00:00Z".to_string()),
            }]),
            &root(),
        )
        .unwrap();
        reg.verify(&root().public_key_hex()).unwrap();
        let a = leaf_a().public_key_hex();
        // before revocation: ok
        reg.authorizes_at(&a, ROLE_EVIDENCE, "2026-04-30T00:00:00Z")
            .unwrap();
        // at/after revocation: rejected
        let err = reg
            .authorizes_at(&a, ROLE_EVIDENCE, "2026-05-01T00:00:00Z")
            .unwrap_err();
        assert!(matches!(err, TrustError::KeyNotValidAt { .. }), "{err:?}");
    }

    #[test]
    fn malformed_timestamp_rejected() {
        let mut p = base_payload(vec![SignerKey {
            pubkey: leaf_a().public_key_hex(),
            role: ROLE_EVIDENCE.to_string(),
            not_before: "2026-1-1".to_string(), // malformed
            not_after: None,
            revoked_at: None,
        }]);
        p.issued_at = "2026-01-01T00:00:00Z".to_string();
        let err = SignedKeyRegistry::sign(p, &root()).unwrap_err();
        assert!(matches!(err, TrustError::BadTimestamp(_)), "{err:?}");
    }

    fn row(revoked_at: Option<&str>) -> SignerKey {
        SignerKey {
            pubkey: leaf_a().public_key_hex(),
            role: ROLE_EVIDENCE.to_string(),
            not_before: "2026-01-01T00:00:00Z".to_string(),
            not_after: None,
            revoked_at: revoked_at.map(str::to_string),
        }
    }

    /// A key listed twice for one role — once valid, once revoked — is revoked
    /// whatever the order of the two rows.
    #[test]
    fn revocation_wins_over_a_duplicate_valid_row_in_either_order() {
        let revoked = Some("2026-05-01T00:00:00Z");
        for keys in [vec![row(None), row(revoked)], vec![row(revoked), row(None)]] {
            let reg = SignedKeyRegistry::sign(base_payload(keys), &root()).unwrap();
            let a = leaf_a().public_key_hex();
            reg.authorizes_at(&a, ROLE_EVIDENCE, "2026-04-30T00:00:00Z")
                .unwrap();
            let err = reg
                .authorizes_at(&a, ROLE_EVIDENCE, "2026-06-01T00:00:00Z")
                .unwrap_err();
            assert!(
                matches!(&err, TrustError::KeyNotValidAt { reason, .. } if reason.contains("revoked")),
                "{err:?}"
            );
        }
    }

    /// Of two revocations, the earlier one decides.
    #[test]
    fn the_earliest_revocation_decides() {
        let reg = SignedKeyRegistry::sign(
            base_payload(vec![
                row(Some("2026-07-01T00:00:00Z")),
                row(Some("2026-05-01T00:00:00Z")),
            ]),
            &root(),
        )
        .unwrap();
        let err = reg
            .authorizes_at(
                &leaf_a().public_key_hex(),
                ROLE_EVIDENCE,
                "2026-06-01T00:00:00Z",
            )
            .unwrap_err();
        assert!(
            matches!(&err, TrustError::KeyNotValidAt { reason, .. } if reason.contains("2026-05-01")),
            "{err:?}"
        );
    }
}
