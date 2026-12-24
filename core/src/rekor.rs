//! Rekor / Sigstore public transparency log — public anchoring backend.
//!
//! This is the *public-log* alternative to the self-hosted / managed witness
//! in [`crate::witness`]. The producer publishes checkpoint heads to Rekor.
//! Rekor's index can be queried for matching entries, but its result does not
//! prove that the returned list is complete or that a matching head is latest.
//!
//! ## Why this backend has a different shape
//!
//! A Rekor `dsse` entry stores only **hashes** (`payloadHash`, `envelopeHash`)
//! plus a SET (Signed Entry Timestamp) — never
//! the head content. So it cannot return a signed [`WitnessedHead`] the way a
//! [`Witness`](crate::witness::Witness) does. The client can compare **hash +
//! ordering reported by the index**, but this is not a freshness proof:
//!
//! 1. Each submitted head is an in-toto Statement whose single `subject.digest`
//!    is a **stable per-workload anchor** = `SHA-256("litatoli-head-witness\0" ‖
//!    workload_id)`. Rekor indexes entries by their subject digests, so this
//!    anchor lets an auditor ask the index for heads for that workload with one
//!    hash query — without needing the producer's key to be
//!    indexed (Rekor does not index dsse verifier keys reliably).
//! 2. The entry with the **highest `logIndex` returned by the searchable index**
//!    is only the highest *reported* head for the workload. It is not proof of
//!    the latest head, because the index response is not authenticated.
//! 3. The auditor recomputes the bundle head's `payloadHash` (deterministic —
//!    canonical Statement bytes) and compares it with entries the index
//!    returned. These comparisons are observations about that returned set
//!    only; they cannot establish freshness, rollback, or non-inclusion.
//!
//! ## Trust model — the log's key, not us and not the connection
//!
//! For each entry the auditor relies on, the log's **SET** is verified
//! (ECDSA-P256 over the canonical `{body,integratedTime,logID,logIndex}`) with
//! the log's public key (`GET /api/v1/log/publicKey`). The auditor may **pin the
//! log's key fingerprint** (its `logID` — the SHA-256 of the log's DER public
//! key) out of band; the pin is enforced against the SHA-256 of the *fetched*
//! key, so a MITM endpoint cannot substitute its own key and still satisfy the
//! pin. A pin authenticates the SET key; it does not authenticate index
//! completeness or prove freshness. The inclusion proof and signed checkpoint
//! returned for each candidate are verified separately. Without a pin, the log
//! key is taken TOFU-style from the queried endpoint.
//!
//! Additionally, since the per-workload anchor is computable by anyone from
//! the public `workload_id`, enumeration **only considers entries whose DSSE
//! verifier is the bundle's own evidence key** (the verifier list is inside
//! the canonicalized body the SET signs). A third party publishing under the
//! same anchor therefore cannot be mistaken for one signed by the bundle's key.
//!
//! **Each entry is authenticated; the list of entries is not.** Every entry
//! fetched is checked against its id (the id is the hash of its body) and its
//! SET, inclusion path, and signed checkpoint, so an endpoint cannot substitute
//! an unlogged entry for a candidate. But `index/retrieve`, which says WHICH
//! entries exist for a workload, is an unsigned answer: an endpoint can leave a
//! newer head out of it. Inclusion proves an entry at its checkpoint; it does
//! not prove the index returned every entry, that the checkpoint is current,
//! or that the log has not shown another client a different view.
//!
//! The residual (a log that equivocates) is exactly the one every transparency
//! system carries; it is out of scope for a single verifier and is what the
//! Sigstore witness network exists to catch.

use base64::{engine::general_purpose::STANDARD as B64, Engine as _};
use sha2::{Digest, Sha256};

use crate::hasher::{hex_decode_n, Ed25519SigningKey};
use crate::witness::{curl, FreshnessReport, Head, WitnessError};

/// Public production Rekor, used when the spec is a bare `rekor:`.
pub const DEFAULT_REKOR_URL: &str = "https://rekor.sigstore.dev";

const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
const PREDICATE_TYPE: &str = "https://litatoli.dev/head/v1";
/// Domain separation for the per-workload subject anchor (NUL-terminated so the
/// workload_id cannot collide with the prefix of another domain string).
const ANCHOR_DOMAIN: &[u8] = b"litatoli-head-witness\0";

/// Parse a `rekor:[url]` witness spec into a base Rekor URL.
///
/// - `rekor:`                → [`DEFAULT_REKOR_URL`] (public production);
/// - `rekor:https://host…`   → that instance (self-hosted / staging).
pub fn rekor_url_from_spec(spec: &str) -> Result<String, WitnessError> {
    let rest = spec
        .strip_prefix("rekor:")
        .ok_or_else(|| WitnessError::Other(format!("not a rekor spec: {spec:?}")))?;
    let url = if rest.is_empty() {
        DEFAULT_REKOR_URL
    } else {
        rest
    };
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err(WitnessError::Other(format!(
            "rekor URL must start with http(s):// (got {url:?})"
        )));
    }
    Ok(url.trim_end_matches('/').to_string())
}

fn hex_lower(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Decode a PEM public key to its DER bytes (strip armor lines, base64-decode).
fn pem_to_der(pem: &str) -> Option<Vec<u8>> {
    let b64: String = pem
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with("-----"))
        .collect();
    B64.decode(b64).ok()
}

/// A log's `logID` is the SHA-256 of its DER-encoded public key. Computing it
/// from the *fetched* key is what makes an out-of-band pin meaningful: the pin
/// is checked against the key actually used for SET verification, so a MITM
/// cannot substitute its own key and still satisfy the pin.
fn log_id_from_pem(pem: &str) -> Option<String> {
    pem_to_der(pem).map(|der| hex_lower(&Sha256::digest(&der)))
}

/// Stable per-workload subject anchor (hex SHA-256), used to index every head
/// for a workload in the transparency log.
fn workload_anchor(workload_id: &str) -> String {
    let mut h = Sha256::new();
    h.update(ANCHOR_DOMAIN);
    h.update(workload_id.as_bytes());
    hex_lower(&h.finalize())
}

/// The in-toto Statement bytes whose SHA-256 is Rekor's `payloadHash`. Canonical
/// (sorted keys, compact) so the producer and every verifier — Rust or the
/// independent Python one — compute the **same** hash for the same head.
fn head_statement_bytes(head: &Head) -> Vec<u8> {
    let anchor = workload_anchor(&head.workload_id);
    // `serde_json::Value` objects are BTreeMaps (no `preserve_order` feature in
    // this workspace), so `to_value`/`json!` yield sorted keys and `to_vec`
    // emits compact, order-independent bytes.
    let stmt = serde_json::json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": [{ "name": "litatoli-head", "digest": { "sha256": anchor } }],
        "predicateType": PREDICATE_TYPE,
        "predicate": head,
    });
    serde_json::to_vec(&stmt).expect("statement serializes")
}

/// Build an Ed25519 SubjectPublicKeyInfo PEM from a raw 32-byte public key (hex).
/// Rekor's `dsse` verifier list needs a PEM; the SPKI DER for Ed25519 is a fixed
/// 12-byte prefix followed by the raw key.
fn ed25519_spki_pem(pubkey_hex: &str) -> Result<String, WitnessError> {
    let raw = hex_decode_n::<32>(pubkey_hex)
        .map_err(|e| WitnessError::Other(format!("bad evidence pubkey: {e}")))?;
    let mut der = vec![
        0x30, 0x2a, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x03, 0x21, 0x00,
    ];
    der.extend_from_slice(&raw);
    let b64 = B64.encode(&der);
    let mut pem = String::from("-----BEGIN PUBLIC KEY-----\n");
    for chunk in b64.as_bytes().chunks(64) {
        pem.push_str(std::str::from_utf8(chunk).expect("base64 is ascii"));
        pem.push('\n');
    }
    pem.push_str("-----END PUBLIC KEY-----\n");
    Ok(pem)
}

/// DSSE Pre-Authentication Encoding: `DSSEv1 SP len(type) SP type SP len(payload) SP payload`.
fn dsse_pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut pae = Vec::with_capacity(payload.len() + 48);
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(payload_type.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload_type.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(payload);
    pae
}

/// Submit a checkpoint head to the transparency log as a signed DSSE / in-toto
/// entry. Returns the entry's `logIndex`. The head is signed with the workload's
/// **evidence key** (the same key that signs the log), so `head.evidence_pubkey`
/// must match `key`.
pub fn submit(rekor_url: &str, head: &Head, key: &Ed25519SigningKey) -> Result<u64, WitnessError> {
    if !head
        .evidence_pubkey
        .eq_ignore_ascii_case(&key.public_key_hex())
    {
        return Err(WitnessError::Other(
            "head.evidence_pubkey does not match the signing key — refusing to publish a mismatched head".to_string(),
        ));
    }
    let payload = head_statement_bytes(head);
    let pae = dsse_pae(PAYLOAD_TYPE, &payload);
    let sig_hex = key.sign(&pae);
    let sig_raw = hex_decode_n::<64>(&sig_hex)
        .map_err(|e| WitnessError::Other(format!("signature encoding: {e}")))?;

    let envelope = serde_json::json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": B64.encode(&payload),
        "signatures": [{ "keyid": "", "sig": B64.encode(sig_raw) }],
    });
    let verifier_pem = ed25519_spki_pem(&head.evidence_pubkey)?;
    let entry = serde_json::json!({
        "apiVersion": "0.0.1",
        "kind": "dsse",
        "spec": { "proposedContent": {
            "envelope": serde_json::to_string(&envelope).expect("envelope serializes"),
            "verifiers": [ B64.encode(verifier_pem.as_bytes()) ],
        }},
    });
    let body = serde_json::to_vec(&entry).expect("entry serializes");
    let url = format!("{rekor_url}/api/v1/log/entries");
    let (code, resp) = curl(
        &[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &url,
        ],
        Some(&body),
    )?;

    if code == 409 {
        // Already present (idempotent): the head is in the log. Recover its
        // logIndex by enumerating the workload anchor.
        let anchor = workload_anchor(&head.workload_id);
        let want = hex_lower(&Sha256::digest(&payload));
        let log_key_pem = fetch_log_pubkey(rekor_url)?;
        let found = enumerate(rekor_url, &anchor, &log_key_pem, Some(&verifier_pem))?;
        return found
            .entries
            .iter()
            .find(|e| e.payload_hash == want)
            .map(|e| e.log_index)
            .ok_or_else(|| {
                WitnessError::Other("log reported 409 but the entry was not found".to_string())
            });
    }
    if !(200..300).contains(&code) {
        return Err(WitnessError::Other(format!(
            "rekor submit failed (HTTP {code}): {}",
            String::from_utf8_lossy(&resp)
        )));
    }
    // Response shape: { "<uuid>": { "logIndex": N, ... } }.
    let v: serde_json::Value = serde_json::from_slice(&resp)
        .map_err(|e| WitnessError::Other(format!("parse rekor response: {e}")))?;
    v.as_object()
        .and_then(|m| m.values().next())
        .and_then(|e| e.get("logIndex"))
        .and_then(|i| i.as_u64())
        .ok_or_else(|| WitnessError::Other("rekor response missing logIndex".to_string()))
}

/// The 64-hex leaf hash a Rekor id names: the id itself (a UUID), or its last
/// 64 characters (an EntryID, which prefixes the 16-hex tree id). `None` for
/// anything else.
fn rekor_uuid(id: &str) -> Option<String> {
    let id = id.to_ascii_lowercase();
    let hex = |s: &str| s.bytes().all(|b| b.is_ascii_hexdigit());
    match id.len() {
        64 if hex(&id) => Some(id),
        80 if hex(&id) => Some(id[16..].to_string()),
        _ => None,
    }
}

/// RFC 6962 leaf hash, `SHA-256(0x00 ‖ body)` — what a Rekor UUID is.
fn rekor_leaf_hash(body: &[u8]) -> String {
    let mut h = Sha256::new();
    h.update([0u8]);
    h.update(body);
    hex_lower(&h.finalize())
}

fn rekor_node_hash(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update([1u8]);
    h.update(left);
    h.update(right);
    h.finalize().into()
}

fn hash32_from_hex(value: &str) -> Result<[u8; 32], String> {
    let bytes = hex_decode_n::<32>(value).map_err(|e| format!("invalid SHA-256 hex: {e}"))?;
    Ok(bytes)
}

/// Verify an RFC 6962 audit path for one leaf at `index` in a tree of `size`.
fn verify_audit_path(
    leaf: [u8; 32],
    index: u64,
    size: u64,
    path: &[[u8; 32]],
) -> Result<[u8; 32], String> {
    if size == 0 || index >= size {
        return Err("inclusion proof has an out-of-range index or empty tree".into());
    }
    let (mut fn_index, mut sn) = (index, size - 1);
    let mut root = leaf;
    for sibling in path {
        if fn_index & 1 == 1 || fn_index == sn {
            root = rekor_node_hash(sibling, &root);
            while fn_index != 0 && fn_index & 1 == 0 {
                fn_index >>= 1;
                sn >>= 1;
            }
        } else {
            root = rekor_node_hash(&root, sibling);
        }
        fn_index >>= 1;
        sn >>= 1;
    }
    if sn != 0 {
        return Err("inclusion proof path is too short".into());
    }
    Ok(root)
}

/// Verify Rekor's signed checkpoint and bind its tree size/root to the proof.
/// Rekor's note signature carries a four-byte public-key hint followed by a
/// DER ECDSA signature; the actual signature is checked against the fetched
/// (and, when configured, pinned) Rekor key.
fn verify_signed_checkpoint(
    checkpoint: &str,
    log_key_pem: &str,
    expected_log_id: &str,
    proof_tree_size: u64,
    proof_root: &[u8; 32],
) -> Result<(), String> {
    let (header, signatures) = checkpoint
        .split_once("\n\n")
        .ok_or_else(|| "checkpoint lacks the note signature separator".to_string())?;
    let header = format!("{header}\n");
    let lines: Vec<&str> = header.lines().collect();
    if lines.len() < 3 || lines[0].trim().is_empty() {
        return Err("checkpoint header is malformed".into());
    }
    let tree_size = lines[1]
        .parse::<u64>()
        .map_err(|_| "checkpoint tree size is invalid".to_string())?;
    let root = B64
        .decode(lines[2])
        .map_err(|_| "checkpoint root is not base64".to_string())?;
    if root.as_slice() != proof_root {
        return Err("checkpoint root does not match inclusion-proof rootHash".into());
    }
    if tree_size != proof_tree_size {
        return Err("checkpoint tree size does not match inclusion proof".into());
    }

    use p256::pkcs8::DecodePublicKey;
    let key_id = hash32_from_hex(expected_log_id)?;
    let key_hint = &key_id[..4];
    let verifying_key = p256::ecdsa::VerifyingKey::from_public_key_pem(log_key_pem)
        .map_err(|e| format!("invalid Rekor checkpoint key: {e}"))?;
    let mut matched = false;
    for line in signatures.lines() {
        let Some(rest) = line.strip_prefix("— ") else {
            return Err("checkpoint contains a malformed signature line".into());
        };
        let mut fields = rest.split_whitespace();
        let _signer_name = fields
            .next()
            .ok_or("checkpoint signature has no signer name")?;
        let encoded = fields.next().ok_or("checkpoint signature is missing")?;
        if fields.next().is_some() {
            return Err("checkpoint signature line has unexpected fields".into());
        }
        let signature = B64
            .decode(encoded)
            .map_err(|_| "checkpoint signature is not base64".to_string())?;
        if signature.len() < 5 {
            return Err("checkpoint signature is too short".into());
        }
        if &signature[..4] != key_hint {
            continue;
        }
        let signature = p256::ecdsa::Signature::from_der(&signature[4..])
            .map_err(|e| format!("checkpoint signature is not DER: {e}"))?;
        use p256::ecdsa::signature::Verifier;
        verifying_key
            .verify(header.as_bytes(), &signature)
            .map_err(|_| "checkpoint signature did not verify".to_string())?;
        matched = true;
        break;
    }
    if !matched {
        return Err("checkpoint has no signature for the fetched Rekor key".into());
    }
    Ok(())
}

/// Verify the entry's RFC 6962 inclusion path and the Rekor-signed checkpoint
/// that commits to it. This proves inclusion at that checkpoint, not that the
/// checkpoint is the newest view or that a search query returned every entry.
fn verify_inclusion_proof(
    entry: &serde_json::Value,
    expected_log_id: &str,
    log_key_pem: &str,
) -> Result<(u64, u64), String> {
    let proof = entry
        .get("verification")
        .and_then(|v| v.get("inclusionProof"))
        .ok_or_else(|| "entry has no inclusionProof".to_string())?;
    let proof_index = proof
        .get("logIndex")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "inclusionProof has no logIndex".to_string())?;
    // The inclusion proof position, not response logIndex, is Merkle-authenticated.
    let tree_size = proof
        .get("treeSize")
        .and_then(|v| v.as_u64())
        .ok_or_else(|| "inclusionProof has no treeSize".to_string())?;
    let root_hex = proof
        .get("rootHash")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "inclusionProof has no rootHash".to_string())?;
    let root = hash32_from_hex(root_hex)?;
    let hashes = proof
        .get("hashes")
        .and_then(|v| v.as_array())
        .ok_or_else(|| "inclusionProof has no hashes array".to_string())?;
    let path = hashes
        .iter()
        .map(|h| {
            hash32_from_hex(
                h.as_str()
                    .ok_or_else(|| "inclusionProof hash is not a string".to_string())?,
            )
        })
        .collect::<Result<Vec<_>, _>>()?;
    let body = B64
        .decode(
            entry
                .get("body")
                .and_then(|v| v.as_str())
                .ok_or_else(|| "entry has no body".to_string())?,
        )
        .map_err(|_| "entry body is not base64".to_string())?;
    let leaf = hash32_from_hex(&rekor_leaf_hash(&body))?;
    let computed_root = verify_audit_path(leaf, proof_index, tree_size, &path)?;
    if computed_root != root {
        return Err("Merkle audit path does not produce inclusionProof rootHash".into());
    }
    let checkpoint = proof
        .get("checkpoint")
        .and_then(|v| v.as_str())
        .ok_or_else(|| "inclusionProof has no signed checkpoint".to_string())?;
    verify_signed_checkpoint(checkpoint, log_key_pem, expected_log_id, tree_size, &root)?;
    Ok((proof_index, tree_size))
}

/// One indexed entry, reduced to what freshness needs.
struct EntryInfo {
    log_index: u64,
    payload_hash: String,
    /// The log's key fingerprint (`logID`) — SHA-256 of its DER public key.
    log_id: String,
    /// Tree size authenticated by the entry's signed Rekor checkpoint.
    inclusion_tree_size: u64,
}

/// Every entry the index returned for a workload anchor, each one retrieved,
/// authenticated and classified — or the reason that could not be done.
struct Enumeration {
    /// Entries signed by the bundle's evidence key, all with a verified SET.
    entries: Vec<EntryInfo>,
    /// Entries whose SET did not verify under the log's key. Nothing in them
    /// can be trusted, not even which signer they belong to, so none of them
    /// can be set aside as somebody else's.
    unauthenticated: Vec<String>,
}

/// Fetch the log's public key PEM once (`GET /api/v1/log/publicKey`).
fn fetch_log_pubkey(rekor_url: &str) -> Result<String, WitnessError> {
    let url = format!("{rekor_url}/api/v1/log/publicKey");
    let (code, resp) = curl(&[&url], None)?;
    if !(200..300).contains(&code) {
        return Err(WitnessError::Other(format!(
            "rekor log publicKey failed (HTTP {code})"
        )));
    }
    String::from_utf8(resp)
        .map_err(|e| WitnessError::Other(format!("log publicKey not UTF-8: {e}")))
}

/// Verify the Signed Entry Timestamp: ECDSA-P256-SHA256 (DER sig) over the
/// canonical `{body,integratedTime,logID,logIndex}` with the log's public key.
fn verify_set(entry: &serde_json::Value, log_key_pem: &str) -> bool {
    use p256::ecdsa::signature::Verifier;
    use p256::ecdsa::{Signature, VerifyingKey};
    use p256::pkcs8::DecodePublicKey;

    let verification = &entry["verification"];
    let Some(set_b64) = verification
        .get("signedEntryTimestamp")
        .and_then(|v| v.as_str())
    else {
        return false;
    };
    let Ok(sig_der) = B64.decode(set_b64) else {
        return false;
    };
    // Sorted-key compact JSON of exactly these four fields (matches Rekor).
    let canon = serde_json::json!({
        "body": entry["body"],
        "integratedTime": entry["integratedTime"],
        "logID": entry["logID"],
        "logIndex": entry["logIndex"],
    });
    let Ok(msg) = serde_json::to_vec(&canon) else {
        return false;
    };
    let Ok(vk) = VerifyingKey::from_public_key_pem(log_key_pem) else {
        return false;
    };
    let Ok(sig) = Signature::from_der(&sig_der) else {
        return false;
    };
    vk.verify(&msg, &sig).is_ok()
}

/// Enumerate every log entry for a workload anchor (index by subject hash),
/// verifying each entry's SET against `log_key_pem` (fetched and pin-checked
/// by the caller).
///
/// Every ID returned by the unauthenticated index is retrieved and parsed;
/// any returned ID that cannot be read makes this operation fail. This is
/// completeness of processing the returned IDs only, not proof that the index
/// listed every entry in the log. Relevant candidate entries also require a
/// valid SET, RFC 6962 inclusion path, and signed checkpoint.
///
/// When `expected_verifier_pem` is given, entries whose DSSE verifier list
/// does not contain that key are set aside: the anchor is computable from the
/// public `workload_id`, so anyone can publish an entry under it — without
/// this filter a third party could inject an entry at a higher `logIndex`
/// and force a false `rollback`/`not_witnessed` verdict for a genuinely
/// fresh bundle. An entry is only set aside **after** its SET verifies: the
/// verifier list is part of the body the SET signs, and a list read from an
/// unauthenticated body is whatever the endpoint chose to say.
fn enumerate(
    rekor_url: &str,
    anchor: &str,
    log_key_pem: &str,
    expected_verifier_pem: Option<&str>,
) -> Result<Enumeration, WitnessError> {
    let query = serde_json::json!({ "hash": format!("sha256:{anchor}") });
    let body = serde_json::to_vec(&query).expect("query serializes");
    let url = format!("{rekor_url}/api/v1/index/retrieve");
    let (code, resp) = curl(
        &[
            "-X",
            "POST",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &url,
        ],
        Some(&body),
    )?;
    let mut out = Enumeration {
        entries: Vec::new(),
        unauthenticated: Vec::new(),
    };
    if code == 404 {
        return Ok(out);
    }
    if !(200..300).contains(&code) {
        return Err(WitnessError::Other(format!(
            "rekor index/retrieve failed (HTTP {code}): {}",
            String::from_utf8_lossy(&resp)
        )));
    }
    let uuids: Vec<String> = serde_json::from_slice(&resp).map_err(|e| {
        WitnessError::Other(format!(
            "rekor index/retrieve answered something that is not a list of entry ids: {e}"
        ))
    })?;
    let expected_der = match expected_verifier_pem {
        Some(pem) => Some(pem_to_der(pem).ok_or_else(|| {
            WitnessError::Other("could not parse expected verifier key PEM".to_string())
        })?),
        None => None,
    };

    let mut seen_uuids = std::collections::HashSet::new();
    let mut seen_index: std::collections::HashMap<u64, String> = Default::default();
    for requested in uuids {
        // The leaf hash an id names. The index may list one entry under both
        // of its spellings (with and without the tree id): fetch it once.
        let Some(uuid) = rekor_uuid(&requested) else {
            return Err(WitnessError::Other(format!(
                "rekor index/retrieve listed {requested:?}, which is not a Rekor entry id"
            )));
        };
        if !seen_uuids.insert(uuid.clone()) {
            continue;
        }
        let unreadable = |why: String| {
            WitnessError::Other(format!(
                "rekor entry {uuid} could not be read ({why}); the enumeration is incomplete \
                 and freshness cannot be decided"
            ))
        };
        let url = format!("{rekor_url}/api/v1/log/entries/{requested}");
        let (code, resp) = curl(&[&url], None)?;
        if !(200..300).contains(&code) {
            return Err(unreadable(format!("HTTP {code}")));
        }
        let v: serde_json::Value =
            serde_json::from_slice(&resp).map_err(|e| unreadable(format!("not JSON: {e}")))?;
        let map = v
            .as_object()
            .filter(|m| m.len() == 1)
            .ok_or_else(|| unreadable("not exactly one entry in the response".to_string()))?;
        let (key, entry) = map.iter().next().expect("one entry");
        // The response has to say it is the entry asked for. The key alone
        // proves nothing — it is outside what the SET signs and can be
        // relabeled — so the body is checked below as well.
        if rekor_uuid(key).as_deref() != Some(uuid.as_str()) {
            return Err(unreadable(format!(
                "the log answered with entry {key} for the one requested"
            )));
        }
        let log_id = entry
            .get("logID")
            .and_then(|v| v.as_str())
            .ok_or_else(|| unreadable("no logID".to_string()))?
            .to_string();
        let body_b64 = entry
            .get("body")
            .and_then(|v| v.as_str())
            .ok_or_else(|| unreadable("no body".to_string()))?;

        // Content-addressed: a Rekor UUID is the RFC 6962 leaf hash of the
        // entry's body. An older signed entry served at a newer one's URL
        // carries a valid SET and fails here.
        let body_bytes = B64
            .decode(body_b64)
            .map_err(|e| unreadable(format!("body is not base64: {e}")))?;
        if rekor_leaf_hash(&body_bytes) != uuid {
            return Err(unreadable(
                "its body is not the entry its id names: another entry was served in its \
                 place"
                    .to_string(),
            ));
        }
        // Authenticate first, classify second. Rekor's SET authenticates the
        // entry receipt; the inclusion path and signed checkpoint separately
        // establish that the entry is in the committed tree.
        if !verify_set(entry, log_key_pem) {
            out.unauthenticated.push(uuid);
            continue;
        }
        let fetched_log_id = log_id_from_pem(log_key_pem)
            .ok_or_else(|| unreadable("the log key could not be fingerprinted".into()))?;
        if log_id.trim().to_ascii_lowercase() != fetched_log_id {
            return Err(unreadable(
                "entry logID does not match the fetched log key".into(),
            ));
        }

        let body_json = serde_json::from_slice::<serde_json::Value>(&body_bytes)
            .map_err(|e| unreadable(format!("body is not JSON: {e}")))?;

        // Another kind of entry under the same anchor (anyone can make one) is
        // authenticated and plainly not a head of ours.
        if body_json["kind"].as_str() != Some("dsse") {
            continue;
        }
        if let Some(want_der) = expected_der.as_deref() {
            // signatures[].verifier is the base64 of the submitted PEM;
            // compare DER bytes so armor/line-wrap differences don't matter.
            let signed_by_expected_key = body_json["spec"]["signatures"]
                .as_array()
                .map(|sigs| {
                    sigs.iter().any(|s| {
                        s.get("verifier")
                            .and_then(|v| v.as_str())
                            .and_then(|b| B64.decode(b).ok())
                            .and_then(|pem| String::from_utf8(pem).ok())
                            .and_then(|pem| pem_to_der(&pem))
                            .is_some_and(|der| der == want_der)
                    })
                })
                .unwrap_or(false);
            if !signed_by_expected_key {
                continue;
            }
        }
        let (log_index, tree_size) = verify_inclusion_proof(entry, &fetched_log_id, log_key_pem)
            .map_err(|e| unreadable(format!("invalid inclusion proof: {e}")))?;
        if let Some(other) = seen_index.insert(log_index, uuid.clone()) {
            if other != uuid {
                return Err(unreadable(format!(
                    "inclusion proof logIndex {log_index} claimed twice"
                )));
            }
        }
        let payload_hash = body_json["spec"]["payloadHash"]["value"]
            .as_str()
            .filter(|h| !h.is_empty())
            .ok_or_else(|| unreadable("a dsse entry by this key with no payloadHash".to_string()))?
            .to_string();
        out.entries.push(EntryInfo {
            log_index,
            payload_hash,
            log_id,
            inclusion_tree_size: tree_size,
        });
    }
    Ok(out)
}

/// Compare a bundle head with entries reported by Rekor's searchable index.
///
/// `pinned_log_id` optionally pins the log's key fingerprint (its `logID`,
/// obtained out of band). The pin is enforced against the SHA-256 of the
/// public key *fetched and used for SET verification* — not merely against
/// the `logID` string in the entries (which an endpoint could fabricate) —
/// so with a pin, a MITM Rekor cannot present a self-consistent fake log.
/// **Without a pin, the log's key is trusted TOFU-style from the queried
/// endpoint**: freshness then only proves consistency of that endpoint's
/// answers, which is why pinning is strongly recommended.
///
/// Only entries signed by the bundle's own evidence key are considered (see
/// [`enumerate`]): a third party publishing under the same public workload
/// anchor cannot force a false `rollback`/`not_witnessed` verdict.
///
/// Rekor v1's searchable index is unauthenticated. This function verifies the
/// SET, inclusion path, and signed checkpoint for returned candidates, but it
/// does not return a positive freshness verdict: the highest `logIndex` is
/// only the highest entry reported by the index. Index completeness and
/// checkpoint consistency/currentness require separate guarantees.
///
/// Statuses:
/// - no entries reported for the workload → `index_empty_unconfirmed`;
/// - the fetched log key does not match the pin → `wrong_log`;
/// - the log's SET does not verify on any entry under the anchor →
///   `bad_log_signature`;
/// - any entry that cannot be retrieved or read → an error, never a verdict;
/// - the latest entry claims a different log than pinned → `wrong_log`;
/// - bundle head equals the highest reported entry → `index_head_match_unconfirmed`;
/// - a later signed entry was returned → `index_reports_newer_unconfirmed`;
/// - bundle head is absent from the returned list → `index_miss_unconfirmed`.
pub fn check_freshness(
    rekor_url: &str,
    bundle_head: &Head,
    pinned_log_id: Option<&str>,
) -> Result<FreshnessReport, WitnessError> {
    let bundle_seq = bundle_head.seq;
    let anchor = workload_anchor(&bundle_head.workload_id);
    let log_key_pem = fetch_log_pubkey(rekor_url)?;
    if let Some(pin) = pinned_log_id {
        let pin = pin.trim().to_ascii_lowercase();
        let fetched_id = log_id_from_pem(&log_key_pem).ok_or_else(|| {
            WitnessError::Other("could not parse the log's public key PEM".to_string())
        })?;
        if fetched_id != pin {
            return Ok(FreshnessReport {
                ok: false,
                status: "wrong_log".to_string(),
                detail: format!(
                    "the log's public key fingerprint {fetched_id} does not match \
                     the pinned log id {pin}"
                ),
                witnessed_seq: None,
                bundle_seq,
                observed_at: None,
                namespace: None,
            });
        }
    }
    let verifier_pem = ed25519_spki_pem(&bundle_head.evidence_pubkey)?;
    let found = enumerate(rekor_url, &anchor, &log_key_pem, Some(&verifier_pem))?;
    // Any entry the log's key does not vouch for may be the newest head, and
    // cannot be ruled out as someone else's: no verdict from an incomplete set.
    if let Some(uuid) = found.unauthenticated.first() {
        return Ok(FreshnessReport {
            ok: false,
            status: "bad_log_signature".to_string(),
            detail: format!(
                "the transparency log's SET did not verify on entry {uuid} ({} of the \
                 workload's entries); freshness cannot be decided",
                found.unauthenticated.len()
            ),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        });
    }
    let entries = found.entries;
    if entries.is_empty() {
        return Ok(FreshnessReport {
            ok: false,
            status: "index_empty_unconfirmed".to_string(),
            detail: "Rekor's unauthenticated index returned no head for this workload and \
                     evidence key; this does not prove that no head was published or that \
                     the bundle is fresh"
                .to_string(),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        });
    }

    let bundle_ph = hex_lower(&Sha256::digest(head_statement_bytes(bundle_head)));
    let top = entries
        .iter()
        .max_by_key(|e| e.log_index)
        .expect("non-empty");

    if let Some(pin) = pinned_log_id {
        let pin = pin.trim().to_ascii_lowercase();
        if top.log_id.trim().to_ascii_lowercase() != pin {
            return Ok(FreshnessReport {
                ok: false,
                status: "wrong_log".to_string(),
                detail: format!(
                    "entries are from log {} but pinned log is {}",
                    top.log_id, pin
                ),
                witnessed_seq: None,
                bundle_seq,
                observed_at: None,
                namespace: None,
            });
        }
    }
    if top.payload_hash == bundle_ph {
        let pin_note = if pinned_log_id.is_none() {
            " (log key not pinned; SET key is TOFU, and index completeness remains unproven)"
        } else {
            ""
        };
        return Ok(FreshnessReport {
            ok: false,
            status: "index_head_match_unconfirmed".to_string(),
            detail: format!(
                "bundle head is included in a Rekor-signed checkpoint (logIndex {}, treeSize {}); \
                 the unauthenticated search index still cannot prove freshness or completeness{pin_note}",
                top.log_index, top.inclusion_tree_size
            ),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        });
    }
    let present = entries.iter().any(|e| e.payload_hash == bundle_ph);
    if present {
        Ok(FreshnessReport {
            ok: false,
            status: "index_reports_newer_unconfirmed".to_string(),
            detail: format!(
                "Rekor's unauthenticated index returned a later head included in a signed checkpoint \
                 (logIndex {}, treeSize {}); this shows a later logged head, but does not \
                 prove the index returned every head",
                top.log_index, top.inclusion_tree_size
            ),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        })
    } else {
        Ok(FreshnessReport {
            ok: false,
            status: "index_miss_unconfirmed".to_string(),
            detail: "this bundle head was absent from Rekor's unauthenticated index response; \
                     this does not prove non-inclusion"
                .to_string(),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(workload: &str, seq: u64) -> Head {
        Head {
            workload_id: workload.to_string(),
            seq,
            merkle_root: format!("blake3:root{seq}"),
            head_hash: format!("hash{seq}"),
            evidence_pubkey: "ab".repeat(32),
            timestamp: "2026-07-10T00:00:00Z".to_string(),
        }
    }

    #[test]
    fn spec_parsing() {
        assert_eq!(rekor_url_from_spec("rekor:").unwrap(), DEFAULT_REKOR_URL);
        assert_eq!(
            rekor_url_from_spec("rekor:https://rekor.sigstage.dev/").unwrap(),
            "https://rekor.sigstage.dev"
        );
        assert!(rekor_url_from_spec("rekor:ftp://x").is_err());
        assert!(rekor_url_from_spec("file:/x").is_err());
    }

    #[test]
    fn anchor_is_stable_and_workload_scoped() {
        let a = workload_anchor("blake3:wl-1");
        assert_eq!(a, workload_anchor("blake3:wl-1"));
        assert_ne!(a, workload_anchor("blake3:wl-2"));
        assert_eq!(a.len(), 64);
    }

    #[test]
    fn statement_bytes_are_deterministic_and_head_bound() {
        let h = head("blake3:wl", 7);
        // Same head → identical bytes (canonical), so payloadHash is stable.
        assert_eq!(
            head_statement_bytes(&h),
            head_statement_bytes(&head("blake3:wl", 7))
        );
        // A different seq → different statement → different payloadHash.
        assert_ne!(
            head_statement_bytes(&h),
            head_statement_bytes(&head("blake3:wl", 8))
        );
        // The anchor rides in the subject digest.
        let s = String::from_utf8(head_statement_bytes(&h)).unwrap();
        assert!(s.contains(&workload_anchor("blake3:wl")));
    }

    #[test]
    fn payload_hash_matches_independent_python_verifier() {
        // Locked against `pimatika/tools/verify_bundle.py::_rekor_head_statement_bytes`
        // for the same fixed head — if this drifts, the two implementations would
        // compute different Rekor payloadHashes and freshness would silently break.
        //
        // The value changed once, on 2026-07-29, when the predicate type moved off
        // its earlier internal host: it is hashed INTO the statement, so renaming the
        // format's identity necessarily moves it. Re-derived from the Python side
        // rather than copied from this implementation's output — a fixture taken
        // from the code it checks would pin nothing. The anchor is unchanged, as it
        // must be: it covers the workload id, not the predicate type.
        let ph = hex_lower(&Sha256::digest(head_statement_bytes(&head("blake3:wl", 7))));
        assert_eq!(
            ph,
            "93df73f92480827d65752e87d69706aa602486f5b662026b3c9ca04b62b94f29"
        );
        assert_eq!(
            workload_anchor("blake3:wl"),
            "90229a24668be324c2c0c0371788677feec8b169eb8779188c412dca1543742b"
        );
    }

    #[test]
    fn ed25519_spki_pem_is_well_formed() {
        let pem = ed25519_spki_pem(&"cd".repeat(32)).unwrap();
        assert!(pem.starts_with("-----BEGIN PUBLIC KEY-----\n"));
        assert!(pem.trim_end().ends_with("-----END PUBLIC KEY-----"));
        // 12-byte prefix + 32-byte key = 44 bytes → 60 base64 chars, one line.
        let b64: String = pem.lines().filter(|l| !l.starts_with("---")).collect();
        assert_eq!(B64.decode(b64).unwrap().len(), 44);
    }

    #[test]
    fn log_id_is_sha256_of_der() {
        let pem = ed25519_spki_pem(&"cd".repeat(32)).unwrap();
        let der = pem_to_der(&pem).unwrap();
        assert_eq!(der.len(), 44);
        let id = log_id_from_pem(&pem).unwrap();
        assert_eq!(id, hex_lower(&Sha256::digest(&der)));
        assert_eq!(id.len(), 64);
        // Armor / line-wrap differences must not change the fingerprint.
        let rewrapped = format!(
            "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
            B64.encode(&der)
        );
        assert_eq!(log_id_from_pem(&rewrapped).unwrap(), id);
    }

    #[test]
    fn dsse_pae_shape() {
        let pae = dsse_pae("application/vnd.in-toto+json", b"{}");
        assert_eq!(pae, b"DSSEv1 28 application/vnd.in-toto+json 2 {}".to_vec());
    }

    /// A transparency log on localhost, offline: one public key, one index, and
    /// entries served as the test decides — valid, failing, silent or garbled.
    mod fixture {
        use super::*;
        use p256::ecdsa::signature::Signer;
        use p256::pkcs8::EncodePublicKey;
        use std::io::{Read, Write};

        #[derive(Clone)]
        pub(super) enum Served {
            Entry(serde_json::Value),
            /// An entry, under a response key of the test's choosing.
            Under(String, serde_json::Value),
            Status(u16),
            Silent,
            Body(&'static str),
        }

        fn log_key() -> p256::ecdsa::SigningKey {
            p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap()
        }

        /// The id Rekor gives an entry: the leaf hash of its body.
        pub(super) fn id_of(entry: &serde_json::Value) -> String {
            rekor_leaf_hash(&B64.decode(entry["body"].as_str().unwrap()).unwrap())
        }

        pub(super) fn log_id() -> String {
            log_id_from_pem(&log_pem()).unwrap()
        }

        pub(super) fn log_pem() -> String {
            log_key()
                .verifying_key()
                .to_public_key_pem(p256::pkcs8::LineEnding::LF)
                .unwrap()
        }

        pub(super) fn fixture_root(leaves: &[[u8; 32]]) -> [u8; 32] {
            if leaves.len() == 1 {
                return leaves[0];
            }
            let split = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
            rekor_node_hash(
                &fixture_root(&leaves[..split]),
                &fixture_root(&leaves[split..]),
            )
        }

        pub(super) fn fixture_path(leaves: &[[u8; 32]], index: usize) -> Vec<[u8; 32]> {
            if leaves.len() == 1 {
                return Vec::new();
            }
            let split = 1usize << (usize::BITS - 1 - (leaves.len() - 1).leading_zeros());
            if index < split {
                let mut path = fixture_path(&leaves[..split], index);
                path.push(fixture_root(&leaves[split..]));
                path
            } else {
                let mut path = fixture_path(&leaves[split..], index - split);
                path.push(fixture_root(&leaves[..split]));
                path
            }
        }

        fn attach_inclusion_proof(entry: &mut serde_json::Value, log_index: u64) {
            let tree_size = log_index + 1;
            let mut leaves = (0..tree_size)
                .map(|i| {
                    let mut h = Sha256::new();
                    h.update([0u8]);
                    h.update(format!("fixture filler {i}").as_bytes());
                    <[u8; 32]>::from(h.finalize())
                })
                .collect::<Vec<_>>();
            let body = B64.decode(entry["body"].as_str().unwrap()).unwrap();
            leaves[log_index as usize] = hash32_from_hex(&rekor_leaf_hash(&body)).unwrap();
            let root = fixture_root(&leaves);
            let path = fixture_path(&leaves, log_index as usize);
            let root_b64 = B64.encode(root);
            let note = format!("rekor.sigstore.dev - 1\n{tree_size}\n{root_b64}\n");
            let key_id = hash32_from_hex(&log_id()).unwrap();
            let sig: p256::ecdsa::Signature = log_key().sign(note.as_bytes());
            let mut sig_bytes = key_id[..4].to_vec();
            sig_bytes.extend_from_slice(sig.to_der().as_bytes());
            let checkpoint = format!("{note}\n— rekor.sigstore.dev {}\n", B64.encode(sig_bytes));
            entry["verification"]["inclusionProof"] = serde_json::json!({
                "logIndex": log_index,
                "rootHash": hex_lower(&root),
                "treeSize": tree_size,
                "hashes": path.iter().map(|h| hex_lower(h)).collect::<Vec<_>>(),
                "checkpoint": checkpoint,
            });
        }

        /// A dsse entry for `head`, signed by the head's evidence key and
        /// carrying a SET from the fixture log — or a forged SET when `forge`.
        pub(super) fn entry(head: &Head, log_index: u64, forge: bool) -> serde_json::Value {
            let ph = hex_lower(&Sha256::digest(head_statement_bytes(head)));
            let verifier = B64.encode(ed25519_spki_pem(&head.evidence_pubkey).unwrap());
            let body = serde_json::json!({
                "apiVersion": "0.0.1",
                "kind": "dsse",
                "spec": {
                    "payloadHash": { "algorithm": "sha256", "value": ph },
                    "signatures": [{ "signature": "", "verifier": verifier }],
                },
            });
            let body = B64.encode(serde_json::to_vec(&body).unwrap());
            let log_id = log_id_from_pem(&log_pem()).unwrap();
            let canon = serde_json::json!({
                "body": body,
                "integratedTime": 1_760_000_000u64,
                "logID": log_id,
                "logIndex": log_index,
            });
            let key = if forge {
                p256::ecdsa::SigningKey::from_slice(&[9u8; 32]).unwrap()
            } else {
                log_key()
            };
            let sig: p256::ecdsa::Signature = key.sign(&serde_json::to_vec(&canon).unwrap());
            let mut entry = serde_json::json!({
                "body": body,
                "integratedTime": 1_760_000_000u64,
                "logID": log_id,
                "logIndex": log_index,
                "verification": { "signedEntryTimestamp": B64.encode(sig.to_der().as_bytes()) },
            });
            attach_inclusion_proof(&mut entry, log_index);
            entry
        }

        fn respond(stream: &mut std::net::TcpStream, status: u16, body: &[u8]) {
            let _ = write!(
                stream,
                "HTTP/1.1 {status} X\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                body.len()
            );
            let _ = stream.write_all(body);
        }

        /// Serve the log; `entries` are `(uuid, what to answer)` in index order.
        pub(super) fn serve(entries: Vec<(String, Served)>) -> String {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let url = format!("http://{}", listener.local_addr().unwrap());
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    let Ok(mut stream) = stream else { continue };
                    let entries = entries.clone();
                    std::thread::spawn(move || {
                        let mut buf = Vec::new();
                        let mut chunk = [0u8; 4096];
                        while !buf.windows(4).any(|w| w == b"\r\n\r\n") {
                            match stream.read(&mut chunk) {
                                Ok(0) | Err(_) => return,
                                Ok(n) => buf.extend_from_slice(&chunk[..n]),
                            }
                        }
                        let head = String::from_utf8_lossy(&buf).to_string();
                        let path = head.split_whitespace().nth(1).unwrap_or("").to_string();
                        if path == "/api/v1/log/publicKey" {
                            respond(&mut stream, 200, log_pem().as_bytes());
                        } else if path == "/api/v1/index/retrieve" {
                            let ids: Vec<&str> = entries.iter().map(|(u, _)| u.as_str()).collect();
                            respond(&mut stream, 200, &serde_json::to_vec(&ids).unwrap());
                        } else if let Some(uuid) = path.strip_prefix("/api/v1/log/entries/") {
                            match entries.iter().find(|(u, _)| u == uuid).map(|(_, s)| s) {
                                Some(Served::Under(key, e)) => {
                                    let wrapped = serde_json::json!({ key.as_str(): e });
                                    respond(
                                        &mut stream,
                                        200,
                                        &serde_json::to_vec(&wrapped).unwrap(),
                                    )
                                }
                                Some(Served::Entry(e)) => {
                                    let wrapped = serde_json::json!({ uuid: e });
                                    respond(
                                        &mut stream,
                                        200,
                                        &serde_json::to_vec(&wrapped).unwrap(),
                                    )
                                }
                                Some(Served::Status(code)) => respond(&mut stream, *code, b"boom"),
                                Some(Served::Silent) => {
                                    std::thread::sleep(std::time::Duration::from_secs(6))
                                }
                                Some(Served::Body(b)) => respond(&mut stream, 200, b.as_bytes()),
                                None => respond(&mut stream, 404, b""),
                            }
                        } else {
                            respond(&mut stream, 404, b"");
                        }
                    });
                }
            });
            url
        }
    }

    fn signed_head(seq: u64) -> Head {
        let key = Ed25519SigningKey::from_seed([0x44; 32]);
        Head {
            evidence_pubkey: key.public_key_hex(),
            ..head("blake3:fixture", seq)
        }
    }

    /// The older head, valid, then a newer entry that the log fails to hand
    /// over. The older head must NOT be reported fresh: the entry that could
    /// not be read may be the head that supersedes it.
    fn older_then(newer: fixture::Served) -> Result<FreshnessReport, WitnessError> {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let old = signed_head(3);
        let old_entry = fixture::entry(&old, 5, false);
        let newer_id = match &newer {
            fixture::Served::Entry(e) => fixture::id_of(e),
            _ => "bb".repeat(32),
        };
        let url = fixture::serve(vec![
            (
                fixture::id_of(&old_entry),
                fixture::Served::Entry(old_entry),
            ),
            (newer_id, newer),
        ]);
        check_freshness(&url, &old, Some(&fixture::log_id()))
    }

    #[test]
    fn audit_path_verifies_each_position_in_unbalanced_trees() {
        for size in 1..=12usize {
            let leaves = (0..size)
                .map(|index| <[u8; 32]>::from(Sha256::digest(format!("leaf-{index}").as_bytes())))
                .collect::<Vec<_>>();
            let expected_root = fixture::fixture_root(&leaves);
            for index in 0..size {
                let path = fixture::fixture_path(&leaves, index);
                let actual =
                    verify_audit_path(leaves[index], index as u64, size as u64, &path).unwrap();
                assert_eq!(actual, expected_root, "tree size {size}, index {index}");
            }
        }
    }

    #[test]
    fn a_signed_checkpoint_and_merkle_path_prove_candidate_inclusion() {
        let h = signed_head(3);
        let entry = fixture::entry(&h, 5, false);
        let (log_index, tree_size) =
            verify_inclusion_proof(&entry, &fixture::log_id(), &fixture::log_pem())
                .expect("valid Rekor inclusion proof");
        assert_eq!((log_index, tree_size), (5, 6));
    }

    #[test]
    fn checkpoint_signature_and_pinned_log_key_are_enforced() {
        let h = signed_head(3);
        let entry = fixture::entry(&h, 5, false);
        let proof = &entry["verification"]["inclusionProof"];
        let root = hash32_from_hex(proof["rootHash"].as_str().unwrap()).unwrap();
        let checkpoint = proof["checkpoint"].as_str().unwrap();
        assert!(verify_signed_checkpoint(
            checkpoint,
            &fixture::log_pem(),
            &"00".repeat(32),
            proof["treeSize"].as_u64().unwrap(),
            &root
        )
        .is_err());

        let mut tampered = checkpoint.to_string();
        let sig_start = tampered.rfind(' ').unwrap() + 1;
        let sig_end = tampered[sig_start..]
            .find('\n')
            .map(|offset| sig_start + offset)
            .unwrap_or(tampered.len());
        let mut signature_bytes = B64.decode(&tampered[sig_start..sig_end]).unwrap();
        let log_key_id = hash32_from_hex(&fixture::log_id()).unwrap();
        assert_eq!(&signature_bytes[..4], &log_key_id[..4]);
        *signature_bytes.last_mut().unwrap() ^= 1;
        assert!(p256::ecdsa::Signature::from_der(&signature_bytes[4..]).is_ok());
        tampered.replace_range(sig_start..sig_end, &B64.encode(signature_bytes));
        assert!(verify_signed_checkpoint(
            &tampered,
            &fixture::log_pem(),
            &fixture::log_id(),
            proof["treeSize"].as_u64().unwrap(),
            &root
        )
        .is_err());
    }

    #[test]
    fn wrong_full_log_pin_is_rejected_by_the_entrypoint() {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let h = signed_head(3);
        let entry = fixture::entry(&h, 5, false);
        let url = fixture::serve(vec![(
            fixture::id_of(&entry),
            fixture::Served::Entry(entry),
        )]);
        let wrong_pin = "00".repeat(32);
        let report = check_freshness(&url, &h, Some(&wrong_pin)).expect("a verdict");
        assert!(!report.ok);
        assert_eq!(report.status, "wrong_log");
    }

    #[test]
    fn altered_or_truncated_merkle_paths_are_rejected() {
        let h = signed_head(3);
        let mut entry = fixture::entry(&h, 5, false);
        entry["verification"]["inclusionProof"]["hashes"][0] =
            serde_json::Value::String("00".repeat(32));
        assert!(verify_inclusion_proof(&entry, &fixture::log_id(), &fixture::log_pem()).is_err());

        let mut entry = fixture::entry(&h, 5, false);
        entry["verification"]["inclusionProof"]["hashes"] = serde_json::json!([]);
        assert!(verify_inclusion_proof(&entry, &fixture::log_id(), &fixture::log_pem()).is_err());
    }

    #[test]
    fn inclusion_proof_index_must_match_the_entry() {
        let h = signed_head(3);
        let mut entry = fixture::entry(&h, 5, false);
        entry["verification"]["inclusionProof"]["logIndex"] = serde_json::json!(4);
        assert!(verify_inclusion_proof(&entry, &fixture::log_id(), &fixture::log_pem()).is_err());
    }

    #[test]
    fn a_changed_inclusion_root_is_rejected() {
        let h = signed_head(3);
        let mut entry = fixture::entry(&h, 5, false);
        entry["verification"]["inclusionProof"]["rootHash"] =
            serde_json::Value::String("00".repeat(32));
        assert!(verify_inclusion_proof(&entry, &fixture::log_id(), &fixture::log_pem()).is_err());
    }

    #[test]
    fn an_empty_rekor_index_is_not_evidence_of_freshness() {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let h = signed_head(3);
        let url = fixture::serve(vec![]);
        let r = check_freshness(&url, &h, Some(&fixture::log_id())).expect("a verdict");
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "index_empty_unconfirmed");
    }

    #[test]
    fn a_rekor_index_miss_does_not_prove_non_inclusion() {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let h = signed_head(3);
        let later = fixture::entry(&signed_head(4), 9, false);
        let url = fixture::serve(vec![(
            fixture::id_of(&later),
            fixture::Served::Entry(later),
        )]);
        let r = check_freshness(&url, &h, Some(&fixture::log_id())).expect("a verdict");
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "index_miss_unconfirmed");
    }

    #[test]
    fn a_matching_rekor_index_entry_is_not_a_freshness_proof() {
        // The control: with nothing wrong, the fixture yields `ok`, so the
        // refusals below are about the newer entry and not about the fixture.
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let h = signed_head(3);
        let e = fixture::entry(&h, 5, false);
        let url = fixture::serve(vec![(fixture::id_of(&e), fixture::Served::Entry(e))]);
        let r = check_freshness(&url, &h, None).expect("a verdict");
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "index_head_match_unconfirmed");
    }

    #[test]
    fn rekor_can_report_a_newer_head_but_not_prove_rollback() {
        let r = older_then(fixture::Served::Entry(fixture::entry(
            &signed_head(4),
            9,
            false,
        )))
        .expect("a verdict");
        assert_eq!(r.status, "index_reports_newer_unconfirmed", "{r:?}");
    }

    #[test]
    fn a_newer_entry_answering_500_is_an_error_not_freshness() {
        let r = older_then(fixture::Served::Status(500));
        assert!(r.is_err(), "an unread entry produced a verdict: {r:?}");
    }

    #[test]
    fn a_newer_entry_that_times_out_is_an_error_not_freshness() {
        let r = older_then(fixture::Served::Silent);
        let e = r.expect_err("a timed-out entry produced a verdict");
        assert!(e.to_string().contains("curl did not complete"), "{e}");
    }

    #[test]
    fn a_newer_entry_carrying_malformed_data_is_an_error_not_freshness() {
        for garbage in ["not json", "{}", r#"{"x":{"logIndex":9}}"#] {
            let r = older_then(fixture::Served::Body(garbage));
            assert!(r.is_err(), "{garbage:?} produced a verdict: {r:?}");
        }
    }

    #[test]
    fn an_entry_is_authenticated_before_it_is_set_aside_as_another_signer_s() {
        // A forged SET over an entry naming some other signer: before, the
        // signer filter ran first and dropped it unread, so whatever the
        // endpoint served there was never examined.
        let other = Head {
            evidence_pubkey: Ed25519SigningKey::from_seed([0x55; 32]).public_key_hex(),
            ..head("blake3:fixture", 9)
        };
        let r =
            older_then(fixture::Served::Entry(fixture::entry(&other, 9, true))).expect("a verdict");
        assert!(!r.ok);
        assert_eq!(r.status, "bad_log_signature", "{r:?}");
    }

    #[test]
    fn a_genuine_entry_by_another_signer_is_set_aside() {
        // …and once authenticated, a third party's head under the same public
        // anchor is not ours and changes nothing.
        let other = Head {
            evidence_pubkey: Ed25519SigningKey::from_seed([0x55; 32]).public_key_hex(),
            ..head("blake3:fixture", 9)
        };
        let r = older_then(fixture::Served::Entry(fixture::entry(&other, 9, false)))
            .expect("a verdict");
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "index_head_match_unconfirmed", "{r:?}");
    }

    /// The older signed entry served at the newer one's URL. Its SET is
    /// genuine, so only its id gives it away.
    fn substituted(relabel: bool) -> Result<FreshnessReport, WitnessError> {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let old = signed_head(3);
        let old_entry = fixture::entry(&old, 5, false);
        let new_entry = fixture::entry(&signed_head(4), 9, false);
        let (old_id, new_id) = (fixture::id_of(&old_entry), fixture::id_of(&new_entry));
        let served = if relabel {
            // The response map says "this is the entry you asked for".
            fixture::Served::Under(new_id.clone(), old_entry.clone())
        } else {
            fixture::Served::Under(old_id.clone(), old_entry.clone())
        };
        let url = fixture::serve(vec![
            (old_id, fixture::Served::Entry(old_entry)),
            (new_id, served),
        ]);
        check_freshness(&url, &old, Some(&fixture::log_id()))
    }

    #[test]
    fn an_older_entry_served_for_a_newer_id_is_refused() {
        let e = substituted(false).expect_err("an older head must not read as fresh");
        assert!(e.to_string().contains("answered with entry"), "{e}");
    }

    #[test]
    fn an_older_entry_relabeled_as_the_newer_one_is_refused() {
        // The map key is outside the SET: relabeling it changes nothing a
        // signature covers. The body's hash is what the id names.
        let e = substituted(true).expect_err("an older head must not read as fresh");
        assert!(e.to_string().contains("not the entry its id names"), "{e}");
    }

    #[test]
    fn an_entry_id_with_its_tree_prefix_names_the_same_entry() {
        super::super::witness::CURL_MAX_TIME_OVERRIDE.with(|c| c.set(Some(2)));
        let h = signed_head(3);
        let e = fixture::entry(&h, 5, false);
        let entry_id = format!("{}{}", "0123456789abcdef", fixture::id_of(&e));
        let url = fixture::serve(vec![
            (entry_id, fixture::Served::Entry(e.clone())),
            (fixture::id_of(&e), fixture::Served::Entry(e)),
        ]);
        let r = check_freshness(&url, &h, Some(&fixture::log_id())).expect("a verdict");
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "index_head_match_unconfirmed", "{r:?}");
        assert_eq!(rekor_uuid("ab"), None);
    }

    // -- P-256, known answers -------------------------------------------------

    /// RFC 6979 appendix A.2.5, P-256 with SHA-256, message "sample". The
    /// signing key is test-only here, but it is the same ECDSA code that
    /// verifies Rekor's signatures, and the vector comes from the standard.
    #[test]
    fn p256_matches_the_rfc_6979_vector() {
        use p256::ecdsa::signature::{Signer, Verifier};
        let x = hash32_from_hex("c9afa9d845ba75166b5c215767b1d6934e50c3db36e89b127b8a622b120f6721")
            .unwrap();
        let sk = p256::ecdsa::SigningKey::from_slice(&x).unwrap();
        let point = sk.verifying_key().to_sec1_point(false);
        assert_eq!(
            hex_lower(point.as_bytes()),
            "0460fed4ba255a9d31c961eb74c6356d68c049b8923b61fa6ce669622e60f29fb6\
             7903fe1008b8bc99a41ae9e95628bc64f2f1b20c2d7e9f5177a3c294d4462299"
        );
        let sig: p256::ecdsa::Signature = sk.sign(b"sample");
        assert_eq!(
            hex_lower(&sig.to_bytes()),
            "efd48b2aacb6a8fd1140dd9cd45e81d69d2c877b56aaf991c34d0ea84eaf3716\
             f7cb1c942d657c41d436c7a1b6e29f65f3e900dbb9aff4064dc4ab2f843acda8"
        );
        assert!(sk.verifying_key().verify(b"sample", &sig).is_ok());
    }

    /// A PEM public key and a DER signature produced by Litatoli 0.1.0
    /// (p256 0.13), read back through exactly the calls the checkpoint and SET
    /// verifiers make. OpenSSL 3.5.5 also accepts the pair
    /// (`openssl dgst -sha256 -verify key.pem -signature sig.der msg`).
    #[test]
    fn a_p256_signature_from_0_1_0_still_verifies() {
        use p256::ecdsa::signature::Verifier;
        use p256::ecdsa::{Signature, VerifyingKey};
        use p256::pkcs8::DecodePublicKey;
        const PEM: &str = "-----BEGIN PUBLIC KEY-----\n\
MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEHhhTL9R1TALzBB2cdc6zO4P/2BrH\n\
zk/ogsyxyYvFiW6kbDEcTi/0DdlqNlPm5FRF0y3+SG7O11x6kMahiIHAow==\n\
-----END PUBLIC KEY-----\n";
        const DER: &str =
            "3045022100ef75edfca40c9e815c995547cc9009814ff48b1c287d05f955f9658703a2c713\
                           0220172dd0d443c435c573401261e0fa94aa01dbc06cabfd127c9fc992cf4eaf9de6";
        let msg = b"litatoli:p256:kat\n";
        let der: Vec<u8> = (0..DER.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&DER[i..i + 2], 16).unwrap())
            .collect();

        let vk = VerifyingKey::from_public_key_pem(PEM).unwrap();
        let sig = Signature::from_der(&der).unwrap();
        assert!(vk.verify(msg, &sig).is_ok());
        assert!(vk.verify(b"litatoli:p256:kaT\n", &sig).is_err());

        // The fixture's key is the same key, and encodes to the same bytes.
        assert_eq!(fixture::log_pem(), PEM);
        assert_eq!(
            log_id_from_pem(PEM).as_deref(),
            Some("ce97ec20d43661a19b215cb2e376a698d0b4aa2aa5b4c7854e916bd05082fcee")
        );
        // A high-S twin (s' = n - s) of the same signature. Go's crypto/ecdsa,
        // which Rekor signs with, does not normalise S, and neither p256 0.13
        // nor p256 0.14 enforces low-S for P-256 (NORMALIZE_S is false), so
        // such a signature must keep verifying. OpenSSL 3.5.5 accepts it too.
        const HIGH_S_RAW: &str = "ef75edfca40c9e815c995547cc9009814ff48b1c287d05f955f9658703a2c713\
                                  e8d22f2abc3bca3b8cbfed9e1f056b55bb0b3a40fb1a8c0853f037f3adb3876b";
        let high_s: Vec<u8> = (0..HIGH_S_RAW.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&HIGH_S_RAW[i..i + 2], 16).unwrap())
            .collect();
        let high_s = Signature::from_slice(&high_s).unwrap();
        assert!(vk.verify(msg, &high_s).is_ok());
        assert!(vk.verify(&msg[1..], &high_s).is_err());
        // RFC 6979: the same key over the same bytes signs the same DER.
        use p256::ecdsa::signature::Signer;
        let sk = p256::ecdsa::SigningKey::from_slice(&[7u8; 32]).unwrap();
        let again: Signature = sk.sign(msg);
        assert_eq!(again.to_der().as_bytes(), der.as_slice());
    }
}
