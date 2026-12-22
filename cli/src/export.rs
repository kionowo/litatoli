//! Export the evidence log as in-toto v1 Statements, optionally wrapped in
//! signed DSSE envelopes for interop with Sigstore-family tooling.
//!
//! Scope (deliberate): this is a **presentation-layer projection** of the
//! canonical log. The chain semantics (`seq`/`prev_hash` continuity, keyed-MAC
//! linkage, Merkle checkpoints, permit cross-anchoring) remain litatoli's own and
//! still require `verify-chain`; a DSSE verifier such as cosign can check that
//! each exported attestation is signed by the expected Ed25519 key, not that
//! the chain is unbroken. The canonical JSONL format is unchanged.
//!
//! Mapping per entry:
//! - subject[0]: `litatoli:evidence:<seq>:<evidence_type>` with an **unkeyed**
//!   BLAKE3 digest of the exact raw UTF-8 log line, so any holder of the
//!   original log can re-derive it without the MAC key.
//! - extra subjects when the payload carries `model_digest` / `permit_digest`
//!   (`blake3:<hex>`), so consumers can look attestations up by artifact digest.
//! - predicate: the full original entry, verbatim.
//!
//! `--chain-summary` appends one statement covering the whole file (digest =
//! unkeyed BLAKE3 of the file bytes; predicate = head MAC, seq range, distinct
//! signer pubkeys, trailing checkpoint payload if present).

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use base64::engine::general_purpose::STANDARD as B64;
use base64::Engine;
use serde_json::{json, Value};

use litatoli_core::hasher::Ed25519SigningKey;
use litatoli_core::types::{EvidenceEntry, EvidenceError, SpecEntry, VerifyReport};
use litatoli_core::verify::{verify_chain, TrustPolicy};

/// in-toto Statement type (v1).
const STATEMENT_TYPE: &str = "https://in-toto.io/Statement/v1";
/// DSSE payload type for in-toto statements.
const PAYLOAD_TYPE: &str = "application/vnd.in-toto+json";
/// Predicate type for a single evidence entry.
const PREDICATE_EVIDENCE: &str = "https://litatoli.dev/attestations/evidence/v1";
/// Predicate type for the whole-chain summary.
const PREDICATE_CHAIN: &str = "https://litatoli.dev/attestations/chain/v1";

/// DSSE v1 Pre-Authentication Encoding: `DSSEv1 SP len(type) SP type SP len(body) SP body`.
fn pae(payload_type: &str, payload: &[u8]) -> Vec<u8> {
    let mut v = Vec::with_capacity(payload.len() + payload_type.len() + 32);
    v.extend_from_slice(b"DSSEv1 ");
    v.extend_from_slice(payload_type.len().to_string().as_bytes());
    v.push(b' ');
    v.extend_from_slice(payload_type.as_bytes());
    v.push(b' ');
    v.extend_from_slice(payload.len().to_string().as_bytes());
    v.push(b' ');
    v.extend_from_slice(payload);
    v
}

fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut h = Sha256::new();
    h.update(data);
    h.finalize().iter().map(|b| format!("{b:02x}")).collect()
}

/// Byte-based: slicing the text panicked on a multi-byte character, and
/// `from_str_radix` read `+f` as `0f`.
fn hex_to_bytes(s: &str) -> Option<Vec<u8>> {
    let b = s.as_bytes();
    if !b.len().is_multiple_of(2) || !b.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    b.as_chunks::<2>()
        .0
        .iter()
        .map(|p| u8::from_str_radix(std::str::from_utf8(p).ok()?, 16).ok())
        .collect()
}

/// Extra subject from a `blake3:<hex>` payload digest field, if well-formed.
fn digest_subject(payload: &Value, field: &str, name: &str) -> Option<Value> {
    let hex = payload.get(field)?.as_str()?.strip_prefix("blake3:")?;
    if hex.is_empty() || !hex.chars().all(|c| c.is_ascii_hexdigit()) {
        return None;
    }
    Some(json!({ "name": name, "digest": { "blake3": hex.to_ascii_lowercase() } }))
}

/// Build the in-toto Statement for one raw log line.
///
/// `entry` is the parsed form of `raw_line` (parsed by the caller so a corrupt
/// log fails closed before anything is written).
fn statement_for_entry(raw_line: &str, entry: &Value) -> Result<Value, EvidenceError> {
    let seq = entry
        .get("seq")
        .and_then(Value::as_u64)
        .ok_or_else(|| EvidenceError::Other("entry missing numeric `seq`".to_string()))?;
    let evidence_type = entry
        .get("evidence_type")
        .and_then(Value::as_str)
        .ok_or_else(|| EvidenceError::Other(format!("entry seq {seq} missing `evidence_type`")))?;

    let raw = raw_line.as_bytes();
    let mut subjects = vec![json!({
        "name": format!("litatoli:evidence:{seq}:{evidence_type}"),
        // sha256 alongside blake3 so cosign's claims check can match the raw
        // log line passed as the blob (cosign only knows sha256 digests).
        "digest": {
            "blake3": blake3::hash(raw).to_hex().to_string(),
            "sha256": sha256_hex(raw),
        },
    })];
    if let Some(payload) = entry.get("payload") {
        if let Some(s) = digest_subject(payload, "model_digest", "model") {
            subjects.push(s);
        }
        if let Some(s) = digest_subject(payload, "permit_digest", "permit") {
            subjects.push(s);
        }
    }

    Ok(json!({
        "_type": STATEMENT_TYPE,
        "subject": subjects,
        "predicateType": PREDICATE_EVIDENCE,
        "predicate": entry,
    }))
}

/// Build the whole-chain summary Statement.
fn chain_summary(log_file: &Path, file_bytes: &[u8], entries: &[Value]) -> Value {
    let first_seq = entries.first().and_then(|e| e.get("seq")).cloned();
    let last = entries.last();
    let last_seq = last.and_then(|e| e.get("seq")).cloned();
    // Whichever suite wrote the log. Reading only `blake3_signature` left a
    // 国密 chain's summary with no head at all — the one field an out-of-band
    // pin is recorded from.
    let head_mac = last
        .and_then(|e| e.get("blake3_signature").or_else(|| e.get("sm3_signature")))
        .cloned();
    let suite = last
        .and_then(|e| e.get("algorithm"))
        .and_then(Value::as_str)
        .unwrap_or("unknown")
        .to_string();
    let checkpoint = last
        .filter(|e| e.get("evidence_type").and_then(Value::as_str) == Some("checkpoint"))
        .and_then(|e| e.get("payload"))
        .cloned();
    let mut pubkeys: Vec<String> = entries
        .iter()
        .filter_map(|e| {
            e.get("ed25519_pubkey")
                .or_else(|| e.get("sm2_pubkey"))
                .and_then(Value::as_str)
        })
        .map(|s| s.to_ascii_lowercase())
        .collect();
    pubkeys.sort();
    pubkeys.dedup();

    let name = log_file
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| log_file.display().to_string());
    json!({
        "_type": STATEMENT_TYPE,
        "subject": [{
            "name": format!("litatoli:chain:{name}"),
            "digest": {
                "blake3": blake3::hash(file_bytes).to_hex().to_string(),
                "sha256": sha256_hex(file_bytes),
            },
        }],
        "predicateType": PREDICATE_CHAIN,
        "predicate": {
            "entries": entries.len(),
            "first_seq": first_seq,
            "last_seq": last_seq,
            "head_mac": head_mac,
            "suite": suite,
            // `distinct_ed25519_pubkeys` predates the second suite and lists
            // the signers whatever signed. It keeps its name because a
            // consumer reads it; `signer_pubkeys` is the same list said
            // without the lie.
            "distinct_ed25519_pubkeys": pubkeys,
            "signer_pubkeys": pubkeys,
            "checkpoint": checkpoint,
        },
    })
}

/// Wrap a Statement in a DSSE envelope signed with `key` over the PAE.
fn dsse_envelope(statement: &Value, key: &Ed25519SigningKey) -> Result<Value, EvidenceError> {
    let body = serde_json::to_vec(statement)
        .map_err(|e| EvidenceError::Other(format!("serialize statement: {e}")))?;
    let sig_hex = key.sign(&pae(PAYLOAD_TYPE, &body));
    let sig = hex_to_bytes(&sig_hex)
        .ok_or_else(|| EvidenceError::Other("ed25519 signer produced non-hex".to_string()))?;
    Ok(json!({
        "payloadType": PAYLOAD_TYPE,
        "payload": B64.encode(&body),
        "signatures": [{
            "keyid": format!("ed25519:{}", key.public_key_hex()),
            "sig": B64.encode(&sig),
        }],
    }))
}

/// Wrap a signed DSSE envelope in a minimal Sigstore bundle (v0.3) — the format
/// `cosign verify-blob-attestation --bundle` reads directly. The signature keyid
/// is blanked so cosign matches the signature by the `--key` it is given; the
/// plain `--dsse` export keeps litatoli's self-describing `ed25519:<hex>` keyid.
/// litatoli uploads to no transparency log, so the bundle carries only public-key
/// verification material (verify with `--insecure-ignore-tlog`).
fn wrap_sigstore_bundle(envelope: &Value) -> Value {
    let mut env = envelope.clone();
    if let Some(sigs) = env.get_mut("signatures").and_then(Value::as_array_mut) {
        for s in sigs.iter_mut() {
            if let Some(obj) = s.as_object_mut() {
                obj.insert("keyid".to_string(), Value::String(String::new()));
            }
        }
    }
    json!({
        "mediaType": "application/vnd.dev.sigstore.bundle.v0.3+json",
        "verificationMaterial": { "publicKey": { "hint": "" } },
        "dsseEnvelope": env,
    })
}

const PREDICATE_RUN_EXPORT: &str = "https://litatoli.dev/attestations/run-export/v1";

/// Describe exactly which run-scoped statements this portable disclosure
/// contains. This is a signed producer selection, not a cryptographic proof
/// that the source log contains every event for that run.
fn run_export_manifest(
    run_id: &str,
    entries: &[(String, Value)],
    expected_pubkey: &str,
    expected_head: &str,
) -> Result<Value, EvidenceError> {
    let mut subjects = Vec::with_capacity(entries.len());
    let mut records = Vec::with_capacity(entries.len());
    for (raw_line, entry) in entries {
        let seq = entry
            .get("seq")
            .and_then(Value::as_u64)
            .ok_or_else(|| EvidenceError::Other("run export entry has no numeric seq".into()))?;
        let evidence_type = entry
            .get("evidence_type")
            .and_then(Value::as_str)
            .ok_or_else(|| {
                EvidenceError::Other(format!("run export entry {seq} has no evidence_type"))
            })?;
        subjects.push(json!({
            "name": format!("litatoli:evidence:{seq}:{evidence_type}"),
            "digest": { "blake3": blake3::hash(raw_line.as_bytes()).to_hex().to_string() },
        }));
        // Preserve the exact source line. Consumers hash its UTF-8 bytes and
        // parse it as JSON; no cross-language JSON canonicalization is needed.
        records.push(raw_line.clone());
    }
    Ok(json!({
        "_type": "https://in-toto.io/Statement/v1",
        "subject": subjects,
        "predicateType": PREDICATE_RUN_EXPORT,
        "predicate": {
            "scope": { "run_id": run_id },
            "selected_records": entries.len(),
            "selection_rule": "all recorded entries whose top-level run_id equals the requested run_id",
            "selection_completeness": "exporter_assertion",
            "source_chain": {
                "verification": "pinned_ed25519_chain_and_expected_head",
                "expected_pubkey": expected_pubkey,
                "expected_head": expected_head,
            },
            "event_capture_completeness": "not_established",
            "record_digests_cover": "utf8_bytes_of_raw_json_lines_embedded_below",
            "raw_records": records,
        },
    }))
}
/// Core of `export-attestations`: read the log, project it, write `out`.
///
/// Returns `(entries_exported, lines_written)`.
#[allow(clippy::too_many_arguments)]
fn export(
    log_file: &Path,
    out: &Path,
    dsse: bool,
    sigstore_bundle: bool,
    with_chain_summary: bool,
    run_id: Option<&str>,
    expected_pubkey: Option<&str>,
    expected_head: Option<&str>,
) -> Result<(usize, usize), EvidenceError> {
    let raw = std::fs::read(log_file)
        .map_err(|e| EvidenceError::Other(format!("read {}: {e}", log_file.display())))?;
    let text = String::from_utf8(raw.clone())
        .map_err(|_| EvidenceError::Other("evidence log is not valid UTF-8".to_string()))?;

    // Fail closed on any unparseable line: an export must never silently skip
    // evidence (a partial projection would read as "this is everything").
    let mut entries: Vec<(String, Value)> = Vec::new();
    for (i, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let v: Value = serde_json::from_str(line).map_err(|e| {
            EvidenceError::Other(format!("unparseable evidence at line {}: {e}", i + 1))
        })?;
        entries.push((line.to_string(), v));
    }
    if entries.is_empty() {
        return Err(EvidenceError::Other(
            "evidence log has no entries".to_string(),
        ));
    }

    // Run-scoped exports re-sign a presentation of existing evidence. Verify
    // the entire input chain against a caller-pinned signer and head first;
    // otherwise the export key could accidentally endorse edited JSON.
    let source_entries = entries;
    if run_id.is_some() {
        let expected_pubkey = expected_pubkey
            .map(str::trim)
            .filter(|key| !key.is_empty())
            .ok_or_else(|| {
                EvidenceError::Other(
                    "--run-id requires --expected-pubkey to trust the source chain".into(),
                )
            })?;
        let expected_head = expected_head
            .map(str::trim)
            .filter(|head| !head.is_empty())
            .ok_or_else(|| {
                EvidenceError::Other(
                    "--run-id requires --expected-head to bind the source chain tip".into(),
                )
            })?;
        let parsed = source_entries
            .iter()
            .map(|(raw_line, value)| {
                let entry = serde_json::from_str::<EvidenceEntry>(raw_line)
                    .map_err(|e| EvidenceError::Other(format!("invalid or duplicate evidence field: {e}")))?;
                let canonical_fields = serde_json::to_value(&entry)
                    .map_err(|e| EvidenceError::Other(format!("serialize source entry: {e}")))?;
                if &canonical_fields != value {
                    return Err(EvidenceError::Other(
                        "source entry contains unsupported or non-canonical fields; refusing to endorse it".into(),
                    ));
                }
                Ok(entry)
            })
            .collect::<Result<Vec<_>, EvidenceError>>()?;
        let report = verify_chain(
            &parsed,
            &TrustPolicy::Pinned(expected_pubkey.to_ascii_lowercase()),
        );
        if !report.ok {
            return Err(EvidenceError::Other(
                "source chain failed verification under --expected-pubkey".into(),
            ));
        }
        if !report.head_authenticated {
            return Err(EvidenceError::Other(
                "source chain tip is not authenticated by a format-2 signature; append a signed checkpoint before run-scoped export".into(),
            ));
        }
        if !report.positions_bound {
            return Err(EvidenceError::Other(format!(
                "source chain contains legacy entries not bound to its verified commitments: {:?}",
                report.unbound_seqs
            )));
        }
        let actual_head = parsed
            .last()
            .map(|entry| entry.mac_or_empty())
            .unwrap_or("");
        if !actual_head.eq_ignore_ascii_case(expected_head) {
            return Err(EvidenceError::Other(format!(
                "source chain head does not match --expected-head (got {actual_head})"
            )));
        }
    }
    // Keep the full parsed source for the optional chain summary, while a
    // run-scoped export discloses only matching entries from the pinned chain.
    let entries: Vec<(String, Value)> = match run_id {
        Some(scope) => source_entries
            .iter()
            .filter(|(_, entry)| entry.get("run_id").and_then(Value::as_str) == Some(scope))
            .cloned()
            .collect(),
        None => source_entries.clone(),
    };
    if run_id.is_some() && entries.is_empty() {
        return Err(EvidenceError::Other(format!(
            "no evidence entry carries run_id {:?}",
            run_id.unwrap_or_default()
        )));
    }

    // Scoped evidence sharing must be tamper-evident, so it always receives
    // a DSSE envelope. A Sigstore bundle also implies signing.
    let sign = dsse || sigstore_bundle || run_id.is_some();
    let key = if sign {
        Some(Ed25519SigningKey::load()?)
    } else {
        None
    };

    let n_entries = entries.len();
    let mut statements: Vec<Value> = Vec::with_capacity(entries.len() + 2);
    if let Some(scope) = run_id {
        statements.push(run_export_manifest(
            scope,
            &entries,
            expected_pubkey.expect("validated for run-scoped export"),
            expected_head.expect("validated for run-scoped export"),
        )?);
    }
    for (raw_line, entry) in &entries {
        statements.push(statement_for_entry(raw_line, entry)?);
    }
    if with_chain_summary {
        let values: Vec<Value> = source_entries.iter().map(|(_, v)| v.clone()).collect();
        statements.push(chain_summary(log_file, &raw, &values));
    }

    let mut buf = String::new();
    for st in &statements {
        let line = match &key {
            Some(k) => {
                let envelope = dsse_envelope(st, k)?;
                if sigstore_bundle {
                    serde_json::to_string(&wrap_sigstore_bundle(&envelope))
                } else {
                    serde_json::to_string(&envelope)
                }
            }
            None => serde_json::to_string(st),
        }
        .map_err(|e| EvidenceError::Other(format!("serialize attestation: {e}")))?;
        buf.push_str(&line);
        buf.push('\n');
    }
    std::fs::write(out, buf)
        .map_err(|e| EvidenceError::Other(format!("write {}: {e}", out.display())))?;
    Ok((n_entries, statements.len()))
}

/// Handler for the `export-attestations` subcommand. Writes attestations to
/// `out` (JSONL) and the standard single-JSON report to stdout.
#[allow(clippy::too_many_arguments)]
pub fn handle_export_attestations(
    log_file: PathBuf,
    out: PathBuf,
    run_id: Option<String>,
    expected_pubkey: Option<String>,
    expected_head: Option<String>,
    dsse: bool,
    sigstore_bundle: bool,
    chain_summary: bool,
) -> ExitCode {
    let env_pubkey = std::env::var("LITATOLI_ED25519_PUBKEY").ok();
    let env_head = std::env::var("LITATOLI_EXPECTED_HEAD").ok();
    let expected_pubkey = expected_pubkey.or(env_pubkey);
    let expected_head = expected_head.or(env_head);
    match export(
        &log_file,
        &out,
        dsse,
        sigstore_bundle,
        chain_summary,
        run_id.as_deref(),
        expected_pubkey.as_deref(),
        expected_head.as_deref(),
    ) {
        Ok((entries, lines)) => {
            let format = if sigstore_bundle {
                "sigstore-bundle+dsse+in-toto-v1"
            } else if run_id.is_some() && !dsse {
                "scoped-run-export+dsse+in-toto-v1"
            } else if dsse {
                "dsse+in-toto-v1"
            } else {
                "in-toto-v1"
            };
            crate::print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: "export-attestations".to_string(),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(json!({
                    "entries_exported": entries,
                    "attestations_written": lines,
                    "chain_summary": chain_summary,
                    "format": format,
                    "scope": run_id.as_ref().map(|id| json!({
                        "run_id": id,
                        "completeness": "exporter_assertion",
                    })),
                    "out": out.display().to_string(),
                })),
            });
            ExitCode::SUCCESS
        }
        // The same error report every other command prints, with a `reason`
        // to branch on. It was `{"overall_ok": false, "error": "…"}`, the one
        // refusal in the product a gate could not read the contract from.
        Err(e) => {
            crate::emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

/// Handler for `sign-attestation`: wrap an existing in-toto Statement (built by
/// any producer, e.g. nazelo-trust's runtime-enforcement attestation) in a
/// signed DSSE envelope with the configured Ed25519 key.
pub fn handle_sign_attestation(statement_file: PathBuf, out: PathBuf) -> ExitCode {
    match sign_attestation(&statement_file, &out) {
        Ok(keyid) => {
            crate::print_report(&VerifyReport {
                overall_ok: true,
                specs: Some(vec![SpecEntry {
                    id: "sign-attestation".to_string(),
                    ok: true,
                    findings: None,
                }]),
                metrics: Some(json!({
                    "signed": out.display().to_string(),
                    "keyid": keyid,
                    "format": "dsse+in-toto-v1",
                })),
            });
            ExitCode::SUCCESS
        }
        Err(e) => {
            crate::emit_error_report(&e);
            ExitCode::from(2)
        }
    }
}

/// Read an in-toto v1 Statement, sign it into a DSSE envelope, write `out`.
/// Fail-closed: only a well-formed Statement is signed — never arbitrary bytes,
/// so a signature never lends authority to something that is not an attestation.
fn sign_attestation(statement_file: &Path, out: &Path) -> Result<String, EvidenceError> {
    let raw = std::fs::read(statement_file)
        .map_err(|e| EvidenceError::Other(format!("read {}: {e}", statement_file.display())))?;
    let statement: Value = serde_json::from_slice(&raw)
        .map_err(|e| EvidenceError::Other(format!("statement is not valid JSON: {e}")))?;
    if statement.get("_type").and_then(Value::as_str) != Some(STATEMENT_TYPE) {
        return Err(EvidenceError::Other(format!(
            "not an in-toto v1 Statement (expected _type={STATEMENT_TYPE})"
        )));
    }
    if statement
        .get("predicateType")
        .and_then(Value::as_str)
        .is_none()
    {
        return Err(EvidenceError::Other(
            "statement has no predicateType".to_string(),
        ));
    }
    let key = Ed25519SigningKey::load()?;
    let envelope = dsse_envelope(&statement, &key)?;
    let line = serde_json::to_string(&envelope)
        .map_err(|e| EvidenceError::Other(format!("serialize envelope: {e}")))?;
    std::fs::write(out, format!("{line}\n"))
        .map_err(|e| EvidenceError::Other(format!("write {}: {e}", out.display())))?;
    Ok(format!("ed25519:{}", key.public_key_hex()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sign_attestation_refuses_non_statements_before_touching_the_key() {
        let dir = std::env::temp_dir().join(format!("litatoli-sign-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let bad = dir.join("not-a-statement.json");
        // Valid JSON, but not an in-toto v1 Statement -> refused, no key needed.
        std::fs::write(&bad, r#"{"hello":"world"}"#).unwrap();
        let out = dir.join("out.dsse");
        assert!(sign_attestation(&bad, &out).is_err());
        assert!(
            !out.exists(),
            "nothing is written when the input is refused"
        );
    }

    #[test]
    fn pae_matches_dsse_spec_shape() {
        // Worked example from the DSSE spec structure: lengths are ASCII
        // decimal byte counts of type and body.
        let got = pae("application/vnd.in-toto+json", b"hello");
        assert_eq!(
            got,
            b"DSSEv1 28 application/vnd.in-toto+json 5 hello".to_vec()
        );
    }

    #[test]
    fn hex_to_bytes_roundtrip_and_rejects() {
        assert_eq!(hex_to_bytes("00ff10"), Some(vec![0x00, 0xff, 0x10]));
        assert_eq!(hex_to_bytes("0"), None); // odd length
        assert_eq!(hex_to_bytes("zz"), None); // non-hex
    }

    #[test]
    fn sigstore_bundle_wraps_envelope_and_blanks_keyid() {
        let envelope = json!({
            "payloadType": PAYLOAD_TYPE,
            "payload": "eyJhIjoxfQ==",
            "signatures": [{ "keyid": "ed25519:abcd", "sig": "AAAA" }],
        });
        let bundle = wrap_sigstore_bundle(&envelope);
        assert_eq!(
            bundle["mediaType"],
            "application/vnd.dev.sigstore.bundle.v0.3+json"
        );
        assert!(bundle["verificationMaterial"]["publicKey"].is_object());
        // The envelope is carried verbatim, except the keyid is blanked so
        // cosign matches by --key.
        assert_eq!(bundle["dsseEnvelope"]["signatures"][0]["keyid"], "");
        assert_eq!(bundle["dsseEnvelope"]["signatures"][0]["sig"], "AAAA");
        assert_eq!(bundle["dsseEnvelope"]["payloadType"], PAYLOAD_TYPE);
        // The original envelope is untouched (blanking is on a clone).
        assert_eq!(envelope["signatures"][0]["keyid"], "ed25519:abcd");
    }

    #[test]
    fn statement_subject_digest_is_blake3_of_raw_line() {
        let raw = r#"  {"seq":1,"timestamp":"t","evidence_type":"ai_inference","payload":{"model_digest":"blake3:aabb","permit_digest":"blake3:CCDD"},"blake3_signature":"m","key_id":"k","algorithm":"blake3-keyed"}  "#;
        let entry: Value = serde_json::from_str(raw).unwrap();
        let st = statement_for_entry(raw, &entry).unwrap();
        assert_eq!(st["_type"], STATEMENT_TYPE);
        assert_eq!(st["predicateType"], PREDICATE_EVIDENCE);
        // subject 0: entry itself, digest over the exact raw line.
        assert_eq!(st["subject"][0]["name"], "litatoli:evidence:1:ai_inference");
        assert_eq!(
            st["subject"][0]["digest"]["blake3"],
            blake3::hash(raw.as_bytes()).to_hex().to_string()
        );
        // extra subjects from payload digests, hex lowercased.
        assert_eq!(st["subject"][1]["name"], "model");
        assert_eq!(st["subject"][1]["digest"]["blake3"], "aabb");
        assert_eq!(st["subject"][2]["name"], "permit");
        assert_eq!(st["subject"][2]["digest"]["blake3"], "ccdd");
        // predicate carries the entry verbatim.
        assert_eq!(st["predicate"], entry);
    }

    #[test]
    fn statement_rejects_entry_without_seq() {
        let raw = r#"{"evidence_type":"x"}"#;
        let entry: Value = serde_json::from_str(raw).unwrap();
        assert!(statement_for_entry(raw, &entry).is_err());
    }

    #[test]
    fn chain_summary_covers_head_and_checkpoint() {
        let e1: Value = serde_json::from_str(
            r#"{"seq":1,"evidence_type":"ai_inference","blake3_signature":"m1","ed25519_pubkey":"AA"}"#,
        )
        .unwrap();
        let e2: Value = serde_json::from_str(
            r#"{"seq":2,"evidence_type":"checkpoint","blake3_signature":"m2","ed25519_pubkey":"aa","payload":{"merkle_root":"blake3:beef","through_seq":1,"entry_count":1}}"#,
        )
        .unwrap();
        let st = chain_summary(Path::new("/tmp/evidence.jsonl"), b"bytes", &[e1, e2]);
        assert_eq!(st["subject"][0]["name"], "litatoli:chain:evidence.jsonl");
        assert_eq!(st["predicate"]["entries"], 2);
        assert_eq!(st["predicate"]["head_mac"], "m2");
        assert_eq!(st["predicate"]["distinct_ed25519_pubkeys"], json!(["aa"]));
        assert_eq!(st["predicate"]["checkpoint"]["merkle_root"], "blake3:beef");
    }
    #[test]
    fn run_export_manifest_hashes_exact_utf8_source_lines() {
        let lines = [
            r#"{"seq":7,"evidence_type":"cmd","z":1e+02,"u":"\u00e9"}"#,
            r#"{ "u":"\u00e9", "z":100, "evidence_type":"cmd", "seq":7 }"#,
        ];
        for raw in lines {
            let value: Value = serde_json::from_str(raw).unwrap();
            let manifest = run_export_manifest(
                "run-a",
                &[(raw.to_string(), value)],
                &"11".repeat(32),
                &"22".repeat(32),
            )
            .unwrap();
            assert_eq!(manifest["predicate"]["raw_records"][0].as_str(), Some(raw));
            assert_eq!(
                manifest["subject"][0]["digest"]["blake3"],
                blake3::hash(raw.as_bytes()).to_hex().to_string()
            );
        }
    }
}
