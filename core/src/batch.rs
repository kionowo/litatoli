//! Batch verification with rayon-based parallelism.
//!
//! Accepts a vector of `VerifySpec` items and executes them in parallel,
//! aggregating individual results into a single `VerifyReport`.

use std::path::{Path, PathBuf};

use rayon::prelude::*;

use crate::db_verifier;
use crate::git;
use crate::hasher::sha256_file;
use crate::hitl_triggers;
use crate::types::{Finding, SpecEntry, VerifyReport, VerifySpec};

/// Run all verification specs in parallel and return an aggregated report.
pub fn batch_verify(specs: &[VerifySpec]) -> VerifyReport {
    let entries: Vec<SpecEntry> = specs
        .par_iter()
        .enumerate()
        .map(|(i, spec)| verify_one(i, spec))
        .collect();

    let passed = entries.iter().filter(|e| e.ok).count();
    let overall_ok = passed == entries.len();

    VerifyReport {
        overall_ok,
        specs: Some(entries),
        metrics: Some(serde_json::json!({
            "total": specs.len(),
            "passed": passed,
            "failed": specs.len() - passed,
        })),
    }
}

fn verify_one(index: usize, spec: &VerifySpec) -> SpecEntry {
    match spec {
        VerifySpec::File {
            path,
            expected_hash,
        } => verify_file_spec(index, path, expected_hash.as_deref()),

        VerifySpec::GitCommit { hash, cwd } => verify_git_commit_spec(index, hash, Path::new(cwd)),

        VerifySpec::GitPush {
            remote,
            branch,
            hash,
            cwd,
        } => verify_git_push_spec(index, remote, branch, hash, Path::new(cwd)),

        VerifySpec::Message { text, cwd } => verify_message_spec(index, text, Path::new(cwd)),

        VerifySpec::DbState {
            connection_string,
            query,
            expected_hash,
        } => verify_db_state_spec(index, connection_string, query, expected_hash),
    }
}

fn verify_file_spec(index: usize, path: &str, expected_hash: Option<&str>) -> SpecEntry {
    let file_path = PathBuf::from(path);
    let spec_id = format!("batch[{index}]:verify-file:{path}");

    if !file_path.exists() {
        return SpecEntry {
            id: spec_id,
            ok: false,
            findings: Some(vec![Finding::new(
                "file_absent",
                format!("File {path} does not exist"),
            )]),
        };
    }

    if let Some(expected) = expected_hash {
        match sha256_file(&file_path) {
            Ok(actual) if actual == expected => SpecEntry {
                id: spec_id,
                ok: true,
                findings: None,
            },
            Ok(actual) => SpecEntry {
                id: spec_id,
                ok: false,
                findings: Some(vec![Finding::new(
                    "hash_mismatch",
                    format!("Hash mismatch: expected {expected}, got {actual}"),
                )]),
            },
            Err(e) => SpecEntry {
                id: spec_id,
                ok: false,
                findings: Some(vec![Finding::new(
                    "hash_unreadable",
                    format!("Hash computation failed: {e}"),
                )]),
            },
        }
    } else {
        SpecEntry {
            id: spec_id,
            ok: true,
            findings: None,
        }
    }
}

fn verify_git_commit_spec(index: usize, hash: &str, cwd: &Path) -> SpecEntry {
    let spec_id = format!("batch[{index}]:verify-git-commit:{hash}");
    match git::verify_commit(cwd, hash) {
        Ok(_) => SpecEntry {
            id: spec_id,
            ok: true,
            findings: None,
        },
        Err(e) => SpecEntry::failed(spec_id, "git_commit_unverified", e.to_string()),
    }
}

fn verify_git_push_spec(
    index: usize,
    remote: &str,
    branch: &str,
    hash: &str,
    cwd: &Path,
) -> SpecEntry {
    let spec_id = format!("batch[{index}]:verify-git-push:{remote}/{branch}:{hash}");
    match git::verify_push(cwd, remote, branch, hash) {
        Ok(_) => SpecEntry {
            id: spec_id,
            ok: true,
            findings: None,
        },
        Err(e) => SpecEntry::failed(spec_id, "git_push_unverified", e.to_string()),
    }
}

fn verify_message_spec(index: usize, text: &str, cwd: &Path) -> SpecEntry {
    let spec_id = format!("batch[{index}]:evaluate-message");
    let result = hitl_triggers::evaluate_message(text, cwd, None, None, None);

    // Three outcomes, and `triggered` decides none of them: a retry is needed
    // or it is not. The branch that also read `triggered` built, by hand, the
    // very entry `SpecEntry::failed` builds — two spellings of one answer,
    // which is two places for it to drift.
    if result.evidence_verified || !result.requires_retry {
        SpecEntry {
            id: spec_id,
            ok: true,
            findings: None,
        }
    } else {
        SpecEntry::failed(spec_id, "hitl_retry_required", result.reason)
    }
}

fn verify_db_state_spec(
    index: usize,
    connection_string: &str,
    query: &str,
    expected_hash: &str,
) -> SpecEntry {
    let redacted = db_verifier::redact_connection_string(connection_string);
    let spec_id = format!("batch[{index}]:verify-db-state:{redacted}");
    match db_verifier::run_db_query_and_hash(connection_string, query) {
        Ok(result) => {
            let hash_match = result.actual_hash == expected_hash;
            if hash_match {
                SpecEntry::passed(spec_id)
            } else {
                SpecEntry::failed(
                    spec_id,
                    "hash_mismatch",
                    format!(
                        "Hash mismatch: expected {expected_hash}, got {}",
                        result.actual_hash
                    ),
                )
            }
        }
        Err(e) => SpecEntry::failed(spec_id, "db_unreachable", e.to_string()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn a_message_claiming_nothing_passes_and_an_unproven_claim_does_not() {
        // Two of the three shapes an evaluated message takes, both of which a
        // caller acts on. A message that claims no success is not a failure:
        // reporting it as one turns every ordinary sentence an agent writes
        // into a blocked run. A success claim with nothing to back it must
        // come back refused, with the code a gate branches on.
        let cwd = std::path::Path::new(".");

        let quiet = verify_message_spec(0, "still working on the parser", cwd);
        assert!(quiet.ok, "no claim, nothing to prove: {quiet:?}");
        assert!(quiet.findings.is_none());

        let claimed = verify_message_spec(1, "Done! I successfully fixed the bug.", cwd);
        assert!(!claimed.ok, "a success claim with no evidence: {claimed:?}");
        let findings = claimed.findings.expect("a refusal carries a finding");
        assert_eq!(findings.len(), 1);
        assert_eq!(findings[0].reason, "hitl_retry_required");
        assert!(
            !findings[0].message.is_empty(),
            "and a sentence for a person"
        );
    }

    #[test]
    fn test_batch_verify_file_exists() {
        let dir = crate::test_scratch::unique("litatoli_batch_test");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.txt");
        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);

        let specs = vec![VerifySpec::File {
            path: file.display().to_string(),
            expected_hash: None,
        }];

        let report = batch_verify(&specs);
        assert!(report.overall_ok);
        assert_eq!(report.specs.as_ref().unwrap().len(), 1);
        assert!(report.specs.as_ref().unwrap()[0].ok);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_batch_verify_file_missing() {
        let specs = vec![VerifySpec::File {
            path: "/nonexistent/path/file.txt".to_string(),
            expected_hash: None,
        }];

        let report = batch_verify(&specs);
        assert!(!report.overall_ok);
        assert!(!report.specs.as_ref().unwrap()[0].ok);
    }

    #[test]
    fn test_batch_verify_mixed() {
        let dir = crate::test_scratch::unique("litatoli_batch_test_mixed");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("exists.txt");
        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"data").unwrap();
        drop(f);

        let specs = vec![
            VerifySpec::File {
                path: file.display().to_string(),
                expected_hash: None,
            },
            VerifySpec::File {
                path: "/nonexistent/nope.txt".to_string(),
                expected_hash: None,
            },
        ];

        let report = batch_verify(&specs);
        assert!(!report.overall_ok); // one failure
        let entries = report.specs.as_ref().unwrap();
        assert!(entries[0].ok);
        assert!(!entries[1].ok);

        std::fs::remove_dir_all(&dir).ok();
    }

    /// The batch report — its spec ids, findings and messages — is printed and
    /// stored. A password in any connection-string form must not reach it,
    /// whether the query ran or failed. Port 1 on loopback refuses the
    /// connection, so every one of these fails, which is the path that echoes
    /// most.
    #[test]
    fn a_db_report_never_carries_the_password_even_on_failure() {
        let cases = [
            (
                "host=127.0.0.1 port=1 dbname=a password='two words'",
                vec!["two words", "words"],
            ),
            (
                "host=127.0.0.1 port=1 password = sp4ced dbname=a",
                vec!["sp4ced"],
            ),
            (
                r"host=127.0.0.1 port=1 password=es\ caped dbname=a",
                vec!["es caped", "caped"],
            ),
            ("postgresql://u@127.0.0.1:1/a?password=qu3ry", vec!["qu3ry"]),
            ("postgresql://u:us3rinfo@127.0.0.1:1/a", vec!["us3rinfo"]),
            (
                "host=127.0.0.1 password='never closed",
                vec!["never closed", "closed"],
            ),
            // PostgreSQL strings that end like SQLite files: once sent to
            // sqlite3 and printed whole.
            (
                "postgresql://u:url-db-pw@127.0.0.1:1/app.db",
                vec!["url-db-pw"],
            ),
            (
                "postgres://u:url-sq-pw@127.0.0.1:1/app.sqlite",
                vec!["url-sq-pw"],
            ),
            (
                "postgresql://u@127.0.0.1:1/app.sqlite3?password=q-s3-pw",
                vec!["q-s3-pw"],
            ),
            (
                "host=127.0.0.1 port=1 password=kv-db-pw dbname=app.db",
                vec!["kv-db-pw"],
            ),
            (
                "host=127.0.0.1 port=1 password='kv two' dbname=app.sqlite",
                vec!["kv two", "two"],
            ),
            (
                "host=127.0.0.1 port=1 password=kv-s3-pw dbname=app.sqlite3",
                vec!["kv-s3-pw"],
            ),
        ];
        let specs: Vec<VerifySpec> = cases
            .iter()
            .map(|(dsn, _)| VerifySpec::DbState {
                connection_string: dsn.to_string(),
                query: "select 1".to_string(),
                expected_hash: "00".repeat(32),
            })
            .collect();
        let report = batch_verify(&specs);
        assert!(!report.overall_ok);
        let text = serde_json::to_string(&report).unwrap();
        for (dsn, secrets) in &cases {
            for secret in secrets {
                assert!(
                    !text.contains(secret),
                    "{dsn}: {secret:?} is in the report: {text}"
                );
            }
        }
    }
}
