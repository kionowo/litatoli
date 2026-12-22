//! The published vocabulary of `Finding.reason` — the codes a caller branches on.
//!
//! A `Finding` goes out in the report as `{reason, message}`. The message is
//! prose and may be rewritten whenever it reads better; the **reason is the
//! contract**, and it is never reworded once published. A CI gate, a dashboard
//! or an auditor's tool reads it, and renaming one silently turns a gate that
//! blocks into a gate that passes.
//!
//! `verify::Failure` already keeps its own list this way, guarded by a scan of
//! its own source. These are the codes raised on the other side of the product
//! — the batch runner and the CLI — and they are what a caller of the JSON
//! report actually sees.

use std::path::Path;

/// Every `Finding.reason` this product may raise.
///
/// | Code | What it says |
/// |---|---|
/// | `attestation_rejected` | a signed statement was refused (its content or its signer) |
/// | `check_failed` | a declared check ran and did not pass |
/// | `command_failed` | the command exited non-zero |
/// | `db_unreachable` | the database named by the check could not be reached |
/// | `file_absent` | a file the check names is not there |
/// | `git_commit_unverified` | a commit was claimed and could not be confirmed |
/// | `git_push_unverified` | a push was claimed and could not be confirmed |
/// | `hash_mismatch` | the file is there and its content is not the one recorded |
/// | `hash_unreadable` | the hash could not be computed at all |
/// | `head_mismatch` | the log's head is not the head that was pinned |
/// | `head_unauthenticated` | the head matches, and no signature covers it, so it proves nothing |
/// | `hitl_retry_required` | a human has to look before this can be settled |
/// | `hypothesis_unproven` | the stated hypothesis was not established by the run |
/// | `input_unreadable` | the input file could not be read or parsed |
/// | `key_registry_invalid` | the signed key registry did not verify |
/// | `package_diverged` | two packages were compared and their payloads differ |
/// | `package_identity_unproven` | nothing differed, at a level that cannot assert identity |
/// | `package_content_mismatch` | an entry's bytes are not the ones the package declares |
/// | `package_entry_duplicated` | one name appears twice, so the package is ambiguous |
/// | `package_header_mismatch` | a package describes one entry two ways |
/// | `package_too_large` | the package declares more than the reader accepts to hold or inflate |
/// | `package_unreadable` | the package did not parse as an archive |
/// | `proof_absent` | nothing was produced to prove the claim |
/// | `registry_invalid` | the registry file did not parse |
/// | `timestamp_unvalidated` | a timestamp token was stored but not checked |
/// | `trust_anchor_absent` | nothing pins who may sign, so the log is only self-consistent |
/// | `verification_errored` | verification could not run to a verdict |
/// | `verification_failed` | verification ran and the answer is no |
/// | `witness_rejected` | the freshness witness refused the head |
/// | `witness_record_absent` | the witness has never recorded a head for that workload |
///
/// Lowercase and underscores only, so a code can be a JSON key, a metric label
/// or a shell comparison with no quoting rules in the way.
pub const PUBLISHED: &[&str] = &[
    "attestation_rejected",
    "check_failed",
    "command_failed",
    "db_unreachable",
    "file_absent",
    "git_commit_unverified",
    "git_push_unverified",
    "hash_mismatch",
    "hash_unreadable",
    "head_mismatch",
    "head_unauthenticated",
    "hitl_retry_required",
    "hypothesis_unproven",
    "input_unreadable",
    "key_registry_invalid",
    "package_content_mismatch",
    "package_diverged",
    "package_entry_duplicated",
    "package_header_mismatch",
    "package_identity_unproven",
    "package_too_large",
    "package_unreadable",
    "proof_absent",
    "registry_invalid",
    "timestamp_unvalidated",
    "trust_anchor_absent",
    "verification_errored",
    "verification_failed",
    "witness_rejected",
    "witness_record_absent",
];

/// The codes one Rust source file raises.
///
/// Everything from `#[cfg(test)]` on is dropped: a test module that writes
/// `Finding::new(` inside a string literal — the scanner itself does — would
/// otherwise report its own scaffolding.
pub fn codes_raised_in(source: &str) -> Vec<String> {
    let src = match source.find("#[cfg(test)]") {
        Some(i) => &source[..i],
        None => source,
    };
    let mut out = Vec::new();
    for opener in ["Finding::new(", "::failed("] {
        for (i, _) in src.match_indices(opener) {
            let rest = &src[i + opener.len()..];
            // `Finding::new("code", …)` names the code first; `failed(id,
            // "code", …)` names it second — in both, it is the LAST quoted
            // string before the message argument, so take the quoted run that
            // is a plain machine code and stop at the first that is not.
            let mut cursor = rest;
            for _ in 0..2 {
                let Some(open) = cursor.find('"') else { break };
                let Some(close) = cursor[open + 1..].find('"') else {
                    break;
                };
                let candidate = &cursor[open + 1..open + 1 + close];
                // A message contains spaces or capitals; a code never does.
                if !candidate.is_empty()
                    && candidate
                        .chars()
                        .all(|c| c.is_ascii_lowercase() || c == '_' || c.is_ascii_digit())
                {
                    out.push(candidate.to_string());
                    break;
                }
                cursor = &cursor[open + 1 + close + 1..];
            }
        }
    }
    out.sort();
    out.dedup();
    out
}

/// Every `(file, code)` raised under `dir` that `PUBLISHED` does not list.
///
/// Empty is the only acceptable answer. Anything else is a code a caller can
/// receive and cannot have branched on, because nobody wrote it down.
pub fn unpublished_under(dir: &Path) -> Vec<(String, String)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(p) = stack.pop() {
        let Ok(entries) = std::fs::read_dir(&p) else {
            continue;
        };
        for e in entries.flatten() {
            let path = e.path();
            if path.is_dir() {
                stack.push(path);
            } else if path.extension().is_some_and(|x| x == "rs") {
                let Ok(text) = std::fs::read_to_string(&path) else {
                    continue;
                };
                for code in codes_raised_in(&text) {
                    if !PUBLISHED.contains(&code.as_str()) {
                        out.push((path.display().to_string(), code));
                    }
                }
            }
        }
    }
    out.sort();
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_code_raised_in_core_is_published() {
        // The failure this catches: somebody adds a check with a new code and
        // nobody writes it down, so a caller reading the list branches on a set
        // that is already incomplete — and finds out from a run that failed for
        // a reason their gate did not know about.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let missing = unpublished_under(&dir);
        assert!(
            missing.is_empty(),
            "raised but not in PUBLISHED: {missing:?}"
        );
    }

    #[test]
    fn the_scanner_still_finds_codes() {
        // A scanner that quietly stops matching passes every check forever.
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
        let mut seen = 0usize;
        let mut stack = vec![dir];
        while let Some(p) = stack.pop() {
            for e in std::fs::read_dir(&p).into_iter().flatten().flatten() {
                let path = e.path();
                if path.is_dir() {
                    stack.push(path);
                } else if path.extension().is_some_and(|x| x == "rs") {
                    seen +=
                        codes_raised_in(&std::fs::read_to_string(&path).unwrap_or_default()).len();
                }
            }
        }
        assert!(
            seen >= 5,
            "the scan found {seen} codes; it has stopped working"
        );
    }

    #[test]
    fn the_guard_reports_an_unpublished_code_it_finds_on_disk() {
        // A guard nobody has ever seen fail is not a guard. This walks a real
        // directory holding a real Rust file that raises a code nobody wrote
        // down, and the guard must name it — file and code. A version of this
        // function that always answers "nothing" would pass every other test
        // in this module while protecting nothing at all.
        let dir = std::env::temp_dir().join(format!("litatoli-reason-{}", std::process::id()));
        let nested = dir.join("nested");
        std::fs::create_dir_all(&nested).expect("scratch dir");
        std::fs::write(
            nested.join("raiser.rs"),
            "fn f() { Finding::new(\"a_code_nobody_wrote_down\", \"boom\"); }\n",
        )
        .expect("write");
        // A file that is not Rust is not source, whatever it contains.
        std::fs::write(
            dir.join("notes.txt"),
            "Finding::new(\"another_unlisted_code\", \"boom\")\n",
        )
        .expect("write");
        // And a published code raised in a real file is not a finding.
        std::fs::write(
            dir.join("fine.rs"),
            "fn g() { Finding::new(\"file_absent\", \"gone\"); }\n",
        )
        .expect("write");

        let found = unpublished_under(&dir);
        std::fs::remove_dir_all(&dir).ok();

        assert_eq!(
            found.len(),
            1,
            "exactly the one unpublished code: {found:?}"
        );
        assert_eq!(found[0].1, "a_code_nobody_wrote_down");
        assert!(found[0].0.ends_with("raiser.rs"), "{:?}", found[0].0);
    }

    #[test]
    fn a_code_is_found_even_when_it_is_not_the_first_quoted_string() {
        // `failed(id, "code", "message")` names the code second, and an `id`
        // that is itself a literal pushes it further along. The scan has to
        // walk past what is not a code and keep looking — landing one
        // character off reads a fragment, and a fragment matches nothing in
        // the published list, so the guard goes quiet exactly when it should
        // speak.
        assert_eq!(
            codes_raised_in(r#"CheckResult::failed("Some Id Here", "db_unreachable", "went bad")"#),
            vec!["db_unreachable".to_string()],
        );
        assert_eq!(
            codes_raised_in(r#"Finding::new("Not A Code", "hitl_retry_required")"#),
            vec!["hitl_retry_required".to_string()],
        );
        // Two raises in one file, both reported, in sorted order.
        assert_eq!(
            codes_raised_in(
                "Finding::new(\"proof_absent\", \"x\"); Finding::new(\"file_absent\", \"y\");"
            ),
            vec!["file_absent".to_string(), "proof_absent".to_string()],
        );
    }

    #[test]
    fn a_code_is_read_from_either_shape() {
        assert_eq!(
            codes_raised_in(r#"Finding::new("file_absent", format!("File {p} does not exist"))"#),
            vec!["file_absent".to_string()],
        );
        assert_eq!(
            codes_raised_in(r#"CheckResult::failed(id, "db_unreachable", e.to_string())"#),
            vec!["db_unreachable".to_string()],
        );
        // A message is not a code, and a run with no code at all yields none.
        assert!(codes_raised_in(r#"Finding::new(computed, msg)"#).is_empty());
    }

    #[test]
    fn codes_are_machine_readable_and_stay_that_way() {
        for code in PUBLISHED {
            assert!(
                code.chars().all(|c| c.is_ascii_lowercase() || c == '_') && !code.is_empty(),
                "{code:?} is not a usable machine code"
            );
        }
    }
}

/// Guards that the DOCUMENTATION carries what the source publishes.
///
/// `PUBLISHED` above is a Rust constant inside a source-available crate. A
/// customer writing a CI gate against the JSON report reads the docs site, not
/// this file — so a list guarded here and absent there is published to nobody.
/// The same holds for the environment variables the binary reads.
#[cfg(test)]
mod published_where_a_reader_can_see_it {
    use std::path::{Path, PathBuf};

    fn docs(name: &str) -> String {
        let p: PathBuf = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("..")
            .join("docs")
            .join(name);
        std::fs::read_to_string(&p).unwrap_or_else(|e| panic!("{}: {e}", p.display()))
    }

    #[test]
    fn every_report_code_is_in_the_reference() {
        let reference = docs("REFERENCE.md");
        let missing: Vec<_> = super::PUBLISHED
            .iter()
            .filter(|c| !reference.contains(&format!("`{c}`")))
            .collect();
        assert!(
            missing.is_empty(),
            "codes a caller can receive and cannot read about: {missing:?}"
        );
    }

    #[test]
    fn every_chain_code_is_in_the_reference() {
        // The per-entry vocabulary lives in `verify.rs` and is guarded there
        // against the source. This is the other half: it must also be readable.
        let reference = docs("REFERENCE.md");
        let verify =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("src/verify.rs"))
                .expect("verify.rs");
        let list = verify
            .split_once("const PUBLISHED: &[&str] = &[")
            .expect("verify.rs still declares PUBLISHED")
            .1
            .split_once("];")
            .expect("terminated")
            .0;
        let codes: Vec<&str> = list
            .split('"')
            .filter(|s| !s.trim().is_empty() && !s.contains(','))
            .collect();
        assert!(codes.len() >= 5, "the scan found {} codes", codes.len());
        let missing: Vec<_> = codes
            .iter()
            .filter(|c| !reference.contains(&format!("`{c}`")))
            .collect();
        assert!(
            missing.is_empty(),
            "chain codes not documented: {missing:?}"
        );
    }

    #[test]
    fn every_environment_variable_the_binary_reads_is_in_the_reference() {
        // How this was found: the output cap that decides how much of a
        // command's stdout the evidence keeps was readable only in a Rust
        // comment. An operator recording a long build had no way to know.
        let reference = docs("REFERENCE.md");
        let mut names = std::collections::BTreeSet::new();
        for dir in [
            Path::new(env!("CARGO_MANIFEST_DIR")).join("src"),
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../cli/src"),
        ] {
            let mut stack = vec![dir];
            while let Some(p) = stack.pop() {
                for e in std::fs::read_dir(&p).into_iter().flatten().flatten() {
                    let path = e.path();
                    if path.is_dir() {
                        stack.push(path);
                    } else if path.extension().is_some_and(|x| x == "rs") {
                        let text = std::fs::read_to_string(&path).unwrap_or_default();
                        let mut rest = text.as_str();
                        while let Some(i) = rest.find("LITATOLI_") {
                            let tail = &rest[i..];
                            let end = tail
                                .find(|c: char| {
                                    !(c.is_ascii_uppercase() || c == '_' || c.is_ascii_digit())
                                })
                                .unwrap_or(tail.len());
                            names.insert(tail[..end].to_string());
                            rest = &tail[end..];
                        }
                    }
                }
            }
        }
        assert!(names.len() >= 5, "the scan found {} names", names.len());
        let missing: Vec<_> = names
            .iter()
            .filter(|n| !reference.contains(n.as_str()))
            .collect();
        assert!(
            missing.is_empty(),
            "environment variables the binary reads and the reference does not name: {missing:?}"
        );
    }
}

/// What a published crate must carry.
///
/// These files are symlinks to the workspace root, because Cargo only packages
/// `LICENSE*` and `README.md` found in the crate's OWN directory. A deleted
/// symlink is invisible until a publish — which cannot be undone, since
/// crates.io never replaces or removes a version.
#[cfg(test)]
mod what_the_package_must_carry {
    use std::path::Path;

    #[test]
    fn both_crates_ship_their_licence_and_their_readme() {
        // BUSL-1.1's parameters — the Licensor, the Change Date, and the
        // Additional Use Grant that IS the commercial boundary — exist only in
        // LICENSE. `license = "BUSL-1.1"` in the manifest names the licence and
        // carries none of them.
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).parent().unwrap();
        for crate_dir in ["core", "cli"] {
            for file in ["LICENSE", "LICENSE-APACHE", "README.md"] {
                let p = root.join(crate_dir).join(file);
                assert!(
                    p.is_file(),
                    "{} would be published without {file} — Cargo only packages \
                     what is in the crate's own directory",
                    crate_dir
                );
            }
        }
    }

    #[test]
    fn the_shipped_licence_still_grants_redistribution() {
        // The whole distribution model rests on this clause: a customer's
        // auditor may be handed the verifier without an account. If the grant
        // is ever narrowed, the documentation that says so becomes false.
        let text = std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("LICENSE"))
            .expect("core/LICENSE");
        assert!(text.contains("Additional Use Grant"));
        assert!(
            text.contains("redistribute"),
            "the licence no longer grants redistribution; the docs claim it does"
        );
    }
}
