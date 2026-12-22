//! Git verification helpers.

use std::path::Path;

use tracing::info;

use crate::types::{CommitDetails, EvidenceError, VerificationResult};

/// Validate that `hash` is a bare hexadecimal object id (7–64 chars), rejecting
/// revision expressions.
///
/// Passing an arbitrary revision to `git show`/`ls-remote` lets an agent
/// "prove" a commit exists by naming any resolvable ref (`HEAD`, `main`,
/// `@{-1}`, a range) — the opposite of what an anti-fabrication verifier is
/// for. Requiring a literal object id closes that: the caller must supply the
/// actual hash it claims to have produced.
fn validate_commit_hash(hash: &str) -> Result<(), EvidenceError> {
    let ok = (7..=64).contains(&hash.len()) && hash.bytes().all(|b| b.is_ascii_hexdigit());
    if !ok {
        return Err(EvidenceError::VerificationFailed(format!(
            "invalid commit hash {hash:?}: expected a 7–64 char hex object id \
             (revision expressions such as HEAD, branch names, and ranges are rejected)"
        )));
    }
    Ok(())
}

/// Validate a git remote (name or URL): non-empty and not option-like.
///
/// A value beginning with `-` would be parsed by git as an option — e.g.
/// `--upload-pack=<cmd>` reaches `ls-remote` as remote-command execution. We
/// reject it and additionally pass `--end-of-options` at the call site.
fn validate_remote(remote: &str) -> Result<(), EvidenceError> {
    if remote.is_empty() || remote.starts_with('-') {
        return Err(EvidenceError::VerificationFailed(format!(
            "invalid remote {remote:?}: must be non-empty and must not start with '-'"
        )));
    }
    Ok(())
}

/// Validate a branch name to conservative refname syntax before it is
/// interpolated into `refs/heads/{branch}`.
fn validate_branch(branch: &str) -> Result<(), EvidenceError> {
    let ok = !branch.is_empty()
        && !branch.starts_with('-')
        && !branch.starts_with('/')
        && !branch.ends_with('/')
        && !branch.contains("..")
        && branch
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'/' | b'-'));
    if !ok {
        return Err(EvidenceError::VerificationFailed(format!(
            "invalid branch {branch:?}: expected refname chars [A-Za-z0-9._/-], \
             no leading '-'/'/', no '..'"
        )));
    }
    Ok(())
}

fn git(cwd: &Path, args: &[&str]) -> Result<std::process::Output, EvidenceError> {
    std::process::Command::new("git")
        .args(args)
        .current_dir(cwd)
        .output()
        .map_err(EvidenceError::Io)
}

/// The one object whose id starts with `hash`, as git spells it in full.
///
/// `--disambiguate` lists OBJECTS with that prefix and never consults refs, so
/// a branch that happens to be named `deadbeef` cannot stand in for an object,
/// and a prefix two objects share is refused instead of resolved to either.
fn resolve_object(cwd: &Path, hash: &str) -> Result<String, EvidenceError> {
    let out = git(cwd, &["rev-parse", &format!("--disambiguate={hash}")])?;
    if !out.status.success() {
        return Err(EvidenceError::VerificationFailed(format!(
            "git could not look up {hash}: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let ids: Vec<&str> = stdout.split_whitespace().collect();
    match ids.as_slice() {
        [] => Err(EvidenceError::Fabrication(format!(
            "Commit {hash} does not exist: no object has that id"
        ))),
        [one] => Ok(one.to_string()),
        many => Err(EvidenceError::VerificationFailed(format!(
            "{hash} is ambiguous: {} objects share that prefix; give more of the id",
            many.len()
        ))),
    }
}

/// Verify that a git commit exists and retrieve its details.
///
/// **The object must be a commit.** Before 2026-10-13 any object whose
/// `git show` printed four lines passed — a blob holding four lines of text
/// "proved" a commit, with its own lines reported as hash, author, date and
/// subject. The type is now read from git and anything but `commit` is refused.
///
/// An annotated tag is refused too rather than followed to the commit it
/// names: the claim being checked is "this commit exists", and a tag id is a
/// different object, with its own author and date, that a caller could move.
/// Name the commit.
///
/// The reported id is git's full object id, not the caller's prefix.
pub fn verify_commit(cwd: &Path, hash: &str) -> Result<CommitDetails, EvidenceError> {
    info!(hash, ?cwd, "Verifying git commit");
    validate_commit_hash(hash)?;

    let oid = resolve_object(cwd, hash)?;
    let kind = git(cwd, &["cat-file", "-t", &oid])?;
    let kind_name = String::from_utf8_lossy(&kind.stdout).trim().to_string();
    if !kind.status.success() || kind_name != "commit" {
        return Err(EvidenceError::Fabrication(format!(
            "{hash} is not a commit: git stores it as a {} object",
            if kind_name.is_empty() {
                "unreadable"
            } else {
                &kind_name
            }
        )));
    }

    // NUL-separated: a field can hold any text but NUL, so a line in one
    // cannot pose as the next.
    let out = git(
        cwd,
        &[
            "show",
            "--no-patch",
            "--format=%H%x00%an%x00%ai%x00%s",
            "--end-of-options",
            &oid,
        ],
    )?;
    if !out.status.success() {
        return Err(EvidenceError::VerificationFailed(format!(
            "git show {oid} failed: {}",
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    let fields: Vec<&str> = stdout.trim_end_matches('\n').split('\0').collect();
    let [shown, author, date, subject] = fields.as_slice() else {
        return Err(EvidenceError::VerificationFailed(format!(
            "unexpected git show output for commit {oid}"
        )));
    };
    if *shown != oid {
        return Err(EvidenceError::VerificationFailed(format!(
            "git show reported {shown} for commit {oid}"
        )));
    }

    Ok(CommitDetails {
        commit_hash: oid,
        author: author.to_string(),
        date: date.to_string(),
        message: subject.to_string(),
        verified: true,
    })
}

/// Verify that a commit was successfully pushed to a remote.
pub fn verify_push(
    cwd: &Path,
    remote: &str,
    branch: &str,
    hash: &str,
) -> Result<VerificationResult, EvidenceError> {
    info!(remote, branch, hash, ?cwd, "Verifying git push");
    validate_commit_hash(hash)?;
    validate_remote(remote)?;
    validate_branch(branch)?;

    let output = std::process::Command::new("git")
        .args([
            "ls-remote",
            "--end-of-options",
            remote,
            &format!("refs/heads/{branch}"),
        ])
        .current_dir(cwd)
        .output()
        .map_err(EvidenceError::Io)?;

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(EvidenceError::VerificationFailed(format!(
            "Failed to query remote {remote}: {stderr}"
        )));
    }

    let stdout = String::from_utf8_lossy(&output.stdout);
    let trimmed = stdout.trim();

    if trimmed.is_empty() {
        return Err(EvidenceError::Fabrication(format!(
            "Branch {branch} does not exist on remote {remote}"
        )));
    }

    let remote_hash = trimmed.split('\t').next().unwrap_or("");

    if remote_hash != hash {
        return Err(EvidenceError::Fabrication(format!(
            "Commit {hash} is not on remote {remote}/{branch}. Remote has {remote_hash} instead."
        )));
    }

    let timestamp = crate::utils::now_iso();

    Ok(VerificationResult {
        verified: true,
        evidence_type: "git_push".to_string(),
        details: serde_json::json!({
            "remote": remote,
            "branch": branch,
            "commit_hash": hash,
            "remote_hash": remote_hash,
        }),
        timestamp,
        error_message: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn commit_hash_validation_rejects_revisions() {
        // Bare object ids pass.
        assert!(validate_commit_hash("a1b2c3d").is_ok());
        assert!(validate_commit_hash(&"a".repeat(40)).is_ok());
        assert!(validate_commit_hash(&"0".repeat(64)).is_ok());
        // Revision expressions and option-like values are rejected.
        for bad in [
            "HEAD", "main", "@{-1}", "HEAD~1", "abc..def", "-oops", "a1b2c3",  // too short (6)
            "g1b2c3d", // non-hex
            "",
        ] {
            assert!(validate_commit_hash(bad).is_err(), "should reject {bad:?}");
        }
    }

    #[test]
    fn verify_commit_rejects_head_without_touching_git() {
        // HEAD would resolve in any repo; the validator must reject it before
        // git runs, so this fails regardless of cwd.
        let err = verify_commit(Path::new("."), "HEAD").unwrap_err();
        assert!(err.to_string().contains("invalid commit hash"));
    }

    #[test]
    fn remote_and_branch_validation() {
        assert!(validate_remote("origin").is_ok());
        assert!(validate_remote("https://example.com/x.git").is_ok());
        assert!(validate_remote("--upload-pack=touch /tmp/pwned").is_err());
        assert!(validate_remote("-oops").is_err());
        assert!(validate_remote("").is_err());

        assert!(validate_branch("main").is_ok());
        assert!(validate_branch("feature/x-1.2").is_ok());
        assert!(validate_branch("-x").is_err());
        assert!(validate_branch("a..b").is_err());
        assert!(validate_branch("has space").is_err());
        assert!(validate_branch("/leading").is_err());
    }

    #[test]
    fn verify_push_rejects_option_like_remote() {
        let err = verify_push(
            Path::new("."),
            "--upload-pack=evil",
            "main",
            &"a".repeat(40),
        )
        .unwrap_err();
        assert!(err.to_string().contains("invalid remote"));
    }

    /// A throwaway repository with one object of each kind.
    struct Repo {
        dir: std::path::PathBuf,
        commit: String,
        blob: String,
        tree: String,
        tag: String,
    }

    fn run(dir: &Path, args: &[&str]) -> String {
        let out = std::process::Command::new("git")
            .args(["-c", "user.name=T", "-c", "user.email=t@example.com"])
            .args(args)
            .current_dir(dir)
            .env("GIT_CONFIG_NOSYSTEM", "1")
            .env("HOME", dir)
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "git {args:?}: {}",
            String::from_utf8_lossy(&out.stderr)
        );
        String::from_utf8(out.stdout).unwrap().trim().to_string()
    }

    fn repo(name: &str) -> Repo {
        let dir = crate::test_scratch::unique(name);
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        run(&dir, &["init", "-q"]);
        std::fs::write(dir.join("f.txt"), "x\n").unwrap();
        run(&dir, &["add", "f.txt"]);
        run(&dir, &["commit", "-q", "-m", "first"]);
        let commit = run(&dir, &["rev-parse", "HEAD"]);
        // Four lines, which is all the old check asked of a "commit".
        std::fs::write(
            dir.join("fake.txt"),
            "0123456789abcdef0123456789abcdef01234567\nMallory\n2020-01-01 00:00:00 +0000\nfixed it\n",
        )
        .unwrap();
        let blob = run(&dir, &["hash-object", "-w", "fake.txt"]);
        let tree = run(&dir, &["rev-parse", "HEAD^{tree}"]);
        run(&dir, &["tag", "-a", "v1", "-m", "release"]);
        let tag = run(&dir, &["rev-parse", "v1"]);
        Repo {
            dir,
            commit,
            blob,
            tree,
            tag,
        }
    }

    #[test]
    fn only_a_commit_object_is_accepted_as_a_commit() {
        let r = repo("litatoli_git_object_types");
        let ok = verify_commit(&r.dir, &r.commit).expect("a genuine commit");
        assert_eq!(ok.commit_hash, r.commit);
        assert_eq!(ok.author, "T");
        assert_eq!(ok.message, "first");

        for (what, id) in [("blob", &r.blob), ("tree", &r.tree), ("tag", &r.tag)] {
            let err = verify_commit(&r.dir, id).expect_err(what).to_string();
            assert!(
                err.contains(&format!("as a {what} object")),
                "{what}: {err}"
            );
        }
        std::fs::remove_dir_all(&r.dir).ok();
    }

    #[test]
    fn an_abbreviated_id_reports_the_full_one_git_resolved() {
        let r = repo("litatoli_git_abbrev");
        let ok = verify_commit(&r.dir, &r.commit[..10]).expect("an unambiguous prefix");
        assert_eq!(ok.commit_hash, r.commit);
        std::fs::remove_dir_all(&r.dir).ok();
    }

    #[test]
    fn an_id_that_names_no_object_is_a_fabrication() {
        let r = repo("litatoli_git_absent");
        let err = verify_commit(&r.dir, &"0".repeat(40)).unwrap_err();
        assert!(matches!(err, EvidenceError::Fabrication(_)), "{err}");
        std::fs::remove_dir_all(&r.dir).ok();
    }

    #[test]
    fn batch_verify_rejects_evidence_that_is_not_a_commit() {
        let r = repo("litatoli_git_batch");
        let spec = |hash: &str| crate::types::VerifySpec::GitCommit {
            hash: hash.to_string(),
            cwd: r.dir.display().to_string(),
        };
        let report = crate::batch::batch_verify(&[spec(&r.blob), spec(&r.tag), spec(&r.commit)]);
        let entries = report.specs.unwrap();
        assert!(!entries[0].ok, "a blob passed as a commit");
        assert!(!entries[1].ok, "a tag passed as a commit");
        assert!(entries[2].ok, "{:?}", entries[2]);
        assert_eq!(
            entries[0].findings.as_ref().unwrap()[0].reason,
            "git_commit_unverified"
        );
        std::fs::remove_dir_all(&r.dir).ok();
    }
}
