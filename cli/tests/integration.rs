//! CLI integration tests.
//!
//! These tests build and invoke the `litatoli` binary as a subprocess
//! to verify the full CLI contract (JSON output, exit codes, etc.).

use assert_cmd::Command;
use predicates::prelude::*;
use std::io::Write;
#[cfg(unix)]
use std::os::unix::fs::PermissionsExt;

/// An empty scratch directory of this test run's own, under `/tmp`.
///
/// The name carries the process id on purpose. These tests used a fixed name
/// each, which fails two ways:
///
///  - **Leftovers.** `test_run_log_file_is_directory` points `--log-file` at a
///    directory; a run that ends with a *file* there makes the next run's
///    `remove_dir_all` a silent no-op and its `create_dir_all` return EEXIST.
///    The test then fails on a machine where it has already run once.
///  - **Concurrency.** Anything running two copies of this suite at once —
///    `cargo mutants -j 6`, most obviously — has them delete each other's
///    directories mid-test. Failures then look like the code under test and
///    are really the neighbour.
///
/// The second one is why this matters beyond tidiness: under mutation testing
/// a collision failure is scored as "the mutant was caught", so a suite that
/// collides reports coverage it does not have.
fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn cmd() -> Command {
    let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
    // Provide a deterministic signing key so log-writing subcommands work on a
    // clean checkout / CI. The auto-generated `~/.config/litatoli/
    // signing.key` fallback was removed, so without this the subprocess would
    // fail to open an evidence log when no key is configured in the
    // environment. Each subprocess gets its own env — no global mutation.
    c.env("LITATOLI_SIGNING_KEY", "aa".repeat(32));
    c
}

// ---------------------------------------------------------------------------
// --help
// ---------------------------------------------------------------------------

#[test]
fn test_cli_help() {
    cmd().arg("--help").assert().success();
}

#[test]
fn test_cli_version_or_help_contains_name() {
    cmd()
        .arg("--help")
        .assert()
        .success()
        .stdout(predicate::str::contains("litatoli"));
}

#[cfg(unix)] // a pipe whose read end is closed: EPIPE
#[test]
fn test_a_reader_that_went_away_is_not_a_crash() {
    // `litatoli stamp … | head -c1`: the reader exits, the next write fails
    // with EPIPE, and `println!` turned that into a panic — exit 101, after the
    // command had already done its work. The read end is closed before the
    // child starts, so every write it makes meets a broken pipe. Each command
    // must end with the code its own outcome earned, and no panic.
    for (args, expected) in [
        // Refused before any network: no --tsa-ca, no --allow-unverified-tsa.
        (
            vec!["stamp", "--log-file", "/nonexistent/e.jsonl", "--seq", "1"],
            2,
        ),
        (vec!["list-patterns"], 0),
        (vec!["verify-file", "/nonexistent/path/file.txt"], 1),
    ] {
        let (reader, writer) = std::io::pipe().unwrap();
        drop(reader);
        let out = std::process::Command::new(env!("CARGO_BIN_EXE_litatoli"))
            .args(&args)
            .env("LITATOLI_SIGNING_KEY", "aa".repeat(32))
            .stdout(writer)
            .output()
            .unwrap();
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(!stderr.contains("panicked"), "{args:?}: {stderr}");
        assert_eq!(out.status.code(), Some(expected), "{args:?}: {stderr}");
    }
}

#[test]
fn test_version_names_the_binary_and_its_release() {
    // A bug report or an audit needs to say which build produced a log. Without
    // `--version` the only answer was "whatever is on the PATH".
    cmd()
        .arg("--version")
        .assert()
        .success()
        .stdout(format!("litatoli {}\n", env!("CARGO_PKG_VERSION")));
}

// ---------------------------------------------------------------------------
// verify-file
// ---------------------------------------------------------------------------

#[test]
fn test_verify_file_exists() {
    let dir = scratch("litatoli_cli_test_vf_exists");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hello.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"hello").unwrap();
    drop(f);

    cmd()
        .args(["verify-file", &file.display().to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_verify_file_missing() {
    cmd()
        .args(["verify-file", "/nonexistent/path/file.txt"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
}

#[test]
fn test_verify_file_with_correct_hash() {
    let dir = scratch("litatoli_cli_test_vf_hash");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hello.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"hello\n").unwrap();
    drop(f);

    // sha256("hello\n") = 5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03
    cmd()
        .args([
            "verify-file",
            &file.display().to_string(),
            "--expected-hash",
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"hash_match\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_verify_file_with_wrong_hash() {
    let dir = scratch("litatoli_cli_test_vf_badhash");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("hello.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"hello\n").unwrap();
    drop(f);

    cmd()
        .args([
            "verify-file",
            &file.display().to_string(),
            "--expected-hash",
            "0000000000000000000000000000000000000000000000000000000000000000",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"hash_match\": false"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// attest
// ---------------------------------------------------------------------------

#[test]
fn test_attest_stdin() {
    let input = r#"{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}"#;

    cmd()
        .arg("attest")
        .write_stdin(input)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("blake3_signature"));
}

/// A chain kept in a database hands `attest` only its last entry; the entry
/// it writes chains onto the whole chain, which then verifies end to end.
#[test]
fn test_attest_continues_from_the_head_alone() {
    let dir = scratch("litatoli_attest_continue_head");
    let full = dir.join("full.jsonl");
    let ed = format!("{}{}", "33".repeat(32), "44".repeat(32));
    let attest = |log: &std::path::Path, extra: &[&str], n: u32| {
        cmd()
            .env("LITATOLI_ED25519_KEY", &ed)
            .args(["attest", "--log-file", &log.display().to_string()])
            .args(extra)
            .write_stdin(format!(
                r#"{{"command":"step {n}","exit_code":0,"stdout":"","stderr":""}}"#
            ))
            .assert()
            .success();
    };
    for n in 0..4 {
        attest(&full, &[], n);
    }
    let lines: Vec<String> = std::fs::read_to_string(&full)
        .unwrap()
        .lines()
        .map(str::to_string)
        .collect();
    let head = dir.join("head.jsonl");
    std::fs::write(&head, format!("{}\n", lines.last().unwrap())).unwrap();
    attest(&head, &["--continue-from-head"], 4);

    let written = std::fs::read_to_string(&head).unwrap();
    let new_line = written.lines().last().unwrap();
    std::fs::write(&full, format!("{}\n{new_line}\n", lines.join("\n"))).unwrap();
    let pubkey = new_line
        .split("\"ed25519_pubkey\":\"")
        .nth(1)
        .and_then(|rest| rest.split('"').next())
        .unwrap()
        .to_string();
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &full.display().to_string(),
            "--expected-pubkey",
            &pubkey,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"total_entries\": 5"));

    // Without the flag, a lone head is a chain that does not start at 1.
    std::fs::write(&head, format!("{}\n", lines.last().unwrap())).unwrap();
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed)
        .args(["attest", "--log-file", &head.display().to_string()])
        .write_stdin(r#"{"command":"x","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .code(2);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_attest_failure_exit_code() {
    let input = r#"{"command":"false","exit_code":1,"stdout":"","stderr":"error"}"#;

    cmd()
        .arg("attest")
        .write_stdin(input)
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
}

#[test]
fn test_attest_invalid_json() {
    cmd()
        .arg("attest")
        .write_stdin("not json")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
}

// ---------------------------------------------------------------------------
// evaluate-message
// ---------------------------------------------------------------------------

#[test]
fn test_evaluate_message_no_trigger() {
    cmd()
        .args(["evaluate-message", "The file was read"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("\"triggered\": false"));
}

#[test]
fn test_evaluate_message_generic_success() {
    cmd()
        .args(["evaluate-message", "Task is done"])
        .assert()
        .code(1) // triggered but no evidence = not ok
        .stdout(predicate::str::contains("\"triggered\": true"))
        .stdout(predicate::str::contains("\"requires_retry\": true"));
}

#[test]
fn test_evaluate_message_file_verified() {
    let dir = scratch("litatoli_cli_test_eval_file");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("output.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"result").unwrap();
    drop(f);

    cmd()
        .args([
            "evaluate-message",
            "Successfully created the output file",
            "--cwd",
            &dir.display().to_string(),
            "--file-path",
            "output.txt",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"evidence_verified\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// batch-verify
// ---------------------------------------------------------------------------

#[test]
fn test_batch_verify_from_stdin() {
    let dir = scratch("litatoli_cli_test_batch");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("data.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"batch test data").unwrap();
    drop(f);

    // serde_json escapes the backslashes of a Windows path.
    let specs = serde_json::json!([{ "type": "file", "path": file }]).to_string();

    cmd()
        .arg("batch-verify")
        .write_stdin(specs)
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_batch_verify_mixed_results() {
    let dir = scratch("litatoli_cli_test_batch_mixed");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let file = dir.join("exists.txt");
    let mut f = std::fs::File::create(&file).unwrap();
    f.write_all(b"yes").unwrap();
    drop(f);

    let specs = serde_json::json!([
        { "type": "file", "path": file },
        { "type": "file", "path": "/nonexistent/nope.txt" },
    ])
    .to_string();

    cmd()
        .arg("batch-verify")
        .write_stdin(specs)
        .assert()
        .code(1) // overall_ok = false due to one failure
        .stdout(predicate::str::contains("\"overall_ok\": false"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_batch_verify_db_state_type_accepted() {
    // Verify that "type":"db-state" is accepted by the batch deserializer.
    // The query will fail (no real DB), but the spec should parse — exit 1 not 2.
    let specs = r#"[{"type":"db-state","connection_string":"sqlite:///nonexistent.db","query":"SELECT 1","expected_hash":"abc"}]"#;

    cmd()
        .arg("batch-verify")
        .write_stdin(specs)
        .assert()
        .code(1) // verification failure, NOT parse error (which would be exit 2)
        .stdout(predicate::str::contains("verify-db-state:"));
}

#[test]
fn test_batch_verify_invalid_json() {
    cmd()
        .arg("batch-verify")
        .write_stdin("not json")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
}

// ---------------------------------------------------------------------------
// secure-run
// ---------------------------------------------------------------------------

#[test]
fn test_secure_run_simple() {
    cmd()
        .args(["secure-run", "echo hello"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("hello"));
}

#[test]
fn test_secure_run_empty_command() {
    cmd()
        .args(["secure-run", ""])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Empty command"));
}

#[test]
fn test_secure_run_unterminated_quote() {
    cmd()
        .args(["secure-run", "echo 'unterminated"])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("Command parsing error"));
}

#[test]
fn test_secure_run_no_verify() {
    cmd()
        .args(["secure-run", "echo hello", "--no-verify"])
        .assert()
        .success()
        .stdout(predicate::str::contains("Verification skipped"));
}

#[test]
fn test_secure_run_unsafe_shell_pipe() {
    cmd()
        .args(["secure-run", "echo hello | wc -w", "--unsafe-shell"])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));
}

#[test]
fn test_secure_run_injection_semicolon_safe() {
    // Without --unsafe-shell, the semicolon is literal — "echo" gets "safe;"
    // as an argument, NOT as a shell command separator
    cmd()
        .args(["secure-run", "echo safe; rm -rf /"])
        .assert()
        .success()
        .stdout(predicate::str::contains("safe;"));
}

#[test]
fn test_secure_run_blake3_signature() {
    cmd()
        .args(["secure-run", "echo hello"])
        .assert()
        .success()
        .stdout(predicate::str::contains("blake3_signature"));
}

// ---------------------------------------------------------------------------
// log-file error handling
// ---------------------------------------------------------------------------

/// A log path that cannot be created anywhere: its parent is a regular file.
/// `/nonexistent_dir/…` is refused on Unix only; an administrator on Windows
/// creates the directory at the root of the drive.
fn uncreatable_log(name: &str) -> String {
    let dir = scratch(name);
    std::fs::write(dir.join("not-a-dir"), b"").unwrap();
    dir.join("not-a-dir")
        .join("evidence.jsonl")
        .display()
        .to_string()
}

#[test]
fn test_run_log_file_unwritable_dir() {
    // --log-file pointing to a non-existent directory should fail with exit 2
    let log = uncreatable_log("litatoli_cli_test_unwritable_run");
    cmd()
        .args(["run", "--log-file", &log, "echo", "hello"])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"))
        .stdout(predicate::str::contains("Failed to open evidence log"));
}

#[test]
fn test_run_log_file_is_directory() {
    let dir = scratch("litatoli_cli_test_log_dir");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    // Pointing --log-file at a directory (not a file) should fail
    cmd()
        .args([
            "run",
            "--log-file",
            &dir.display().to_string(),
            "echo",
            "hello",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_attest_log_file_unwritable() {
    let input = r#"{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}"#;

    let log = uncreatable_log("litatoli_cli_test_unwritable_attest");
    cmd()
        .args(["attest", "--log-file", &log])
        .write_stdin(input)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"))
        .stdout(predicate::str::contains("Failed to open evidence log"));
}

#[cfg(unix)] // Unix permission bits
#[test]
fn test_run_log_file_append_failure() {
    // Exercise append_evidence failure: create a valid evidence log, then make
    // it read-only so the re-open inside append_evidence fails with EACCES.
    // handle_run runs the user command first, so we use the command itself to
    // chmod the log file to 0o000 — the subsequent open()+append in
    // handle_run will fail and should produce exit 2 with a structured error.
    let dir = scratch("litatoli_cli_test_append_fail");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    // Pre-create a valid (empty) evidence log so the path exists.
    std::fs::File::create(&log_file).unwrap();

    // The executed command makes the log file unwritable after handle_run has
    // opened it, so the append is what fails: the one failure no check made
    // before the command can rule out.
    cmd()
        .args([
            "run",
            "--log-file",
            &log_file.display().to_string(),
            "chmod",
            "000",
            &log_file.display().to_string(),
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));

    // Restore permissions for cleanup
    let _ = std::fs::set_permissions(
        &log_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    );
    std::fs::remove_dir_all(&dir).ok();
}

#[cfg(unix)] // Unix permission bits
#[test]
fn test_attest_log_file_append_failure() {
    // For attest, we cannot use the executed-command trick (attest reads
    // stdin, not a command). Instead, make the log file read-only before
    // invocation — the open() call inside handle_attest will fail.
    let dir = scratch("litatoli_cli_test_attest_append_fail");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    std::fs::File::create(&log_file).unwrap();

    // Make the file unwritable so AppendOnlyLog::open fails.
    std::fs::set_permissions(
        &log_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o444),
    )
    .unwrap();

    let input = r#"{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}"#;

    cmd()
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(input)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"))
        .stdout(predicate::str::contains("Failed to open evidence log"));

    // Restore permissions for cleanup
    let _ = std::fs::set_permissions(
        &log_file,
        std::os::unix::fs::PermissionsExt::from_mode(0o644),
    );
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// list-patterns
// ---------------------------------------------------------------------------

#[test]
fn test_list_patterns() {
    cmd()
        .arg("list-patterns")
        .assert()
        .success()
        .stdout(predicate::str::contains("maturin-develop"))
        .stdout(predicate::str::contains("cargo-build-release"))
        .stdout(predicate::str::contains("proof_keywords"))
        .stdout(predicate::str::contains("proof_steps"));
}

// ---------------------------------------------------------------------------
// check-proof
// ---------------------------------------------------------------------------

#[test]
fn test_check_proof_no_proof() {
    let dir = scratch("litatoli_cli_test_cp_no_proof");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    std::fs::File::create(&log_file).unwrap();

    cmd()
        .args([
            "check-proof",
            "--proposed-command",
            "cargo build --release",
            "--log-file",
            &log_file.display().to_string(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"proof_found\": false"))
        .stdout(predicate::str::contains("cargo-build-release"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_check_proof_non_costly_command() {
    let dir = scratch("litatoli_cli_test_cp_non_costly");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    std::fs::File::create(&log_file).unwrap();

    cmd()
        .args([
            "check-proof",
            "--proposed-command",
            "echo hello",
            "--log-file",
            &log_file.display().to_string(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"proof_found\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_check_proof_with_valid_proof_in_log() {
    let dir = scratch("litatoli_cli_test_cp_valid");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");

    // Inject a synthetic passing cargo check entry via attest
    let attest_input =
        r#"{"command":"cargo check --workspace","exit_code":0,"stdout":"","stderr":""}"#;
    cmd()
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(attest_input)
        .assert()
        .success();

    // Now check proof for cargo build --release
    cmd()
        .args([
            "check-proof",
            "--proposed-command",
            "cargo build --release",
            "--log-file",
            &log_file.display().to_string(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"proof_found\": true"))
        .stdout(predicate::str::contains("\"matching_entry_seq\": 1"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// check-proof --patterns
// ---------------------------------------------------------------------------

#[test]
fn test_check_proof_with_custom_patterns() {
    let dir = scratch("litatoli_cli_test_cp_custom");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    let patterns_file = dir.join("patterns.toml");

    std::fs::File::create(&log_file).unwrap();
    std::fs::write(
        &patterns_file,
        r#"
[[patterns]]
label = "terraform-apply"
substring = "terraform apply"
cost_estimate_secs = 120
proof_steps = ["Run terraform plan first"]
proof_keywords = ["terraform plan"]
"#,
    )
    .unwrap();

    cmd()
        .args([
            "check-proof",
            "--proposed-command",
            "terraform apply",
            "--log-file",
            &log_file.display().to_string(),
            "--patterns",
            &patterns_file.display().to_string(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("\"proof_found\": false"))
        .stdout(predicate::str::contains("terraform-apply"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// evaluate-hypothesis --patterns
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// keygen + ed25519 trust-anchor pinning (C1 — forged-log regression)
// ---------------------------------------------------------------------------

/// Build a signed evidence log at `log_file` using the Ed25519 key at
/// `key_file`, attesting a single trivial entry.
fn attest_signed_entry(log_file: &std::path::Path, key_file: &std::path::Path) {
    let input = r#"{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}"#;
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", key_file)
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(input)
        .assert()
        .success();
}

/// Export the hex public key for the Ed25519 key at `key_file`.
fn pubkey_of(key_file: &std::path::Path) -> String {
    let out = cmd()
        .env("LITATOLI_ED25519_KEY_FILE", key_file)
        .arg("export-pubkey")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    String::from_utf8(out).unwrap().trim().to_string()
}

#[cfg(unix)] // Unix permission bits
#[test]
fn test_keygen_creates_key_and_refuses_overwrite() {
    let dir = scratch("litatoli_cli_test_keygen");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("ed25519.key");

    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("public_key"));

    // Key file exists and is mode 0600.
    let meta = std::fs::metadata(&key_file).unwrap();
    assert_eq!(meta.permissions().mode() & 0o777, 0o600);

    // Refuses to overwrite without --force.
    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("Refusing to overwrite"));

    // --force rotates.
    cmd()
        .args([
            "keygen",
            "--out",
            &key_file.display().to_string(),
            "--force",
        ])
        .assert()
        .success();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_export_pubkey_without_key_fails() {
    // No auto-generation: export-pubkey with no key configured must error,
    // pointing the operator at an explicit path (not silently mint a key).
    let dir = scratch("litatoli_cli_test_export_no_key");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let missing = dir.join("absent.key");

    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &missing)
        .arg("export-pubkey")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("No Ed25519 key configured"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_export_pubkey_prints_the_sm2_key_under_the_gm_suite() {
    // Under `LITATOLI_SUITE=gm` export-pubkey looked only for an Ed25519 key
    // and failed, so the key a 国密 auditor pins could only be copied out of
    // keygen's report. It must print the SM2 key keygen made — selected by the
    // suite variable like every other command, or by `--suite gm`.
    let home = scratch("litatoli_cli_test_export_pubkey_gm");
    let bare = || {
        let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
        for var in [
            "LITATOLI_SUITE",
            "LITATOLI_SM2_KEY",
            "LITATOLI_SM2_KEY_FILE",
            "LITATOLI_SM3_KEY",
            "LITATOLI_SM3_KEY_FILE",
            "LITATOLI_ED25519_KEY",
            "LITATOLI_ED25519_KEY_FILE",
        ] {
            c.env_remove(var);
        }
        c.env("HOME", home.display().to_string());
        c
    };
    let report = bare()
        .args(["keygen", "--suite", "gm"])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&report).unwrap();
    let sm2 = report["metrics"]["public_key"]
        .as_str()
        .unwrap()
        .to_string();
    assert_eq!(sm2.len(), 130, "SEC1 uncompressed: {sm2}");

    for out in [
        bare()
            .env("LITATOLI_SUITE", "gm")
            .arg("export-pubkey")
            .assert()
            .success(),
        bare()
            .args(["export-pubkey", "--suite", "gm"])
            .assert()
            .success(),
    ] {
        let printed = String::from_utf8(out.get_output().stdout.clone()).unwrap();
        assert_eq!(printed.trim(), sm2);
    }

    // The default suite still means Ed25519, and none was made here.
    bare()
        .arg("export-pubkey")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("No Ed25519 key configured"));

    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn test_a_log_of_the_other_suite_is_named_as_such() {
    // Appending to a 国密 log with the default suite's keys said "invalid
    // signature on line 1" — as if the log were forged. Nothing in it is
    // wrong: the process is configured for the other suite, and the report
    // has to say which one, and how to select it.
    let home = scratch("litatoli_cli_test_suite_mismatch");
    let bare = || {
        let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
        for var in [
            "LITATOLI_SUITE",
            "LITATOLI_SIGNING_KEY",
            "LITATOLI_KEY_FILE",
            "LITATOLI_ED25519_KEY",
            "LITATOLI_ED25519_KEY_FILE",
            "LITATOLI_SM2_KEY",
            "LITATOLI_SM2_KEY_FILE",
            "LITATOLI_SM3_KEY",
            "LITATOLI_SM3_KEY_FILE",
        ] {
            c.env_remove(var);
        }
        c.env("HOME", home.display().to_string());
        c
    };
    bare().args(["keygen", "--suite", "gm"]).assert().success();
    bare().arg("keygen").assert().success();

    let log = home.join("gm.jsonl").display().to_string();
    let input = r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#;
    bare()
        .env("LITATOLI_SUITE", "gm")
        .args(["attest", "--log-file", &log])
        .write_stdin(input)
        .assert()
        .success();

    let out = bare()
        .args(["attest", "--log-file", &log])
        .write_stdin(input)
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let out = String::from_utf8(out).unwrap();
    assert!(out.contains("suite mismatch on line 1"), "{out}");
    assert!(out.contains("written by the gm suite"), "{out}");
    assert!(out.contains("set LITATOLI_SUITE=gm"), "{out}");
    assert!(!out.contains("invalid signature"), "{out}");

    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn test_forged_log_fails_pinned_verification() {
    // The core H1 regression: a log fully re-signed by an attacker's own
    // keypair is internally self-consistent and passes UNPINNED verification,
    // but must FAIL once the auditor pins the genuine public key.
    let dir = scratch("litatoli_cli_test_forged_log");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let genuine_key = dir.join("genuine.key");
    let attacker_key = dir.join("attacker.key");
    for k in [&genuine_key, &attacker_key] {
        cmd()
            .args(["keygen", "--out", &k.display().to_string()])
            .assert()
            .success();
    }
    let genuine_pub = pubkey_of(&genuine_key);
    let attacker_pub = pubkey_of(&attacker_key);
    assert_ne!(genuine_pub, attacker_pub);

    // Genuine log, signed by the genuine key.
    let genuine_log = dir.join("genuine.jsonl");
    attest_signed_entry(&genuine_log, &genuine_key);

    // Pinned verification against the genuine key succeeds.
    cmd()
        .args([
            "verify-ed25519",
            "--log-file",
            &genuine_log.display().to_string(),
            "--expected-pubkey",
            &genuine_pub,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    // Forged log: attacker re-signs the whole chain with their own key.
    let forged_log = dir.join("forged.jsonl");
    attest_signed_entry(&forged_log, &attacker_key);

    // With NO trust anchor and no explicit opt-out, verification fails closed:
    // a single-key forged log is self-consistent, so verifying it unpinned
    // proves nothing. This is the default that closes the H1 gap.
    cmd()
        .args([
            "verify-ed25519",
            "--log-file",
            &forged_log.display().to_string(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("trust anchor"));

    // Only with the explicit --allow-unpinned opt-out does the self-consistency
    // check run (and pass — the forged log IS self-consistent). This is not an
    // auditor guarantee, just a structural check.
    cmd()
        .args([
            "verify-ed25519",
            "--log-file",
            &forged_log.display().to_string(),
            "--allow-unpinned",
        ])
        .assert()
        .success();

    // Pinned to the genuine key, the forged log is rejected.
    cmd()
        .args([
            "verify-ed25519",
            "--log-file",
            &forged_log.display().to_string(),
            "--expected-pubkey",
            &genuine_pub,
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("untrusted"));

    // Same via the env-var trust anchor and via verify-chain.
    cmd()
        .env("LITATOLI_ED25519_PUBKEY", &genuine_pub)
        .args([
            "verify-chain",
            "--log-file",
            &forged_log.display().to_string(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("untrusted"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_mixed_pubkeys_fail_even_unpinned() {
    // A log whose entries embed more than one public key is rejected even
    // without a pin: a key switch mid-log is a forgery signal.
    let dir = scratch("litatoli_cli_test_mixed_pubkeys");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let key_a = dir.join("a.key");
    let key_b = dir.join("b.key");
    for k in [&key_a, &key_b] {
        cmd()
            .args(["keygen", "--out", &k.display().to_string()])
            .assert()
            .success();
    }

    // First entry signed by key A, second by key B — same log file.
    let log = dir.join("evidence.jsonl");
    attest_signed_entry(&log, &key_a);
    // The chain seq/prev_hash continuity still holds (attest re-seeds from the
    // file), only the signer changes.
    let input = r#"{"command":"echo hi2","exit_code":0,"stdout":"hi2\n","stderr":""}"#;
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_b)
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(input)
        .assert()
        .success();

    // Even in the explicit self-consistency mode (--allow-unpinned), a log
    // signed under more than one pubkey is rejected — a key switch mid-log is
    // a forgery signal regardless of pinning.
    cmd()
        .args([
            "verify-ed25519",
            "--log-file",
            &log.display().to_string(),
            "--allow-unpinned",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("distinct"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Production startup guard validates loadability, not env presence (#6)
// ---------------------------------------------------------------------------

/// A command the production guard applies to: `attest`, sealing a trivial
/// result with no log. It MACs the outcome, so it needs the key.
const GUARDED_INPUT: &str = r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#;

#[test]
fn test_prod_guard_passes_with_valid_key() {
    // A valid BLAKE3 key in production must NOT be over-rejected — the command
    // runs normally. (cmd() sets a valid LITATOLI_SIGNING_KEY.)
    cmd()
        .env("ENVIRONMENT", "production")
        .arg("attest")
        .write_stdin(GUARDED_INPUT)
        .assert()
        .success();
}

#[test]
fn test_prod_guard_rejects_malformed_signing_key() {
    // A set-but-malformed key passed the old presence-only guard and failed
    // deep in the first append; the guard now loads the key at startup.
    cmd()
        .env("ENVIRONMENT", "production")
        .env("LITATOLI_SIGNING_KEY", "zz".repeat(32)) // 64 chars, not hex
        .arg("attest")
        .write_stdin(GUARDED_INPUT)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("USABLE"));
}

#[test]
fn test_prod_guard_rejects_missing_key_file() {
    // LITATOLI_KEY_FILE is SET but points nowhere: old guard passed on presence.
    cmd()
        .env("ENVIRONMENT", "production")
        .env_remove("LITATOLI_SIGNING_KEY")
        .env("LITATOLI_KEY_FILE", "/nonexistent/litatoli/signing.key")
        .arg("attest")
        .write_stdin(GUARDED_INPUT)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("USABLE"));
}

#[test]
fn test_prod_guard_lets_verification_run_and_still_refuses_to_seal() {
    // "Verification needs no key" — and in production the guard refused every
    // command, verify-chain and keygen included. Both directions, in one
    // production environment with NO MAC key configured at all: the auditor's
    // commands run; the producer's are still refused before they seal.
    let home = scratch("litatoli_cli_test_prod_guard_split");
    let prod = || {
        let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
        for var in [
            "LITATOLI_SUITE",
            "LITATOLI_SIGNING_KEY",
            "LITATOLI_KEY_FILE",
            "LITATOLI_ED25519_KEY",
            "LITATOLI_ED25519_KEY_FILE",
        ] {
            c.env_remove(var);
        }
        c.env("HOME", home.display().to_string())
            .env("ENVIRONMENT", "production");
        c
    };

    // A log written outside production, by a signer the auditor pins.
    let log = home.join("evidence.jsonl");
    let signer = ed_keypair(0x61);
    cmd()
        .env("LITATOLI_ED25519_KEY", &signer)
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(GUARDED_INPUT)
        .assert()
        .success();
    let pubkey = {
        let out = cmd()
            .env("LITATOLI_ED25519_KEY", &signer)
            .arg("export-pubkey")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone();
        String::from_utf8(out).unwrap().trim().to_string()
    };

    // Verification with a public key: runs, and passes.
    prod()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            &pubkey,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    // Provisioning: runs. It is how the key the guard asks for gets made.
    prod().arg("keygen").assert().success();

    // Sealing: still refused at startup — even now that keygen has put a MAC
    // key at the default path, because that is exactly the key production
    // must not ride on.
    prod()
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(GUARDED_INPUT)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("Production mode"));
    let lines = std::fs::read_to_string(&log).unwrap().lines().count();
    assert_eq!(lines, 1, "the refused attest must not have appended");

    std::fs::remove_dir_all(&home).ok();
}

#[test]
fn test_prod_guard_rejects_wrong_sized_key_file() {
    let dir = scratch("litatoli_cli_test_prod_wrongsize");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("short.key");
    std::fs::write(&key_file, b"only-ten!!").unwrap(); // 10 bytes, not 32

    cmd()
        .env("ENVIRONMENT", "production")
        .env_remove("LITATOLI_SIGNING_KEY")
        .env("LITATOLI_KEY_FILE", key_file.display().to_string())
        .arg("attest")
        .write_stdin(GUARDED_INPUT)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("USABLE"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_verify_requires_trust_anchor_by_default() {
    // No --expected-pubkey, no LITATOLI_ED25519_PUBKEY, no --allow-unpinned:
    // both verifiers must fail closed rather than run an anchorless check.
    let dir = scratch("litatoli_cli_test_no_anchor");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key = dir.join("k.key");
    cmd()
        .args(["keygen", "--out", &key.display().to_string()])
        .assert()
        .success();
    let log = dir.join("evidence.jsonl");
    attest_signed_entry(&log, &key);

    for sub in ["verify-ed25519", "verify-chain"] {
        cmd()
            .args([sub, "--log-file", &log.display().to_string()])
            .assert()
            .code(1)
            .stdout(predicate::str::contains("trust anchor"));
    }

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_evaluate_hypothesis_with_custom_patterns() {
    let dir = scratch("litatoli_cli_test_hyp_custom");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let patterns_file = dir.join("patterns.toml");

    std::fs::write(
        &patterns_file,
        r#"
[[patterns]]
label = "npm-publish"
substring = "npm publish"
cost_estimate_secs = 30
proof_steps = ["npm test"]
proof_keywords = ["npm test"]
"#,
    )
    .unwrap();

    cmd()
        .args([
            "evaluate-hypothesis",
            "--hypothesis",
            "package is ready",
            "--proposed-command",
            "npm publish",
            "--patterns",
            &patterns_file.display().to_string(),
        ])
        .assert()
        .code(1) // blocked
        .stdout(predicate::str::contains("npm-publish"))
        .stdout(predicate::str::contains("\"action_blocked\": true"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// stamp — RFC 3161 fail-closed gate
// ---------------------------------------------------------------------------

#[test]
fn test_stamp_fails_closed_without_ca_or_ack() {
    // With neither --tsa-ca (full validation) nor --allow-unverified-tsa, the
    // stored token would not be cryptographically validated, so `stamp` must
    // refuse (exit 2). The gate fires before any TSA network call.
    cmd()
        .args([
            "stamp",
            "--log-file",
            "/tmp/does-not-exist.jsonl",
            "--seq",
            "1",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains(
            "does not cryptographically validate",
        ));
}

// ---------------------------------------------------------------------------
// attest-ai-inference — streaming JSONL sealer
// ---------------------------------------------------------------------------

fn ai_record(permit: &str, model: &str, i: u32) -> String {
    format!(
        r#"{{"permit_digest":"{permit}","model_digest":"{model}","input_hash":"blake3:{i:064x}","output_hash":"blake3:{:064x}","output_summary":{{"class":"no_obstacle","score":0.97}},"latency_ms":1.5,"request_id":"req-{i}"}}"#,
        i + 1
    )
}

#[test]
fn test_attest_ai_inference_seals_and_chain_verifies() {
    let dir = scratch("litatoli_cli_test_ai_inference_seal");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("ai.jsonl");

    // Ed25519 keypair for non-repudiable sealing: 128 hex chars (32-byte
    // seed + 32-byte pubkey half, recomputed from the seed on load). Seed
    // 0x42…42 deterministically yields this public key.
    let ed_keypair = format!("{}{}", "42".repeat(32), "00".repeat(32));
    let ed_pubkey = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    let permit = "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let model = "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    let lines: Vec<String> = (0..5).map(|i| ai_record(permit, model, i)).collect();

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_keypair)
        .args([
            "attest-ai-inference",
            "--permit-digest",
            permit,
            "--model-digest",
            model,
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin(lines.join("\n"))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"seq\":1"))
        .stdout(predicate::str::contains("\"seq\":5"))
        .stdout(predicate::str::contains("\"records_sealed\": 5"))
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    // The sealed log must pass the independent full-chain verifier (Ed25519
    // per entry + strict seq + prev_hash continuity), pinned to the sealer's
    // public key — the auditor path.
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            ed_pubkey,
        ])
        .assert()
        .success();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_attest_ai_inference_rejects_mismatched_model_digest() {
    let dir = scratch("litatoli_cli_test_ai_inference_mismatch");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("ai.jsonl");

    let permit = "blake3:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let model = "blake3:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";
    // Record names a DIFFERENT model than the session was started for.
    let rogue = ai_record(
        permit,
        "blake3:cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc",
        0,
    );

    cmd()
        .args([
            "attest-ai-inference",
            "--permit-digest",
            permit,
            "--model-digest",
            model,
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin(rogue)
        .assert()
        .code(2)
        .stdout(predicate::str::contains("model_digest mismatch"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_attest_ai_inference_rejects_malformed_jsonl() {
    let dir = scratch("litatoli_cli_test_ai_inference_badjson");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("ai.jsonl");

    cmd()
        .args([
            "attest-ai-inference",
            "--permit-digest",
            "blake3:aa",
            "--model-digest",
            "blake3:bb",
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin("{not json")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("Invalid AiInferenceRecord"));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Trust anchor + key registry (rotation)
// ---------------------------------------------------------------------------

// Deterministic keypairs (128 hex = 32-byte seed + 32-byte pubkey half).
fn ed_keypair(seed_byte: u8) -> String {
    format!(
        "{}{}",
        format!("{seed_byte:02x}").repeat(32),
        "00".repeat(32)
    )
}

#[test]
fn test_registry_create_verify_and_rotation() {
    let dir = scratch("litatoli_cli_test_registry");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let reg = dir.join("registry.json");
    let log = dir.join("ai.jsonl");

    // Root key (seed 0x01) and evidence signer key (seed 0x42, the demo key).
    let root_kp = ed_keypair(0x01);
    let ev_kp = ed_keypair(0x42);
    let ev_pubkey = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    // Root public key (derive it via export-pubkey using the root key).
    let root_pub_out = assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &root_kp)
        .arg("export-pubkey")
        .output()
        .unwrap();
    let root_pubkey = String::from_utf8(root_pub_out.stdout)
        .unwrap()
        .trim()
        .to_string();

    // Create a registry (signed by root) authorizing the evidence key.
    let keys_json = format!(
        r#"[{{"pubkey":"{ev_pubkey}","role":"evidence","not_before":"2020-01-01T00:00:00Z"}}]"#
    );
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &root_kp)
        .args(["registry-create", "--out", &reg.display().to_string()])
        .write_stdin(keys_json)
        .assert()
        .success();

    // Registry verifies under the pinned root.
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .args([
            "registry-verify",
            "--registry",
            &reg.display().to_string(),
            "--trust-anchor",
            &root_pubkey,
        ])
        .assert()
        .success();

    // Seal a few inferences with the evidence key.
    let lines: Vec<String> = (0..3)
        .map(|i| {
            format!(
                r#"{{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:{i:064x}","output_hash":"blake3:{i:064x}","output_summary":{{}},"latency_ms":1.0}}"#
            )
        })
        .collect();
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &ev_kp)
        .env("LITATOLI_SIGNING_KEY", "aa".repeat(32))
        .args([
            "attest-ai-inference",
            "--permit-digest",
            "blake3:aa",
            "--model-digest",
            "blake3:bb",
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin(lines.join("\n"))
        .assert()
        .success();

    // verify-chain in trust-anchor mode: pin the ROOT, not the leaf.
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--trust-anchor",
            &root_pubkey,
            "--key-registry",
            &reg.display().to_string(),
        ])
        .assert()
        .success();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_verify_chain_rejects_key_absent_from_registry() {
    let dir = scratch("litatoli_cli_test_registry_reject");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let reg = dir.join("registry.json");
    let log = dir.join("ai.jsonl");

    let root_kp = ed_keypair(0x01);
    let ev_kp = ed_keypair(0x42); // this key will NOT be in the registry
    let stranger_pubkey = "0000000000000000000000000000000000000000000000000000000000000000";

    let root_pubkey = {
        let o = assert_cmd::cargo::cargo_bin_cmd!("litatoli")
            .env("LITATOLI_ED25519_KEY", &root_kp)
            .arg("export-pubkey")
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };

    // Registry authorizes a DIFFERENT key than the one that signs the log.
    let keys_json = format!(
        r#"[{{"pubkey":"{stranger_pubkey}","role":"evidence","not_before":"2020-01-01T00:00:00Z"}}]"#
    );
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &root_kp)
        .args(["registry-create", "--out", &reg.display().to_string()])
        .write_stdin(keys_json)
        .assert()
        .success();

    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &ev_kp)
        .env("LITATOLI_SIGNING_KEY", "aa".repeat(32))
        .args([
            "attest-ai-inference", "--permit-digest", "blake3:aa", "--model-digest",
            "blake3:bb", "--log-file", &log.display().to_string(),
        ])
        .write_stdin(r#"{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:00","output_hash":"blake3:01","output_summary":{},"latency_ms":1.0}"#)
        .assert()
        .success();

    // The log's signing key is not authorized by the registry -> rejected.
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--trust-anchor",
            &root_pubkey,
            "--key-registry",
            &reg.display().to_string(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("not authorized"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_registry_commands_print_the_report_when_they_write_a_file() {
    // They printed `wrote registry -> <path>` on stderr and nothing at all on
    // stdout — the one family of commands whose output a caller of the JSON
    // contract could not parse.
    let dir = scratch("litatoli_cli_test_registry_report");
    let reg = dir.join("registry.json");
    let root = ed_keypair(0x51);
    let leaf = "cd".repeat(32);

    let parse = |out: &[u8]| -> serde_json::Value {
        serde_json::from_slice(out)
            .unwrap_or_else(|e| panic!("{e}: {}", String::from_utf8_lossy(out)))
    };
    let created = cmd()
        .env("LITATOLI_ED25519_KEY", &root)
        .args(["registry-create", "--out", &reg.display().to_string()])
        .write_stdin("[]")
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let created = parse(&created);
    assert_eq!(created["overall_ok"], serde_json::json!(true));
    assert_eq!(created["specs"][0]["id"], "registry-create");
    assert_eq!(created["metrics"]["registry"], reg.display().to_string());
    assert_eq!(created["metrics"]["keys"], serde_json::json!(0));

    let added = cmd()
        .env("LITATOLI_ED25519_KEY", &root)
        .args([
            "registry-add-key",
            "--registry",
            &reg.display().to_string(),
            "--pubkey",
            &leaf,
            "--not-before",
            "2026-01-01T00:00:00Z",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let added = parse(&added);
    assert_eq!(added["specs"][0]["id"], "registry-add-key");
    assert_eq!(added["metrics"]["keys"], serde_json::json!(1));
    assert_eq!(
        added["metrics"]["root_pubkey"],
        created["metrics"]["root_pubkey"]
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_registry_revoke_key() {
    let dir = scratch("litatoli_cli_test_registry_revoke");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let reg = dir.join("registry.json");

    let root_kp = ed_keypair(0x01);
    let ev_pubkey = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
    let root_pubkey = {
        let o = assert_cmd::cargo::cargo_bin_cmd!("litatoli")
            .env("LITATOLI_ED25519_KEY", &root_kp)
            .arg("export-pubkey")
            .output()
            .unwrap();
        String::from_utf8(o.stdout).unwrap().trim().to_string()
    };

    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &root_kp)
        .args(["registry-create", "--out", &reg.display().to_string()])
        .write_stdin(format!(
            r#"[{{"pubkey":"{ev_pubkey}","role":"evidence","not_before":"2020-01-01T00:00:00Z"}}]"#
        ))
        .assert()
        .success();

    // Revoke the key, re-signed by root.
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .env("LITATOLI_ED25519_KEY", &root_kp)
        .args([
            "registry-revoke-key",
            "--registry",
            &reg.display().to_string(),
            "--pubkey",
            ev_pubkey,
            "--at",
            "2020-06-01T00:00:00Z",
        ])
        .assert()
        .success();

    // Registry still verifies (re-signed), and now records the revocation.
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .args([
            "registry-verify",
            "--registry",
            &reg.display().to_string(),
            "--trust-anchor",
            &root_pubkey,
        ])
        .assert()
        .success();
    let content = std::fs::read_to_string(&reg).unwrap();
    assert!(content.contains("revoked_at"), "revocation not recorded");

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Merkle checkpoint
// ---------------------------------------------------------------------------

#[test]
fn test_checkpoint_appends_and_chain_validates() {
    let dir = scratch("litatoli_cli_test_checkpoint");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("e.jsonl");
    let ed_kp = ed_keypair(0x42);
    let ed_pub = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    // Seal 3 inferences.
    let lines: Vec<String> = (0..3)
        .map(|i| format!(
            r#"{{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:{i:064x}","output_hash":"blake3:{i:064x}","output_summary":{{}},"latency_ms":1.0}}"#
        ))
        .collect();
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args([
            "attest-ai-inference",
            "--permit-digest",
            "blake3:aa",
            "--model-digest",
            "blake3:bb",
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin(lines.join("\n"))
        .assert()
        .success();

    // Append a checkpoint.
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args(["checkpoint", "--log-file", &log.display().to_string()])
        .assert()
        .success()
        .stdout(predicate::str::contains("merkle_root"))
        .stdout(predicate::str::contains("\"through_seq\": 3"));

    // Full chain (with checkpoint validation) passes, pinned to the signer.
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            ed_pub,
        ])
        .assert()
        .success();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_checkpoint_detects_tampered_covered_entry() {
    // A checkpoint commits a Merkle root over prior entries. If a covered
    // entry's content is altered but its signatures are ALSO re-forged (whole
    // re-sign), the per-entry checks pass — but the checkpoint root no longer
    // matches. Here we simulate by editing a covered entry's payload AND
    // recomputing nothing: verify-chain must fail (signature OR checkpoint).
    let dir = scratch("litatoli_cli_test_checkpoint_tamper");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("e.jsonl");
    let ed_kp = ed_keypair(0x42);
    let ed_pub = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args([
            "attest-ai-inference", "--permit-digest", "blake3:aa", "--model-digest",
            "blake3:bb", "--log-file", &log.display().to_string(),
        ])
        .write_stdin(r#"{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:00","output_hash":"blake3:01","output_summary":{},"latency_ms":1.0}"#)
        .assert().success();
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args(["checkpoint", "--log-file", &log.display().to_string()])
        .assert()
        .success();

    // Corrupt the checkpoint's recorded merkle_root only (keep it parseable):
    // recompute-vs-recorded must now mismatch. This isolates the checkpoint
    // check from the signature check.
    let content = std::fs::read_to_string(&log).unwrap();
    let mut lines: Vec<String> = content.lines().map(String::from).collect();
    let last = lines.last_mut().unwrap();
    // Flip a hex char inside the recorded merkle_root value.
    let needle = "\"merkle_root\":\"blake3:";
    let pos = last.find(needle).unwrap() + needle.len();
    let ch = if &last[pos..pos + 1] == "a" { "b" } else { "a" };
    last.replace_range(pos..pos + 1, ch);
    std::fs::write(&log, lines.join("\n") + "\n").unwrap();

    // The edit breaks the checkpoint entry's own signature first (fail-closed),
    // so verify-chain rejects the log.
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            ed_pub,
        ])
        .assert()
        .code(1);

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// export-attestations — in-toto v1 / DSSE projection of the evidence log
// ---------------------------------------------------------------------------

/// Bare (unsigned) export: one in-toto Statement per entry, subject digest =
/// unkeyed BLAKE3 of the exact raw log line, predicate = the entry verbatim,
/// plus the chain-summary statement when requested.
#[test]
fn test_export_attestations_in_toto_statements() {
    let dir = scratch("litatoli_cli_test_export_bare");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("attestations.jsonl");

    // Two chained entries via `attest`.
    for _ in 0..2 {
        cmd()
            .args(["attest", "--log-file", &log_file.display().to_string()])
            .write_stdin(r#"{"command":"echo hi","exit_code":0,"stdout":"hi\n","stderr":""}"#)
            .assert()
            .success();
    }

    cmd()
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
            "--chain-summary",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("\"entries_exported\": 2"))
        .stdout(predicate::str::contains("\"attestations_written\": 3"));

    let raw_log = std::fs::read_to_string(&log_file).unwrap();
    let raw_lines: Vec<&str> = raw_log.lines().collect();
    let exported = std::fs::read_to_string(&out).unwrap();
    let lines: Vec<serde_json::Value> = exported
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(lines.len(), 3);

    // Per-entry statements.
    for (i, st) in lines[..2].iter().enumerate() {
        assert_eq!(st["_type"], "https://in-toto.io/Statement/v1");
        assert_eq!(
            st["predicateType"],
            "https://litatoli.dev/attestations/evidence/v1"
        );
        let expect_digest = blake3::hash(raw_lines[i].trim().as_bytes())
            .to_hex()
            .to_string();
        assert_eq!(st["subject"][0]["digest"]["blake3"], expect_digest.as_str());
        // Predicate is the entry verbatim (same seq + MAC as the log line).
        let entry: serde_json::Value = serde_json::from_str(raw_lines[i]).unwrap();
        assert_eq!(st["predicate"], entry);
    }

    // Chain summary covers the whole file.
    let summary = &lines[2];
    assert_eq!(
        summary["predicateType"],
        "https://litatoli.dev/attestations/chain/v1"
    );
    assert_eq!(summary["predicate"]["entries"], 2);
    assert_eq!(summary["predicate"]["first_seq"], 1);
    assert_eq!(summary["predicate"]["last_seq"], 2);
    let file_digest = blake3::hash(raw_log.as_bytes()).to_hex().to_string();
    assert_eq!(
        summary["subject"][0]["digest"]["blake3"],
        file_digest.as_str()
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// DSSE export: each line is an envelope whose Ed25519 signature verifies
/// over the DSSE Pre-Authentication Encoding with the exported public key —
/// i.e. what cosign-family tooling checks.
#[test]
fn test_export_attestations_dsse_signature_verifies() {
    let dir = scratch("litatoli_cli_test_export_dsse");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("ed25519.key");
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("attestations.dsse.jsonl");

    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success();
    attest_signed_entry(&log_file, &key_file);
    let pubkey = pubkey_of(&key_file);

    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_file)
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
            "--dsse",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("dsse+in-toto-v1"));

    let exported = std::fs::read_to_string(&out).unwrap();
    let env_line: serde_json::Value =
        serde_json::from_str(exported.lines().next().unwrap()).unwrap();
    assert_eq!(env_line["payloadType"], "application/vnd.in-toto+json");
    assert_eq!(
        env_line["signatures"][0]["keyid"],
        format!("ed25519:{pubkey}")
    );

    // Recompute the PAE and verify the Ed25519 signature with the pubkey —
    // exactly the check an external DSSE verifier performs.
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let body = B64.decode(env_line["payload"].as_str().unwrap()).unwrap();
    let ptype = "application/vnd.in-toto+json";
    let mut pae = Vec::new();
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(ptype.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(ptype.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(body.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(&body);
    let sig_hex = B64
        .decode(env_line["signatures"][0]["sig"].as_str().unwrap())
        .unwrap()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    assert!(
        litatoli_core::hasher::Ed25519SigningKey::verify(&pae, &sig_hex, &pubkey),
        "DSSE signature must verify over the PAE with the exported pubkey"
    );

    // The inner payload is the in-toto statement for the sealed entry.
    let statement: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(statement["_type"], "https://in-toto.io/Statement/v1");
    assert_eq!(statement["predicate"]["seq"], 1);

    // A tampered payload must NOT verify (flip one byte).
    let mut bad = pae.clone();
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(!litatoli_core::hasher::Ed25519SigningKey::verify(
        &bad, &sig_hex, &pubkey
    ));

    std::fs::remove_dir_all(&dir).ok();
}

/// End-to-end interop with the real cosign binary: cosign verifies a litatoli
/// DSSE attestation. GATED on cosign being installed — skipped where it is
/// absent, so a developer machine without cosign is not broken by it.
///
/// CI sets `LITATOLI_REQUIRE_COSIGN=1`, which turns the skip into a failure.
/// Otherwise dropping the cosign installer from the workflow would silently
/// delete this coverage and still show green — the interop claim would be
/// documented, untested, and nothing would say so.
#[test]
fn test_cosign_binary_verifies_dsse_attestation() {
    let cosign_present = std::process::Command::new("cosign")
        .arg("version")
        .output()
        .map(|o| o.status.success())
        .unwrap_or(false);
    if !cosign_present {
        assert!(
            std::env::var("LITATOLI_REQUIRE_COSIGN").as_deref() != Ok("1"),
            "LITATOLI_REQUIRE_COSIGN=1 but cosign is not on PATH: the interop \
             coverage this environment promises is absent. Install cosign, or \
             unset the variable to accept the gap deliberately."
        );
        eprintln!("SKIP test_cosign_binary_verifies_dsse_attestation: cosign not on PATH");
        return;
    }

    let dir = scratch("litatoli_cli_test_cosign");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let key_file = dir.join("ed25519.key");
    let log_file = dir.join("evidence.jsonl");
    let att = dir.join("att.jsonl");

    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success();
    attest_signed_entry(&log_file, &key_file);
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_file)
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &att.display().to_string(),
            "--sigstore-bundle",
        ])
        .assert()
        .success();

    // litatoli emitted Sigstore bundles natively (one per line). Take the first
    // and the raw log line it attests (no trailing newline — cosign hashes the
    // blob exactly).
    let exported = std::fs::read_to_string(&att).unwrap();
    let bundle_path = dir.join("attestation.sigstore.json");
    std::fs::write(&bundle_path, exported.lines().next().unwrap()).unwrap();
    let log = std::fs::read_to_string(&log_file).unwrap();
    let line1 = dir.join("line1");
    std::fs::write(&line1, log.lines().next().unwrap()).unwrap();

    // The exported hex Ed25519 pubkey -> SPKI DER -> PEM, which cosign loads
    // with --key.
    let pubkey = pubkey_of(&key_file);
    let hex_to_bytes = |s: &str| -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    };
    let mut der = hex_to_bytes("302a300506032b6570032100"); // Ed25519 SPKI prefix
    der.extend_from_slice(&hex_to_bytes(&pubkey));
    use base64::engine::general_purpose::STANDARD as B64;
    use base64::Engine;
    let pem = format!(
        "-----BEGIN PUBLIC KEY-----\n{}\n-----END PUBLIC KEY-----\n",
        B64.encode(&der)
    );
    let pub_pem = dir.join("litatoli.pub");
    std::fs::write(&pub_pem, pem).unwrap();

    let out = std::process::Command::new("cosign")
        .args([
            "verify-blob-attestation",
            "--bundle",
            &bundle_path.display().to_string(),
            // Transitional flag: cosign is making the Sigstore bundle the
            // default format, at which point this flag disappears. We ride this
            // deprecation (toward-default), not --signature (toward-removal).
            "--new-bundle-format",
            "--key",
            &pub_pem.display().to_string(),
            "--insecure-ignore-tlog",
            "--type",
            "https://litatoli.dev/attestations/evidence/v1",
            &line1.display().to_string(),
        ])
        .output()
        .expect("run cosign");
    let combined = format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(
        combined.contains("Verified OK"),
        "cosign must verify the litatoli DSSE attestation; got:\n{combined}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// A run-scoped export discloses only matching entries and signs the
/// projection automatically, even when the caller does not pass --dsse.
#[test]
fn test_export_attestations_run_scope_is_signed_and_selective() {
    use base64::Engine as _;
    let dir = scratch("litatoli_cli_test_export_run_scope");
    let key_file = dir.join("ed25519.key");
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("run-a.jsonl");

    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success();
    for run_id in ["run-a", "run-b"] {
        cmd()
            .env("LITATOLI_ED25519_KEY_FILE", &key_file)
            .args([
                "attest",
                "--log-file",
                &log_file.display().to_string(),
                "--run-id",
                run_id,
            ])
            .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
            .assert()
            .success();
    }

    let pubkey = pubkey_of(&key_file);
    let source: Vec<serde_json::Value> = std::fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let expected_head = source.last().unwrap()["blake3_signature"]
        .as_str()
        .unwrap()
        .to_string();
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_file)
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
            "--run-id",
            "run-a",
            "--expected-pubkey",
            &pubkey,
            "--expected-head",
            &expected_head,
            "--chain-summary",
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "scoped-run-export+dsse+in-toto-v1",
        ))
        .stdout(predicate::str::contains("exporter_assertion"));

    let exported = std::fs::read_to_string(&out).unwrap();
    let lines: Vec<serde_json::Value> = exported
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    assert_eq!(
        lines.len(),
        3,
        "manifest, selected record, and full-chain summary"
    );
    let env_line = &lines[0];
    let body = base64::engine::general_purpose::STANDARD
        .decode(env_line["payload"].as_str().unwrap())
        .unwrap();
    let run_export: serde_json::Value = serde_json::from_slice(&body).unwrap();
    assert_eq!(
        run_export["predicateType"],
        "https://litatoli.dev/attestations/run-export/v1"
    );
    assert_eq!(run_export["predicate"]["scope"]["run_id"], "run-a");
    assert_eq!(run_export["predicate"]["selected_records"], 1);
    assert_eq!(
        run_export["predicate"]["selection_completeness"],
        "exporter_assertion"
    );
    assert_eq!(
        run_export["predicate"]["source_chain"]["expected_pubkey"],
        pubkey
    );
    assert_eq!(
        run_export["predicate"]["source_chain"]["expected_head"],
        expected_head
    );
    assert_eq!(
        run_export["predicate"]["event_capture_completeness"],
        "not_established"
    );
    assert_eq!(
        run_export["predicate"]["raw_records"]
            .as_array()
            .unwrap()
            .len(),
        1
    );
    assert_eq!(run_export["subject"].as_array().unwrap().len(), 1);

    let record_body = base64::engine::general_purpose::STANDARD
        .decode(lines[1]["payload"].as_str().unwrap())
        .unwrap();
    let statement: serde_json::Value = serde_json::from_slice(&record_body).unwrap();
    assert_eq!(statement["predicate"]["run_id"], "run-a");
    let raw_record = run_export["predicate"]["raw_records"][0].as_str().unwrap();
    let parsed_record: serde_json::Value = serde_json::from_str(raw_record).unwrap();
    assert_eq!(parsed_record, statement["predicate"]);
    let raw_digest = blake3::hash(raw_record.as_bytes()).to_hex().to_string();
    assert_eq!(run_export["subject"][0]["digest"]["blake3"], raw_digest);
    assert_eq!(
        run_export["subject"][0]["digest"]["blake3"],
        statement["subject"][0]["digest"]["blake3"]
    );
    assert_ne!(statement["predicate"]["run_id"], "run-b");
    let mut pae = Vec::new();
    let ptype = "application/vnd.in-toto+json";
    pae.extend_from_slice(b"DSSEv1 ");
    pae.extend_from_slice(ptype.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(ptype.as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(body.len().to_string().as_bytes());
    pae.push(b' ');
    pae.extend_from_slice(&body);
    let sig_hex = base64::engine::general_purpose::STANDARD
        .decode(env_line["signatures"][0]["sig"].as_str().unwrap())
        .unwrap()
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    assert!(litatoli_core::hasher::Ed25519SigningKey::verify(
        &pae, &sig_hex, &pubkey
    ));
    assert_eq!(
        lines[2]["payloadType"], "application/vnd.in-toto+json",
        "the full-chain summary also remains signed"
    );

    std::fs::remove_dir_all(&dir).ok();
}
/// --dsse without a configured Ed25519 key must fail closed (exit 2, report).
#[test]
fn test_export_attestations_dsse_requires_key() {
    let dir = scratch("litatoli_cli_test_export_dsse_nokey");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("attestations.jsonl");

    cmd()
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();

    let missing = dir.join("no-such.key");
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &missing)
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
            "--dsse",
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
    assert!(!out.exists(), "no partial output on failure");

    std::fs::remove_dir_all(&dir).ok();
}

/// A refused export is the standard error report: `specs` with a `reason`, not
/// the `{"overall_ok": false, "error": "…"}` it used to print, which carried
/// nothing a gate could branch on.
#[test]
fn test_export_attestations_refusal_is_the_standard_report() {
    let dir = scratch("litatoli_cli_test_export_refusal_report");
    let log_file = dir.join("evidence.jsonl");
    cmd()
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();

    let out = cmd()
        .env_remove("LITATOLI_ED25519_PUBKEY")
        .env_remove("LITATOLI_EXPECTED_HEAD")
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &dir.join("a.jsonl").display().to_string(),
            "--run-id",
            "run-a",
        ])
        .assert()
        .code(2)
        .get_output()
        .stdout
        .clone();
    let report: serde_json::Value = serde_json::from_slice(&out).unwrap();
    assert_eq!(report["overall_ok"], serde_json::json!(false));
    assert!(report.get("error").is_none(), "{report}");
    let finding = &report["specs"][0]["findings"][0];
    assert_eq!(finding["reason"], "input_unreadable", "{report}");
    assert!(
        finding["message"]
            .as_str()
            .unwrap()
            .contains("--run-id requires --expected-pubkey"),
        "{report}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

/// A run-scoped export must fail closed if no export signing key exists.
#[test]
fn test_export_attestations_run_scope_requires_signing_key() {
    let dir = scratch("litatoli_cli_test_export_run_scope_nokey");
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("run-a.jsonl");
    let source_key = dir.join("source-ed25519.key");
    cmd()
        .args(["keygen", "--out", &source_key.display().to_string()])
        .assert()
        .success();
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &source_key)
        .args([
            "attest",
            "--log-file",
            &log_file.display().to_string(),
            "--run-id",
            "run-a",
        ])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();
    let pubkey = pubkey_of(&source_key);
    let source: Vec<serde_json::Value> = std::fs::read_to_string(&log_file)
        .unwrap()
        .lines()
        .map(|line| serde_json::from_str(line).unwrap())
        .collect();
    let expected_head = source.last().unwrap()["blake3_signature"]
        .as_str()
        .unwrap()
        .to_string();

    let missing = dir.join("no-such-ed25519.key");
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &missing)
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
            "--run-id",
            "run-a",
            "--expected-pubkey",
            &pubkey,
            "--expected-head",
            &expected_head,
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("\"overall_ok\": false"));
    assert!(!out.exists(), "no unsigned run export may be written");

    std::fs::remove_dir_all(&dir).ok();
}
/// A corrupt log line must fail the whole export (never a silent partial view).
#[test]
fn test_export_attestations_fails_closed_on_corrupt_log() {
    let dir = scratch("litatoli_cli_test_export_corrupt");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log_file = dir.join("evidence.jsonl");
    let out = dir.join("attestations.jsonl");

    cmd()
        .args(["attest", "--log-file", &log_file.display().to_string()])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();
    // Append a corrupt line.
    let mut f = std::fs::OpenOptions::new()
        .append(true)
        .open(&log_file)
        .unwrap();
    writeln!(f, "{{not json").unwrap();

    cmd()
        .args([
            "export-attestations",
            "--log-file",
            &log_file.display().to_string(),
            "--out",
            &out.display().to_string(),
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("unparseable evidence at line 2"));
    assert!(!out.exists());

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// verify-chain: truncation, and the head pin that is the only thing catching it
// ---------------------------------------------------------------------------

/// Seal `n` inference records into a fresh log and hand back (dir, log, pubkey).
fn sealed_log(name: &str, n: usize) -> (std::path::PathBuf, std::path::PathBuf, String) {
    let dir = scratch(name);
    let log = dir.join("e.jsonl");
    let ed_kp = ed_keypair(0x42);
    let lines: Vec<String> = (0..n)
        .map(|i| format!(
            r#"{{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:{i:064x}","output_hash":"blake3:{i:064x}","output_summary":{{}},"latency_ms":1.0}}"#
        ))
        .collect();
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args([
            "attest-ai-inference",
            "--permit-digest",
            "blake3:aa",
            "--model-digest",
            "blake3:bb",
            "--log-file",
            &log.display().to_string(),
        ])
        .write_stdin(lines.join("\n"))
        .assert()
        .success();
    (
        dir,
        log,
        "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12".to_string(),
    )
}

fn head_of(log: &std::path::Path) -> String {
    let content = std::fs::read_to_string(log).unwrap();
    let last = content.lines().last().unwrap();
    let v: serde_json::Value = serde_json::from_str(last).unwrap();
    v["blake3_signature"].as_str().unwrap().to_string()
}

#[test]
fn test_truncated_log_still_passes_and_the_report_admits_it() {
    // The uncomfortable fact this product has to state rather than hide:
    // cutting entries off the END of a log leaves every remaining check
    // satisfied. seq still runs 1..n, every prev_hash still matches its
    // predecessor, every signature is genuine — because they ARE genuine. So
    // the pass is real, and what makes it safe is that the report refuses to
    // call it completeness.
    let (dir, log, pubkey) = sealed_log("litatoli_cli_test_truncation_admits", 4);
    let content = std::fs::read_to_string(&log).unwrap();
    let kept: Vec<&str> = content.lines().take(2).collect();
    std::fs::write(&log, kept.join("\n") + "\n").unwrap();

    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            &pubkey,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "Does NOT prove the log is complete",
        ))
        .stderr(predicate::str::contains("removed from the END"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_expected_head_catches_the_truncation() {
    // …and with the head recorded at close, the same cut is caught. This is
    // the whole point of the flag: the answer cannot come from inside the log,
    // because the cut that removes the entries removes any checkpoint too.
    let (dir, log, pubkey) = sealed_log("litatoli_cli_test_truncation_caught", 4);
    let head = head_of(&log);

    let content = std::fs::read_to_string(&log).unwrap();
    let kept: Vec<&str> = content.lines().take(2).collect();
    std::fs::write(&log, kept.join("\n") + "\n").unwrap();

    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            &pubkey,
            "--expected-head",
            &head,
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("head mismatch"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_expected_head_matches_on_an_intact_log() {
    // The pin must not cry wolf: an untouched log verifies, and only then does
    // the report claim completeness.
    let (dir, log, pubkey) = sealed_log("litatoli_cli_test_head_intact", 3);
    let head = head_of(&log);

    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            &pubkey,
            "--expected-head",
            &head,
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "no entry was removed from the end",
        ));

    std::fs::remove_dir_all(&dir).ok();
}

/// Which anchor was applied, as a value a consumer can branch on.
///
/// `metrics.head` is the head OBSERVED and is present either way — a reader
/// that took it for "a head was pinned" would report an unpinned chain as
/// complete. That is not hypothetical: the chain viewer did exactly that, and
/// drew "nothing cut from the end — CHECKED" directly above this report's own
/// sentence saying it proved no such thing.
#[test]
fn test_head_pinned_says_which_anchor_ran() {
    let (dir, log, pubkey) = sealed_log("litatoli_cli_test_head_pinned_flag", 3);
    let head = head_of(&log);
    let args = [
        "verify-chain",
        "--log-file",
        &log.display().to_string(),
        "--expected-pubkey",
        &pubkey,
    ];

    let unpinned = cmd().args(args).assert().success();
    let out = String::from_utf8_lossy(&unpinned.get_output().stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(&out).expect("report parses");
    assert_eq!(v["metrics"]["head_pinned"], serde_json::json!(false));
    assert!(
        v["metrics"]["head"].is_string(),
        "the observed head is still published, which is exactly why the flag has to exist"
    );

    let pinned = cmd()
        .args(args)
        .args(["--expected-head", &head])
        .assert()
        .success();
    let out = String::from_utf8_lossy(&pinned.get_output().stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(&out).expect("report parses");
    assert_eq!(v["metrics"]["head_pinned"], serde_json::json!(true));

    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// keygen: both secrets, or the next command fails on the other one
// ---------------------------------------------------------------------------

#[test]
fn test_keygen_then_attest_works_with_no_configuration() {
    // The fresh-adopter path must not dead-end: `keygen` makes the Ed25519
    // key, and the very next command must not refuse with "No signing key
    // configured" about the OTHER key. The fix is not auto-generation at load
    // (a key that appears by itself has no rotation story) but keygen
    // producing both.
    //
    // Deliberately NOT using `cmd()`: that helper injects
    // LITATOLI_SIGNING_KEY, which is precisely the crutch under test.
    let home = scratch("litatoli_cli_test_keygen_both");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    let bare = || {
        let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
        c.env_remove("LITATOLI_SIGNING_KEY");
        c.env_remove("LITATOLI_KEY_FILE");
        c.env_remove("LITATOLI_ED25519_KEY_FILE");
        c.env("HOME", home.display().to_string());
        c
    };

    bare()
        .arg("keygen")
        .assert()
        .success()
        .stdout(predicate::str::contains("mac_key_file"))
        .stdout(predicate::str::contains(
            "\"mac_key_source\": \"generated\"",
        ));

    assert!(home.join(".config/litatoli/ed25519.key").exists());
    assert!(home.join(".config/litatoli/signing.key").exists());

    // The point of the whole thing: sealing now works with zero further setup.
    bare()
        .args([
            "attest",
            "--log-file",
            &home.join("e.jsonl").display().to_string(),
        ])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"ok","stderr":""}"#)
        .assert()
        .success();

    std::fs::remove_dir_all(&home).ok();
}

#[cfg(unix)] // Unix permission bits
#[test]
fn test_keygen_creates_the_key_directory_private() {
    // The keys were 0600 inside a 0755 `~/.config/litatoli`: any user of the
    // host could list which keys exist and watch a rotation land. The
    // directory keygen creates is the owner's alone, for both suites.
    for suite in ["default", "gm"] {
        let home = scratch(&format!("litatoli_cli_test_keydir_{suite}"));
        let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
        for var in [
            "LITATOLI_SIGNING_KEY",
            "LITATOLI_KEY_FILE",
            "LITATOLI_ED25519_KEY_FILE",
            "LITATOLI_SM2_KEY_FILE",
            "LITATOLI_SM3_KEY",
            "LITATOLI_SM3_KEY_FILE",
        ] {
            c.env_remove(var);
        }
        c.env("HOME", home.display().to_string())
            .args(["keygen", "--suite", suite])
            .assert()
            .success();

        let dir = home.join(".config/litatoli");
        let mode = std::fs::metadata(&dir).unwrap().permissions().mode() & 0o777;
        assert_eq!(mode, 0o700, "{suite}: {} is {mode:o}", dir.display());
        for entry in std::fs::read_dir(&dir).unwrap() {
            let key = entry.unwrap().path();
            let mode = std::fs::metadata(&key).unwrap().permissions().mode() & 0o777;
            assert_eq!(mode, 0o600, "{suite}: {} is {mode:o}", key.display());
        }
        std::fs::remove_dir_all(&home).ok();
    }
}

#[test]
fn test_keygen_does_not_write_a_mac_file_the_env_var_would_shadow() {
    // With LITATOLI_SIGNING_KEY set, the env var wins at load — so writing a
    // key file would put a value on disk that is never the one used.
    let home = scratch("litatoli_cli_test_keygen_env_wins");
    let _ = std::fs::remove_dir_all(&home);
    std::fs::create_dir_all(&home).unwrap();

    cmd() // sets LITATOLI_SIGNING_KEY
        .env("HOME", home.display().to_string())
        .env_remove("LITATOLI_KEY_FILE")
        .env_remove("LITATOLI_ED25519_KEY_FILE")
        .arg("keygen")
        .assert()
        .success()
        .stdout(predicate::str::contains("env var already set"));

    assert!(!home.join(".config/litatoli/signing.key").exists());

    std::fs::remove_dir_all(&home).ok();
}

// ---------------------------------------------------------------------------
// witness-record / witness-latest — the side a witness SERVICE runs
// ---------------------------------------------------------------------------

fn head_json(seq: u64) -> String {
    format!(
        r#"{{"workload_id":"blake3:demo","seq":{seq},"merkle_root":"blake3:root{seq}",
            "head_hash":"hash{seq}","evidence_pubkey":"{}","timestamp":"2026-07-29T18:00:00Z"}}"#,
        "ab".repeat(32)
    )
}

fn witness_dir(name: &str) -> (std::path::PathBuf, String) {
    let dir = scratch(name);
    let spec = format!("file:{}", dir.join("witness.jsonl").display());
    (dir, spec)
}

#[test]
fn test_witness_records_a_head_and_reports_it_back_signed() {
    // A witness that cannot receive a head over the wire can only ever be a
    // local file, which is no use to the auditor it exists for.
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_roundtrip");
    let ed_kp = ed_keypair(0x42);

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args(["witness-record", "--witness", &spec])
        .write_stdin(head_json(5))
        .assert()
        .success();

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args([
            "witness-latest",
            "--witness",
            &spec,
            "--workload-id",
            "blake3:demo",
        ])
        .assert()
        .success()
        // Printed raw, because `HttpWitness::latest` parses a bare
        // WitnessedHead — wrapping it would stop the service serving its own
        // client.
        .stdout(predicate::str::contains("\"witness_signature\""))
        .stdout(predicate::str::contains("\"seq\": 5"))
        // A file registry signs under its one namespace, `default` unless named.
        .stdout(predicate::str::contains("\"namespace\": \"default\""))
        .stdout(predicate::str::contains("\"receipt_version\": 1"))
        .stdout(predicate::str::contains(
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
        ));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_witness_refuses_to_move_a_workload_backwards() {
    // The whole point. A log rolled back or cut short reports a LOWER head than
    // the witness already saw; refusing that submission is what makes the cut
    // visible. Accepting it would let a producer quietly rewrite history.
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_monotonic");
    let ed_kp = ed_keypair(0x42);

    let record = |body: String| {
        cmd()
            .env("LITATOLI_ED25519_KEY", &ed_kp)
            .args(["witness-record", "--witness", &spec])
            .write_stdin(body)
            .assert()
    };

    record(head_json(5)).success();
    // Backwards.
    record(head_json(3))
        .code(1)
        .stdout(predicate::str::contains("non-monotonic"));
    // Replay of the same seq is equally refused: "at or below".
    record(head_json(5)).code(1);
    // Forward is fine.
    record(head_json(9)).success();

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_never_seen_workload_is_an_answer_not_a_crash() {
    // An auditor treats "the witness has no record" differently from "the
    // witness is down", so the two must not share an exit code.
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_unknown");
    let ed_kp = ed_keypair(0x42);

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args(["witness-record", "--witness", &spec])
        .write_stdin(head_json(1))
        .assert()
        .success();

    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args([
            "witness-latest",
            "--witness",
            &spec,
            "--workload-id",
            "blake3:never",
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("no record"))
        // Its own reason: it carried `input_unreadable`, the code a broken
        // backend's report carries, so a gate could not tell the two apart.
        .stdout(predicate::str::contains(
            "\"reason\": \"witness_record_absent\"",
        ))
        .stdout(predicate::str::contains("input_unreadable").not());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_witness_submit_reports_a_backwards_head_as_witness_rejected() {
    // `witness-record` refuses a non-monotonic head as `witness_rejected`. The
    // same refusal reached through `witness-submit` came out as
    // `input_unreadable` — the code for a file that would not parse — so a
    // producer's gate could not tell a rollback from a typo.
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_submit_backwards");
    let log = dir.join("evidence.jsonl").display().to_string();
    let signed = || {
        let mut c = cmd();
        c.env("LITATOLI_ED25519_KEY", ed_keypair(0x33));
        c
    };
    signed()
        .args(["attest", "--log-file", &log])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();
    signed()
        .args(["checkpoint", "--log-file", &log])
        .assert()
        .success();
    let submit = || {
        signed()
            .args([
                "witness-submit",
                "--witness",
                &spec,
                "--log-file",
                &log,
                "--workload-id",
                "blake3:demo",
            ])
            .assert()
    };
    submit().success().stdout(predicate::str::contains(
        "\"id\": \"witness-submit:blake3:demo\"",
    ));
    // The same head again is "at or below" what the witness holds.
    submit()
        .code(1)
        .stdout(predicate::str::contains("\"reason\": \"witness_rejected\""))
        .stdout(predicate::str::contains("non-monotonic"))
        .stdout(predicate::str::contains("input_unreadable").not());

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_unparseable_submission_is_refused_as_bad_input() {
    // Exit 2 = bad input / broken backend; exit 1 = the evidence says no. A
    // service mapping these to HTTP codes needs them kept apart.
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_badjson");

    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args(["witness-record", "--witness", &spec])
        .write_stdin("{not json")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("could not parse a Head"));

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_witness_sign_signs_without_storing_and_enforces_nothing() {
    // For a database-backed witness: the service owns the records, this owns
    // the key. Signing twice must succeed even for a head that goes BACKWARDS,
    // because monotonicity is a property of a registry and this command has
    // none — the caller is responsible for checking before it stores.
    let ed_kp = ed_keypair(0x42);
    let sign = |body: String| {
        cmd()
            .env("LITATOLI_ED25519_KEY", &ed_kp)
            .args(["witness-sign", "--namespace", "tenant-a"])
            .write_stdin(body)
            .assert()
    };

    sign(head_json(9))
        .success()
        .stdout(predicate::str::contains("witness_signature"));
    sign(head_json(2)).success();

    // No registry was created anywhere: nothing here writes.
    cmd()
        .env("LITATOLI_ED25519_KEY", &ed_kp)
        .args(["witness-sign", "--namespace", "tenant-a"])
        .write_stdin(head_json(1))
        .assert()
        .success()
        .stdout(predicate::str::contains(
            "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12",
        ));
}

#[test]
fn test_witness_sign_needs_a_namespace_and_signs_it() {
    // The namespace is what stops a receipt one tenant obtained passing as
    // another's; a signer that defaulted it would sign every tenant's heads
    // the same way again.
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .arg("witness-sign")
        .write_stdin(head_json(1))
        .assert()
        .code(2);
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args(["witness-sign", "--namespace", "has space"])
        .write_stdin(head_json(1))
        .assert()
        .code(2);
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args(["witness-sign", "--namespace", "tenant-b"])
        .write_stdin(head_json(1))
        .assert()
        .success()
        .stdout(predicate::str::contains("\"namespace\":\"tenant-b\""))
        .stdout(predicate::str::contains("\"receipt_version\":1"));
}

#[test]
fn test_witness_sign_refuses_junk_input() {
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args(["witness-sign", "--namespace", "tenant-a"])
        .write_stdin("{nope")
        .assert()
        .code(2)
        .stdout(predicate::str::contains("could not parse a Head"));
}

// ---------------------------------------------------------------------------
// sign-attestation: DSSE-sign an in-toto Statement built by any producer
// ---------------------------------------------------------------------------

#[test]
fn test_sign_attestation_round_trip() {
    use base64::Engine;

    let dir = scratch("litatoli_cli_test_sign_attestation");
    let key_file = dir.join("ed25519.key");
    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success();

    // A well-formed in-toto v1 Statement, as nazelo-trust's runtime-enforcement
    // emitter would produce.
    let statement = r#"{"_type":"https://in-toto.io/Statement/v1","subject":[{"name":"artifact","digest":{"blake3":"aaaa"}}],"predicateType":"https://nazelo.dev/attestations/runtime-enforcement/v1","predicate":{"run_id":"run-1","assurance_ceiling":"enforced"}}"#;
    let stmt_file = dir.join("statement.json");
    std::fs::write(&stmt_file, statement).unwrap();

    let out = dir.join("statement.dsse");
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_file)
        .args([
            "sign-attestation",
            "--statement",
            &stmt_file.display().to_string(),
            "--out",
            &out.display().to_string(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"));

    let env: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&out).unwrap()).unwrap();
    assert_eq!(env["payloadType"], "application/vnd.in-toto+json");

    // The DSSE payload base64-decodes back to the exact Statement bytes.
    let payload = base64::engine::general_purpose::STANDARD
        .decode(env["payload"].as_str().unwrap())
        .unwrap();
    let decoded: serde_json::Value = serde_json::from_slice(&payload).unwrap();
    let original: serde_json::Value = serde_json::from_str(statement).unwrap();
    assert_eq!(decoded, original);

    // The signature is keyed to the same Ed25519 pubkey `export-pubkey` reports.
    let keyid = env["signatures"][0]["keyid"].as_str().unwrap();
    assert_eq!(keyid, format!("ed25519:{}", pubkey_of(&key_file)));
}

#[test]
fn test_sign_attestation_refuses_a_non_statement() {
    let dir = scratch("litatoli_cli_test_sign_refuse");
    let key_file = dir.join("ed25519.key");
    cmd()
        .args(["keygen", "--out", &key_file.display().to_string()])
        .assert()
        .success();

    let junk = dir.join("junk.json");
    std::fs::write(&junk, r#"{"hello":"world"}"#).unwrap();
    let out = dir.join("out.dsse");
    cmd()
        .env("LITATOLI_ED25519_KEY_FILE", &key_file)
        .args([
            "sign-attestation",
            "--statement",
            &junk.display().to_string(),
            "--out",
            &out.display().to_string(),
        ])
        .assert()
        .code(2)
        .stdout(predicate::str::contains("not an in-toto v1 Statement"));
    assert!(!out.exists(), "nothing is signed when the input is refused");
}

#[test]
fn a_run_id_query_returns_that_runs_entries_and_no_others() {
    // §ADR-0005 — the whole point of lifting `run_id` to a signed top-level
    // field is that one run can be pulled out of a shared log. A filter that
    // answers with the OTHER run's entries, or with everything, hands an
    // auditor somebody else's evidence.
    let dir = scratch("litatoli_query_run_id");
    let log = dir.join("chain.jsonl");

    for (run, command) in [("RUN-A", "first"), ("RUN-B", "second"), ("RUN-A", "third")] {
        cmd()
            .args([
                "attest",
                "--log-file",
                log.to_str().unwrap(),
                "--run-id",
                run,
            ])
            .write_stdin(format!(
                "{{\"command\":\"{command}\",\"exit_code\":0,\"stdout\":\"\",\"stderr\":\"\"}}"
            ))
            .assert()
            .success();
    }

    let out = cmd()
        .args([
            "query",
            "--log-file",
            log.to_str().unwrap(),
            "--run-id",
            "RUN-A",
            "--json",
        ])
        .assert()
        .success()
        .get_output()
        .stdout
        .clone();
    let entries: Vec<serde_json::Value> =
        serde_json::from_slice(&out).expect("the query prints a JSON array");

    let commands: Vec<&str> = entries
        .iter()
        .map(|e| e["payload"]["command"].as_str().unwrap_or(""))
        .collect();
    assert_eq!(
        commands,
        vec!["first", "third"],
        "only RUN-A's entries, in order"
    );
    for e in &entries {
        assert_eq!(e["run_id"].as_str(), Some("RUN-A"));
    }
}

#[test]
fn every_refusal_leaves_a_non_zero_exit_code() {
    // A shell or a CI gate reads the exit code, not the prose. A command that
    // refuses and exits 0 is worse than one that crashes: the pipeline goes
    // green and the refusal is never seen. Each of these is a different
    // command's refusal path, and each is asserted on the code a caller acts
    // on.
    let dir = scratch("litatoli_refusal_codes");
    let empty_log = dir.join("empty.jsonl");
    std::fs::write(&empty_log, "").unwrap();

    // A costly action with nothing in the log to justify it.
    cmd()
        .args([
            "check-proof",
            "--proposed-command",
            "maturin develop",
            "--log-file",
            empty_log.to_str().unwrap(),
        ])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("proof_absent"));

    // A success claim with nothing to back it.
    cmd()
        .args(["evaluate-message", "Done! I successfully fixed the bug."])
        .assert()
        .code(1)
        .stdout(predicate::str::contains("hitl_retry_required"));

    // A commit that does not exist, and a push that never happened.
    cmd()
        .args([
            "verify-git-commit",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "--cwd",
            ".",
        ])
        .assert()
        .code(1);
    cmd()
        .args([
            "verify-git-push",
            "origin",
            "main",
            "deadbeefdeadbeefdeadbeefdeadbeefdeadbeef",
            "--cwd",
            ".",
        ])
        .assert()
        .code(1);

    // A database nothing is listening on: not a failed check, an unusable one.
    cmd()
        .args([
            "verify-db-state",
            "--connection-string",
            "postgres://nobody@127.0.0.1:1/none",
            "--query",
            "select 1",
            "--expected-hash",
            "00",
        ])
        .assert()
        .code(2);

    // A registry that is not there, and an OT run whose input does not parse.
    cmd()
        .args([
            "registry-verify",
            "--registry",
            dir.join("absent.json").to_str().unwrap(),
            "--trust-anchor",
            &"aa".repeat(32),
        ])
        .assert()
        .code(2);
    // The four arguments are given on purpose: without them the process still
    // exits 2, but from argument parsing, and the test would pass while the
    // handler never ran.
    cmd()
        .args([
            "attest-ot-run",
            "--simulator-image-hash",
            "aa",
            "--agent-code-hash",
            "bb",
            "--modbus-blocks-count",
            "3",
            "--iec62443-sl-target",
            "2",
            "--log-file",
            dir.join("ot.jsonl").to_str().unwrap(),
        ])
        .write_stdin("not json at all")
        .assert()
        .code(2);
}

#[test]
fn a_claim_backed_by_evidence_is_not_a_refusal() {
    // The other side of the rule. A message that DOES trigger a check and
    // passes it must come back clean: no code, nothing to retry. Attaching a
    // refusal code to a verified claim tells a gate to block a run that
    // proved exactly what it said.
    let dir = scratch("litatoli_claim_verified");
    let made = dir.join("made.txt");
    std::fs::write(&made, "content").unwrap();

    cmd()
        .args([
            "evaluate-message",
            "I created the file made.txt",
            "--file-path",
            made.to_str().unwrap(),
            "--cwd",
            dir.to_str().unwrap(),
        ])
        .assert()
        .success()
        .stdout(predicate::str::contains("\"overall_ok\": true"))
        .stdout(predicate::str::contains("hitl_retry_required").not());
}

// ---------------------------------------------------------------------------
// The head must be signed: truncation, then the old head written back
// ---------------------------------------------------------------------------

/// The MAC field a suite writes its MAC into.
fn mac_field(gm: bool) -> &'static str {
    if gm {
        "sm3_signature"
    } else {
        "blake3_signature"
    }
}

/// A log of `n` entries written by `attest` in the given suite, with a
/// public-key signer. Returns the log, the signer's public key and the head.
fn suite_log(dir: &std::path::Path, gm: bool, n: usize) -> (std::path::PathBuf, String, String) {
    let log = dir.join("evidence.jsonl");
    for i in 0..n {
        let mut c = cmd();
        if gm {
            c.env("LITATOLI_SUITE", "gm")
                .env("LITATOLI_SM3_KEY", "11".repeat(32))
                .env("LITATOLI_SM2_KEY", "22".repeat(32));
        } else {
            c.env("LITATOLI_ED25519_KEY", ed_keypair(0x33));
        }
        c.args(["attest", "--log-file", &log.display().to_string()])
            .write_stdin(format!(
                r#"{{"command":"echo {i}","exit_code":0,"stdout":"{i}\n","stderr":""}}"#
            ))
            .assert()
            .success();
    }
    let content = std::fs::read_to_string(&log).unwrap();
    let last: serde_json::Value = serde_json::from_str(content.lines().last().unwrap()).unwrap();
    let pubkey = last[if gm { "sm2_pubkey" } else { "ed25519_pubkey" }]
        .as_str()
        .unwrap()
        .to_string();
    let head = last[mac_field(gm)].as_str().unwrap().to_string();
    (log, pubkey, head)
}

/// Cut the log to its first `keep` entries, then write `head` into the new last
/// entry's MAC field: what someone without the MAC key does to make a shortened
/// log present the head that was pinned and witnessed.
fn truncate_and_transplant(log: &std::path::Path, keep: usize, head: &str, gm: bool) {
    let content = std::fs::read_to_string(log).unwrap();
    let mut lines: Vec<String> = content.lines().take(keep).map(String::from).collect();
    let mut last: serde_json::Value = serde_json::from_str(lines.last().unwrap()).unwrap();
    last[mac_field(gm)] = serde_json::json!(head);
    *lines.last_mut().unwrap() = serde_json::to_string(&last).unwrap();
    std::fs::write(log, lines.join("\n") + "\n").unwrap();
}

fn verify_pinned(log: &std::path::Path, pubkey: &str, head: &str) -> assert_cmd::assert::Assert {
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            pubkey,
            "--expected-head",
            head,
        ])
        .assert()
}

/// Format 1 signed the entry's content and not its MAC, and both anchors
/// compare the MAC. A log cut short with the old head written into its new last
/// entry therefore passed with the signer AND the original head pinned: every
/// signature verified, the chain linked, the head matched. Format 2 signs the
/// MAC too, and the same edit breaks the last entry's signature.
fn truncation_with_a_transplanted_head_is_refused(gm: bool) {
    let dir = scratch(if gm {
        "litatoli_cli_test_transplant_gm"
    } else {
        "litatoli_cli_test_transplant_default"
    });
    let (log, pubkey, head) = suite_log(&dir, gm, 4);

    // The untouched log verifies, and its head is one the signature covers.
    let ok = verify_pinned(&log, &pubkey, &head).success();
    let v: serde_json::Value = serde_json::from_slice(&ok.get_output().stdout).unwrap();
    assert_eq!(v["metrics"]["head_authenticated"], serde_json::json!(true));
    assert_eq!(v["metrics"]["head_pinned"], serde_json::json!(true));

    truncate_and_transplant(&log, 2, &head, gm);
    let refused = verify_pinned(&log, &pubkey, &head).code(1);
    let out = String::from_utf8_lossy(&refused.get_output().stdout).to_string();
    let v: serde_json::Value = serde_json::from_str(&out).unwrap();
    assert_eq!(v["overall_ok"], serde_json::json!(false), "{out}");
    assert!(out.contains("signature_invalid"), "{out}");
    assert_eq!(
        v["metrics"]["head_pinned"],
        serde_json::json!(false),
        "{out}"
    );

    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn test_truncation_with_a_transplanted_head_is_refused_default_suite() {
    truncation_with_a_transplanted_head_is_refused(false);
}

#[test]
fn test_truncation_with_a_transplanted_head_is_refused_gm_suite() {
    truncation_with_a_transplanted_head_is_refused(true);
}

/// A log written in format 1, the way every writer did before format 2: the
/// public signature covers the canonical payload only.
fn legacy_log(path: &std::path::Path, n: u64) -> String {
    legacy_log_marked(path, n, "")
}

/// [`legacy_log`], with `marker` in every payload so two logs by one signer
/// differ in content.
fn legacy_log_marked(path: &std::path::Path, n: u64, marker: &str) -> String {
    use litatoli_core::evidence_log::entry_signing_payload;
    use litatoli_core::hasher::{Ed25519SigningKey, SigningKey};
    let mac = SigningKey::from_bytes([0xaa; 32]);
    let signer = Ed25519SigningKey::from_seed([0x33; 32]);
    let mut prev: Option<String> = None;
    let mut lines = Vec::new();
    for seq in 1..=n {
        let mut entry = litatoli_core::types::EvidenceEntry {
            seq,
            prev_hash: prev.clone(),
            timestamp: "2026-10-01T00:00:00Z".to_string(),
            evidence_type: "command_attest".to_string(),
            payload: if marker.is_empty() {
                serde_json::json!({ "i": seq })
            } else {
                serde_json::json!({ "i": seq, "m": marker })
            },
            blake3_signature: None,
            sm3_signature: None,
            key_id: mac.key_id().to_string(),
            algorithm: "blake3-keyed".to_string(),
            // A placeholder until signed: the canonical payload names the
            // public key only when the entry carries a signature beside it.
            ed25519_signature: Some(String::new()),
            ed25519_pubkey: Some(signer.public_key_hex()),
            sm2_signature: None,
            sm2_pubkey: None,
            run_id: None,
            sig_version: None,
        };
        let canonical = entry_signing_payload(&entry);
        let m = mac.sign(canonical.as_bytes());
        entry.ed25519_signature = Some(signer.sign(canonical.as_bytes()));
        entry.blake3_signature = Some(m.clone());
        prev = Some(m);
        lines.push(serde_json::to_string(&entry).unwrap());
    }
    std::fs::write(path, lines.join("\n") + "\n").unwrap();
    signer.public_key_hex()
}

/// A format-1 log still verifies — but its head is not signed, so pinning it
/// claims nothing. The same transplant passes every signature there, which is
/// why the report refuses the completeness claim instead of making it.
#[test]
fn test_a_legacy_head_is_not_accepted_as_proof_of_completeness() {
    let dir = scratch("litatoli_cli_test_legacy_head");
    let log = dir.join("evidence.jsonl");
    let pubkey = legacy_log(&log, 4);
    let head = head_of(&log);

    // Without a head pin, a legacy log verifies as it always did.
    cmd()
        .args([
            "verify-chain",
            "--log-file",
            &log.display().to_string(),
            "--expected-pubkey",
            &pubkey,
        ])
        .assert()
        .success();

    // With one, the match is reported and the claim is refused.
    let out = verify_pinned(&log, &pubkey, &head).code(1);
    let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert!(text.contains("head_unauthenticated"), "{text}");
    assert!(
        !text.contains("no entry was removed from the end"),
        "{text}"
    );

    // And the attack it would have let through is indeed invisible to the
    // signatures: refused for the same reason, not for a broken signature.
    truncate_and_transplant(&log, 2, &head, false);
    let out = verify_pinned(&log, &pubkey, &head).code(1);
    let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert!(text.contains("head_unauthenticated"), "{text}");
    assert!(!text.contains("signature_invalid"), "{text}");

    std::fs::remove_dir_all(&dir).ok();
}

/// Appending one entry with a current writer re-anchors a legacy log: its
/// signature covers its own MAC, and its `prev_hash` covers every earlier one.
#[test]
fn test_a_legacy_log_is_re_anchored_by_one_new_entry() {
    let dir = scratch("litatoli_cli_test_legacy_reanchor");
    let log = dir.join("evidence.jsonl");
    let pubkey = legacy_log(&log, 3);
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x33))
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(r#"{"command":"true","exit_code":0,"stdout":"","stderr":""}"#)
        .assert()
        .success();
    let head = head_of(&log);
    verify_pinned(&log, &pubkey, &head)
        .success()
        .stdout(predicate::str::contains(
            "no entry was removed from the end",
        ))
        // The head is re-anchored; the format-1 entries before it are not
        // bound to their positions, and the report says so.
        .stdout(predicate::str::contains("LIMITED chain integrity"));
    std::fs::remove_dir_all(&dir).ok();
}

/// A hostile log can put any text in a signature field. A non-ASCII one used to
/// panic the SM2 decoder (exit 101, no report); it must be refused like any
/// other bad signature, with a report a gate can read.
#[test]
fn test_a_non_ascii_sm2_field_is_refused_with_a_report_not_a_panic() {
    for (field, bad) in [
        ("sm2_signature", format!("a{}b", "é".repeat(63))),
        ("sm2_signature", "é".repeat(65)),
        ("sm2_pubkey", format!("0{}", "é".repeat(64))),
    ] {
        let dir = scratch("litatoli_cli_test_sm2_non_ascii");
        let (log, pubkey, _) = suite_log(&dir, true, 2);
        let content = std::fs::read_to_string(&log).unwrap();
        let mut lines: Vec<String> = content.lines().map(String::from).collect();
        let mut e: serde_json::Value = serde_json::from_str(&lines[1]).unwrap();
        e[field] = serde_json::json!(bad);
        lines[1] = serde_json::to_string(&e).unwrap();
        std::fs::write(&log, lines.join("\n") + "\n").unwrap();

        let out = cmd()
            .args([
                "verify-chain",
                "--log-file",
                &log.display().to_string(),
                "--expected-pubkey",
                &pubkey,
            ])
            .assert()
            .code(1);
        let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout)
            .unwrap_or_else(|e| panic!("{field}: no JSON report: {e}"));
        assert_eq!(v["overall_ok"], serde_json::json!(false), "{field}");
        std::fs::remove_dir_all(&dir).ok();
    }
}

// ---------------------------------------------------------------------------
// The file witness under concurrent processes
// ---------------------------------------------------------------------------

/// Hold an exclusive lock on `path` — the lock the witness takes — so the
/// test decides when the witness processes may proceed.
struct HeldLock(std::fs::File);

impl HeldLock {
    fn take(path: &std::path::Path) -> Self {
        let f = std::fs::OpenOptions::new()
            .create(true)
            .read(true)
            .append(true)
            .open(path)
            .unwrap();
        f.lock().unwrap();
        HeldLock(f)
    }
}

impl Drop for HeldLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}

fn spawn_record(spec: &str, head: String) -> std::process::Child {
    use std::io::Write as _;
    let mut child = std::process::Command::new(env!("CARGO_BIN_EXE_litatoli"))
        .env("LITATOLI_SIGNING_KEY", "aa".repeat(32))
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args(["witness-record", "--witness", spec])
        .stdin(std::process::Stdio::piped())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    child
        .stdin
        .take()
        .unwrap()
        .write_all(head.as_bytes())
        .unwrap();
    child
}

/// Two producers submit DIFFERENT heads at the same seq. The test holds the
/// registry's lock while both start, so both reach the point where they read
/// the registry before either can write. A witness that read without the lock
/// recorded both — two contradictory heads at one position — every time.
/// With the lock, exactly one is recorded and the other is refused.
#[test]
fn test_two_conflicting_submissions_record_exactly_one() {
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_race");
    let file = dir.join("witness.jsonl");
    let conflicting = |hash: &str| head_json(5).replace("hash5", hash);

    let held = HeldLock::take(&file);
    let a = spawn_record(&spec, conflicting("head-a"));
    let b = spawn_record(&spec, conflicting("head-b"));
    std::thread::sleep(std::time::Duration::from_millis(700));
    drop(held);

    let outcomes: Vec<bool> = [a, b]
        .into_iter()
        .map(|c| c.wait_with_output().unwrap().status.success())
        .collect();
    assert_eq!(
        outcomes.iter().filter(|ok| **ok).count(),
        1,
        "exactly one of two conflicting heads may be recorded: {outcomes:?}"
    );
    let text = std::fs::read_to_string(&file).unwrap();
    assert_eq!(text.lines().count(), 1, "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

/// A reader arriving while a record is being written must see it whole or not
/// at all. The test plays the writer: it holds the lock, writes half a record,
/// starts a reader, then finishes the record and releases. A reader that did
/// not take the lock read the half record and failed.
#[test]
fn test_a_reader_never_sees_a_record_half_written() {
    use std::io::Write as _;
    let (dir, spec) = witness_dir("litatoli_cli_test_witness_torn");
    let file = dir.join("witness.jsonl");
    let record = head_json(7).replace('\n', " ") + "\n";
    let (first, rest) = record.split_at(record.len() / 2);

    let held = HeldLock::take(&file);
    (&held.0).write_all(first.as_bytes()).unwrap();
    let reader = std::process::Command::new(env!("CARGO_BIN_EXE_litatoli"))
        .env("LITATOLI_SIGNING_KEY", "aa".repeat(32))
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x42))
        .args([
            "witness-latest",
            "--witness",
            &spec,
            "--workload-id",
            "blake3:demo",
        ])
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .unwrap();
    std::thread::sleep(std::time::Duration::from_millis(700));
    (&held.0).write_all(rest.as_bytes()).unwrap();
    drop(held);

    let out = reader.wait_with_output().unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success(),
        "{stdout} {}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert!(stdout.contains("\"seq\": 7"), "{stdout}");
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Format-1 entries are not bound to their positions until a legacy commitment
// ---------------------------------------------------------------------------

fn with_signer(sub: &str, log: &std::path::Path) -> assert_cmd::assert::Assert {
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x33))
        .args([sub, "--log-file", &log.display().to_string()])
        .assert()
}

/// Put the first entry of `donor` in place of `log`'s first entry, under the
/// MAC `log`'s entry had: the substitution someone without the MAC key can
/// make, since a format-1 signature covers the content and not the MAC.
fn substitute_first_entry(log: &std::path::Path, donor: &std::path::Path) {
    let donor_first = std::fs::read_to_string(donor)
        .unwrap()
        .lines()
        .next()
        .unwrap()
        .to_string();
    let content = std::fs::read_to_string(log).unwrap();
    let mut lines: Vec<String> = content.lines().map(String::from).collect();
    let original: serde_json::Value = serde_json::from_str(&lines[0]).unwrap();
    let mut swapped: serde_json::Value = serde_json::from_str(&donor_first).unwrap();
    assert_ne!(
        original["payload"], swapped["payload"],
        "the logs must differ"
    );
    swapped["blake3_signature"] = original["blake3_signature"].clone();
    lines[0] = serde_json::to_string(&swapped).unwrap();
    std::fs::write(log, lines.join("\n") + "\n").unwrap();
}

/// Two legacy logs by one signer; a format-2 checkpoint appended to the second;
/// then the first log's first entry substituted into it, original MAC kept.
/// With the signer AND the head pinned, every check that exists for format 1
/// still passes — so the report must not call that chain integrity.
#[test]
fn test_a_v2_checkpoint_does_not_vouch_for_the_legacy_entries_before_it() {
    let dir = scratch("litatoli_cli_test_legacy_substitution");
    let (a, b) = (dir.join("a.jsonl"), dir.join("b.jsonl"));
    let pubkey = legacy_log_marked(&a, 3, "log-a");
    assert_eq!(legacy_log_marked(&b, 3, "log-b"), pubkey, "one signer");
    with_signer("checkpoint", &b).success();
    let head = head_of(&b);

    substitute_first_entry(&b, &a);
    let out = verify_pinned(&b, &pubkey, &head).success();
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    let proves = v["metrics"]["proves"].as_str().unwrap();
    assert_eq!(
        v["metrics"]["positions_bound"],
        serde_json::json!(false),
        "{v}"
    );
    assert_eq!(
        v["metrics"]["unbound_seqs"],
        serde_json::json!([1, 2, 3]),
        "{v}"
    );
    assert!(proves.starts_with("LIMITED chain integrity"), "{proves}");
    std::fs::remove_dir_all(&dir).ok();
}

/// The same substitution after `seal-legacy`: the commitment covers each
/// entry's content as well as its MAC, so the swapped entry is caught.
#[test]
fn test_a_legacy_commitment_catches_the_substitution() {
    let dir = scratch("litatoli_cli_test_legacy_sealed");
    let (a, b) = (dir.join("a.jsonl"), dir.join("b.jsonl"));
    let pubkey = legacy_log_marked(&a, 3, "log-a");
    legacy_log_marked(&b, 3, "log-b");
    with_signer("seal-legacy", &b).success();
    with_signer("checkpoint", &b).success();
    let head = head_of(&b);

    // Intact, the log is now bound end to end.
    let out = verify_pinned(&b, &pubkey, &head).success();
    let v: serde_json::Value = serde_json::from_slice(&out.get_output().stdout).unwrap();
    assert_eq!(
        v["metrics"]["positions_bound"],
        serde_json::json!(true),
        "{v}"
    );
    assert!(v["metrics"]["proves"]
        .as_str()
        .unwrap()
        .starts_with("chain integrity AND signer identity, AND that no entry was removed"));

    substitute_first_entry(&b, &a);
    let out = verify_pinned(&b, &pubkey, &head).code(1);
    let text = String::from_utf8_lossy(&out.get_output().stdout).to_string();
    assert!(text.contains("legacy_commitment_mismatch"), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

/// A commitment is made from MACs checked with the key: a log whose MAC does
/// not verify is refused, not committed to.
#[test]
fn test_seal_legacy_refuses_a_log_whose_macs_do_not_verify() {
    let dir = scratch("litatoli_cli_test_legacy_seal_refuses");
    let (a, b) = (dir.join("a.jsonl"), dir.join("b.jsonl"));
    legacy_log_marked(&a, 2, "log-a");
    legacy_log_marked(&b, 2, "log-b");
    substitute_first_entry(&b, &a);
    with_signer("seal-legacy", &b).failure();
    std::fs::remove_dir_all(&dir).ok();
}

// ---------------------------------------------------------------------------
// Review regressions
// ---------------------------------------------------------------------------

/// `cmd()` without the default suite's key, and with a HOME holding nothing:
/// a helper that supplies a key hides every dependency on it.
fn bare_cmd(home: &std::path::Path) -> Command {
    let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
    for (name, _) in std::env::vars() {
        if name.starts_with("LITATOLI_") {
            c.env_remove(name);
        }
    }
    c.env("HOME", home)
        .env("XDG_CONFIG_HOME", home.join(".config"));
    c
}

const ATTEST: &str = r#"{"command":"echo","exit_code":0,"stdout":"ok","stderr":""}"#;

fn attest(log: &std::path::Path) -> assert_cmd::assert::Assert {
    cmd()
        .env("LITATOLI_ED25519_KEY", ed_keypair(0x33))
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(ATTEST)
        .assert()
}

fn log_pubkey(log: &std::path::Path) -> String {
    let text = std::fs::read_to_string(log).unwrap();
    let first: serde_json::Value = serde_json::from_str(text.lines().next().unwrap()).unwrap();
    first["ed25519_pubkey"].as_str().unwrap().to_string()
}

fn assert_chain_verifies(log: &std::path::Path, entries: usize) {
    cmd()
        .args(["verify-chain", "--log-file", &log.display().to_string()])
        .args(["--expected-pubkey", &log_pubkey(log)])
        .assert()
        .success();
    let text = std::fs::read_to_string(log).unwrap();
    assert_eq!(text.lines().count(), entries, "{text}");
}

#[test]
fn a_gm_only_installation_attests_and_runs() {
    let dir = scratch("litatoli_cli_gm_only");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("gm.jsonl");
    bare_cmd(&dir)
        .args(["keygen", "--suite", "gm"])
        .assert()
        .success();

    let output = bare_cmd(&dir)
        .env("LITATOLI_SUITE", "gm")
        .args(["attest", "--log-file", &log.display().to_string()])
        .write_stdin(ATTEST)
        .assert()
        .success();
    let stdout = String::from_utf8_lossy(&output.get_output().stdout).to_string();
    assert!(stdout.contains("sm3_signature"), "{stdout}");
    assert!(!stdout.contains("blake3_signature"), "{stdout}");

    bare_cmd(&dir)
        .env("LITATOLI_SUITE", "gm")
        .args(["run", "--log-file", &log.display().to_string(), "true"])
        .assert()
        .success();
    let text = std::fs::read_to_string(&log).unwrap();
    assert_eq!(text.lines().count(), 2);
    assert!(!text.contains("blake3_signature"), "{text}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_append_after_a_stripped_final_newline_keeps_the_log_readable() {
    let dir = scratch("litatoli_cli_no_final_lf");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("e.jsonl");
    attest(&log).success();
    let raw = std::fs::read(&log).unwrap();
    std::fs::write(&log, &raw[..raw.len() - 1]).unwrap();

    assert_chain_verifies(&log, 1);
    attest(&log).success();
    assert_chain_verifies(&log, 2);
    attest(&log).success();
    assert_chain_verifies(&log, 3);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn an_append_to_a_crlf_log_resumes_at_the_right_byte() {
    let dir = scratch("litatoli_cli_crlf");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("e.jsonl");
    for _ in 0..3 {
        attest(&log).success();
    }
    let text = std::fs::read_to_string(&log).unwrap();
    std::fs::write(&log, text.replace('\n', "\r\n")).unwrap();

    assert_chain_verifies(&log, 3);
    attest(&log).success();
    assert_chain_verifies(&log, 4);
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn signature_only_verification_does_not_claim_the_chain() {
    let dir = scratch("litatoli_cli_signature_only_proves");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let log = dir.join("e.jsonl");
    for _ in 0..3 {
        attest(&log).success();
    }
    let text = std::fs::read_to_string(&log).unwrap();
    let lines: Vec<&str> = text.lines().collect();
    std::fs::write(&log, format!("{}\n{}\n", lines[0], lines[2])).unwrap();

    let output = cmd()
        .args(["verify-ed25519", "--log-file", &log.display().to_string()])
        .args(["--expected-pubkey", &log_pubkey(&log)])
        .assert()
        .success();
    let report: serde_json::Value = serde_json::from_slice(&output.get_output().stdout).unwrap();
    let proves = report["metrics"]["proves"].as_str().unwrap();
    assert!(!proves.contains("chain integrity"), "{proves}");
    assert!(proves.contains("Does NOT prove continuity"), "{proves}");
    assert!(!proves.contains("--expected-head"), "{proves}");
    std::fs::remove_dir_all(&dir).ok();
}

#[test]
fn run_does_nothing_when_it_could_not_record_it() {
    let dir = scratch("litatoli_cli_run_preconditions");
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();

    let no_key = dir.join("no-key");
    bare_cmd(&dir)
        .args([
            "run",
            "--log-file",
            &dir.join("a.jsonl").display().to_string(),
        ])
        .args(["touch", &no_key.display().to_string()])
        .assert()
        .code(2);
    assert!(!no_key.exists(), "ran without a key to seal it");

    let broken = dir.join("broken.jsonl");
    std::fs::write(&broken, "not JSON\n").unwrap();
    let broken_log = dir.join("broken-log");
    cmd()
        .args(["run", "--log-file", &broken.display().to_string()])
        .args(["touch", &broken_log.display().to_string()])
        .assert()
        .code(2);
    assert!(!broken_log.exists(), "ran onto a log it could not extend");
    std::fs::remove_dir_all(&dir).ok();
}
