//! The published documentation, executed.
//!
//! A documented command is a promise. On 2026-08-25 the reference's first
//! walkthrough example — `litatoli run echo "hello world"`, shown with a
//! successful report — exited 2 for anyone who had not created a key, because
//! the key requirement was written 900 lines further down. Nothing failed: the
//! examples had never been run.
//!
//! These tests run the sequences a reader actually follows, with the real
//! binary and an empty HOME, so the next such gap fails the build.

use assert_cmd::Command;

fn scratch(name: &str) -> std::path::PathBuf {
    let dir = std::env::temp_dir().join(format!("litatoli_docs_{name}_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("home")).unwrap();
    dir
}

/// A reader's shell: this scratch dir, an empty HOME, and no key in the
/// environment. Anything the examples need, the examples must create.
fn reader(dir: &std::path::Path) -> Command {
    let mut c = assert_cmd::cargo::cargo_bin_cmd!("litatoli");
    c.current_dir(dir).env("HOME", dir.join("home"));
    for v in [
        "LITATOLI_SIGNING_KEY",
        "LITATOLI_ED25519_KEY",
        "LITATOLI_ED25519_PUBKEY",
        "LITATOLI_KEY_FILE",
        "LITATOLI_ED25519_KEY_FILE",
        "LITATOLI_EXPECTED_HEAD",
    ] {
        c.env_remove(v);
    }
    c
}

#[test]
fn the_reference_walkthrough_runs_in_the_order_it_is_written() {
    let dir = scratch("reference");

    // `## Command walkthrough` opens with this. It is the first command a
    // reader of the reference types, and it is what was missing.
    reader(&dir).arg("keygen").assert().success();

    reader(&dir)
        .args(["run", "echo", "hello world"])
        .assert()
        .success();

    std::fs::write(dir.join("README.md"), "x").unwrap();
    reader(&dir)
        .args(["verify-file", "./README.md"])
        .assert()
        .success();

    // `### Gate a costly action` — blocked is exit 1, not an error.
    reader(&dir)
        .args([
            "evaluate-hypothesis",
            "--hypothesis",
            "The code compiles",
            "--proposed-command",
            "cargo build --release",
            "--log-file",
            "evidence.jsonl",
        ])
        .assert()
        .code(1);

    reader(&dir).arg("list-patterns").assert().success();
}

#[test]
fn getting_started_runs_end_to_end_and_the_chain_verifies() {
    let dir = scratch("getting_started");

    // 2. Make your keys
    reader(&dir).arg("keygen").assert().success();
    let pubkey = String::from_utf8(
        reader(&dir)
            .arg("export-pubkey")
            .assert()
            .success()
            .get_output()
            .stdout
            .clone(),
    )
    .unwrap()
    .trim()
    .to_string();
    assert_eq!(pubkey.len(), 64, "export-pubkey printed {pubkey:?}");

    // 3. Seal something that happened
    reader(&dir)
        .args(["attest", "--log-file", "evidence.jsonl"])
        .write_stdin(r#"{"command":"make test","exit_code":0,"stdout":"ok","stderr":""}"#)
        .assert()
        .success();

    // 4. Seal a command as it runs
    reader(&dir)
        .args(["run", "--log-file", "evidence.jsonl", "echo", "hello world"])
        .assert()
        .success();

    // 5. Commit to everything so far
    reader(&dir)
        .args(["checkpoint", "--log-file", "evidence.jsonl"])
        .assert()
        .success();

    // 6. Verify, pinned. Not optional ceremony: without the pin an unpinned
    //    check proves only self-consistency.
    reader(&dir)
        .args([
            "verify-chain",
            "--log-file",
            "evidence.jsonl",
            "--expected-pubkey",
            &pubkey,
        ])
        .assert()
        .success();

    // …and with the head, which is the only check that excludes truncation.
    let log = std::fs::read_to_string(dir.join("evidence.jsonl")).unwrap();
    let last: serde_json::Value = serde_json::from_str(log.lines().last().unwrap()).unwrap();
    let head = last["blake3_signature"].as_str().unwrap();
    reader(&dir)
        .args([
            "verify-chain",
            "--log-file",
            "evidence.jsonl",
            "--expected-pubkey",
            &pubkey,
            "--expected-head",
            head,
        ])
        .assert()
        .success();
}

#[test]
fn the_documented_ai_inference_record_is_the_one_the_command_accepts() {
    // Six required fields, and the reference named none of them until
    // 2026-08-25 — the command could not be used from the documentation alone.
    let dir = scratch("ai_inference");
    reader(&dir).arg("keygen").assert().success();

    reader(&dir)
        .args([
            "attest-ai-inference",
            "--permit-digest",
            "blake3:aa",
            "--model-digest",
            "blake3:bb",
            "--log-file",
            "evidence.jsonl",
        ])
        .write_stdin(
            r#"{"permit_digest":"blake3:aa","model_digest":"blake3:bb","input_hash":"blake3:cc","output_hash":"blake3:dd","output_summary":{"class":"ok","score":0.98},"latency_ms":12.5}"#,
        )
        .assert()
        .success();
}

#[test]
fn the_published_first_chain_verifies_and_each_broken_copy_fails_its_own_way() {
    // `docs/first-chain/` ships a real chain and invites the reader to check
    // it. The page states the pinned key and head verbatim, and a table saying
    // WHICH check catches each attack — that table is the lesson, so a copy
    // failing for the wrong reason teaches the wrong thing.
    //
    // Found on 2026-08-25: a company rename had rewritten a name inside a
    // recorded command's stdout in `chain.jsonl`. The signature caught it, as
    // designed, and the specimen the docs site hands a prospect no longer
    // verified. Two broken copies also picked up `signature_invalid` on top of
    // their own failure. The keys are gone by design, so nothing here can be
    // re-signed — these files can only be restored, never repaired.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/first-chain");
    const PUBKEY: &str = "0bde8de79e0482febf0dfb8efc59aee9cf38211c3091061a622313a652217c08";
    const HEAD: &str = "3375787ac3ea17c51b545271bae4c3e61e8439c6ff4b8f37ca9e03b43be2138c";

    let reasons = |file: &str| -> std::collections::BTreeSet<String> {
        let out = assert_cmd::cargo::cargo_bin_cmd!("litatoli")
            .current_dir(&dir)
            .env_remove("LITATOLI_SIGNING_KEY")
            .env_remove("LITATOLI_EXPECTED_HEAD")
            .args([
                "verify-chain",
                "--log-file",
                file,
                "--expected-pubkey",
                PUBKEY,
                "--expected-head",
                HEAD,
            ])
            .output()
            .unwrap();
        let v: serde_json::Value = serde_json::from_slice(&out.stdout)
            .unwrap_or_else(|e| panic!("{file}: stdout is not JSON: {e}"));
        v["specs"]
            .as_array()
            .into_iter()
            .flatten()
            .filter_map(|s| s["findings"].as_array())
            .flatten()
            .map(|f| f["reason"].as_str().unwrap_or_default().to_string())
            .collect()
    };

    let none: std::collections::BTreeSet<String> = Default::default();
    let set = |xs: &[&str]| -> std::collections::BTreeSet<String> {
        xs.iter().map(|s| s.to_string()).collect()
    };

    assert_eq!(reasons("chain.jsonl"), none, "the specimen must verify");
    // "Link 2's recorded result flipped" — caught by the signature over the payload.
    assert_eq!(reasons("tampered.jsonl"), set(&["signature_invalid"]));
    // "Link 2 removed from the middle" — two independent checks, and the
    // signatures that remain are still genuine.
    assert_eq!(
        reasons("deleted.jsonl"),
        set(&["chain_broken", "seq_out_of_order"])
    );
    // "The last link cut off" — ONLY the pinned head. Nothing was forged, so
    // any other reason appearing here means the file was edited.
    assert_eq!(reasons("truncated.jsonl"), set(&["head_mismatch"]));
}

#[test]
fn a_truncated_chain_passes_without_a_pinned_head_which_is_the_whole_lesson() {
    // The page says so in as many words. If this ever starts failing, the
    // sentence has become false and the page teaches a check that does not
    // check.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../docs/first-chain");
    assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .current_dir(&dir)
        .env_remove("LITATOLI_SIGNING_KEY")
        .env_remove("LITATOLI_EXPECTED_HEAD")
        .args([
            "verify-chain",
            "--log-file",
            "truncated.jsonl",
            "--expected-pubkey",
            "0bde8de79e0482febf0dfb8efc59aee9cf38211c3091061a622313a652217c08",
        ])
        .assert()
        .success();
}
