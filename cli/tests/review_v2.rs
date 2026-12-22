//! Reproductions from the second review. Every process uses fresh, isolated keys.
use serde_json::{json, Value};
use std::io::Write;
use std::path::PathBuf;
use std::process::{Command, Output, Stdio};

struct Sandbox {
    dir: PathBuf,
    gm: bool,
    pubkey: String,
}
impl Sandbox {
    fn new(name: &str, gm: bool) -> Self {
        let dir = std::env::temp_dir().join(format!("litatoli-v2-{name}-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let mut s = Self {
            dir,
            gm,
            pubkey: String::new(),
        };
        let suite = if gm { "gm" } else { "default" };
        let result = s.run(&["keygen", "--suite", suite], None);
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        s.pubkey = body(&result)["metrics"]["public_key"]
            .as_str()
            .unwrap()
            .into();
        s
    }
    fn command(&self) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_litatoli"));
        for (name, _) in std::env::vars() {
            if name.starts_with("LITATOLI_") || name == "ENVIRONMENT" {
                c.env_remove(name);
            }
        }
        c.env("HOME", &self.dir)
            .env("LITATOLI_SUITE", if self.gm { "gm" } else { "default" })
            .current_dir(&self.dir)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }
    fn run(&self, args: &[&str], input: Option<&str>) -> Output {
        let mut child = self.command().args(args).spawn().unwrap();
        if let Some(input) = input {
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.as_bytes())
                .unwrap();
        }
        child.wait_with_output().unwrap()
    }
    fn attest(&self, command: &str) {
        let input = json!({"command":command,"exit_code":0,"stdout":"ok","stderr":""}).to_string();
        assert!(self
            .run(&["attest", "--log-file", "e.jsonl"], Some(&input))
            .status
            .success());
    }
    fn verify(&self) {
        let result = self.run(
            &[
                "verify-chain",
                "--log-file",
                "e.jsonl",
                "--expected-pubkey",
                &self.pubkey,
            ],
            None,
        );
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
    }
}
impl Drop for Sandbox {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}
fn body(output: &Output) -> Value {
    serde_json::from_slice(&output.stdout).unwrap_or_else(|e| {
        panic!(
            "{e}: {} / {}",
            String::from_utf8_lossy(&output.stdout),
            String::from_utf8_lossy(&output.stderr)
        )
    })
}

#[cfg(unix)] // a FIFO holds the key back
#[test]
fn checkpoint_covers_an_append_between_read_and_key_resolution() {
    use std::os::unix::fs::OpenOptionsExt;
    use std::time::{Duration, Instant};
    let s = Sandbox::new("checkpoint", false);
    s.attest("first");
    let fifo = s.dir.join("key.fifo");
    assert!(Command::new("mkfifo")
        .arg(&fifo)
        .status()
        .unwrap()
        .success());
    let mut child = s
        .command()
        .env("LITATOLI_KEY_FILE", &fifo)
        .args(["checkpoint", "--log-file", "e.jsonl"])
        .spawn()
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(10);
    let mut writer = loop {
        if let Ok(f) = std::fs::OpenOptions::new()
            .write(true)
            .custom_flags(nix::libc::O_NONBLOCK)
            .open(&fifo)
        {
            break f;
        }
        if Instant::now() >= deadline {
            child.kill().ok();
            child.wait().ok();
            panic!("checkpoint never requested its key");
        }
        std::thread::sleep(Duration::from_millis(10));
    };
    s.attest("interleaved");
    writer
        .write_all(&std::fs::read(s.dir.join(".config/litatoli/signing.key")).unwrap())
        .unwrap();
    drop(writer);
    let result = child.wait_with_output().unwrap();
    assert!(
        result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
    assert_eq!(body(&result)["metrics"]["entry_count"], 2);
    assert_eq!(body(&result)["metrics"]["through_seq"], 2);
    s.verify();
}

#[test]
fn split_string_wrappers_never_get_an_exit_code_only_verification() {
    let s = Sandbox::new("env-s", false);
    for spelling in [
        "rm -f absent",
        "env -S 'rm -f absent'",
        "env -S 'rm -f' absent",
        "env --split-string='rm -f absent'",
        "env -S'rm -f absent'",
        "env -ivS 'rm -f absent'",
    ] {
        let result = s.run(&["secure-run", spelling], None);
        assert_eq!(
            result.status.code(),
            Some(1),
            "{spelling}: {}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert_eq!(body(&result)["metrics"]["verified"], false);
    }
    assert!(s
        .run(
            &["secure-run", "--no-verify", "env -S 'rm -f absent'"],
            None
        )
        .status
        .success());
}

#[test]
fn gm_production_and_staging_require_the_selected_usable_mac_only() {
    let s = Sandbox::new("gm-production", true);
    let key = s.dir.join(".config/litatoli/sm3.key");
    for environment in ["production", "staging"] {
        let result = s
            .command()
            .env("ENVIRONMENT", environment)
            .env("LITATOLI_SM3_KEY_FILE", &key)
            .env("LITATOLI_SIGNING_KEY", "unused-invalid-default-suite-key")
            .args(["run", "true"])
            .output()
            .unwrap();
        assert!(
            result.status.success(),
            "{}",
            String::from_utf8_lossy(&result.stdout)
        );
        assert!(body(&result)["metrics"]["sm3_signature"].is_string());
        assert!(!s.dir.join(".config/litatoli/signing.key").exists());
        for invalid in [None, Some("broken")] {
            let mut c = s.command();
            c.env("ENVIRONMENT", environment);
            if let Some(value) = invalid {
                c.env("LITATOLI_SM3_KEY", value);
            }
            let result = c.args(["run", "touch", "must-not-exist"]).output().unwrap();
            assert_eq!(result.status.code(), Some(2));
            assert!(!s.dir.join("must-not-exist").exists());
        }
        let missing = s
            .command()
            .env("ENVIRONMENT", environment)
            .env("LITATOLI_SM3_KEY_FILE", s.dir.join("missing-key"))
            .args(["run", "touch", "must-not-exist"])
            .output()
            .unwrap();
        assert_eq!(missing.status.code(), Some(2));
        assert!(!s.dir.join("must-not-exist").exists());
    }
}

#[test]
fn timeout_is_signed_logged_and_retains_partial_effects_and_output() {
    for gm in [false, true] {
        let s = Sandbox::new(if gm { "gm-timeout" } else { "timeout" }, gm);
        let result = s.run(
            &[
                "run",
                "--timeout",
                "1",
                "--watch-dir",
                ".",
                "--log-file",
                "e.jsonl",
                "--",
                "sh",
                "-c",
                "printf partial; printf error >&2; touch effect; sleep 30",
            ],
            None,
        );
        assert_eq!(result.status.code(), Some(2));
        let report = body(&result);
        assert_eq!(report["metrics"]["execution"]["timed_out"], true);
        assert_eq!(report["metrics"]["stdout"], "partial");
        let entries =
            litatoli_core::evidence_log::read_entries_raw(&s.dir.join("e.jsonl")).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].payload["execution"]["timed_out"], true);
        assert!(entries[0].payload["fs_diff"]["added"]
            .as_array()
            .unwrap()
            .contains(&json!("effect")));
        assert!(s.dir.join("effect").exists());
        s.verify();
    }
}

#[test]
fn invocation_identity_binds_argv_cwd_and_version() {
    let s = Sandbox::new("argv", false);
    let one = body(&s.run(&["run", "true", "a b"], None));
    let two = body(&s.run(&["run", "true", "a", "b"], None));
    assert_ne!(
        one["metrics"]["blake3_signature"],
        two["metrics"]["blake3_signature"]
    );
    assert_ne!(one["metrics"]["command"], two["metrics"]["command"]);
    assert_eq!(one["metrics"]["execution"]["argv"], json!(["a b"]));
    assert_eq!(two["metrics"]["execution"]["argv"], json!(["a", "b"]));
    assert_eq!(one["metrics"]["execution"]["version"], 2);
    std::fs::create_dir(s.dir.join("other")).unwrap();
    let other = body(&s.run(&["run", "--cwd", "other", "true", "a b"], None));
    assert_ne!(
        one["metrics"]["blake3_signature"],
        other["metrics"]["blake3_signature"]
    );
}

#[test]
fn proof_gates_use_program_words_and_read_either_suite_with_custom_patterns_too() {
    for gm in [false, true] {
        let s = Sandbox::new(if gm { "gm-proof" } else { "proof" }, gm);
        let patterns = "[[patterns]]\nlabel='cargo-build-release'\nsubstring='cargo build --release'\ncost_estimate_secs=1\nproof_steps=['check']\nproof_keywords=['cargo check']\n";
        std::fs::write(s.dir.join("patterns.toml"), patterns).unwrap();
        assert!(s
            .run(
                &["run", "--log-file", "e.jsonl", "echo", "cargo check"],
                None
            )
            .status
            .success());
        for should_pass in [false, true] {
            if should_pass {
                s.attest("cargo check --workspace");
            }
            s.verify();
            for custom in [false, true] {
                for gate in ["check-proof", "evaluate-hypothesis"] {
                    let mut args = vec![
                        gate,
                        "--log-file",
                        "e.jsonl",
                        "--proposed-command",
                        "cargo build --release",
                    ];
                    if gate == "evaluate-hypothesis" {
                        args.extend(["--hypothesis", "needs a build"]);
                    }
                    if custom {
                        args.extend(["--patterns", "patterns.toml"]);
                    }
                    let result = s.run(&args, None);
                    assert_eq!(
                        result.status.success(),
                        should_pass,
                        "{}",
                        String::from_utf8_lossy(&result.stdout)
                    );
                }
            }
        }
    }
}

#[test]
fn a_wrapper_that_never_ran_the_program_proves_nothing() {
    let s = Sandbox::new("nice-help", false);
    // Exits 0 with nice's usage text; cargo never runs.
    let ran = s.run(
        &[
            "run",
            "--log-file",
            "e.jsonl",
            "--",
            "nice",
            "--help",
            "cargo",
            "check",
        ],
        None,
    );
    assert!(
        ran.status.success(),
        "{}",
        String::from_utf8_lossy(&ran.stdout)
    );
    s.verify();
    let result = s.run(
        &[
            "check-proof",
            "--log-file",
            "e.jsonl",
            "--proposed-command",
            "cargo build --release",
        ],
        None,
    );
    assert!(
        !result.status.success(),
        "{}",
        String::from_utf8_lossy(&result.stdout)
    );
}

#[test]
fn secure_run_keeps_capture_metadata_in_verified_and_unverified_results() {
    #[derive(serde::Serialize)]
    struct MacPayload<'a> {
        command: String,
        execution: &'a litatoli_core::types::CommandExecution,
        exit_code: i32,
        stdout: &'a str,
        stderr: &'a str,
        stdout_truncated: bool,
        stderr_truncated: bool,
        stdout_total_bytes: u64,
        stderr_total_bytes: u64,
    }
    let s = Sandbox::new("truncation", false);
    for no_verify in [false, true] {
        let mut c = s.command();
        c.env("LITATOLI_MAX_OUTPUT_BYTES", "4").arg("secure-run");
        if no_verify {
            c.arg("--no-verify");
        }
        let result = c
            .arg("sh -c 'printf abcdef; printf ghijkl >&2'")
            .output()
            .unwrap();
        assert!(result.status.success());
        let report = body(&result);
        for stream in ["stdout", "stderr"] {
            assert_eq!(report["metrics"][format!("{stream}_truncated")], true);
            assert_eq!(report["metrics"][format!("{stream}_total_bytes")], 6);
            assert_eq!(report["metrics"][stream].as_str().unwrap().len(), 4);
        }
        assert_eq!(report["metrics"]["execution"]["version"], 2);
        let m = &report["metrics"];
        let execution: litatoli_core::types::CommandExecution =
            serde_json::from_value(m["execution"].clone()).unwrap();
        let words = std::iter::once(execution.executable.clone())
            .chain(execution.argv.clone())
            .collect::<Vec<_>>();
        let payload = MacPayload {
            command: litatoli_core::command_words::display_argv(&words),
            execution: &execution,
            exit_code: 0,
            stdout: m["stdout"].as_str().unwrap(),
            stderr: m["stderr"].as_str().unwrap(),
            stdout_truncated: true,
            stderr_truncated: true,
            stdout_total_bytes: 6,
            stderr_total_bytes: 6,
        };
        let bytes: [u8; 32] = std::fs::read(s.dir.join(".config/litatoli/signing.key"))
            .unwrap()
            .try_into()
            .unwrap();
        assert_eq!(
            m["blake3_signature"],
            litatoli_core::hasher::SigningKey::from_bytes(bytes)
                .sign(&serde_json::to_vec(&payload).unwrap())
        );
    }
}

#[test]
fn secure_run_passes_empty_arguments_instead_of_silently_dropping_them() {
    let s = Sandbox::new("empty-arguments", false);
    let result = s.run(
        &[
            "secure-run",
            "python3 -c 'import sys,json; print(json.dumps(sys.argv[1:]))' '' a \"\" b",
        ],
        None,
    );
    assert!(result.status.success());
    let report = body(&result);
    assert_eq!(
        serde_json::from_str::<Value>(report["metrics"]["stdout"].as_str().unwrap()).unwrap(),
        json!(["", "a", "", "b"])
    );
}
