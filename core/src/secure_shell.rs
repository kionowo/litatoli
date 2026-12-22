//! Secure Shell Execution Wrapper.
//!
//! **Philosophy**: Execute, then verify independently.
//!
//! String commands are tokenised with a POSIX-compliant shell lexer (no shell
//! interpretation) and executed via `Command` with no shell involvement.
//! This prevents injection attacks (`;`, `|`, `` ` ``, `$(…)`) by treating
//! shell metacharacters as literal data.
//!
//! An `unsafe_shell` flag is provided for trusted commands that genuinely
//! require shell features (pipes, globs, variable expansion).

use std::path::{Path, PathBuf};

use once_cell::sync::Lazy;
use regex::Regex;
use tracing::{error, info, warn};

use crate::executor;
use crate::git;
use crate::types::{EvidenceError, VerificationResult};

// ---------------------------------------------------------------------------
// Critical command patterns → verification type
// ---------------------------------------------------------------------------

/// Commands that trigger automatic post-execution verification.
const CRITICAL_COMMANDS: &[(&str, &str)] = &[
    ("git push", "git_push"),
    ("git commit", "git_commit"),
    ("rm", "file_deletion"),
    ("mv", "file_move"),
    ("cp", "file_copy"),
];

/// Regex for extracting a commit hash from `git commit` output.
/// Matches patterns like `[main abc123d] Some message`.
static GIT_COMMIT_OUTPUT_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\[.*?\s+([0-9a-f]{7,40})\]").expect("invalid regex"));

// ---------------------------------------------------------------------------
// Result type
// ---------------------------------------------------------------------------

/// Result of a secure command execution with optional verification.
#[derive(Debug, Clone, Default, serde::Serialize, serde::Deserialize)]
pub struct SecureExecutionResult {
    /// The original command string.
    pub command: String,
    /// Process exit code (−1 for parse/execution errors).
    pub exit_code: i32,
    pub stdout: String,
    pub stderr: String,
    #[serde(default)]
    pub stdout_truncated: bool,
    #[serde(default)]
    pub stderr_truncated: bool,
    #[serde(default)]
    pub stdout_total_bytes: u64,
    #[serde(default)]
    pub stderr_total_bytes: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub execution: Option<crate::types::CommandExecution>,
    /// Whether the command's effects were independently verified.
    pub verified: bool,
    /// Verification details (if performed).
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_result: Option<VerificationResult>,
    /// Error description if verification failed or was skipped.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub verification_error: Option<String>,
    /// BLAKE3 signature of the execution payload.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub blake3_signature: Option<String>,
    /// The same MAC, when the 国密 suite is selected. Only one is ever present.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sm3_signature: Option<String>,
}

// ---------------------------------------------------------------------------
// Shell-safe tokeniser (shlex equivalent)
// ---------------------------------------------------------------------------

pub use crate::command_words::{shell_split, ShellParseError};

// ---------------------------------------------------------------------------
// SecureShell
// ---------------------------------------------------------------------------

/// Secure command executor with automatic post-execution verification.
///
/// By default, string commands are tokenised with [`shell_split`] (a
/// POSIX-compliant lexer) and executed via `std::process::Command` with
/// **no shell involvement**.  Shell metacharacters are treated as literal
/// data, preventing injection attacks.
pub struct SecureShell {
    /// Working directory for commands.
    pub workspace_path: PathBuf,
}

impl SecureShell {
    /// Create a new `SecureShell` with the given workspace root.
    pub fn new(workspace_path: &Path) -> Self {
        Self {
            workspace_path: workspace_path.to_path_buf(),
        }
    }

    /// Execute a command with automatic verification.
    ///
    /// # Arguments
    ///
    /// * `command` — Command string.  Tokenised via [`shell_split`] unless
    ///   `unsafe_shell` is `true`.
    /// * `verify` — Verify the command's side-effects after execution.
    /// * `timeout_secs` — Optional timeout in seconds.
    /// * `unsafe_shell` — If `true`, pass the raw string to `/bin/sh -c`
    ///   (`cmd.exe /C` on Windows).
    ///   **Only use for trusted commands that genuinely need shell features.**
    pub fn run(
        &self,
        command: &str,
        verify: bool,
        timeout_secs: Option<u64>,
        unsafe_shell: bool,
    ) -> SecureExecutionResult {
        // --- Parse the command ---
        let (cmd, args, use_shell, classified) = if unsafe_shell {
            // Trusted shell mode: pass raw string to /bin/sh -c. What the shell
            // will do is not fully known here; its leading words are the
            // closest thing to an argv there is.
            let (shell, flag) = if cfg!(windows) {
                ("cmd.exe", "/C")
            } else {
                ("/bin/sh", "-c")
            };
            (
                shell.to_string(),
                vec![flag.to_string(), command.to_string()],
                true,
                shell_split(command)
                    .map_err(|e| e.to_string())
                    .and_then(|t| Self::canonical_command(&t)),
            )
        } else {
            match shell_split(command) {
                Ok(tokens) => {
                    let cmd = tokens[0].clone();
                    let args: Vec<String> = tokens[1..].to_vec();
                    let classified = Self::canonical_command(&tokens);
                    (cmd, args, false, classified)
                }
                Err(ShellParseError::EmptyCommand) => {
                    return SecureExecutionResult {
                        command: command.to_string(),
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: "Empty command".to_string(),
                        verified: false,
                        verification_result: None,
                        verification_error: Some("Empty command".to_string()),
                        blake3_signature: None,
                        sm3_signature: None,
                        ..Default::default()
                    };
                }
                Err(ShellParseError::UnterminatedQuote(c)) => {
                    let msg = format!("No closing quotation: {c}");
                    return SecureExecutionResult {
                        command: command.to_string(),
                        exit_code: -1,
                        stdout: String::new(),
                        stderr: msg.clone(),
                        verified: false,
                        verification_result: None,
                        verification_error: Some(format!("Command parsing error: {msg}")),
                        blake3_signature: None,
                        sm3_signature: None,
                        ..Default::default()
                    };
                }
            }
        };

        info!(command, "Executing command (shell={})", use_shell);

        self.execute_and_verify(&cmd, &args, command, &classified, verify, timeout_secs)
    }

    /// Execute a command provided as a pre-split argv list.
    ///
    /// List commands always execute with no shell — `unsafe_shell` is ignored.
    pub fn run_argv(
        &self,
        argv: &[&str],
        verify: bool,
        timeout_secs: Option<u64>,
    ) -> SecureExecutionResult {
        // Validate
        if argv.is_empty() || argv.iter().all(|t| t.is_empty()) {
            return SecureExecutionResult {
                command: String::new(),
                exit_code: -1,
                stdout: String::new(),
                stderr: "Empty command".to_string(),
                verified: false,
                verification_result: None,
                verification_error: Some("Empty command".to_string()),
                blake3_signature: None,
                sm3_signature: None,
                ..Default::default()
            };
        }

        let cmd_str = argv.join(" ");
        let cmd = argv[0];
        let args: Vec<String> = argv[1..].iter().map(|s| s.to_string()).collect();

        info!(command = cmd_str, "Executing argv command (shell=false)");

        let tokens: Vec<String> = argv.iter().map(|s| s.to_string()).collect();
        let classified = Self::canonical_command(&tokens);
        self.execute_and_verify(cmd, &args, &cmd_str, &classified, verify, timeout_secs)
    }

    // -----------------------------------------------------------------------
    // Shared execution + verification helper
    // -----------------------------------------------------------------------

    /// Execute a command and optionally verify its side-effects.
    ///
    /// Both [`run`] and [`run_argv`] delegate here after parsing /
    /// validating their inputs.
    fn execute_and_verify(
        &self,
        cmd: &str,
        args: &[String],
        display_command: &str,
        classified: &Result<String, String>,
        verify: bool,
        timeout_secs: Option<u64>,
    ) -> SecureExecutionResult {
        // Critical file-mutating commands (rm / mv / cp) are watched so the
        // actual filesystem effect is captured into the signed evidence — a
        // "critical" label that only produced an exit-code check would prove
        // nothing about what the command did. verify_command then reports the
        // effect under the command's category (file_deletion / _move / _copy).
        let cmd_type = classified
            .as_ref()
            .ok()
            .and_then(|s| Self::identify_command_type(s));
        let watch_dir = if matches!(
            cmd_type,
            Some("file_deletion") | Some("file_move") | Some("file_copy")
        ) {
            Some(self.workspace_path.as_path())
        } else {
            None
        };
        let outcome = match executor::run_command(
            cmd,
            args,
            &self.workspace_path,
            timeout_secs,
            watch_dir,
            None, // default output cap
        ) {
            Ok(outcome) => outcome,
            Err(EvidenceError::CommandTimedOut { outcome, .. }) => *outcome,
            Err(e) => {
                return SecureExecutionResult {
                    command: display_command.to_string(),
                    exit_code: -1,
                    stdout: String::new(),
                    stderr: e.to_string(),
                    verified: false,
                    verification_result: None,
                    verification_error: Some(format!("Execution error: {e}")),
                    blake3_signature: None,
                    sm3_signature: None,
                    ..Default::default()
                };
            }
        };

        let blake3_sig = outcome.blake3_signature.clone();
        let sm3_sig = outcome.sm3_signature.clone();

        // Skip verification if not requested
        if !verify {
            return SecureExecutionResult {
                command: display_command.to_string(),
                exit_code: outcome.exit_code,
                stdout: outcome.stdout,
                stderr: outcome.stderr,
                verified: false,
                verification_result: None,
                verification_error: Some("Verification skipped".to_string()),
                blake3_signature: blake3_sig,
                sm3_signature: sm3_sig.clone(),
                stdout_truncated: outcome.stdout_truncated,
                stderr_truncated: outcome.stderr_truncated,
                stdout_total_bytes: outcome.stdout_total_bytes,
                stderr_total_bytes: outcome.stderr_total_bytes,
                execution: outcome.execution,
            };
        }

        // Verify if command succeeded
        let (verified, verification_result, verification_error) = if outcome.exit_code == 0 {
            match classified {
                Err(reason) => (false, None, Some(reason.clone())),
                Ok(classified) => self.verify_command(
                    classified,
                    &outcome.stdout,
                    &outcome.stderr,
                    outcome.exit_code,
                    outcome.fs_diff.as_ref(),
                ),
            }
        } else {
            (
                false,
                None,
                outcome
                    .execution
                    .as_ref()
                    .filter(|e| e.timed_out)
                    .map(|_| "Command timed out".to_string()),
            )
        };

        SecureExecutionResult {
            command: display_command.to_string(),
            exit_code: outcome.exit_code,
            stdout: outcome.stdout,
            stderr: outcome.stderr,
            verified,
            verification_result,
            verification_error,
            blake3_signature: blake3_sig,
            sm3_signature: sm3_sig.clone(),
            stdout_truncated: outcome.stdout_truncated,
            stderr_truncated: outcome.stderr_truncated,
            stdout_total_bytes: outcome.stdout_total_bytes,
            stderr_total_bytes: outcome.stderr_total_bytes,
            execution: outcome.execution,
        }
    }

    // -----------------------------------------------------------------------
    // Verification routing
    // -----------------------------------------------------------------------

    /// The executed argv in one spelling: wrappers gone, git's global options
    /// gone, quoted so that [`shell_split`] gives back the same tokens. Every
    /// check downstream reads this, so none of them can see a different command
    /// from the one that ran.
    fn canonical_command(argv: &[String]) -> Result<String, String> {
        const GIT_VALUED: &[&str] = &[
            "-C",
            "-c",
            "--git-dir",
            "--work-tree",
            "--namespace",
            "--exec-path",
            "--config-env",
        ];
        let argv = crate::command_words::peel_wrappers(argv)?;
        let mut tokens: Vec<&str> = argv.iter().map(String::as_str).collect();
        if tokens
            .first()
            .map(|t| crate::command_words::program_name(t))
            == Some("git")
        {
            let mut i = 1;
            while let Some(tok) = tokens.get(i) {
                if GIT_VALUED.contains(tok) {
                    i += 2;
                } else if tok.starts_with('-') {
                    i += 1;
                } else {
                    break;
                }
            }
            let rest = tokens.get(i..).unwrap_or_default().to_vec();
            tokens = std::iter::once("git").chain(rest).collect();
        }
        Ok(tokens
            .iter()
            .map(|t| {
                let plain = !t.is_empty()
                    && t.chars()
                        .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c));
                if plain {
                    t.to_string()
                } else {
                    format!("'{}'", t.replace('\'', "'\\''"))
                }
            })
            .collect::<Vec<_>>()
            .join(" "))
    }

    /// Identify the command type from the tokens the command splits into.
    ///
    /// Multi-word patterns (e.g. `"git push"`) are matched word by word against
    /// the leading tokens.  Single-word patterns (e.g. `"rm"`) are matched
    /// against the basename of the first token so that `/usr/bin/rm` is
    /// recognised but `terraform` or `chmod` are not.
    fn identify_command_type(command: &str) -> Option<&'static str> {
        let tokens = shell_split(command).ok()?;
        let canonical = shell_split(&Self::canonical_command(&tokens).ok()?).ok()?;
        let first_token = canonical[0].as_str();
        let basename = crate::command_words::program_name(first_token);

        for &(pattern, cmd_type) in CRITICAL_COMMANDS {
            if let Some((tool, subcommand)) = pattern.split_once(' ') {
                if basename == tool && canonical.get(1).map(String::as_str) == Some(subcommand) {
                    return Some(cmd_type);
                }
            } else {
                // Single-word: exact basename match
                if basename == pattern {
                    return Some(cmd_type);
                }
            }
        }
        None
    }

    /// Verify the effects of a successful command based on its type.
    fn verify_command(
        &self,
        command: &str,
        stdout: &str,
        _stderr: &str,
        exit_code: i32,
        fs_diff: Option<&crate::types::FsDiff>,
    ) -> (bool, Option<VerificationResult>, Option<String>) {
        match Self::identify_command_type(command) {
            Some("git_push") => self.verify_git_push(command),
            Some("git_commit") => self.verify_git_commit(command, stdout),
            Some(cat @ ("file_deletion" | "file_move" | "file_copy")) => {
                // Critical file-mutating command: PROVE the intended effect
                // occurred by comparing the command's operand paths against the
                // captured filesystem diff — not merely that exit==0 or that
                // *some* change happened. Returns unverified when the expected
                // removed/added/modified paths are absent, or when a command
                // that must mutate state produced no filesystem change.
                let operands = Self::operand_paths(command);
                let (verified, reason) = self.verify_file_mutation(cat, &operands, fs_diff);
                let (added, modified, removed) = fs_diff
                    .map(|d| (d.added.len(), d.modified.len(), d.removed.len()))
                    .unwrap_or((0, 0, 0));
                let result = VerificationResult {
                    verified,
                    evidence_type: cat.to_string(),
                    details: serde_json::json!({
                        "command": command,
                        "exit_code": exit_code,
                        "targets": operands,
                        "fs_changes": {
                            "added": fs_diff.map(|d| d.added.clone()).unwrap_or_default(),
                            "modified": fs_diff.map(|d| d.modified.clone()).unwrap_or_default(),
                            "removed": fs_diff.map(|d| d.removed.clone()).unwrap_or_default(),
                        },
                        "fs_change_counts": {
                            "added": added, "modified": modified, "removed": removed,
                        },
                    }),
                    timestamp: crate::utils::now_iso(),
                    error_message: reason.clone(),
                };
                (verified, Some(result), reason)
            }
            _ => {
                // Non-critical: verify exit code only
                if exit_code == 0 {
                    let result = VerificationResult {
                        verified: true,
                        evidence_type: "command_exit_code".to_string(),
                        details: serde_json::json!({
                            "command": command,
                            "exit_code": exit_code,
                        }),
                        timestamp: crate::utils::now_iso(),
                        error_message: None,
                    };
                    (true, Some(result), None)
                } else {
                    (false, None, Some(format!("Exit code {exit_code}")))
                }
            }
        }
    }

    /// Operand (non-flag) tokens of a command, in order — the paths a file
    /// command acts on. Flags (`-rf`, …) are skipped; `--` ends option parsing.
    fn operand_paths(command: &str) -> Vec<String> {
        let tokens = match shell_split(command) {
            Ok(t) => t,
            Err(_) => return Vec::new(),
        };
        let mut operands = Vec::new();
        let mut end_of_opts = false;
        for tok in tokens.iter().skip(1) {
            if !end_of_opts && tok == "--" {
                end_of_opts = true;
                continue;
            }
            if !end_of_opts && tok.starts_with('-') {
                continue;
            }
            operands.push(tok.clone());
        }
        operands
    }

    /// Normalise a command operand to the workspace-relative form the
    /// `fs_diff` paths use (they are relative to the watched workspace root).
    fn normalize_target(&self, raw: &str) -> String {
        let trimmed = raw.trim_end_matches('/');
        if let Ok(rel) = Path::new(trimmed).strip_prefix(&self.workspace_path) {
            return rel.to_string_lossy().trim_start_matches("./").to_string();
        }
        trimmed.trim_start_matches("./").to_string()
    }

    /// True if `target` appears in `set` — exactly, or as a directory whose
    /// contents changed (a `target/…` entry), since the snapshot records files.
    fn covered(target: &str, set: &[String]) -> bool {
        let t = target.trim_start_matches("./").trim_end_matches('/');
        if t.is_empty() {
            return false;
        }
        let prefix = format!("{t}/");
        set.iter().any(|p| {
            let p = p.trim_start_matches("./");
            p == t || p.starts_with(&prefix)
        })
    }

    /// Verify that a file-mutating command's intended effect is present in the
    /// captured `fs_diff`. Returns `(verified, reason_if_not)`.
    fn verify_file_mutation(
        &self,
        cat: &str,
        operands: &[String],
        fs_diff: Option<&crate::types::FsDiff>,
    ) -> (bool, Option<String>) {
        let diff = match fs_diff {
            Some(d) => d,
            None => {
                return (
                    false,
                    Some(
                        "no filesystem snapshot was captured for a state-mutating command"
                            .to_string(),
                    ),
                )
            }
        };
        if diff.added.is_empty() && diff.modified.is_empty() && diff.removed.is_empty() {
            return (
                false,
                Some(
                    "command is expected to mutate the filesystem but no change was observed"
                        .to_string(),
                ),
            );
        }
        let targets: Vec<String> = operands.iter().map(|o| self.normalize_target(o)).collect();
        match cat {
            "file_deletion" => {
                if targets.is_empty() {
                    return (
                        false,
                        Some("no deletion target found in the command".to_string()),
                    );
                }
                for t in &targets {
                    if !Self::covered(t, &diff.removed) {
                        return (
                            false,
                            Some(format!(
                                "expected '{t}' to be removed, but it is not in the filesystem diff"
                            )),
                        );
                    }
                }
                (true, None)
            }
            "file_move" => {
                if targets.len() < 2 {
                    return (
                        false,
                        Some("move requires a source and a destination".to_string()),
                    );
                }
                let dst = targets.last().unwrap();
                let srcs = &targets[..targets.len() - 1];
                if !(Self::covered(dst, &diff.added) || Self::covered(dst, &diff.modified)) {
                    return (
                        false,
                        Some(format!(
                            "expected move destination '{dst}' to be created/modified, but it is \
                             not in the filesystem diff"
                        )),
                    );
                }
                for s in srcs {
                    if !Self::covered(s, &diff.removed) {
                        return (
                            false,
                            Some(format!(
                                "expected move source '{s}' to be removed, but it is not in the \
                                 filesystem diff"
                            )),
                        );
                    }
                }
                (true, None)
            }
            "file_copy" => {
                if targets.len() < 2 {
                    return (
                        false,
                        Some("copy requires a source and a destination".to_string()),
                    );
                }
                let dst = targets.last().unwrap();
                if !(Self::covered(dst, &diff.added) || Self::covered(dst, &diff.modified)) {
                    return (
                        false,
                        Some(format!(
                            "expected copy destination '{dst}' to be created/modified, but it is \
                             not in the filesystem diff"
                        )),
                    );
                }
                (true, None)
            }
            _ => (true, None),
        }
    }

    /// Verify a git push by checking the remote state.
    fn verify_git_push(&self, command: &str) -> (bool, Option<VerificationResult>, Option<String>) {
        // Parse remote and branch from tokenized command, skipping flags
        let (remote, branch) = match Self::parse_git_push_targets(command) {
            Some(pair) => pair,
            None => {
                warn!("Could not parse git push command: {command}");
                return (
                    false,
                    None,
                    Some(format!(
                        "Could not parse remote/branch from command: {command}"
                    )),
                );
            }
        };

        // Get current HEAD — check exit status before trusting stdout
        let head_output = match std::process::Command::new("git")
            .args(["rev-parse", "HEAD"])
            .current_dir(&self.workspace_path)
            .output()
        {
            Ok(o) => o,
            Err(e) => {
                let msg = format!(
                    "Technical verification failure: could not run git rev-parse HEAD: {e}"
                );
                error!("{msg}");
                return (false, None, Some(msg));
            }
        };

        if !head_output.status.success() {
            let stderr_text = String::from_utf8_lossy(&head_output.stderr)
                .trim()
                .to_string();
            let msg = format!(
                "Technical verification failure: git rev-parse HEAD exited with {}: {}",
                head_output.status, stderr_text,
            );
            error!("{msg}");
            return (false, None, Some(msg));
        }

        let commit_hash = String::from_utf8_lossy(&head_output.stdout)
            .trim()
            .to_string();

        // Verify push via git ls-remote
        match git::verify_push(&self.workspace_path, &remote, &branch, &commit_hash) {
            Ok(result) => (true, Some(result), None),
            Err(EvidenceError::Fabrication(msg)) => (false, None, Some(msg)),
            Err(e) => (false, None, Some(e.to_string())),
        }
    }

    /// Parse remote and branch from a `git push` command string.
    ///
    /// Tokenizes the command, skips `git` and `push`, then collects
    /// non-flag positional arguments. The first positional is the remote,
    /// the second is the branch. Flags (tokens starting with `-`) and
    /// flags that consume the next token (like `--repo <url>`) are skipped.
    fn parse_git_push_targets(command: &str) -> Option<(String, String)> {
        let tokens = match shell_split(command) {
            Ok(t) => t,
            Err(_) => return None,
        };

        // Known git push flags that consume the next argument
        const FLAGS_WITH_VALUE: &[&str] = &[
            "--repo",
            "--receive-pack",
            "--exec",
            "--push-option",
            "-o",
            "--signed",
        ];

        let mut positional = Vec::new();
        let mut iter = tokens.iter().peekable();

        // Skip past "git" and "push"
        for token in iter.by_ref() {
            if token == "push" {
                break;
            }
        }

        // Collect positional arguments, skipping flags
        while let Some(token) = iter.next() {
            if token == "--" {
                // Everything after -- is positional
                for t in iter.by_ref() {
                    positional.push(t.clone());
                }
                break;
            } else if FLAGS_WITH_VALUE.iter().any(|f| token == f) {
                // Skip the flag's value
                iter.next();
            } else if token.starts_with('-') {
                // Skip flags (--force, -u, --set-upstream, etc.)
                // Handle combined flags like --push-option=value
                continue;
            } else {
                positional.push(token.clone());
            }
        }

        if positional.len() >= 2 {
            Some((positional[0].clone(), positional[1].clone()))
        } else {
            None
        }
    }

    /// Verify a git commit by checking it exists in the log.
    fn verify_git_commit(
        &self,
        _command: &str,
        stdout: &str,
    ) -> (bool, Option<VerificationResult>, Option<String>) {
        // Extract commit hash from git commit output: [branch hash] message
        let hash = match GIT_COMMIT_OUTPUT_RE.captures(stdout) {
            Some(caps) => caps[1].to_string(),
            None => {
                warn!("Could not extract commit hash from output");
                return (
                    false,
                    None,
                    Some("Could not extract commit hash from output".to_string()),
                );
            }
        };

        match git::verify_commit(&self.workspace_path, &hash) {
            Ok(details) => {
                let result = VerificationResult {
                    verified: true,
                    evidence_type: "git_commit".to_string(),
                    details: serde_json::json!({
                        "commit_hash": details.commit_hash,
                        "author": details.author,
                        "message": details.message,
                    }),
                    timestamp: details.date,
                    error_message: None,
                };
                (true, Some(result), None)
            }
            Err(EvidenceError::Fabrication(msg)) => (false, None, Some(msg)),
            Err(e) => (false, None, Some(e.to_string())),
        }
    }
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[cfg(test)]
mod tests {
    use super::*;

    // ---- shell_split tests (injection prevention) ----

    #[test]
    fn test_split_simple() {
        assert_eq!(shell_split("echo hello").unwrap(), vec!["echo", "hello"]);
    }

    #[test]
    fn test_split_single_quotes() {
        assert_eq!(
            shell_split("echo 'hello world'").unwrap(),
            vec!["echo", "hello world"]
        );
    }

    #[test]
    fn test_split_double_quotes() {
        assert_eq!(
            shell_split(r#"echo "hello world""#).unwrap(),
            vec!["echo", "hello world"]
        );
    }

    #[test]
    fn test_split_escaped_quote_in_double() {
        assert_eq!(
            shell_split(r#"echo "hello \"world\"""#).unwrap(),
            vec!["echo", r#"hello "world""#]
        );
    }

    #[test]
    fn test_split_backslash_outside_quotes() {
        assert_eq!(
            shell_split(r"echo hello\ world").unwrap(),
            vec!["echo", "hello world"]
        );
    }

    #[test]
    fn test_split_empty_string() {
        assert_eq!(shell_split(""), Err(ShellParseError::EmptyCommand));
    }

    #[test]
    fn test_split_whitespace_only() {
        assert_eq!(shell_split("   "), Err(ShellParseError::EmptyCommand));
    }

    #[test]
    fn test_split_unterminated_single_quote() {
        assert_eq!(
            shell_split("echo 'unterminated"),
            Err(ShellParseError::UnterminatedQuote('\''))
        );
    }

    #[test]
    fn test_split_unterminated_double_quote() {
        assert_eq!(
            shell_split("echo \"unterminated"),
            Err(ShellParseError::UnterminatedQuote('"'))
        );
    }

    // ---- Injection prevention: metacharacters become literal tokens ----

    #[test]
    fn test_semicolon_injection_is_literal() {
        let tokens = shell_split("echo safe; rm -rf /").unwrap();
        // Semicolon is NOT a command separator — it's literal data
        assert!(tokens.iter().any(|t| t.contains(';')));
        // "safe;" is one token, not two commands
        assert_eq!(tokens, vec!["echo", "safe;", "rm", "-rf", "/"]);
    }

    #[test]
    fn test_pipe_injection_is_literal() {
        let tokens = shell_split("echo data | cat /etc/passwd").unwrap();
        assert!(tokens.contains(&"|".to_string()));
        // Pipe is a literal arg, not a pipe operator
        assert_eq!(tokens, vec!["echo", "data", "|", "cat", "/etc/passwd"]);
    }

    #[test]
    fn test_backtick_injection_is_literal() {
        let tokens = shell_split("echo `whoami`").unwrap();
        assert!(tokens.iter().any(|t| t.contains('`')));
    }

    #[test]
    fn test_dollar_subshell_injection_is_literal() {
        let tokens = shell_split("echo $(cat /etc/shadow)").unwrap();
        assert!(tokens.iter().any(|t| t.contains("$(")));
    }

    #[test]
    fn test_ampersand_injection_is_literal() {
        let tokens = shell_split("echo hello && rm -rf /").unwrap();
        assert!(tokens.contains(&"&&".to_string()));
    }

    #[test]
    fn test_redirect_injection_is_literal() {
        let tokens = shell_split("echo data > /etc/passwd").unwrap();
        assert!(tokens.contains(&">".to_string()));
    }

    // ---- SecureShell execution tests ----

    #[test]
    fn test_run_simple_command() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("echo hello", true, None, false);
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.contains("hello"));
        assert!(result.blake3_signature.is_some());
    }

    #[test]
    fn test_run_failed_command() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("false", true, None, false);
        assert_eq!(result.exit_code, 1);
        assert!(!result.verified);
    }

    #[test]
    fn test_run_empty_string() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("", true, None, false);
        assert_eq!(result.exit_code, -1);
        assert!(!result.verified);
        assert_eq!(result.verification_error.as_deref(), Some("Empty command"));
    }

    #[test]
    fn test_run_whitespace_only() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("   ", true, None, false);
        assert_eq!(result.exit_code, -1);
        assert!(!result.verified);
        assert_eq!(result.verification_error.as_deref(), Some("Empty command"));
    }

    #[test]
    fn test_run_unterminated_quote() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("echo 'unterminated", true, None, false);
        assert_eq!(result.exit_code, -1);
        assert!(!result.verified);
        assert!(result
            .verification_error
            .as_ref()
            .unwrap()
            .contains("Command parsing error"));
    }

    #[test]
    fn test_run_skip_verification() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("echo hello", false, None, false);
        assert_eq!(result.exit_code, 0);
        assert!(!result.verified);
        assert_eq!(
            result.verification_error.as_deref(),
            Some("Verification skipped")
        );
    }

    #[test]
    fn test_run_timeout() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run("sleep 60", true, Some(1), false);
        assert_eq!(result.exit_code, -1);
        assert!(result
            .verification_error
            .as_ref()
            .unwrap()
            .contains("timed out"));
    }

    #[test]
    fn test_run_unsafe_shell() {
        let shell = SecureShell::new(&std::env::temp_dir());
        // With unsafe_shell, pipes actually work
        let result = shell.run("echo hello | wc -w", true, None, true);
        assert_eq!(result.exit_code, 0);
        // wc -w on "hello\n" should output "1"
        assert!(result.stdout.trim().contains('1'));
    }

    // ---- run_argv tests ----

    #[test]
    fn test_run_argv_simple() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run_argv(&["echo", "hello"], true, None);
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout.contains("hello"));
    }

    #[test]
    fn test_run_argv_empty() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run_argv(&[], true, None);
        assert_eq!(result.exit_code, -1);
        assert_eq!(result.verification_error.as_deref(), Some("Empty command"));
    }

    #[test]
    fn test_run_argv_single_empty_string() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let result = shell.run_argv(&[""], true, None);
        assert_eq!(result.exit_code, -1);
        assert_eq!(result.verification_error.as_deref(), Some("Empty command"));
    }

    // ---- Command type identification ----

    #[test]
    fn a_spelling_does_not_change_what_a_command_is() {
        for command in [
            "\"rm\" -f absent",
            "'rm' -f absent",
            "r\"m\" -f absent",
            "/bin/\"rm\" -f absent",
            "env A=1 rm -f absent",
            "sudo -u root rm -f absent",
            "timeout -s KILL 5 nice -n 1 rm -f absent",
        ] {
            assert_eq!(
                SecureShell::identify_command_type(command),
                Some("file_deletion"),
                "{command}"
            );
        }
        for command in [
            "git -C /repo push origin main",
            "/usr/bin/git push origin main",
            "git -c a=b --no-pager push origin main",
            "\"git\" 'push' origin main",
        ] {
            assert_eq!(
                SecureShell::identify_command_type(command),
                Some("git_push"),
                "{command}"
            );
        }
    }

    #[test]
    fn a_wrapper_with_nothing_to_run_stays_itself() {
        assert_eq!(SecureShell::identify_command_type("env A=1"), None);
        assert_eq!(SecureShell::identify_command_type("sudo"), None);
    }

    #[test]
    fn the_canonical_command_keeps_every_operand_intact() {
        let argv = ["rm", "-f", "a b", "it's"].map(String::from);
        let canonical = SecureShell::canonical_command(&argv).unwrap();
        assert_eq!(shell_split(&canonical).unwrap(), argv);
    }

    #[test]
    fn a_quoted_rm_gets_the_same_verification_as_a_bare_one() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::dir("secure_shell_quoted_rm");
        let shell = SecureShell::new(&dir);
        for command in ["rm -f absent", "\"rm\" -f absent"] {
            let result = shell.run(command, true, Some(10), false);
            assert_eq!(result.exit_code, 0, "{command}");
            assert!(!result.verified, "{command}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn a_wrapper_option_that_may_skip_the_operand_is_never_verified() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::dir("secure_shell_nice_help");
        let shell = SecureShell::new(&dir);
        // `nice --help` prints usage and exits 0 without running rm.
        let result = shell.run("nice --help rm -f x", true, Some(10), false);
        assert!(!result.verified);
        let reason = result.verification_error.unwrap_or_default();
        assert!(reason.contains("nice option"), "{reason}");
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_identify_git_push() {
        assert_eq!(
            SecureShell::identify_command_type("git push origin main"),
            Some("git_push")
        );
    }

    #[test]
    fn test_identify_git_commit() {
        assert_eq!(
            SecureShell::identify_command_type("git commit -m 'msg'"),
            Some("git_commit")
        );
    }

    #[test]
    fn test_identify_rm() {
        assert_eq!(
            SecureShell::identify_command_type("rm -rf /tmp/test"),
            Some("file_deletion")
        );
    }

    #[test]
    fn test_identify_non_critical() {
        assert_eq!(SecureShell::identify_command_type("echo hello"), None);
    }

    // ---- False-positive prevention for substring matching ----

    #[test]
    fn test_identify_no_false_positive_rm_substring() {
        // "rm" should not match commands that merely contain "rm" as a substring
        assert_eq!(SecureShell::identify_command_type("terraform apply"), None);
        assert_eq!(SecureShell::identify_command_type("chmod 644 file"), None);
    }

    #[test]
    fn test_identify_no_false_positive_mv_substring() {
        assert_eq!(
            SecureShell::identify_command_type("mvn clean install"),
            None
        );
    }

    #[test]
    fn test_identify_no_false_positive_cp_substring() {
        assert_eq!(SecureShell::identify_command_type("scp file host:"), None);
        assert_eq!(SecureShell::identify_command_type("tcpdump -i eth0"), None);
    }

    #[test]
    fn test_identify_rm_exact() {
        assert_eq!(
            SecureShell::identify_command_type("rm file.txt"),
            Some("file_deletion")
        );
        assert_eq!(
            SecureShell::identify_command_type("rm -rf /tmp/test"),
            Some("file_deletion")
        );
    }

    #[test]
    fn test_identify_with_path() {
        assert_eq!(
            SecureShell::identify_command_type("/usr/bin/rm file.txt"),
            Some("file_deletion")
        );
        assert_eq!(
            SecureShell::identify_command_type("/bin/cp a b"),
            Some("file_copy")
        );
    }

    // ---- git push parsing with flags ----

    #[test]
    fn test_parse_git_push_simple() {
        let result = SecureShell::parse_git_push_targets("git push origin main");
        assert_eq!(result, Some(("origin".to_string(), "main".to_string())));
    }

    #[test]
    fn test_parse_git_push_with_force_flag() {
        let result = SecureShell::parse_git_push_targets("git push --force origin main");
        assert_eq!(result, Some(("origin".to_string(), "main".to_string())));
    }

    #[test]
    fn test_parse_git_push_with_u_flag() {
        let result = SecureShell::parse_git_push_targets("git push -u origin main");
        assert_eq!(result, Some(("origin".to_string(), "main".to_string())));
    }

    #[test]
    fn test_parse_git_push_trailing_flags() {
        let result = SecureShell::parse_git_push_targets("git push origin main --force");
        assert_eq!(result, Some(("origin".to_string(), "main".to_string())));
    }

    #[test]
    fn test_parse_git_push_set_upstream() {
        let result = SecureShell::parse_git_push_targets("git push --set-upstream origin feature");
        assert_eq!(result, Some(("origin".to_string(), "feature".to_string())));
    }

    #[test]
    fn test_parse_git_push_force_with_lease() {
        let result = SecureShell::parse_git_push_targets("git push --force-with-lease origin main");
        assert_eq!(result, Some(("origin".to_string(), "main".to_string())));
    }

    #[test]
    fn test_parse_git_push_no_args() {
        let result = SecureShell::parse_git_push_targets("git push");
        assert_eq!(result, None);
    }

    #[test]
    fn test_parse_git_push_only_remote() {
        let result = SecureShell::parse_git_push_targets("git push origin");
        assert_eq!(result, None);
    }

    #[test]
    fn test_identify_git_push_with_flags() {
        // identify_command_type should still detect "git push" even with flags
        assert_eq!(
            SecureShell::identify_command_type("git push --force origin main"),
            Some("git_push")
        );
        assert_eq!(
            SecureShell::identify_command_type("git push -u origin main"),
            Some("git_push")
        );
    }

    // ---- verify_git_push rev-parse failure handling ----

    #[test]
    fn test_verify_git_push_revparse_failure_is_technical_error() {
        // Run in a non-git directory so that `git rev-parse HEAD` fails
        // with a non-zero exit code.  The error must be reported as a
        // technical verification failure, NOT as a fabrication mismatch.
        let non_git_dir = crate::test_scratch::unique("litatoli_test_no_git_revparse");
        std::fs::create_dir_all(&non_git_dir).unwrap();

        let shell = SecureShell::new(&non_git_dir);
        let (verified, _result, error) = shell.verify_git_push("git push origin main");

        assert!(!verified, "should not verify when rev-parse fails");
        let err_msg = error.expect("should have an error message");
        assert!(
            err_msg.contains("Technical verification failure"),
            "error should be a technical failure, got: {err_msg}"
        );
        // Must NOT contain "fabrication" language
        assert!(
            !err_msg.to_lowercase().contains("fabricat"),
            "error must not use fabrication language for env failures, got: {err_msg}"
        );

        std::fs::remove_dir_all(&non_git_dir).ok();
    }

    #[test]
    fn test_verify_file_deletion_reports_captured_fs_effect() {
        // A critical file-mutating command reports its effect under the
        // command's category (not the generic exit-code result), carrying the
        // captured FS diff — so the signed evidence records WHAT changed.
        let shell = SecureShell::new(&std::env::temp_dir());
        let diff = crate::types::FsDiff {
            added: vec![],
            modified: vec![],
            removed: vec!["doomed.txt".to_string()],
        };
        let (verified, result, err) = shell.verify_command("rm doomed.txt", "", "", 0, Some(&diff));
        assert!(verified);
        assert!(err.is_none());
        let r = result.expect("file_deletion produces a verification result");
        assert_eq!(r.evidence_type, "file_deletion");
        assert_eq!(r.details["fs_changes"]["removed"][0], "doomed.txt");
        assert_eq!(r.details["fs_change_counts"]["removed"], 1);
    }

    #[test]
    fn test_verify_noop_deletion_is_unverified() {
        // rm of something that wasn't there: exit 0 but the filesystem did not
        // change → the intended effect is unproven.
        let shell = SecureShell::new(&std::env::temp_dir());
        let diff = crate::types::FsDiff {
            added: vec![],
            modified: vec![],
            removed: vec![],
        };
        let (verified, result, err) =
            shell.verify_command("rm -f gone.txt", "", "", 0, Some(&diff));
        assert!(!verified);
        assert!(!result.unwrap().verified);
        assert!(err.unwrap().contains("no change was observed"));
    }

    #[test]
    fn test_verify_wrong_target_copy_is_unverified() {
        // cp a.txt b.txt but b.txt is NOT in the diff (something else changed).
        let shell = SecureShell::new(&std::env::temp_dir());
        let diff = crate::types::FsDiff {
            added: vec!["other.txt".to_string()],
            modified: vec![],
            removed: vec![],
        };
        let (verified, _r, err) = shell.verify_command("cp a.txt b.txt", "", "", 0, Some(&diff));
        assert!(!verified);
        assert!(err.unwrap().contains("b.txt"));
    }

    #[test]
    fn test_verify_wrong_target_move_is_unverified() {
        // mv a.txt b.txt: destination appeared but the source was NOT removed.
        let shell = SecureShell::new(&std::env::temp_dir());
        let diff = crate::types::FsDiff {
            added: vec!["b.txt".to_string()],
            modified: vec![],
            removed: vec![],
        };
        let (verified, _r, err) = shell.verify_command("mv a.txt b.txt", "", "", 0, Some(&diff));
        assert!(!verified);
        assert!(err.unwrap().contains("a.txt"));
    }

    #[test]
    fn test_verify_expected_mutations_are_verified() {
        let shell = SecureShell::new(&std::env::temp_dir());
        // deletion: target removed.
        let d = crate::types::FsDiff {
            added: vec![],
            modified: vec![],
            removed: vec!["x.txt".to_string()],
        };
        assert!(shell.verify_command("rm -f x.txt", "", "", 0, Some(&d)).0);
        // move: source removed + destination created.
        let m = crate::types::FsDiff {
            added: vec!["b.txt".to_string()],
            modified: vec![],
            removed: vec!["a.txt".to_string()],
        };
        assert!(
            shell
                .verify_command("mv a.txt b.txt", "", "", 0, Some(&m))
                .0
        );
        // copy: destination created (source unchanged).
        let c = crate::types::FsDiff {
            added: vec!["b.txt".to_string()],
            modified: vec![],
            removed: vec![],
        };
        assert!(
            shell
                .verify_command("cp a.txt b.txt", "", "", 0, Some(&c))
                .0
        );
        // directory move: contents show up under dest, source contents removed.
        let dir = crate::types::FsDiff {
            added: vec!["dst/inner.txt".to_string()],
            modified: vec![],
            removed: vec!["src/inner.txt".to_string()],
        };
        assert!(shell.verify_command("mv src dst", "", "", 0, Some(&dir)).0);
    }

    #[test]
    fn test_verify_non_critical_stays_exit_code() {
        let shell = SecureShell::new(&std::env::temp_dir());
        let (verified, result, _) = shell.verify_command("ls -la", "", "", 0, None);
        assert!(verified);
        assert_eq!(result.expect("result").evidence_type, "command_exit_code");
    }
}
