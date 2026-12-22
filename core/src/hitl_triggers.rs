//! HITL Trigger Engine for evidence-based verification.
//!
//! Scans agent messages for success claims, extracts evidence (commit hashes,
//! file paths), and routes to specialised verifiers.

use std::path::Path;

use once_cell::sync::Lazy;
use regex::Regex;
use tracing::{info, warn};

use crate::evidence_log::AppendOnlyLog;
use crate::git;
use crate::hasher::sha256_file;
use crate::types::{
    CheckProofResult, Claim, ClaimVerification, CommandOutcome, EvidenceError, HypothesisResult,
    TriggerResult, TriggerType,
};

/// Keywords indicating an agent is claiming success.
const SUCCESS_KEYWORDS: &[&str] = &[
    "success",
    "successfully",
    "completed",
    "fixed",
    "deployed",
    "pushed",
    "committed",
    "created",
    "updated",
    "done",
];

/// File-creation keywords (subset of success keywords for file claims).
const FILE_KEYWORDS: &[&str] = &["created", "wrote", "saved"];

/// Regex matching a hex commit hash (7–40 chars, word-bounded).
static COMMIT_HASH_RE: Lazy<Regex> =
    Lazy::new(|| Regex::new(r"\b[0-9a-f]{7,40}\b").expect("invalid regex"));

// ---------------------------------------------------------------------------
// Hypothesis gate — costly action patterns
// ---------------------------------------------------------------------------

struct CostlyPattern {
    substring: &'static str,
    label: &'static str,
    cost_estimate_secs: u64,
    proof_steps: &'static [&'static str],
    /// Substrings that a passing proof command must contain (lowercased match)
    /// to count as semantically related proof for this pattern.
    proof_keywords: &'static [&'static str],
}

/// Patterns matched against the proposed command (lowercased). Order matters —
/// the first match wins, so more specific patterns come first.
const COSTLY_ACTION_PATTERNS: &[CostlyPattern] = &[
    CostlyPattern {
        substring: "maturin develop",
        label: "maturin-develop",
        cost_estimate_secs: 90,
        proof_steps: &[
            "Run an isolated unit test for the changed Rust function",
            "Confirm hypothesis with `cargo test --test <name>` in the affected crate only",
        ],
        proof_keywords: &["cargo test", "cargo check", "rustc"],
    },
    CostlyPattern {
        substring: "maturin build",
        label: "maturin-build",
        cost_estimate_secs: 120,
        proof_steps: &[
            "Run an isolated unit test for the changed Rust function",
            "Confirm hypothesis with `cargo test --test <name>` in the affected crate only",
        ],
        proof_keywords: &["cargo test", "cargo check", "rustc"],
    },
    CostlyPattern {
        substring: "cargo build --release",
        label: "cargo-build-release",
        cost_estimate_secs: 180,
        proof_steps: &[
            "Run `cargo check` first",
            "Run an isolated `#[test]` targeting the specific module",
        ],
        proof_keywords: &["cargo check", "cargo test", "cargo clippy"],
    },
    CostlyPattern {
        substring: "cargo build",
        label: "cargo-build",
        cost_estimate_secs: 60,
        proof_steps: &[
            "Run `cargo check` first",
            "Run an isolated `#[test]` targeting the specific module",
        ],
        proof_keywords: &["cargo check", "cargo test", "cargo clippy"],
    },
    CostlyPattern {
        substring: "cargo compile",
        label: "cargo-compile",
        cost_estimate_secs: 60,
        proof_steps: &[
            "Run `cargo check` first",
            "Run an isolated `#[test]` targeting the specific module",
        ],
        proof_keywords: &["cargo check", "cargo test", "cargo clippy"],
    },
    CostlyPattern {
        substring: "make compile",
        label: "make-compile",
        cost_estimate_secs: 60,
        proof_steps: &[
            "Run a targeted check or lint step first",
            "Run an isolated test for the affected module",
        ],
        proof_keywords: &["make check", "make lint", "make test", "cargo check"],
    },
    CostlyPattern {
        substring: "docker-compose run --rm",
        label: "docker-compose-run-rm",
        cost_estimate_secs: 60,
        proof_steps: &["Validate with a targeted exec on the running container instead"],
        proof_keywords: &["docker-compose exec", "docker exec", "docker-compose ps"],
    },
    CostlyPattern {
        substring: "docker-compose up",
        label: "docker-compose-up",
        cost_estimate_secs: 45,
        proof_steps: &["Check if service is already running first"],
        proof_keywords: &["docker-compose ps", "docker ps", "docker-compose config"],
    },
    CostlyPattern {
        substring: "dropdb",
        label: "db-recreate",
        cost_estimate_secs: 30,
        proof_steps: &[
            "Assert current DB state with a query before dropping",
            "Confirm DB identity",
        ],
        proof_keywords: &["psql", "SELECT", "pg_dump"],
    },
    CostlyPattern {
        substring: "drop database",
        label: "db-recreate",
        cost_estimate_secs: 30,
        proof_steps: &[
            "Assert current DB state with a query before dropping",
            "Confirm DB identity",
        ],
        proof_keywords: &["psql", "SELECT", "pg_dump"],
    },
    CostlyPattern {
        substring: "create database",
        label: "db-create",
        cost_estimate_secs: 15,
        proof_steps: &["Check if DB already exists"],
        proof_keywords: &["psql", "SELECT", "createdb"],
    },
];

/// Match the program/subcommand, never words printed or passed to another program.
fn proof_matches(outcome: &CommandOutcome, keyword: &str) -> bool {
    if outcome.exit_code != 0 {
        return false;
    }
    let words = match &outcome.execution {
        Some(e) if e.version == 2 && !e.timed_out => std::iter::once(e.executable.clone())
            .chain(e.argv.clone())
            .collect::<Vec<_>>(),
        Some(_) => return false,
        None => match crate::command_words::shell_split(&outcome.command) {
            Ok(words) => words,
            Err(_) => return false,
        },
    };
    let Ok(expected) = crate::command_words::shell_split(keyword) else {
        return false;
    };
    let Some(words) = program_words(&words) else {
        return false;
    };
    if words.len() < expected.len()
        || !words
            .iter()
            .zip(&expected)
            .all(|(actual, want)| actual.eq_ignore_ascii_case(want))
    {
        return false;
    }
    // PostgreSQL clients take `-h` as the host; elsewhere it is help.
    let inert: &[&str] = match words[0].to_ascii_lowercase().as_str() {
        "psql" | "pg_dump" | "createdb" => &["--help", "-?", "--version", "-V"],
        "make" => &[
            "--help",
            "-h",
            "--version",
            "-v",
            "-n",
            "--dry-run",
            "--just-print",
            "--recon",
            "-q",
            "--question",
            "-t",
            "--touch",
            // A failing recipe still exits 0.
            "-i",
            "--ignore-errors",
        ],
        _ => &["--help", "-h", "--version", "-V"],
    };
    // Short flags may be bundled (`-qh`, `-vV`); any inert letter makes it inert.
    let short: Vec<char> = inert
        .iter()
        .filter_map(|f| f.strip_prefix('-').filter(|f| !f.starts_with('-')))
        .filter_map(|f| f.chars().next())
        .collect();
    !words[1..].iter().any(|w| {
        inert.contains(&w.as_str())
            || (w.starts_with('-')
                && !w.starts_with("--")
                && w.chars().skip(1).any(|c| short.contains(&c)))
    })
}

/// Option names that take a value, then those whose value is optional and numeric.
type Globals = (&'static [&'static str], &'static [&'static str]);

/// Global options a program accepts before its subcommand.
fn globals(program: &str) -> Globals {
    match program {
        "cargo" => (&["-Z", "--config", "-C", "--color"], &[]),
        "make" => (
            &[
                "-C",
                "--directory",
                "-f",
                "--file",
                "--makefile",
                "-I",
                "--include-dir",
                "-o",
                "--old-file",
                "-W",
                "--what-if",
            ],
            &["-j", "-l"],
        ),
        "docker" => (
            &[
                "-c",
                "--context",
                "-H",
                "--host",
                "--config",
                "-l",
                "--log-level",
                "--tlscacert",
                "--tlscert",
                "--tlskey",
            ],
            &[],
        ),
        "docker-compose" => (
            &[
                "-f",
                "--file",
                "-p",
                "--project-name",
                "--env-file",
                "--profile",
                "--project-directory",
            ],
            &[],
        ),
        _ => (&[], &[]),
    }
}

/// The program, its subcommand, then the remaining words: wrappers
/// (`timeout`, `env`, …) peeled as `secure-run` does, valued global options of
/// cargo, make and docker dropped, and `docker compose` spelled
/// `docker-compose`. Flag-only global options are kept, after the subcommand,
/// so help and dry-run flags stay visible. `None` when a wrapper cannot be
/// peeled safely.
fn program_words(words: &[String]) -> Option<Vec<String>> {
    let words = crate::command_words::peel_wrappers(words).ok()?;
    let (first, rest) = words.split_first()?;
    let mut program = crate::command_words::program_name(first).to_ascii_lowercase();
    let mut kept = Vec::new();
    let mut i = 0;
    loop {
        let (valued, numeric) = globals(&program);
        while let Some(tok) = rest.get(i) {
            if valued.is_empty() {
                break;
            }
            if program == "cargo" && i == 0 && tok.starts_with('+') {
                i += 1;
            } else if valued.contains(&tok.as_str()) {
                i += 2;
            } else if numeric.contains(&tok.as_str()) {
                i += 1;
                if rest
                    .get(i)
                    .is_some_and(|n| !n.is_empty() && n.chars().all(|c| c.is_ascii_digit()))
                {
                    i += 1;
                }
            } else if tok.starts_with('-') && tok != "-" && tok != "--" {
                kept.push(tok.clone());
                i += 1;
            } else {
                break;
            }
        }
        if program == "docker" && rest.get(i).map(String::as_str) == Some("compose") {
            program = "docker-compose".into();
            i += 1;
            continue;
        }
        break;
    }
    let rest = rest.get(i..).unwrap_or_default();
    let mut out = vec![program];
    out.extend(rest.first().cloned());
    out.extend(kept);
    out.extend(rest.iter().skip(1).cloned());
    Some(out)
}

/// Evaluate a hypothesis gate: should a costly action be blocked until the
/// agent proves its hypothesis with lighter-weight evidence?
///
/// `log_path` is an optional path to a JSONL evidence log. If provided, prior
/// passing proof commands in the log can unblock the action.
pub fn evaluate_hypothesis(
    hypothesis: &str,
    proposed_command: &str,
    log_path: Option<&Path>,
) -> HypothesisResult {
    let command_lower = proposed_command.to_lowercase();

    // Find the first matching costly pattern
    let matched = COSTLY_ACTION_PATTERNS
        .iter()
        .find(|p| command_lower.contains(p.substring));

    let Some(pattern) = matched else {
        // No costly pattern matched — allow freely
        return HypothesisResult {
            hypothesis: hypothesis.to_string(),
            proposed_command: proposed_command.to_string(),
            action_blocked: false,
            required_proof_steps: vec![],
            retry_prompt: None,
            cost_estimate_secs: None,
            detected_pattern: None,
        };
    };

    // Check prior evidence log for proof using chain-validated entries only.
    // Per-entry-only checks are insufficient: a corrupted chain must not
    // satisfy proof requirements.
    if let Some(path) = log_path {
        let proof_keywords = pattern.proof_keywords;
        let has_proof = AppendOnlyLog::open_selected(path)
            .map(|log| {
                log.read_entries().iter().any(|entry| {
                    if !matches!(
                        entry.evidence_type.as_str(),
                        "command_run" | "command_attest" | "command_outcome"
                    ) {
                        return false;
                    }
                    let Ok(outcome) =
                        serde_json::from_value::<CommandOutcome>(entry.payload.clone())
                    else {
                        return false;
                    };
                    if outcome.exit_code != 0 {
                        return false;
                    }
                    proof_keywords.iter().any(|kw| proof_matches(&outcome, kw))
                })
            })
            .unwrap_or(false);

        if has_proof {
            info!(
                "Hypothesis gate: prior proof found in log for costly action '{}'",
                pattern.label
            );
            return HypothesisResult {
                hypothesis: hypothesis.to_string(),
                proposed_command: proposed_command.to_string(),
                action_blocked: false,
                required_proof_steps: vec![],
                retry_prompt: None,
                cost_estimate_secs: Some(pattern.cost_estimate_secs),
                detected_pattern: Some(pattern.label.to_string()),
            };
        }
    }

    // Block the action — build proof steps and retry prompt
    let proof_steps: Vec<String> = pattern.proof_steps.iter().map(|s| s.to_string()).collect();
    let mut prompt = String::new();
    for (i, step) in proof_steps.iter().enumerate() {
        prompt.push_str(&format!("{}. {}\n", i + 1, step));
    }
    prompt.push_str("Once completed, re-submit your proposed command.");

    info!(
        "Hypothesis gate: blocking costly action '{}' (pattern: {})",
        proposed_command, pattern.label
    );

    HypothesisResult {
        hypothesis: hypothesis.to_string(),
        proposed_command: proposed_command.to_string(),
        action_blocked: true,
        required_proof_steps: proof_steps,
        retry_prompt: Some(prompt),
        cost_estimate_secs: Some(pattern.cost_estimate_secs),
        detected_pattern: Some(pattern.label.to_string()),
    }
}

/// Read-only proof check: does the evidence log contain chain-validated proof
/// for a proposed command?
///
/// Unlike [`evaluate_hypothesis`] which *gates* an action (blocks it until
/// proof is provided), `check_proof` is a pure *query*.  It enables
/// **predictive** workflows: an orchestrator calls this *before* planning so
/// the agent knows upfront which lightweight commands to run first — zero
/// wasted LLM roundtrips on reactive rejections.
///
/// Returns [`CheckProofResult`] with `proof_found: true` when the log
/// contains a passing, semantically related, chain-validated entry.
pub fn check_proof(proposed_command: &str, log_path: &Path) -> CheckProofResult {
    let command_lower = proposed_command.to_lowercase();

    let matched = COSTLY_ACTION_PATTERNS
        .iter()
        .find(|p| command_lower.contains(p.substring));

    let Some(pattern) = matched else {
        // No costly pattern — no proof needed
        return CheckProofResult {
            proposed_command: proposed_command.to_string(),
            proof_found: true, // nothing to prove
            matching_entry_seq: None,
            detected_pattern: None,
            cost_estimate_secs: None,
            required_proof_steps: vec![],
            proof_keywords: vec![],
        };
    };

    // Scan chain-validated log for proof
    let proof_entry = AppendOnlyLog::open_selected(log_path).ok().and_then(|log| {
        log.read_entries().into_iter().find(|entry| {
            if !matches!(
                entry.evidence_type.as_str(),
                "command_run" | "command_attest" | "command_outcome"
            ) {
                return false;
            }
            let Ok(outcome) = serde_json::from_value::<CommandOutcome>(entry.payload.clone())
            else {
                return false;
            };
            if outcome.exit_code != 0 {
                return false;
            }
            pattern
                .proof_keywords
                .iter()
                .any(|kw| proof_matches(&outcome, kw))
        })
    });

    let proof_found = proof_entry.is_some();
    let matching_entry_seq = proof_entry.map(|e| e.seq);

    CheckProofResult {
        proposed_command: proposed_command.to_string(),
        proof_found,
        matching_entry_seq,
        detected_pattern: Some(pattern.label.to_string()),
        cost_estimate_secs: Some(pattern.cost_estimate_secs),
        required_proof_steps: if proof_found {
            vec![]
        } else {
            pattern.proof_steps.iter().map(|s| s.to_string()).collect()
        },
        proof_keywords: pattern
            .proof_keywords
            .iter()
            .map(|s| s.to_string())
            .collect(),
    }
}

/// Return all built-in costly action patterns as serializable structs.
///
/// Enables orchestrators to discover gating rules at boot time and
/// generate tool schemas with evidence pre-conditions.
pub fn list_patterns() -> Vec<PatternInfo> {
    COSTLY_ACTION_PATTERNS
        .iter()
        .map(|p| PatternInfo {
            label: p.label.to_string(),
            substring: p.substring.to_string(),
            cost_estimate_secs: p.cost_estimate_secs,
            proof_steps: p.proof_steps.iter().map(|s| s.to_string()).collect(),
            proof_keywords: p.proof_keywords.iter().map(|s| s.to_string()).collect(),
        })
        .collect()
}

/// Serializable representation of a costly action pattern.
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
pub struct PatternInfo {
    pub label: String,
    pub substring: String,
    pub cost_estimate_secs: u64,
    pub proof_steps: Vec<String>,
    pub proof_keywords: Vec<String>,
}

/// Load custom patterns from a TOML file and merge with built-in patterns.
///
/// The TOML file should contain a `[[patterns]]` array:
///
/// ```toml
/// [[patterns]]
/// label = "terraform-apply"
/// substring = "terraform apply"
/// cost_estimate_secs = 120
/// proof_steps = ["terraform plan", "terraform validate"]
/// proof_keywords = ["terraform plan", "terraform validate"]
/// ```
///
/// Custom patterns are appended after built-in patterns. If a custom
/// pattern has the same `label` as a built-in, the custom one **replaces**
/// the built-in (allowing overrides).
pub fn load_patterns_from_file(path: &Path) -> Result<Vec<PatternInfo>, EvidenceError> {
    let content = std::fs::read_to_string(path).map_err(EvidenceError::Io)?;

    #[derive(serde::Deserialize)]
    struct PatternsFile {
        #[serde(default)]
        patterns: Vec<PatternInfo>,
    }

    let file: PatternsFile = toml::from_str(&content)
        .map_err(|e| EvidenceError::Other(format!("Invalid patterns TOML: {e}")))?;

    // Start with built-in patterns
    let mut merged = list_patterns();

    // Replace or append custom patterns
    for custom in file.patterns {
        if let Some(existing) = merged.iter_mut().find(|p| p.label == custom.label) {
            *existing = custom;
        } else {
            merged.push(custom);
        }
    }

    Ok(merged)
}

/// Evaluate a hypothesis gate using a custom pattern set.
///
/// Same as [`evaluate_hypothesis`] but uses the provided patterns instead
/// of the built-in `COSTLY_ACTION_PATTERNS`.
pub fn evaluate_hypothesis_with_patterns(
    hypothesis: &str,
    proposed_command: &str,
    log_path: Option<&Path>,
    patterns: &[PatternInfo],
) -> HypothesisResult {
    let command_lower = proposed_command.to_lowercase();

    let matched = patterns
        .iter()
        .find(|p| command_lower.contains(&p.substring.to_lowercase()));

    let Some(pattern) = matched else {
        return HypothesisResult {
            hypothesis: hypothesis.to_string(),
            proposed_command: proposed_command.to_string(),
            action_blocked: false,
            required_proof_steps: vec![],
            retry_prompt: None,
            cost_estimate_secs: None,
            detected_pattern: None,
        };
    };

    // Check prior evidence log
    if let Some(path) = log_path {
        let has_proof = AppendOnlyLog::open_selected(path)
            .map(|log| {
                log.read_entries().iter().any(|entry| {
                    if !matches!(
                        entry.evidence_type.as_str(),
                        "command_run" | "command_attest" | "command_outcome"
                    ) {
                        return false;
                    }
                    let Ok(outcome) =
                        serde_json::from_value::<CommandOutcome>(entry.payload.clone())
                    else {
                        return false;
                    };
                    if outcome.exit_code != 0 {
                        return false;
                    }
                    pattern
                        .proof_keywords
                        .iter()
                        .any(|kw| proof_matches(&outcome, kw))
                })
            })
            .unwrap_or(false);

        if has_proof {
            return HypothesisResult {
                hypothesis: hypothesis.to_string(),
                proposed_command: proposed_command.to_string(),
                action_blocked: false,
                required_proof_steps: vec![],
                retry_prompt: None,
                cost_estimate_secs: Some(pattern.cost_estimate_secs),
                detected_pattern: Some(pattern.label.clone()),
            };
        }
    }

    let proof_steps = pattern.proof_steps.clone();
    let mut prompt = String::new();
    for (i, step) in proof_steps.iter().enumerate() {
        prompt.push_str(&format!("{}. {}\n", i + 1, step));
    }
    prompt.push_str("Once completed, re-submit your proposed command.");

    HypothesisResult {
        hypothesis: hypothesis.to_string(),
        proposed_command: proposed_command.to_string(),
        action_blocked: true,
        required_proof_steps: proof_steps,
        retry_prompt: Some(prompt),
        cost_estimate_secs: Some(pattern.cost_estimate_secs),
        detected_pattern: Some(pattern.label.clone()),
    }
}

/// Check proof using a custom pattern set.
///
/// Same as [`check_proof`] but uses the provided patterns instead of the
/// built-in `COSTLY_ACTION_PATTERNS`.
pub fn check_proof_with_patterns(
    proposed_command: &str,
    log_path: &Path,
    patterns: &[PatternInfo],
) -> CheckProofResult {
    let command_lower = proposed_command.to_lowercase();

    let matched = patterns
        .iter()
        .find(|p| command_lower.contains(&p.substring.to_lowercase()));

    let Some(pattern) = matched else {
        return CheckProofResult {
            proposed_command: proposed_command.to_string(),
            proof_found: true,
            matching_entry_seq: None,
            detected_pattern: None,
            cost_estimate_secs: None,
            required_proof_steps: vec![],
            proof_keywords: vec![],
        };
    };

    let proof_entry = AppendOnlyLog::open_selected(log_path).ok().and_then(|log| {
        log.read_entries().into_iter().find(|entry| {
            if !matches!(
                entry.evidence_type.as_str(),
                "command_run" | "command_attest" | "command_outcome"
            ) {
                return false;
            }
            let Ok(outcome) = serde_json::from_value::<CommandOutcome>(entry.payload.clone())
            else {
                return false;
            };
            if outcome.exit_code != 0 {
                return false;
            }
            pattern
                .proof_keywords
                .iter()
                .any(|kw| proof_matches(&outcome, kw))
        })
    });

    let proof_found = proof_entry.is_some();
    let matching_entry_seq = proof_entry.map(|e| e.seq);

    CheckProofResult {
        proposed_command: proposed_command.to_string(),
        proof_found,
        matching_entry_seq,
        detected_pattern: Some(pattern.label.clone()),
        cost_estimate_secs: Some(pattern.cost_estimate_secs),
        required_proof_steps: if proof_found {
            vec![]
        } else {
            pattern.proof_steps.clone()
        },
        proof_keywords: pattern.proof_keywords.clone(),
    }
}

/// Evaluate an agent message for verification triggers.
///
/// `workspace` is the git working directory used for git and file verifications.
/// If `context_remote` / `context_branch` / `context_file_path` are provided,
/// they override the defaults extracted from the message.
pub fn evaluate_message(
    message: &str,
    workspace: &Path,
    context_remote: Option<&str>,
    context_branch: Option<&str>,
    context_file_path: Option<&str>,
) -> TriggerResult {
    let message_lower = message.to_lowercase();

    // Check for success claims
    let has_success_claim = SUCCESS_KEYWORDS.iter().any(|kw| message_lower.contains(kw));

    if !has_success_claim {
        return TriggerResult {
            triggered: false,
            trigger_type: TriggerType::VerificationRequired,
            reason: "No success claim detected".to_string(),
            requires_retry: false,
            retry_prompt: None,
            evidence_verified: false,
            claims: vec![],
            verifications: vec![],
        };
    }

    info!("Success claim detected in message");

    // Route to specific verifiers based on keywords
    if message_lower.contains("push") {
        return verify_git_push_claim(message, workspace, context_remote, context_branch);
    }

    if message_lower.contains("commit") {
        return verify_git_commit_claim(message, workspace);
    }

    if FILE_KEYWORDS.iter().any(|kw| message_lower.contains(kw)) {
        return verify_file_creation_claim(message, workspace, context_file_path);
    }

    // Generic success claim — no verifiable evidence
    TriggerResult {
        triggered: true,
        trigger_type: TriggerType::VerificationRequired,
        reason: "Success claimed but no verifiable evidence provided".to_string(),
        requires_retry: true,
        retry_prompt: Some(
            "You claimed success but did not provide verifiable evidence. \
             Please provide specific evidence such as:\n\
             - Commit hash for git operations\n\
             - File path for file operations\n\
             - Command output for system operations"
                .to_string(),
        ),
        evidence_verified: false,
        claims: vec![Claim {
            claim_type: "generic_success".to_string(),
            description: "Success claimed without specific evidence".to_string(),
            extracted_evidence: None,
        }],
        verifications: vec![],
    }
}

// ---------------------------------------------------------------------------
// Specific claim verifiers
// ---------------------------------------------------------------------------

fn verify_git_push_claim(
    message: &str,
    workspace: &Path,
    context_remote: Option<&str>,
    context_branch: Option<&str>,
) -> TriggerResult {
    let commit_hash = COMMIT_HASH_RE.find(message).map(|m| m.as_str().to_string());

    let claim = Claim {
        claim_type: "git_push".to_string(),
        description: "Agent claims to have pushed code".to_string(),
        extracted_evidence: commit_hash.clone(),
    };

    let Some(hash) = commit_hash else {
        return TriggerResult {
            triggered: true,
            trigger_type: TriggerType::VerificationRequired,
            reason: "Git push claimed but no commit hash provided".to_string(),
            requires_retry: true,
            retry_prompt: Some(
                "You claimed to push code but did not provide the commit hash. \
                 Please run 'git rev-parse HEAD' and provide the exact commit hash."
                    .to_string(),
            ),
            evidence_verified: false,
            claims: vec![claim],
            verifications: vec![],
        };
    };

    let remote = context_remote.unwrap_or("origin");
    let branch = context_branch.unwrap_or("main");

    match git::verify_push(workspace, remote, branch, &hash) {
        Ok(_) => {
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: true,
                error_message: None,
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git push verified: {hash} on {remote}/{branch}"),
                requires_retry: false,
                retry_prompt: None,
                evidence_verified: true,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
        Err(EvidenceError::Fabrication(msg)) => {
            warn!("Git push fabrication detected: {msg}");
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: false,
                error_message: Some(msg.clone()),
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git push verification FAILED: {msg}"),
                requires_retry: true,
                retry_prompt: Some(format!(
                    "You claimed to push commit {hash} to {remote}/{branch}, \
                     but the system cannot verify it. The remote shows a different commit. \
                     Please check the error and fix the issue."
                )),
                evidence_verified: false,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
        Err(e) => {
            warn!("Git push verification error: {e}");
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: false,
                error_message: Some(e.to_string()),
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git push verification error: {e}"),
                requires_retry: true,
                retry_prompt: Some(format!(
                    "Could not verify the git push: {e}. \
                     Please check your network connection and try again."
                )),
                evidence_verified: false,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
    }
}

fn verify_git_commit_claim(message: &str, workspace: &Path) -> TriggerResult {
    let commit_hash = COMMIT_HASH_RE.find(message).map(|m| m.as_str().to_string());

    let claim = Claim {
        claim_type: "git_commit".to_string(),
        description: "Agent claims to have committed code".to_string(),
        extracted_evidence: commit_hash.clone(),
    };

    let Some(hash) = commit_hash else {
        return TriggerResult {
            triggered: true,
            trigger_type: TriggerType::VerificationRequired,
            reason: "Git commit claimed but no commit hash found".to_string(),
            requires_retry: true,
            retry_prompt: Some(
                "You claimed to commit code but did not provide the commit hash. \
                 Please provide the exact commit hash from the git commit output."
                    .to_string(),
            ),
            evidence_verified: false,
            claims: vec![claim],
            verifications: vec![],
        };
    };

    match git::verify_commit(workspace, &hash) {
        Ok(_details) => {
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: true,
                error_message: None,
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git commit verified: {hash}"),
                requires_retry: false,
                retry_prompt: None,
                evidence_verified: true,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
        Err(EvidenceError::Fabrication(msg)) => {
            warn!("Git commit fabrication detected: {msg}");
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: false,
                error_message: Some(msg.clone()),
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git commit verification FAILED: {msg}"),
                requires_retry: true,
                retry_prompt: Some(format!(
                    "You claimed commit {hash} exists, but the system \
                     cannot find it in the git log. Please verify the commit hash \
                     and try again."
                )),
                evidence_verified: false,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
        Err(e) => {
            warn!("Git commit verification error: {e}");
            let verification = ClaimVerification {
                claim: claim.clone(),
                verified: false,
                error_message: Some(e.to_string()),
            };
            TriggerResult {
                triggered: true,
                trigger_type: TriggerType::VerificationRequired,
                reason: format!("Git commit verification error: {e}"),
                requires_retry: true,
                retry_prompt: Some(format!("Could not verify the git commit: {e}")),
                evidence_verified: false,
                claims: vec![claim],
                verifications: vec![verification],
            }
        }
    }
}

fn verify_file_creation_claim(
    _message: &str,
    workspace: &Path,
    context_file_path: Option<&str>,
) -> TriggerResult {
    let claim = Claim {
        claim_type: "file_creation".to_string(),
        description: "Agent claims to have created/modified a file".to_string(),
        extracted_evidence: context_file_path.map(|s| s.to_string()),
    };

    let Some(file_path_str) = context_file_path else {
        return TriggerResult {
            triggered: true,
            trigger_type: TriggerType::VerificationRequired,
            reason: "File creation claimed but no file path provided".to_string(),
            requires_retry: true,
            retry_prompt: Some(
                "You claimed to create/modify a file but did not specify which file. \
                 Please provide the exact file path."
                    .to_string(),
            ),
            evidence_verified: false,
            claims: vec![claim],
            verifications: vec![],
        };
    };

    // Resolve path against workspace
    let file_path = {
        let p = Path::new(file_path_str);
        if p.is_absolute() {
            p.to_path_buf()
        } else {
            workspace.join(p)
        }
    };

    if !file_path.exists() {
        let verification = ClaimVerification {
            claim: claim.clone(),
            verified: false,
            error_message: Some(format!("File {} does not exist", file_path.display())),
        };
        return TriggerResult {
            triggered: true,
            trigger_type: TriggerType::VerificationRequired,
            reason: format!("File verification FAILED: {} does not exist", file_path_str),
            requires_retry: true,
            retry_prompt: Some(format!(
                "You claimed to create/modify {file_path_str}, but the file \
                 does not exist. Please check the file path and try again."
            )),
            evidence_verified: false,
            claims: vec![claim],
            verifications: vec![verification],
        };
    }

    // File exists — compute hash for evidence
    let hash = sha256_file(&file_path).ok();
    let verification = ClaimVerification {
        claim: claim.clone(),
        verified: true,
        error_message: None,
    };

    let reason = if let Some(ref h) = hash {
        format!("File verified: {file_path_str} (sha256: {h})")
    } else {
        format!("File verified: {file_path_str}")
    };

    TriggerResult {
        triggered: true,
        trigger_type: TriggerType::VerificationRequired,
        reason,
        requires_retry: false,
        retry_prompt: None,
        evidence_verified: true,
        claims: vec![claim],
        verifications: vec![verification],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn test_no_trigger_on_neutral() {
        let result = evaluate_message("The file was read", &std::env::temp_dir(), None, None, None);
        assert!(!result.triggered);
        assert!(!result.evidence_verified);
        assert!(result.claims.is_empty());
    }

    #[test]
    fn test_trigger_on_success_keyword() {
        let result = evaluate_message(
            "Successfully deployed the application",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
        assert!(result.requires_retry); // generic success, no specific evidence
    }

    #[test]
    fn test_case_insensitive_keywords() {
        let result = evaluate_message(
            "SUCCESSFULLY COMPLETED the task",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
    }

    #[test]
    fn test_extract_commit_hash_in_push_claim() {
        // This will fail verification (no real git repo at /tmp), but it should
        // extract the hash and attempt verification
        let result = evaluate_message(
            "Successfully pushed abc1234 to origin/main",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
        assert_eq!(result.claims.len(), 1);
        assert_eq!(result.claims[0].claim_type, "git_push");
        assert_eq!(
            result.claims[0].extracted_evidence,
            Some("abc1234".to_string())
        );
    }

    fn legacy_outcome(command: &str) -> CommandOutcome {
        serde_json::from_value(serde_json::json!({
            "command": command, "exit_code": 0, "stdout": "", "stderr": "",
            "elapsed_ms": 0, "verified": true, "evidence_type": "command_attest"
        }))
        .unwrap()
    }

    #[test]
    fn proof_matching_peels_wrappers_and_global_options() {
        for (command, keyword) in [
            ("timeout 600 cargo test", "cargo test"),
            (
                "timeout -k 5 --preserve-status 600 cargo test",
                "cargo test",
            ),
            ("nice -n 10 cargo check", "cargo check"),
            ("nice -5 cargo check", "cargo check"),
            ("sudo -u ci -E cargo check", "cargo check"),
            ("command -p cargo check", "cargo check"),
            ("nohup cargo test", "cargo test"),
            ("env RUST_LOG=x cargo check", "cargo check"),
            ("cargo +nightly check", "cargo check"),
            ("cargo -q --config x=1 check --workspace", "cargo check"),
            ("/usr/bin/Cargo Check", "cargo check"),
            ("make -C core test", "make test"),
            ("make -j 4 check", "make check"),
            ("docker compose ps", "docker-compose ps"),
            (
                "docker --context ci compose -f a.yml ps",
                "docker-compose ps",
            ),
            ("psql -h db.internal -U app -c 'select 1'", "psql"),
            ("pg_dump -h db -d app", "pg_dump"),
        ] {
            assert!(
                proof_matches(&legacy_outcome(command), keyword),
                "{command} should prove {keyword}"
            );
        }
    }

    #[test]
    fn proof_matching_rejects_help_dry_runs_and_other_programs() {
        for (command, keyword) in [
            ("echo 'cargo check'", "cargo check"),
            ("cargo check --help", "cargo check"),
            ("cargo -h check", "cargo check"),
            ("timeout 5 cargo test -V", "cargo test"),
            ("make -n test", "make test"),
            ("make --dry-run check", "make check"),
            ("psql --version", "psql"),
            ("psql -V", "psql"),
            ("cargo check -qh", "cargo check"),
            ("rustc -vV", "rustc"),
            ("make -sn test", "make test"),
            ("psql -XV", "psql"),
            ("nice --help cargo check", "cargo check"),
            ("nohup --help cargo test", "cargo test"),
            ("sudo -l cargo check", "cargo check"),
            ("command -v cargo check", "cargo check"),
            ("timeout --help cargo test", "cargo test"),
            ("make -i test", "make test"),
            ("make -ki test", "make test"),
            ("make --ignore-errors check", "make check"),
            ("env -S 'cargo check'", "cargo check"),
            ("cargo build", "cargo check"),
            ("docker ps", "docker-compose ps"),
        ] {
            assert!(
                !proof_matches(&legacy_outcome(command), keyword),
                "{command} must not prove {keyword}"
            );
        }
    }

    #[test]
    fn test_commit_claim_no_hash() {
        let result = evaluate_message(
            "Successfully committed the changes",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
        assert!(result.requires_retry);
        assert!(result.reason.contains("no commit hash"));
    }

    #[test]
    fn test_verify_file_claim_existing() {
        let dir = crate::test_scratch::unique("litatoli_hitl_test_file");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("test.txt");
        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);

        let result = evaluate_message(
            "Successfully created the file",
            &dir,
            None,
            None,
            Some("test.txt"),
        );
        assert!(result.triggered);
        assert!(result.evidence_verified);
        assert!(!result.requires_retry);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_verify_file_claim_missing() {
        let result = evaluate_message(
            "Successfully created the config file",
            &std::env::temp_dir(),
            None,
            None,
            Some("/nonexistent/path/file.txt"),
        );
        assert!(result.triggered);
        assert!(!result.evidence_verified);
        assert!(result.requires_retry);
    }

    #[test]
    fn test_file_claim_no_path() {
        let result = evaluate_message(
            "Successfully saved the document",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
        assert!(result.requires_retry);
        assert!(result.reason.contains("no file path"));
    }

    #[test]
    fn test_generic_success_no_evidence() {
        let result = evaluate_message("The task is done", &std::env::temp_dir(), None, None, None);
        assert!(result.triggered);
        assert!(result.requires_retry);
        assert!(!result.evidence_verified);
        assert_eq!(result.claims[0].claim_type, "generic_success");
    }

    #[test]
    fn test_push_claim_no_hash() {
        let result = evaluate_message(
            "Successfully pushed to remote",
            &std::env::temp_dir(),
            None,
            None,
            None,
        );
        assert!(result.triggered);
        assert!(result.requires_retry);
        assert!(result.reason.contains("no commit hash"));
    }

    // -----------------------------------------------------------------------
    // Hypothesis gate tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_hypothesis_no_costly_pattern() {
        let result = evaluate_hypothesis("files are correct", "grep -r TODO src/", None);
        assert!(!result.action_blocked);
        assert!(result.required_proof_steps.is_empty());
        assert!(result.detected_pattern.is_none());
        assert!(result.cost_estimate_secs.is_none());
    }

    #[test]
    fn test_hypothesis_maturin_no_log() {
        let result = evaluate_hypothesis(
            "the Rust bindings compile",
            "maturin develop --release",
            None,
        );
        assert!(result.action_blocked);
        assert_eq!(result.detected_pattern, Some("maturin-develop".to_string()));
        assert_eq!(result.cost_estimate_secs, Some(90));
        assert!(!result.required_proof_steps.is_empty());
    }

    #[test]
    fn test_hypothesis_cargo_build_no_log() {
        let result = evaluate_hypothesis("the workspace compiles", "cargo build --workspace", None);
        assert!(result.action_blocked);
        assert_eq!(result.detected_pattern, Some("cargo-build".to_string()));
    }

    #[test]
    fn test_hypothesis_db_recreate_no_log() {
        let result = evaluate_hypothesis("the database is stale", "dropdb staging_db", None);
        assert!(result.action_blocked);
        assert!(result
            .detected_pattern
            .as_deref()
            .unwrap()
            .contains("db-recreate"));
    }

    #[test]
    fn test_hypothesis_proven_by_log() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_hyp_proven");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        // Write a passing cargo test entry
        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo test decompose",
                "exit_code": 0,
                "stdout": "test result: ok",
                "stderr": "",
                "elapsed_ms": 1200,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        let result = evaluate_hypothesis(
            "the decompose function works",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(!result.action_blocked);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_hypothesis_failed_log_does_not_prove() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_hyp_failed");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        // Write a failing cargo test entry
        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo test decompose",
                "exit_code": 1,
                "stdout": "test result: FAILED",
                "stderr": "assertion failed",
                "elapsed_ms": 800,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        let result = evaluate_hypothesis(
            "the decompose function works",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(result.action_blocked);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_hypothesis_retry_prompt_is_numbered() {
        let result = evaluate_hypothesis("bindings compile", "maturin develop", None);
        assert!(result.action_blocked);
        let prompt = result.retry_prompt.as_ref().unwrap();
        assert!(
            prompt.contains("1."),
            "retry_prompt should contain numbered steps"
        );
    }

    #[test]
    fn test_hypothesis_cargo_compile_no_log() {
        let result = evaluate_hypothesis("the crate compiles", "cargo compile --workspace", None);
        assert!(result.action_blocked);
        assert_eq!(result.detected_pattern, Some("cargo-compile".to_string()));
        assert_eq!(result.cost_estimate_secs, Some(60));
    }

    #[test]
    fn test_hypothesis_make_compile_no_log() {
        let result = evaluate_hypothesis("everything compiles", "make compile", None);
        assert!(result.action_blocked);
        assert_eq!(result.detected_pattern, Some("make-compile".to_string()));
    }

    #[test]
    fn test_hypothesis_recreate_non_db_not_blocked() {
        // Generic "recreate" in a non-DB context should NOT be blocked
        let result = evaluate_hypothesis(
            "fixtures are stale",
            "python scripts/recreate_fixtures.py",
            None,
        );
        assert!(
            !result.action_blocked,
            "non-DB recreate should not be blocked"
        );
    }

    #[test]
    fn test_hypothesis_proven_by_non_keyword_command_outcome() {
        crate::hasher::ensure_test_signing_key();
        // A passing CommandOutcome that is NOT semantically related to the
        // costly action should NOT count as proof (e.g. "echo hello" does not
        // prove that "cargo build" will succeed).
        let dir = crate::test_scratch::unique("litatoli_hyp_nonkw");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "echo hello world",
                "exit_code": 0,
                "stdout": "hello world",
                "stderr": "",
                "elapsed_ms": 5,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        let result = evaluate_hypothesis(
            "the build works",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(
            result.action_blocked,
            "unrelated passing command should not count as proof"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // Chain-integrity regression tests for hypothesis gating
    // -----------------------------------------------------------------------

    #[test]
    fn test_hypothesis_tampered_log_does_not_satisfy_proof() {
        crate::hasher::ensure_test_signing_key();
        // A valid proof entry whose payload has been tampered with after
        // writing must NOT unblock a costly action.
        let dir = crate::test_scratch::unique("litatoli_hyp_tamper");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo test decompose",
                "exit_code": 0,
                "stdout": "test result: ok",
                "stderr": "",
                "elapsed_ms": 500,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        // Tamper with the log file (flip exit_code to look like success text)
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let tampered = contents.replace("cargo test decompose", "cargo test TAMPERED");
        std::fs::write(&log_path, tampered).unwrap();

        let result = evaluate_hypothesis(
            "the decompose function works",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(
            result.action_blocked,
            "tampered evidence log must not satisfy proof"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_hypothesis_deleted_entry_breaks_chain_proof() {
        crate::hasher::ensure_test_signing_key();
        // If the first entry is deleted, subsequent entries have broken chain
        // linkage and must not count as proof.
        let dir = crate::test_scratch::unique("litatoli_hyp_delete_chain");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        // Entry 1: unrelated
        log.append_evidence("info", serde_json::json!({"msg": "started"}))
            .unwrap();
        // Entry 2: valid proof
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo check --workspace",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "elapsed_ms": 300,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        // Delete entry 1 — entry 2's prev_hash now dangles
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let lines: Vec<&str> = contents.lines().collect();
        std::fs::write(&log_path, format!("{}\n", lines[1])).unwrap();

        let result = evaluate_hypothesis(
            "workspace compiles",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(
            result.action_blocked,
            "proof in a chain-broken log must not unblock the action"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_hypothesis_wrong_key_log_does_not_satisfy_proof() {
        crate::hasher::ensure_test_signing_key();
        // Entries signed with a different key must be rejected entirely.
        let dir = crate::test_scratch::unique("litatoli_hyp_wrongkey");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        // Write with an explicit foreign key
        let foreign_key = crate::hasher::SigningKey::from_bytes([0xFF; 32]);
        let mut log =
            crate::evidence_log::AppendOnlyLog::open_with_key(&log_path, foreign_key).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo check --workspace",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "elapsed_ms": 100,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        // evaluate_hypothesis loads the *real* key (from env/file) which
        // differs from the foreign key → chain validation fails.
        let result = evaluate_hypothesis(
            "workspace compiles",
            "cargo build --workspace",
            Some(&log_path),
        );
        assert!(
            result.action_blocked,
            "entries signed with a foreign key must not satisfy proof"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // check_proof tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_check_proof_no_pattern_match() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_cp_no_pattern");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");
        // Create empty log
        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence("info", serde_json::json!({"msg": "init"}))
            .unwrap();

        let result = check_proof("echo hello", &log_path);
        assert!(result.proof_found, "non-costly command needs no proof");
        assert!(result.detected_pattern.is_none());
        assert!(result.required_proof_steps.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_check_proof_no_proof_in_log() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_cp_no_proof");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");
        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence("info", serde_json::json!({"msg": "init"}))
            .unwrap();

        let result = check_proof("cargo build --release", &log_path);
        assert!(!result.proof_found);
        assert_eq!(
            result.detected_pattern,
            Some("cargo-build-release".to_string())
        );
        assert_eq!(result.cost_estimate_secs, Some(180));
        assert!(!result.required_proof_steps.is_empty());
        assert!(!result.proof_keywords.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_check_proof_with_valid_proof() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_cp_valid");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo check --workspace",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "elapsed_ms": 300,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        let result = check_proof("cargo build --release", &log_path);
        assert!(result.proof_found);
        assert_eq!(result.matching_entry_seq, Some(1));
        assert!(result.required_proof_steps.is_empty());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_check_proof_tampered_log_no_proof() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_cp_tamper");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");

        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "cargo check --workspace",
                "exit_code": 0,
                "stdout": "",
                "stderr": "",
                "elapsed_ms": 300,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        // Tamper the log
        let contents = std::fs::read_to_string(&log_path).unwrap();
        let tampered = contents.replace("cargo check", "TAMPERED");
        std::fs::write(&log_path, tampered).unwrap();

        let result = check_proof("cargo build --release", &log_path);
        assert!(!result.proof_found, "tampered log must not satisfy proof");

        std::fs::remove_dir_all(&dir).ok();
    }

    // -----------------------------------------------------------------------
    // list_patterns tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_list_patterns_returns_all_builtin() {
        let patterns = list_patterns();
        assert!(!patterns.is_empty());
        // Verify known patterns exist
        assert!(patterns.iter().any(|p| p.label == "maturin-develop"));
        assert!(patterns.iter().any(|p| p.label == "cargo-build-release"));
        assert!(patterns.iter().any(|p| p.label == "db-recreate"));
        // Verify all fields are populated
        for p in &patterns {
            assert!(!p.label.is_empty());
            assert!(!p.substring.is_empty());
            assert!(p.cost_estimate_secs > 0);
            assert!(!p.proof_steps.is_empty());
            assert!(!p.proof_keywords.is_empty());
        }
    }

    // -----------------------------------------------------------------------
    // load_patterns_from_file + custom pattern tests
    // -----------------------------------------------------------------------

    #[test]
    fn test_load_patterns_custom_append() {
        let dir = crate::test_scratch::unique("litatoli_patterns_append");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("custom.toml");

        std::fs::write(
            &toml_path,
            r#"
[[patterns]]
label = "terraform-apply"
substring = "terraform apply"
cost_estimate_secs = 120
proof_steps = ["terraform plan"]
proof_keywords = ["terraform plan", "terraform validate"]
"#,
        )
        .unwrap();

        let patterns = load_patterns_from_file(&toml_path).unwrap();
        // Should have all built-in + the new one
        let builtin_count = list_patterns().len();
        assert_eq!(patterns.len(), builtin_count + 1);
        assert!(patterns.iter().any(|p| p.label == "terraform-apply"));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_load_patterns_custom_override() {
        let dir = crate::test_scratch::unique("litatoli_patterns_override");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("override.toml");

        // Override the maturin-develop pattern with different cost
        std::fs::write(
            &toml_path,
            r#"
[[patterns]]
label = "maturin-develop"
substring = "maturin develop"
cost_estimate_secs = 999
proof_steps = ["custom step"]
proof_keywords = ["custom keyword"]
"#,
        )
        .unwrap();

        let patterns = load_patterns_from_file(&toml_path).unwrap();
        let builtin_count = list_patterns().len();
        // Same count (replaced, not appended)
        assert_eq!(patterns.len(), builtin_count);
        let maturin = patterns
            .iter()
            .find(|p| p.label == "maturin-develop")
            .unwrap();
        assert_eq!(maturin.cost_estimate_secs, 999);
        assert_eq!(maturin.proof_steps, vec!["custom step"]);

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_load_patterns_invalid_toml() {
        let dir = crate::test_scratch::unique("litatoli_patterns_invalid");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("bad.toml");
        std::fs::write(&toml_path, "this is not valid toml {{{").unwrap();

        let result = load_patterns_from_file(&toml_path);
        assert!(result.is_err());

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_check_proof_with_custom_patterns() {
        crate::hasher::ensure_test_signing_key();
        let dir = crate::test_scratch::unique("litatoli_cp_custom");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let log_path = dir.join("evidence.jsonl");
        let toml_path = dir.join("custom.toml");

        std::fs::write(
            &toml_path,
            r#"
[[patterns]]
label = "terraform-apply"
substring = "terraform apply"
cost_estimate_secs = 120
proof_steps = ["terraform plan"]
proof_keywords = ["terraform plan"]
"#,
        )
        .unwrap();

        // Log with a terraform plan proof
        let mut log = crate::evidence_log::AppendOnlyLog::open(&log_path).unwrap();
        log.append_evidence(
            "command_run",
            serde_json::json!({
                "command": "terraform plan -out=plan.tfplan",
                "exit_code": 0,
                "stdout": "Plan: 3 to add",
                "stderr": "",
                "elapsed_ms": 5000,
                "verified": true,
                "evidence_type": "command_run"
            }),
        )
        .unwrap();

        let patterns = load_patterns_from_file(&toml_path).unwrap();
        let result = check_proof_with_patterns("terraform apply", &log_path, &patterns);
        assert!(result.proof_found);
        assert_eq!(result.detected_pattern, Some("terraform-apply".to_string()));

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn test_evaluate_hypothesis_with_custom_patterns() {
        let dir = crate::test_scratch::unique("litatoli_hyp_custom");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let toml_path = dir.join("custom.toml");

        std::fs::write(
            &toml_path,
            r#"
[[patterns]]
label = "npm-publish"
substring = "npm publish"
cost_estimate_secs = 30
proof_steps = ["npm test"]
proof_keywords = ["npm test", "npm run test"]
"#,
        )
        .unwrap();

        let patterns = load_patterns_from_file(&toml_path).unwrap();
        let result =
            evaluate_hypothesis_with_patterns("package is ready", "npm publish", None, &patterns);
        assert!(result.action_blocked);
        assert_eq!(result.detected_pattern, Some("npm-publish".to_string()));
        assert_eq!(result.cost_estimate_secs, Some(30));

        std::fs::remove_dir_all(&dir).ok();
    }
}
