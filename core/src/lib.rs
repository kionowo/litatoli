//! Core library for the Litatoli Evidence Engine.
//!
//! Provides cryptographic verification, filesystem monitoring, network activity
//! monitoring, secure command execution, and append-only evidence logging for
//! AI agent orchestration.

// BUSL-1.1 (see LICENSE). The managed service is not part of this repository.

pub mod app_package;
pub mod batch;
pub mod command_words;
pub mod db_verifier;
pub mod evidence_log;
// Runs a command in its own process tree — a process group on Unix, a Job
// Object on Windows — and ends the whole tree on timeout.
pub mod executor;
pub mod fs_monitor;
pub mod git;
pub mod gm;
pub mod hasher;
pub mod hitl_triggers;
pub mod merkle;
pub mod net_monitor;
pub mod reason_contract;
pub mod rekor;
pub mod secure_shell;
#[cfg(test)]
pub(crate) mod test_scratch;
pub mod trust;
pub mod types;
pub mod utils;
pub mod verify;
pub mod witness;

pub use hasher::{Ed25519SigningKey, ALGORITHM_ED25519};
pub use hitl_triggers::{
    check_proof, check_proof_with_patterns, evaluate_hypothesis, evaluate_hypothesis_with_patterns,
    list_patterns, load_patterns_from_file, PatternInfo,
};
pub use merkle::{merkle_root, CheckpointPayload};
pub use trust::{KeyRegistryPayload, SignedKeyRegistry, SignerKey, TrustError};
pub use types::{CheckProofResult, HypothesisResult, Rfc3161Timestamp};
pub use verify::{verify_chain, verify_ed25519_only, ChainReport, TrustPolicy};
