//! `attest-package` and `compare-package` — the two commands over an
//! application package.
//!
//! A HAP or an APK is a ZIP, and a ZIP stamps a date on every entry, so two
//! builds of one unchanged source are two different files. These commands
//! answer the question the file hash cannot: is the payload the same?

use std::path::{Path, PathBuf};
use std::process::ExitCode;

use litatoli_core::app_package::{self, Level, PackageAttestation, Verdict};
use litatoli_core::types::{Finding, SpecEntry, VerifyReport};

/// How much of the package to read. Mirrors [`Level`] without putting clap in
/// the core crate.
#[derive(Debug, Clone, Copy, PartialEq, Eq, clap::ValueEnum)]
pub enum LevelArg {
    /// Read the tail only: which package, which version, which SDK built it.
    Identity,
    /// Read the central directory. Can prove a difference, never an identity.
    Inventory,
    /// Read every entry's bytes. The only level that proves an identity.
    Content,
}

impl From<LevelArg> for Level {
    fn from(l: LevelArg) -> Self {
        match l {
            LevelArg::Identity => Level::Identity,
            LevelArg::Inventory => Level::Inventory,
            LevelArg::Content => Level::Content,
        }
    }
}

fn spec_id(prefix: &str, path: &Path) -> String {
    format!(
        "{prefix}:{}",
        path.file_name().unwrap_or_default().to_string_lossy()
    )
}

fn print(report: &VerifyReport) {
    match serde_json::to_string_pretty(report) {
        Ok(json) => outln!("{json}"),
        Err(e) => eprintln!("Error serializing report: {e}"),
    }
}

fn refused(id: String, f: Finding) -> VerifyReport {
    VerifyReport {
        overall_ok: false,
        specs: Some(vec![SpecEntry {
            id,
            ok: false,
            findings: Some(vec![f]),
        }]),
        metrics: None,
    }
}

/// Read one package, report it, and optionally seal it into the evidence log.
pub fn handle_attest(path: PathBuf, level: LevelArg, log_file: Option<PathBuf>) -> ExitCode {
    let id = spec_id("attest-package", &path);
    let attestation = match app_package::attest(&path, level.into()) {
        Ok(a) => a,
        Err(r) => {
            print(&refused(id, r.into()));
            return ExitCode::from(2);
        }
    };

    if let Some(log_path) = log_file {
        let mut log = match crate::open_log_for_writing(&log_path) {
            Ok(l) => l,
            Err(e) => {
                print(&refused(
                    id,
                    Finding::new(
                        "input_unreadable",
                        format!("cannot open the evidence log '{}': {e}", log_path.display()),
                    ),
                ));
                return ExitCode::from(2);
            }
        };
        let payload = serde_json::to_value(&attestation).unwrap_or_default();
        if let Err(e) = log.append_evidence("app_package", payload) {
            print(&refused(
                id,
                Finding::new(
                    "input_unreadable",
                    format!("cannot append to '{}': {e}", log_path.display()),
                ),
            ));
            return ExitCode::from(2);
        }
    }

    let ok = attestation.consistent();
    print(&VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id,
            ok,
            findings: if ok {
                None
            } else {
                Some(attestation.findings.clone())
            },
        }]),
        metrics: Some(serde_json::to_value(&attestation).unwrap_or_default()),
    });
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// Compare two packages and say, with the level that settled it, whether their
/// payloads are the same.
///
/// Exit 0 only on [`Verdict::Matched`]. An inventory-level run that finds
/// nothing different exits non-zero on purpose: it has not established
/// identity, and a gate that treated it as a pass would be reading a check that
/// never looked.
pub fn handle_compare(left: PathBuf, right: PathBuf, level: LevelArg) -> ExitCode {
    let id = format!(
        "compare-package:{}",
        [&left, &right]
            .iter()
            .map(|p| p.file_name().unwrap_or_default().to_string_lossy())
            .collect::<Vec<_>>()
            .join("..")
    );

    let read = |p: &Path| app_package::attest(p, level.into());
    let (a, b) = match (read(&left), read(&right)) {
        (Ok(a), Ok(b)) => (a, b),
        (Err(r), _) | (_, Err(r)) => {
            print(&refused(id, r.into()));
            return ExitCode::from(2);
        }
    };

    let c = app_package::compare(&a, &b);
    let finding = match c.verdict {
        Verdict::Matched => None,
        Verdict::Diverged => Some(Finding::new(
            "package_diverged",
            c.reason
                .clone()
                .unwrap_or_else(|| "the payloads differ".into()),
        )),
        Verdict::NoDifferenceFound => Some(Finding::new(
            "package_identity_unproven",
            c.reason.clone().unwrap_or_default(),
        )),
        Verdict::NotAttempted => Some(Finding::new(
            "verification_errored",
            c.reason.clone().unwrap_or_default(),
        )),
    };

    let ok = finding.is_none();
    print(&VerifyReport {
        overall_ok: ok,
        specs: Some(vec![SpecEntry {
            id,
            ok,
            findings: finding.map(|f| vec![f]),
        }]),
        metrics: Some(serde_json::json!({
            "comparison": c,
            "left": summary(&a),
            "right": summary(&b),
        })),
    });
    if ok {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

/// The fields a reader of a comparison needs, without repeating both
/// attestations in full.
fn summary(a: &PackageAttestation) -> serde_json::Value {
    serde_json::json!({
        "format": a.format,
        "file_digest": a.file_digest,
        "inventory_digest": a.inventory_digest,
        "content_digest": a.content_digest,
        "entry_count": a.entry_count,
        "signed": a.signed,
        "identity": a.identity,
    })
}
