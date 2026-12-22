//! Per-run scratch paths for tests.
//!
//! Every test that touches the filesystem used a fixed name under `/tmp`. That
//! is fine until two copies of the suite run at once — and one tool runs six:
//! `cargo mutants -j 6`. Colliding tests then delete each other's directories
//! mid-run and fail for reasons that have nothing to do with the code under
//! test. Under mutation testing that is not merely noise: a collision failure
//! is scored as "the mutant was caught", so the suite reports coverage it does
//! not have.
//!
//! Scoping each path by process id removes the collision. It does not make the
//! tests thread-safe among themselves — that is what distinct names are for.

/// `/tmp/<name>_<pid>` — the same path for the whole run, distinct per process.
///
/// Callers keep their own `remove_dir_all` / `create_dir_all`: a recycled pid
/// must not inherit a previous run's leftovers.
#[cfg(test)]
pub(crate) fn unique(name: &str) -> std::path::PathBuf {
    std::env::temp_dir().join(format!("{name}_{}", std::process::id()))
}

/// [`unique`], emptied and created — whatever was there, file or directory.
#[cfg(test)]
pub(crate) fn dir(name: &str) -> std::path::PathBuf {
    let dir = unique(name);
    let _ = std::fs::remove_dir_all(&dir);
    let _ = std::fs::remove_file(&dir);
    std::fs::create_dir_all(&dir).expect("create the test scratch directory");
    dir
}
