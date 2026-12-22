//! Filesystem snapshot and diff utilities.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use crate::hasher::sha256_file;
use crate::types::FsDiff;

/// Walk a directory recursively and return a map of relative path → SHA-256 hash.
pub fn snapshot_dir(path: &Path) -> BTreeMap<PathBuf, String> {
    let mut map = BTreeMap::new();
    if !path.is_dir() {
        return map;
    }
    collect_entries(path, path, &mut map);
    map
}

fn collect_entries(root: &Path, current: &Path, map: &mut BTreeMap<PathBuf, String>) {
    let entries = match std::fs::read_dir(current) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        // Skip symlinks to avoid loops and escaping the watched directory
        if path.symlink_metadata().map_or(true, |m| m.is_symlink()) {
            continue;
        }
        if path.is_dir() {
            collect_entries(root, &path, map);
        } else if path.is_file() {
            if let Ok(hash) = sha256_file(&path) {
                let rel = path.strip_prefix(root).unwrap_or(&path).to_path_buf();
                map.insert(rel, hash);
            }
        }
    }
}

/// Compute the diff between two snapshots.
pub fn diff_snapshots(
    before: &BTreeMap<PathBuf, String>,
    after: &BTreeMap<PathBuf, String>,
) -> FsDiff {
    let mut added = Vec::new();
    let mut modified = Vec::new();
    let mut removed = Vec::new();

    for (path, hash) in after {
        match before.get(path) {
            Some(old_hash) if old_hash != hash => {
                modified.push(path.display().to_string());
            }
            None => {
                added.push(path.display().to_string());
            }
            _ => {}
        }
    }

    for path in before.keys() {
        if !after.contains_key(path) {
            removed.push(path.display().to_string());
        }
    }

    FsDiff {
        added,
        modified,
        removed,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn snapshot_and_diff() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_fsmon");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();

        // Create a file
        let mut f = std::fs::File::create(dir.join("a.txt")).unwrap();
        f.write_all(b"hello").unwrap();
        drop(f);

        let snap1 = snapshot_dir(&dir);
        assert_eq!(snap1.len(), 1);

        // Add another file and modify the first
        let mut f = std::fs::File::create(dir.join("b.txt")).unwrap();
        f.write_all(b"world").unwrap();
        drop(f);
        let mut f = std::fs::File::create(dir.join("a.txt")).unwrap();
        f.write_all(b"changed").unwrap();
        drop(f);

        let snap2 = snapshot_dir(&dir);
        let diff = diff_snapshots(&snap1, &snap2);

        assert_eq!(diff.added.len(), 1);
        assert_eq!(diff.modified.len(), 1);
        assert_eq!(diff.removed.len(), 0);

        std::fs::remove_dir_all(&dir).ok();
    }
}
