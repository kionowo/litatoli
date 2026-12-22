//! Exercise publication preflight without invoking cargo publish or the network.
// The script runs on Ubuntu only (publish-crates-io.yml). On Windows, `bash`
// resolves to the WSL launcher in System32 before anything on PATH.
#[cfg(unix)]
#[test]
fn manual_and_tag_runs_resolve_the_same_version_before_upload() {
    let repo = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap();
    let dir = std::env::temp_dir().join(format!("litatoli-release-version-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let manifest = dir.join("Cargo.toml");
    let output = dir.join("env");
    let workflow =
        std::fs::read_to_string(repo.join(".github/workflows/publish-crates-io.yml")).unwrap();
    assert!(
        workflow
            .find("run: bash .github/scripts/release-version.sh")
            .unwrap()
            < workflow.find("run: cargo publish").unwrap()
    );
    let resolver = workflow
        .find("run: bash .github/scripts/release-version.sh")
        .unwrap();
    let step = workflow[..resolver].rfind("      - name:").unwrap();
    assert!(
        !workflow[step..resolver].contains("\n        if:"),
        "manual runs must not skip version resolution"
    );
    for (reference, version, ok) in [
        ("refs/heads/main", "0.1.0", true), // workflow_dispatch, real or dry-run
        ("refs/tags/v0.1.0", "0.1.0", true),
        ("refs/tags/v0.2.0", "0.1.0", false),
        ("refs/heads/main", "", false),
        ("refs/heads/main", "bad/version", false),
    ] {
        std::fs::write(
            &manifest,
            format!("[workspace.package]\nversion = \"{version}\"\n"),
        )
        .unwrap();
        std::fs::write(&output, "").unwrap();
        let result = std::process::Command::new("bash")
            .arg(repo.join(".github/scripts/release-version.sh"))
            .arg(&manifest)
            .env("GITHUB_REF", reference)
            .env("GITHUB_ENV", &output)
            .output()
            .unwrap();
        assert_eq!(
            result.status.success(),
            ok,
            "{reference}: {}",
            String::from_utf8_lossy(&result.stderr)
        );
        assert_eq!(
            std::fs::read_to_string(&output).unwrap(),
            if ok { "version=0.1.0\n" } else { "" }
        );
    }
    std::fs::remove_dir_all(dir).unwrap();
}
