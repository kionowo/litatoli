//! The CLI raises most of the product's `Finding.reason` codes, and the CLI's
//! JSON report is where a caller reads them. The list lives in the core crate;
//! this holds the CLI's own source to it.

use litatoli_core::reason_contract::{codes_raised_in, unpublished_under, PUBLISHED};

#[test]
fn every_code_raised_in_the_cli_is_published() {
    // The failure this catches: a new refusal ships with a code nobody wrote
    // down, so the gate that reads the report branches on a set that is
    // already incomplete — and learns about the new code from a build that
    // went green when it should not have.
    let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src");
    let missing = unpublished_under(&dir);
    assert!(
        missing.is_empty(),
        "raised but not in PUBLISHED: {missing:?}"
    );
}

#[test]
fn the_cli_raises_codes_the_scan_can_see() {
    // A scanner that quietly stops matching passes forever. The CLI is where
    // most of the vocabulary is raised, so an empty result here means the scan
    // broke, not that the CLI stopped refusing anything.
    let main = std::fs::read_to_string(
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("src/main.rs"),
    )
    .expect("cli/src/main.rs");
    let found = codes_raised_in(&main);
    assert!(
        found.len() >= 10,
        "the scan found {found:?}; it has stopped working"
    );
    for code in &found {
        assert!(
            PUBLISHED.contains(&code.as_str()),
            "{code:?} is not published"
        );
    }
}
