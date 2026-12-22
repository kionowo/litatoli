//! Live round-trip against a real Rekor transparency log.
//!
//! Ignored by default (it hits the network and appends to the log). Run against
//! the Sigstore **staging** instance — never production for the write path:
//!
//! ```sh
//! REKOR_LIVE=1 REKOR_URL=https://rekor.sigstage.dev \
//!   cargo test -p litatoli-core --test rekor_live -- --ignored --nocapture
//! ```
//!
//! It drives the exact public API the CLIs use (`rekor::submit`,
//! `rekor::check_freshness`) — this is the real interface, not an internal hook.

use std::time::{SystemTime, UNIX_EPOCH};

use litatoli_core::hasher::Ed25519SigningKey;
use litatoli_core::rekor;
use litatoli_core::witness::Head;

fn staging_url() -> String {
    std::env::var("REKOR_URL").unwrap_or_else(|_| "https://rekor.sigstage.dev".to_string())
}

fn head(workload: &str, seq: u64, pubkey_hex: &str) -> Head {
    Head {
        workload_id: workload.to_string(),
        seq,
        merkle_root: format!("blake3:root{seq}"),
        head_hash: format!("blake3sig{seq}"),
        evidence_pubkey: pubkey_hex.to_string(),
        timestamp: "2026-07-10T00:00:00Z".to_string(),
    }
}

#[test]
#[ignore = "hits the live Rekor staging log; run with REKOR_LIVE=1"]
fn submit_then_detect_rollback_against_staging() {
    if std::env::var("REKOR_LIVE").is_err() {
        eprintln!("skipped: set REKOR_LIVE=1 to run");
        return;
    }
    let url = staging_url();

    // A key we control; the head's evidence_pubkey must match it.
    let mut seed = [0u8; 32];
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    seed[..16].copy_from_slice(&n.to_le_bytes());
    let key = Ed25519SigningKey::from_seed(seed);
    let pk = key.public_key_hex();

    // Unique workload per run so prior runs' entries don't share the anchor.
    let workload = format!("blake3:testwl-{n:x}");
    let lo = head(&workload, 7, &pk);
    let hi = head(&workload, 12, &pk);

    // Publish the older head first, then the newer one.
    let li_lo = rekor::submit(&url, &lo, &key).expect("submit lo");
    let li_hi = rekor::submit(&url, &hi, &key).expect("submit hi");
    eprintln!("submitted lo@logIndex={li_lo} hi@logIndex={li_hi}");
    assert!(li_hi > li_lo, "newer head must get a higher logIndex");

    // Staging's index can lag a few seconds; poll enumerate via check_freshness.
    let mut report = rekor::check_freshness(&url, &hi, None).expect("freshness hi");
    for _ in 0..15 {
        if report.status == "index_head_match_unconfirmed" {
            break;
        }
        std::thread::sleep(std::time::Duration::from_secs(2));
        report = rekor::check_freshness(&url, &hi, None).expect("freshness hi");
    }

    // Rekor proves inclusion in a signed checkpoint, but its search index is
    // unauthenticated: observations remain explicitly inconclusive.
    assert!(
        !report.ok && report.status == "index_head_match_unconfirmed",
        "the included latest head must not be mislabeled fresh: {report:?}"
    );
    let rolled = rekor::check_freshness(&url, &lo, None).expect("freshness lo");
    assert!(
        !rolled.ok && rolled.status == "index_reports_newer_unconfirmed",
        "a later included head may be reported, not certified as rollback: {rolled:?}"
    );
    let ghost = head(&workload, 99, &pk);
    let g = rekor::check_freshness(&url, &ghost, None).expect("freshness ghost");
    assert!(
        !g.ok && g.status == "index_miss_unconfirmed",
        "an index miss must not be mislabeled non-inclusion: {g:?}"
    );

    // Pinning the wrong log id is rejected.
    let wrong = rekor::check_freshness(&url, &hi, Some("deadbeef")).expect("freshness pinned");
    assert!(
        !wrong.ok && wrong.status == "wrong_log",
        "wrong pin should reject: {wrong:?}"
    );

    eprintln!("live rekor round-trip OK: {report:?}");
}

/// Read-only probe against **production** Rekor: our Rust client must reach the
/// prod index endpoint and return `index_empty_unconfirmed` for an unknown
/// workload. An index miss is not proof of non-publication. No writes to prod.
/// Run with:
/// `REKOR_LIVE=1 REKOR_URL=https://rekor.sigstore.dev cargo test -p litatoli-core \
///   --test rekor_live prod_read -- --ignored --nocapture`
#[test]
#[ignore = "read-only probe against live production Rekor; run with REKOR_LIVE=1"]
fn prod_read_is_no_record_for_unknown_workload() {
    if std::env::var("REKOR_LIVE").is_err() {
        eprintln!("skipped: set REKOR_LIVE=1 to run");
        return;
    }
    let url = std::env::var("REKOR_URL").unwrap_or_else(|_| rekor::DEFAULT_REKOR_URL.to_string());
    let n = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let h = head(
        &format!("blake3:never-published-{n:x}"),
        1,
        &"00".repeat(32),
    );
    let report = rekor::check_freshness(&url, &h, None).expect("prod read");
    assert!(
        !report.ok && report.status == "index_empty_unconfirmed",
        "unknown workload must remain inconclusive: {report:?}"
    );
    eprintln!("prod read-only OK: {report:?}");
}
