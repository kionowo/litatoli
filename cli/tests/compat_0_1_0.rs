//! Evidence written by Litatoli 0.1.0 must keep verifying.
//!
//! `tests/fixtures/0.1.0/` holds two chains the released 0.1.0 binary wrote on
//! 2026-12-24, before the RustCrypto digest 0.11 migration (sha2 0.11,
//! hmac 0.13, sm3 0.5, p256 0.14, ed25519-dalek 3): one in the default suite
//! (keyed BLAKE3 + Ed25519), one in the 国密 suite (HMAC-SM3 + SM2). Each has
//! three attested commands, a signed Merkle checkpoint and one more entry
//! after it. The keys that signed them were thrown away, so these files can
//! only be restored, never re-signed: if a library upgrade changes how a
//! signature, a public key or a digest is read, this fails.

use std::path::Path;

fn verify(suite: &str, pubkey: &str, head: &str) -> serde_json::Value {
    let dir = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("tests/fixtures/0.1.0")
        .join(suite);
    let out = assert_cmd::cargo::cargo_bin_cmd!("litatoli")
        .current_dir(&dir)
        .env_remove("LITATOLI_SIGNING_KEY")
        .env_remove("LITATOLI_EXPECTED_HEAD")
        .env_remove("LITATOLI_SUITE")
        .args([
            "verify-chain",
            "--log-file",
            "chain.jsonl",
            "--expected-pubkey",
            pubkey,
            "--expected-head",
            head,
        ])
        .output()
        .unwrap();
    let v: serde_json::Value = serde_json::from_slice(&out.stdout)
        .unwrap_or_else(|e| panic!("{suite}: stdout is not JSON: {e}"));
    assert!(out.status.success(), "{suite}: {v:#}");
    v
}

fn findings(v: &serde_json::Value) -> Vec<String> {
    v["specs"]
        .as_array()
        .into_iter()
        .flatten()
        .filter_map(|s| s["findings"].as_array())
        .flatten()
        .map(|f| f["reason"].as_str().unwrap_or_default().to_string())
        .collect()
}

#[test]
fn a_default_suite_chain_from_0_1_0_verifies() {
    let v = verify(
        "default",
        "e23f605dce6ed30f512b3c0d2f2c4e1eaa6412b89af1fe163b0174b126ffb900",
        "879a8e1f7b8de6c6991ebc70a4ca87432769cf7705341b8c84f4de43095a30f1",
    );
    assert_eq!(findings(&v), Vec::<String>::new(), "{v:#}");
    assert_eq!(v["metrics"]["suite"], "blake3-keyed");
    assert_eq!(v["metrics"]["signed"], 5);
    assert_eq!(v["metrics"]["head_pinned"], true);
}

#[test]
fn a_gm_suite_chain_from_0_1_0_verifies() {
    let v = verify(
        "gm",
        "04e6b1a8a3b565d0e7f1e02fc4a1e73bac7a8692298c5b0ad571379cd8161b66e6\
         8b5c825e5a4e3229f62403343f2a1d217d72b3d03a3f666f92209ef3e2e463e7",
        "017413725016151b77823fd2d01620d48918ab42e661af057af863c2e2d601a9",
    );
    assert_eq!(findings(&v), Vec::<String>::new(), "{v:#}");
    assert_eq!(v["metrics"]["suite"], "hmac-sm3");
    assert_eq!(v["metrics"]["signed"], 5);
    assert_eq!(v["metrics"]["head_pinned"], true);
}
