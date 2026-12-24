//! Cryptographic hashing and authenticated signing utilities.
//!
//! NOTE: `ALGORITHM = "blake3-keyed"` is a symmetric MAC, not a public-key
//! signature. It provides integrity and authenticity within a trust domain
//! that shares the 32-byte key, but it is NOT non-repudiable. A public-key
//! signature scheme is deferred to post-MVP.
//!
//! Command outcomes and evidence log entries are signed with keyed BLAKE3
//! (a MAC). The 32-byte signing key is resolved in this order:
//!
//! 1. `LITATOLI_SIGNING_KEY` env var (hex-encoded, 64 chars)
//! 2. File at `LITATOLI_KEY_FILE` env var, or `~/.config/litatoli/signing.key`
//!    (raw 32 bytes, mode 0600)
//!
//! There is **no** auto-generation fallback: if neither source yields a key,
//! `SigningKey::load()` returns an error. `LITATOLI_SIGNING_KEY` (or a
//! key file) **must** be set in production — a per-host auto-generated MAC
//! key has no rotation/distribution story and silently fragments the trust
//! domain. For non-repudiable evidence prefer the Ed25519 secondary signer
//! (`LITATOLI_ED25519_KEY`).

// litatoli-core is source-available. The managed signing service adds
// multi-tenant key rotation and cloud evidence aggregation on top of this primitive.

use ed25519_dalek::{Signature, Signer, SigningKey as DalekSigningKey, VerifyingKey};
use sha2::{Digest, Sha256};
use std::io::{BufReader, Read};
use std::path::Path;

use crate::types::EvidenceError;

// ---------------------------------------------------------------------------
// SigningKey — keyed BLAKE3 MAC
// ---------------------------------------------------------------------------

/// A 32-byte key for keyed BLAKE3 authenticated signing.
#[derive(Clone)]
pub struct SigningKey {
    key: [u8; 32],
    key_id: String,
}

/// The algorithm identifier persisted alongside signatures.
pub const ALGORITHM: &str = "blake3-keyed";

/// Algorithm identifier for the optional Ed25519 secondary signature.
pub const ALGORITHM_ED25519: &str = "ed25519";

impl SigningKey {
    /// Create a `SigningKey` from raw bytes.
    pub fn from_bytes(key: [u8; 32]) -> Self {
        let key_id = blake3::hash(&key).to_hex()[..16].to_string();
        Self { key, key_id }
    }

    /// Load the signing key from environment or filesystem.
    ///
    /// Resolution order:
    /// 1. `LITATOLI_SIGNING_KEY` env var (hex-encoded, 64 chars)
    /// 2. File at `LITATOLI_KEY_FILE` env var path (raw 32 bytes), or
    ///    `$HOME/.config/litatoli/signing.key`
    ///
    /// There is **no** auto-generation fallback. If neither source yields a
    /// key this returns an error: `LITATOLI_SIGNING_KEY` (or a key file) must
    /// be configured. A silently auto-generated per-host MAC key has no
    /// rotation or distribution mechanism and is unsafe in production.
    pub fn load() -> Result<Self, EvidenceError> {
        // 1. Environment variable (hex)
        if let Ok(hex) = std::env::var("LITATOLI_SIGNING_KEY") {
            let bytes = hex_decode_32(&hex)
                .map_err(|e| EvidenceError::Other(format!("LITATOLI_SIGNING_KEY: {e}")))?;
            return Ok(Self::from_bytes(bytes));
        }

        // 2. Key file (env path or default)
        let key_path = Self::default_key_path();

        if key_path.exists() {
            let bytes = std::fs::read(&key_path).map_err(EvidenceError::Io)?;
            let key = key_bytes_from_file::<32>("Key file", &key_path, &bytes)?;
            return Ok(Self::from_bytes(key));
        }

        // No auto-generation fallback: refuse rather than silently mint a
        // per-host key with no rotation/distribution story.
        Err(EvidenceError::Other(format!(
            "No signing key configured: set LITATOLI_SIGNING_KEY (64 hex chars) \
             or provide a 32-byte key file at {} (or LITATOLI_KEY_FILE). \
             LITATOLI_SIGNING_KEY must be set in production.",
            key_path.display()
        )))
    }

    /// Where the MAC key file lives when `LITATOLI_SIGNING_KEY` is not set:
    /// `LITATOLI_KEY_FILE`, else `$HOME/.config/litatoli/signing.key`.
    pub fn default_key_path() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("LITATOLI_KEY_FILE") {
            std::path::PathBuf::from(p)
        } else {
            let home = crate::utils::home_dir();
            std::path::PathBuf::from(home)
                .join(".config")
                .join("litatoli")
                .join("signing.key")
        }
    }

    /// Generate a MAC key and persist it (mode 0600).
    ///
    /// `load()` deliberately refuses to mint one on the fly — a per-host key
    /// that appears by itself has no rotation or distribution story. But
    /// refusing at load while offering no way to create one left `keygen`
    /// producing the Ed25519 key and the very next command failing on the
    /// OTHER secret, with an error that asks the operator to conjure 64 hex
    /// characters. Refusing to auto-generate and providing an explicit
    /// generator are the same policy, correctly served.
    pub fn generate_and_persist(key_path: &Path, force: bool) -> Result<Self, EvidenceError> {
        let key = generate_random_key()?;
        if let Some(parent) = key_path.parent() {
            create_key_dir(parent)?;
        }
        persist_key_atomic(key_path, &key, force)?;
        Ok(Self::from_bytes(key))
    }

    /// Key identifier — first 16 hex chars of BLAKE3(key).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// Produce a keyed BLAKE3 MAC over the given data.
    pub fn sign(&self, data: &[u8]) -> String {
        blake3::keyed_hash(&self.key, data).to_hex().to_string()
    }

    /// Verify a keyed BLAKE3 MAC.
    ///
    /// The comparison is constant-time: `blake3::Hash` equality is, while the
    /// former comparison of hex strings stopped at the first differing
    /// character and so told a timing attacker how much of a forged MAC was
    /// right. Only the lowercase spelling `sign` produces is accepted, so an
    /// uppercase copy is not a second spelling of the same MAC; that check
    /// reads the submitted text alone and reveals nothing about the key.
    pub fn verify(&self, data: &[u8], signature: &str) -> bool {
        if signature.bytes().any(|b| b.is_ascii_uppercase()) {
            return false;
        }
        match hex_decode_exact::<32>(signature) {
            Ok(bytes) => blake3::keyed_hash(&self.key, data) == blake3::Hash::from_bytes(bytes),
            Err(_) => false,
        }
    }
}

// ---------------------------------------------------------------------------
// Ed25519SigningKey — optional public-key (non-repudiable) secondary signer
// ---------------------------------------------------------------------------

/// A 64-byte ed25519 keypair (32-byte secret seed + 32-byte public key).
///
/// Resolution order (mirrors `SigningKey::load`):
/// 1. `LITATOLI_ED25519_KEY` env var — 128 hex chars (64-byte keypair).
/// 2. File at `LITATOLI_ED25519_KEY_FILE` env var, or
///    `$HOME/.config/litatoli/ed25519.key` (raw 64 bytes, mode 0600).
///
/// There is **no** auto-generation fallback. A per-host keypair minted as a
/// side effect of signing would carry the non-repudiation claim on an
/// unprovisioned, un-backed-up key that silently changes on host rebuild —
/// defeating the very guarantee Ed25519 exists to provide. If neither source
/// yields a key, [`Ed25519SigningKey::load`] returns an error; provisioning a
/// key is an explicit operator action ([`Ed25519SigningKey::generate_and_persist`],
/// exposed as the `keygen` subcommand).
pub struct Ed25519SigningKey {
    inner: DalekSigningKey,
    key_id: String,
}

impl Ed25519SigningKey {
    /// Build from a 64-byte keypair (32-byte secret seed followed by the
    /// 32-byte public key).  The public-key half is recomputed from the seed
    /// to defend against tampering.
    pub fn from_keypair_bytes(bytes: &[u8; 64]) -> Self {
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&bytes[..32]);
        Self::from_seed(seed)
    }

    /// Build from a 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        let inner = DalekSigningKey::from_bytes(&seed);
        let pub_bytes = inner.verifying_key().to_bytes();
        let key_id = blake3::hash(&pub_bytes).to_hex()[..16].to_string();
        Self { inner, key_id }
    }

    /// Resolve the default Ed25519 key file path: `LITATOLI_ED25519_KEY_FILE`
    /// if set, else `$HOME/.config/litatoli/ed25519.key`.
    pub fn default_key_path() -> std::path::PathBuf {
        if let Ok(p) = std::env::var("LITATOLI_ED25519_KEY_FILE") {
            std::path::PathBuf::from(p)
        } else {
            let home = crate::utils::home_dir();
            std::path::PathBuf::from(home)
                .join(".config")
                .join("litatoli")
                .join("ed25519.key")
        }
    }

    /// Whether an Ed25519 key is configured (env var set, or a key file
    /// present at the resolved path). Does **not** load or generate anything.
    pub fn is_configured() -> bool {
        std::env::var("LITATOLI_ED25519_KEY").is_ok() || Self::default_key_path().exists()
    }

    /// Load the ed25519 key from environment or filesystem.
    ///
    /// There is **no** auto-generation fallback: if no key is configured this
    /// returns an error rather than silently minting a per-host keypair. Use
    /// [`Ed25519SigningKey::generate_and_persist`] (the `keygen` subcommand) to
    /// provision one explicitly.
    pub fn load() -> Result<Self, EvidenceError> {
        Self::load_optional()?.ok_or_else(|| {
            EvidenceError::Other(format!(
                "No Ed25519 key configured: set LITATOLI_ED25519_KEY (128 hex chars) \
                 or provide a 64-byte key file at {} (or LITATOLI_ED25519_KEY_FILE). \
                 Generate one explicitly with `litatoli keygen`.",
                Self::default_key_path().display()
            ))
        })
    }

    /// Load the ed25519 key if one is configured, returning `Ok(None)` when
    /// no key material is present. A malformed configured key is still an
    /// error. This is the signing-path resolver: Ed25519 is a secondary,
    /// non-repudiable signer layered on top of the mandatory BLAKE3 MAC, so a
    /// log may legitimately be BLAKE3-only when no Ed25519 key is provisioned.
    pub fn load_optional() -> Result<Option<Self>, EvidenceError> {
        // 1. Environment variable (hex-encoded 64-byte keypair)
        if let Ok(hex) = std::env::var("LITATOLI_ED25519_KEY") {
            let bytes = hex_decode_64(&hex)
                .map_err(|e| EvidenceError::Other(format!("LITATOLI_ED25519_KEY: {e}")))?;
            return Ok(Some(Self::from_keypair_bytes(&bytes)));
        }

        // 2. Key file (env path or default)
        let key_path = Self::default_key_path();
        if key_path.exists() {
            let bytes = std::fs::read(&key_path).map_err(EvidenceError::Io)?;
            let kp = key_bytes_from_file::<64>("Ed25519 key file", &key_path, &bytes)?;
            return Ok(Some(Self::from_keypair_bytes(&kp)));
        }

        Ok(None)
    }

    /// Generate a fresh keypair from OS entropy and persist it at `key_path`,
    /// atomically and with mode 0600. Refuses to overwrite an existing key
    /// unless `force` is set (rotating a key silently would orphan every entry
    /// signed by the old one). This is the **only** code path that creates key
    /// material — signing/verification never generate.
    pub fn generate_and_persist(key_path: &Path, force: bool) -> Result<Self, EvidenceError> {
        let seed = generate_random_key()?;
        let key = Self::from_seed(seed);
        let mut kp = [0u8; 64];
        kp[..32].copy_from_slice(&seed);
        kp[32..].copy_from_slice(&key.inner.verifying_key().to_bytes());
        if let Some(parent) = key_path.parent() {
            create_key_dir(parent)?;
        }
        persist_key_atomic(key_path, &kp, force)?;
        Ok(key)
    }

    /// Stable identifier — first 16 hex chars of BLAKE3(public_key).
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// 64-char hex of the 32-byte compressed public key.
    pub fn public_key_hex(&self) -> String {
        let bytes = self.inner.verifying_key().to_bytes();
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Sign `data` and return the 64-byte signature as hex (128 chars).
    /// Hex is used (rather than base64) for consistency with the rest of
    /// the codebase, which already encodes BLAKE3 signatures as hex.
    pub fn sign(&self, data: &[u8]) -> String {
        let sig: Signature = self.inner.sign(data);
        sig.to_bytes().iter().map(|b| format!("{b:02x}")).collect()
    }

    /// Verify `sig_hex` against `data` using `pubkey_hex` (64 hex chars).
    /// Static method — verification is fully self-contained: the public
    /// key travels with each entry, so no key material is needed from the
    /// environment to audit a log.
    pub fn verify(data: &[u8], sig_hex: &str, pubkey_hex: &str) -> bool {
        let pubkey_bytes = match hex_decode_n::<32>(pubkey_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let sig_bytes = match hex_decode_exact::<64>(sig_hex) {
            Ok(b) => b,
            Err(_) => return false,
        };
        let vk = match VerifyingKey::from_bytes(&pubkey_bytes) {
            Ok(k) => k,
            Err(_) => return false,
        };
        let sig = Signature::from_bytes(&sig_bytes);
        vk.verify_strict(data, &sig).is_ok()
    }
}

// ---------------------------------------------------------------------------
// Startup signing-key check
// ---------------------------------------------------------------------------

/// Whether the process is running in production mode.
///
/// Convention: production/staging are signalled via the `ENVIRONMENT` env
/// var (matching the rest of the stack). Anything other than
/// `production`/`staging` (case-insensitive) — including unset — is treated
/// as dev/test.
fn is_production() -> bool {
    matches!(
        std::env::var("ENVIRONMENT")
            .unwrap_or_default()
            .to_ascii_lowercase()
            .as_str(),
        "production" | "staging"
    )
}

/// Require an explicit, usable MAC key for the selected suite in production:
/// BLAKE3 by default, HMAC-SM3 for GM. A public-key signer cannot replace a MAC.
///
/// Outside production (dev/test) this is a no-op so local development and the
/// test suite are not blocked. Callers should invoke this at process startup
/// before opening any evidence log.
pub fn require_signing_key_in_production() -> Result<(), EvidenceError> {
    if !is_production() {
        return Ok(());
    }
    match std::env::var("LITATOLI_SUITE").unwrap_or_default().as_str() {
        "gm" => {
            if std::env::var("LITATOLI_SM3_KEY").is_err()
                && std::env::var("LITATOLI_SM3_KEY_FILE").is_err()
            {
                return Err(EvidenceError::Other(
                    "Production mode requires an explicitly configured HMAC-SM3 key: set LITATOLI_SM3_KEY or LITATOLI_SM3_KEY_FILE".into()
                ));
            }
            return crate::gm::Sm3Mac::load().map(|_| ()).map_err(|e| {
                EvidenceError::Other(format!(
                    "Production mode requires a USABLE HMAC-SM3 key: {e}"
                ))
            });
        }
        "" | "default" => {}
        other => {
            return Err(EvidenceError::Other(format!(
                "unknown LITATOLI_SUITE '{other}'"
            )))
        }
    }
    // Reading the environment and DECIDING are separate jobs, and only one of
    // them can be tested: the facts below come from process-global variables
    // that the test binary shares, so a test that unset them to reach the
    // refusal path would break every other test running beside it. The decision
    // itself takes those facts as arguments and is exercised directly.
    decide_production_key_requirement(
        true,
        std::env::var("LITATOLI_SIGNING_KEY").is_ok() || std::env::var("LITATOLI_KEY_FILE").is_ok(),
        || SigningKey::load().map(|_| ()),
    )
}

/// The startup guard's decision, given the two facts the environment supplies
/// and a way to attempt the load.
fn decide_production_key_requirement(
    production: bool,
    has_explicit: bool,
    load: impl FnOnce() -> Result<(), EvidenceError>,
) -> Result<(), EvidenceError> {
    if !production {
        return Ok(());
    }
    // Two things must hold, and the old guard checked only the weaker half:
    //
    // 1. The key must be configured EXPLICITLY via `LITATOLI_SIGNING_KEY` or
    //    `LITATOLI_KEY_FILE`. Production must not silently ride the default-path
    //    per-host file (`~/.config/litatoli/signing.key`) — that is the
    //    unrotatable, undistributable key the auto-gen removal eliminated.
    // 2. The configured key must actually LOAD. The previous presence-only
    //    check (`env::var(...).is_ok()`) passed for a malformed
    //    `LITATOLI_SIGNING_KEY` (bad hex / wrong length) or a `LITATOLI_KEY_FILE`
    //    pointing at a missing or wrong-sized file, deferring the failure to the
    //    first append deep in the request path.
    if !has_explicit {
        return Err(EvidenceError::Other(
            "Production mode (ENVIRONMENT=production|staging) requires an explicitly \
             configured BLAKE3 signing key: set LITATOLI_SIGNING_KEY (64 hex chars) \
             or LITATOLI_KEY_FILE (path to a 32-byte key). Refusing to rely on a \
             default-path or auto-generated key; Ed25519 (LITATOLI_ED25519_KEY) is a \
             recommended secondary signer but cannot replace it."
                .to_string(),
        ));
    }
    // `SigningKey::load()` runs the exact resolution the signing paths use; when
    // `LITATOLI_KEY_FILE` is set it does NOT fall back to the default path, so a
    // missing/wrong-sized configured file is caught here.
    load().map_err(|e| {
        EvidenceError::Other(format!(
            "Production mode requires a USABLE BLAKE3 signing key, but loading the \
             configured key failed: {e} Fix LITATOLI_SIGNING_KEY / LITATOLI_KEY_FILE. \
             Refusing to start."
        ))
    })
}

// ---------------------------------------------------------------------------
// Test signing-key provisioning (crate-internal)
// ---------------------------------------------------------------------------

/// Deterministic 32-byte signing key used by tests that exercise the
/// env-based `AppendOnlyLog::open()` / `SigningKey::load()` path.
#[cfg(test)]
pub(crate) const TEST_SIGNING_KEY_BYTES: [u8; 32] = [0xAA; 32];

/// Serialises the few tests that must toggle `ENVIRONMENT`.
///
/// The variable is process-global, so two of them running at once would read
/// each other's value. Only `ENVIRONMENT` is touched here — never the signing
/// key, which `ensure_test_signing_key` installs once for the whole binary and
/// every other test depends on.
#[cfg(test)]
pub(crate) static ENVIRONMENT_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

/// Set `ENVIRONMENT` for the duration of `body`, then restore it.
#[cfg(test)]
pub(crate) fn with_environment<R>(value: Option<&str>, body: impl FnOnce() -> R) -> R {
    with_env_vars(&[("ENVIRONMENT", value)], body)
}

/// Set (or clear) several env vars for the duration of `body`, then restore
/// each to what it was. Serialised on [`ENVIRONMENT_LOCK`], so every test that
/// touches a process-global variable must go through this helper — two of them
/// running at once would read each other's value.
///
/// `LITATOLI_SIGNING_KEY` must never be passed here: `ensure_test_signing_key`
/// installs it once for the whole binary and every other test depends on it.
#[cfg(test)]
pub(crate) fn with_env_vars<R>(vars: &[(&str, Option<&str>)], body: impl FnOnce() -> R) -> R {
    debug_assert!(
        !vars.iter().any(|(k, _)| *k == "LITATOLI_SIGNING_KEY"),
        "the binary-wide signing key must not be swapped out from under other tests"
    );
    let _guard = ENVIRONMENT_LOCK.lock().unwrap_or_else(|e| e.into_inner());
    // SAFETY: serialised by the lock above; every value is restored before it
    // is released.
    let previous: Vec<(String, Option<String>)> = vars
        .iter()
        .map(|(k, _)| ((*k).to_string(), std::env::var(k).ok()))
        .collect();
    unsafe {
        for (k, v) in vars {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
    let out = body();
    unsafe {
        for (k, v) in &previous {
            match v {
                Some(v) => std::env::set_var(k, v),
                None => std::env::remove_var(k),
            }
        }
    }
    out
}

/// Ensure `LITATOLI_SIGNING_KEY` is set to the deterministic test key.
///
/// Tests that open evidence logs through the env/file resolution path (rather
/// than `open_with_key`) must not depend on an ambient
/// `~/.config/litatoli/signing.key` left over from a previous run — on
/// a clean checkout / CI that file does not exist (the auto-generation
/// fallback was removed). This helper installs a fixed key **exactly once**
/// per test binary via `Once`, and never clears it, so the process-global env
/// var is stable across concurrently-running tests (no set/remove race).
#[cfg(test)]
pub(crate) fn ensure_test_signing_key() {
    use std::sync::Once;
    static INIT: Once = Once::new();
    INIT.call_once(|| {
        let hex: String = TEST_SIGNING_KEY_BYTES
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();
        // SAFETY: run exactly once under `Once` (which establishes a
        // happens-before edge for every caller), and the var is never
        // removed, so no other test observes a torn/cleared value.
        unsafe {
            std::env::set_var("LITATOLI_SIGNING_KEY", hex);
        }
    });
}

// ---------------------------------------------------------------------------
// Helpers
// ---------------------------------------------------------------------------

/// Decode a 64-char hex string into a 32-byte array.
fn hex_decode_32(hex: &str) -> Result<[u8; 32], String> {
    hex_decode_n::<32>(hex)
}

/// Decode a 128-char hex string into a 64-byte array.
fn hex_decode_64(hex: &str) -> Result<[u8; 64], String> {
    hex_decode_n::<64>(hex)
}

/// Decode a hex string into an N-byte array (2*N chars expected), ignoring
/// surrounding whitespace — the form a key takes in an environment variable or
/// a file.
pub(crate) fn hex_decode_n<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    hex_decode_exact::<N>(hex.trim())
}

/// Decode exactly `2 * N` hexadecimal digits into N bytes — the one decoder
/// for every key, MAC and signature a log carries.
///
/// Byte-based, and the length is checked before anything is read or
/// allocated. Slicing the text two characters at a time panicked on a value
/// holding a multi-byte character (a slice boundary inside the character), and
/// `u8::from_str_radix` accepts a leading `+`, which let `+f` stand for `0f`:
/// a second spelling of the same signature. Only `0-9`, `a-f` and `A-F` are
/// digits here.
pub(crate) fn hex_decode_exact<const N: usize>(hex: &str) -> Result<[u8; N], String> {
    let bytes = hex.as_bytes();
    if bytes.len() != 2 * N {
        return Err(format!(
            "expected {} hex chars, got {} bytes",
            2 * N,
            bytes.len()
        ));
    }
    fn digit(b: u8) -> Option<u8> {
        match b {
            b'0'..=b'9' => Some(b - b'0'),
            b'a'..=b'f' => Some(b - b'a' + 10),
            b'A'..=b'F' => Some(b - b'A' + 10),
            _ => None,
        }
    }
    let mut out = [0u8; N];
    for (i, pair) in bytes.as_chunks::<2>().0.iter().enumerate() {
        match (digit(pair[0]), digit(pair[1])) {
            (Some(hi), Some(lo)) => out[i] = hi << 4 | lo,
            _ => return Err(format!("invalid hex at byte {i}")),
        }
    }
    Ok(out)
}

/// Generate a random 32-byte key from OS entropy.
///
/// Returns an error if cryptographically secure randomness is
/// unavailable — **never** falls back to predictable material such as
/// timestamps.  Callers must handle the error and abort key
/// creation/loading rather than proceeding with a weak key.
pub(crate) fn generate_random_key() -> Result<[u8; 32], EvidenceError> {
    // getrandom(2) on Linux, BCryptGenRandom on Windows: /dev/urandom does
    // not exist everywhere the library builds.
    let mut key = [0u8; 32];
    getrandom::fill(&mut key).map_err(|e| {
        EvidenceError::Other(format!(
            "No OS entropy for key generation: {e}. \
             Refusing to generate a key without cryptographically secure entropy."
        ))
    })?;
    Ok(key)
}

/// Validate the raw contents of a key file: it must be **exactly** `N` bytes.
///
/// A short or long file is a configuration mistake, not a key. Truncating or
/// zero-padding it would yield a *different* key that still signs perfectly —
/// every entry would verify against itself and against nothing else, and the
/// mistake would only surface the day someone else checked the evidence.
pub(crate) fn key_bytes_from_file<const N: usize>(
    kind: &str,
    path: &Path,
    bytes: &[u8],
) -> Result<[u8; N], EvidenceError> {
    if bytes.len() != N {
        return Err(EvidenceError::Other(format!(
            "{kind} {} must be exactly {N} bytes, got {}",
            path.display(),
            bytes.len()
        )));
    }
    let mut out = [0u8; N];
    out.copy_from_slice(bytes);
    Ok(out)
}

/// Create the directory a key file is written into.
///
/// The keys are 0600, and the directory that holds them is created 0700 on
/// Unix: a 0755 `~/.config/litatoli` let every user of the host list it, see
/// which suites are provisioned and watch rotations land, and a key file
/// briefly exposed by a mistaken `chmod` would have had nothing behind it.
/// Only the directory this call creates gets 0700 — ancestors that have to be
/// made on the way (`~/.config` on a fresh account) are created as
/// `create_dir_all` always made them, and a directory that already exists is
/// left exactly as its owner set it.
pub(crate) fn create_key_dir(dir: &Path) -> Result<(), EvidenceError> {
    if dir.as_os_str().is_empty() || dir.is_dir() {
        return Ok(());
    }
    if let Some(parent) = dir.parent() {
        std::fs::create_dir_all(parent)?;
    }
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::DirBuilderExt;
        std::fs::DirBuilder::new().mode(0o700).create(dir)
    };
    #[cfg(not(unix))]
    let created = std::fs::create_dir(dir);
    match created {
        Ok(()) => Ok(()),
        // Created by a concurrent `keygen` between the check and here.
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && dir.is_dir() => Ok(()),
        Err(e) => Err(EvidenceError::Io(e)),
    }
}

/// The directory the temporary key is written to: `dest`'s own directory.
///
/// It must be the same filesystem as `dest`, because the swap into place is a
/// `hard_link`/`rename` — both refuse to cross devices. Falling back to the
/// current directory (for a bare filename like `k.key`, whose parent is the
/// empty path) keeps that property.
#[cfg(unix)]
fn key_temp_dir(dest: &Path) -> &Path {
    dest.parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."))
}

/// Persist key bytes to `dest` atomically and with mode 0600.
///
/// Writes to a fresh temp file in the same directory, `fsync`s it, then makes
/// it visible under `dest` in a single atomic operation — so a crash never
/// leaves a truncated key, and there is no TOCTOU window between an existence
/// check and the write:
/// - `force`: `rename` (atomic overwrite / rotation).
/// - otherwise: `hard_link`, which fails atomically if `dest` already exists
///   (the "refuse to clobber" guard), then the temp is unlinked.
#[cfg(unix)]
pub(crate) fn persist_key_atomic(
    dest: &Path,
    bytes: &[u8],
    force: bool,
) -> Result<(), EvidenceError> {
    use std::fs::OpenOptions;
    use std::io::Write as _;
    use std::os::unix::fs::OpenOptionsExt;
    use std::sync::atomic::{AtomicU64, Ordering};

    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let dir = key_temp_dir(dest);
    let base = dest
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("ed25519.key");
    let tmp = dir.join(format!(
        ".{base}.tmp.{}.{}",
        std::process::id(),
        COUNTER.fetch_add(1, Ordering::Relaxed)
    ));

    // Write + flush to stable storage before the key becomes visible.
    {
        let mut f = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&tmp)
            .map_err(EvidenceError::Io)?;
        f.write_all(bytes).map_err(EvidenceError::Io)?;
        f.sync_all().map_err(EvidenceError::Io)?;
    }

    let result = if force {
        std::fs::rename(&tmp, dest).map_err(EvidenceError::Io)
    } else {
        match std::fs::hard_link(&tmp, dest) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                Err(EvidenceError::Other(format!(
                    "Refusing to overwrite existing Ed25519 key at {} (pass --force to rotate). \
                     Rotating discards the identity every prior entry was signed under.",
                    dest.display()
                )))
            }
            Err(e) => Err(EvidenceError::Io(e)),
        }
    };

    // In the non-force success path the temp is now hard-linked at `dest`; on
    // any error (or force-rename, which consumed it) removing the temp is a
    // best-effort cleanup.
    let _ = std::fs::remove_file(&tmp);
    // Make the new directory entry durable.
    if let Ok(d) = std::fs::File::open(dir) {
        let _ = d.sync_all();
    }
    result
}

#[cfg(not(unix))]
pub(crate) fn persist_key_atomic(
    dest: &Path,
    bytes: &[u8],
    force: bool,
) -> Result<(), EvidenceError> {
    if dest.exists() && !force {
        return Err(EvidenceError::Other(format!(
            "Refusing to overwrite existing Ed25519 key at {} (pass --force to rotate).",
            dest.display()
        )));
    }
    std::fs::write(dest, bytes)?;
    Ok(())
}

/// Compute the SHA-256 hex digest of a file.
///
/// Uses streaming I/O so that large files are not loaded entirely into memory.
pub fn sha256_file(path: &Path) -> Result<String, EvidenceError> {
    let file = std::fs::File::open(path)?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    // digest 0.11 returns a `hybrid_array::Array`, which has no `LowerHex`;
    // this is the same lowercase two-digits-per-byte text `{:x}` gave.
    Ok(hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    #[test]
    fn production_is_exactly_production_or_staging() {
        // This one predicate decides whether the startup guard runs at all.
        // Reading `dev` as production blocks every developer; reading
        // `production` as dev lets a real deployment sign with whatever key
        // happens to be lying around — which is the case the guard exists for.
        for yes in ["production", "PRODUCTION", "Staging", "staging"] {
            assert!(with_environment(Some(yes), is_production), "{yes:?}");
        }
        for no in ["dev", "test", "development", "prod", "productions", ""] {
            assert!(!with_environment(Some(no), is_production), "{no:?}");
        }
        assert!(!with_environment(None, is_production), "unset means dev");
    }

    #[test]
    fn the_startup_guard_is_a_no_op_outside_production() {
        // Local development and the test suite must not be blocked. Removing
        // the early return turns every `cargo test` on a machine without a key
        // into a failure that looks like a code defect.
        ensure_test_signing_key();
        for env in [Some("dev"), Some("test"), None] {
            assert!(
                with_environment(env, require_signing_key_in_production).is_ok(),
                "{env:?} must not be treated as production"
            );
        }
    }

    #[test]
    fn a_key_is_written_where_it_was_asked_for_and_only_the_owner_can_read_it() {
        // A generator that reports success without writing leaves the operator
        // believing a key exists. The next command fails on a missing file, or
        // worse, falls back to a different key.
        let dir = std::env::temp_dir().join(format!("litatoli_persist_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("k.key");
        let bytes = [0x5Au8; 32];

        persist_key_atomic(&dest, &bytes, false).expect("the first write succeeds");
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            bytes,
            "the key on disk is not the key given"
        );

        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(&dest).unwrap().permissions().mode() & 0o777;
            assert_eq!(
                mode, 0o600,
                "a signing key must not be readable by anyone else"
            );
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_existing_key_is_never_clobbered_without_being_asked() {
        // Overwriting a signing key silently destroys every past signature's
        // provenance: nothing verifies afterwards and nothing says why. The
        // refusal is the guard, and `--force` is the deliberate way past it.
        let dir = std::env::temp_dir().join(format!("litatoli_clobber_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("k.key");
        let original = [0x11u8; 32];
        persist_key_atomic(&dest, &original, false).unwrap();

        let err = persist_key_atomic(&dest, &[0x22u8; 32], false)
            .expect_err("a second write without force must refuse");
        assert!(err.to_string().to_lowercase().contains("force"), "{err}");
        assert_eq!(
            std::fs::read(&dest).unwrap(),
            original,
            "the refused write changed the key anyway"
        );

        // With `force`, rotation goes through and REPLACES the contents.
        persist_key_atomic(&dest, &[0x22u8; 32], true).expect("force rotates");
        assert_eq!(std::fs::read(&dest).unwrap(), [0x22u8; 32]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn persisting_leaves_no_temporary_file_behind() {
        // The write goes through a temp file in the same directory. Leaving it
        // there scatters copies of the key next to the key.
        let dir = std::env::temp_dir().join(format!("litatoli_tmpclean_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let dest = dir.join("k.key");
        persist_key_atomic(&dest, &[0x33u8; 32], false).unwrap();

        let left: Vec<String> = std::fs::read_dir(&dir)
            .unwrap()
            .filter_map(|e| e.ok())
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .filter(|n| n != "k.key")
            .collect();
        assert!(
            left.is_empty(),
            "temporary key material left behind: {left:?}"
        );
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn a_hex_key_decodes_to_the_bytes_it_spells() {
        // The Ed25519 key arrives as 128 hex characters. A decoder that
        // returned a constant would hand every deployment the SAME keypair —
        // and every signature would verify against it, so nothing downstream
        // would look wrong.
        let hex: String = (0..64u8).map(|b| format!("{b:02x}")).collect();
        let out = hex_decode_64(&hex).expect("128 hex chars decode");
        assert_eq!(out.len(), 64);
        for (i, b) in out.iter().enumerate() {
            assert_eq!(*b as usize, i, "byte {i} decoded wrong");
        }
        assert_ne!(out, [0u8; 64], "the decoder returned zeros");

        // Wrong length and non-hex are refused rather than padded or guessed.
        assert!(
            hex_decode_64("00").is_err(),
            "a short string must not decode"
        );
        assert!(
            hex_decode_64(&"z".repeat(128)).is_err(),
            "non-hex must not decode"
        );
        // Surrounding whitespace is tolerated — keys come from files and env vars.
        assert_eq!(hex_decode_64(&format!("  {hex}\n")).unwrap(), out);
    }

    #[test]
    fn a_generated_key_is_not_a_constant() {
        // The docs say this never falls back to predictable material. A
        // generator returning a fixed array satisfies every type and gives the
        // whole fleet one key.
        let a = generate_random_key().expect("entropy is available");
        let b = generate_random_key().expect("entropy is available");
        assert_ne!(a, b, "two generated keys are identical");
        assert_ne!(a, [0u8; 32], "the key is all zeros");
        assert_ne!(a, [1u8; 32], "the key is a constant");
        // A key with no variety at all is not from a CSPRNG.
        assert!(
            a.iter().collect::<std::collections::BTreeSet<_>>().len() > 4,
            "32 bytes of entropy should not repeat this much: {a:?}"
        );
    }

    #[test]
    fn production_without_an_explicit_key_refuses_to_start() {
        // The case the guard exists for. Without it a production deployment
        // starts with no configured key, `SigningKey::load()` falls back to
        // `~/.config/litatoli/signing.key`, and evidence gets signed with a
        // per-host key nobody provisioned — one that has no rotation story and
        // changes when the host is rebuilt.
        let err = decide_production_key_requirement(true, false, || {
            panic!("the load must not even be attempted without an explicit key")
        })
        .expect_err("production with no explicit key must refuse");
        let msg = err.to_string();
        assert!(msg.contains("LITATOLI_SIGNING_KEY"), "{msg}");
        assert!(msg.contains("LITATOLI_KEY_FILE"), "{msg}");
    }

    #[test]
    fn production_with_a_key_that_does_not_load_refuses_too() {
        // Being CONFIGURED is not being USABLE. A malformed
        // `LITATOLI_SIGNING_KEY` or a `LITATOLI_KEY_FILE` pointing at a missing
        // file passed the older presence-only check and deferred the failure to
        // the first append, deep in a request.
        let err = decide_production_key_requirement(true, true, || {
            Err(EvidenceError::Other("bad hex".into()))
        })
        .expect_err("a configured but unusable key must refuse");
        assert!(err.to_string().contains("bad hex"), "{err}");
    }

    #[test]
    fn outside_production_the_decision_never_looks_at_the_key() {
        // The no-op is unconditional: dev and test must start whatever the key
        // situation is, and must not pay for a load they do not need.
        assert!(decide_production_key_requirement(false, false, || {
            panic!("no load outside production")
        })
        .is_ok());
    }

    #[test]
    fn production_with_a_usable_explicit_key_starts() {
        // The control. A guard that refused here would be indistinguishable
        // from one that always refuses.
        assert!(decide_production_key_requirement(true, true, || Ok(())).is_ok());
    }

    #[test]
    fn the_startup_guard_accepts_an_explicit_usable_key_in_production() {
        // The positive half: with a key that both is configured explicitly and
        // actually loads, production starts. A guard that refused here would be
        // indistinguishable from one that always refuses.
        ensure_test_signing_key();
        assert!(
            with_environment(Some("production"), require_signing_key_in_production).is_ok(),
            "an explicitly configured, loadable key must satisfy the guard"
        );
    }

    #[test]
    fn sha256_of_known_content() {
        let dir = crate::test_scratch::unique("litatoli_evidence_test_sha256");
        std::fs::create_dir_all(&dir).unwrap();
        let file = dir.join("hello.txt");
        let mut f = std::fs::File::create(&file).unwrap();
        f.write_all(b"hello\n").unwrap();
        drop(f);

        let hash = sha256_file(&file).unwrap();
        assert_eq!(
            hash,
            "5891b5b522d5df086d0ff0b110fbd9d21bb4fc7163af34d08286a2e846f6be03"
        );

        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn keyed_sign_deterministic() {
        let key = SigningKey::from_bytes([0xAA; 32]);
        let sig1 = key.sign(b"test data");
        let sig2 = key.sign(b"test data");
        assert_eq!(sig1, sig2);
        assert_eq!(sig1.len(), 64);
    }

    #[test]
    fn different_keys_produce_different_sigs() {
        let key1 = SigningKey::from_bytes([0xAA; 32]);
        let key2 = SigningKey::from_bytes([0xBB; 32]);
        assert_ne!(key1.sign(b"test data"), key2.sign(b"test data"));
    }

    #[test]
    fn keyed_verify() {
        let key = SigningKey::from_bytes([0xCC; 32]);
        let sig = key.sign(b"hello");
        assert!(key.verify(b"hello", &sig));
        assert!(!key.verify(b"world", &sig));
    }

    #[test]
    fn keyed_verify_refuses_every_near_miss() {
        let key = SigningKey::from_bytes([0xCC; 32]);
        let sig = key.sign(b"hello");
        assert!(key.verify(b"hello", &sig));
        // Same length, one digit off, at the first and at the last position:
        // the comparison must not depend on where the difference lies.
        for i in [0, sig.len() - 1] {
            let mut forged = sig.clone();
            let flipped = if &sig[i..=i] == "0" { "1" } else { "0" };
            forged.replace_range(i..=i, flipped);
            assert!(!key.verify(b"hello", &forged), "{forged}");
        }
        assert!(!key.verify(b"hello", &"0".repeat(64)));
        // Another key's MAC over the same data.
        let other = SigningKey::from_bytes([0xCD; 32]).sign(b"hello");
        assert!(!key.verify(b"hello", &other));
        // Only the spelling `sign` produces.
        assert!(!key.verify(b"hello", &sig.to_uppercase()));
        assert!(!key.verify(b"hello", &format!(" {sig}")));
        assert!(!key.verify(b"hello", &sig[..62]));
        assert!(!key.verify(b"hello", &format!("{sig}00")));
        assert!(!key.verify(b"hello", ""));
    }

    #[test]
    fn key_id_stable_and_16_chars() {
        let key = SigningKey::from_bytes([0xDD; 32]);
        assert_eq!(key.key_id().len(), 16);
        assert_eq!(key.key_id(), SigningKey::from_bytes([0xDD; 32]).key_id());
    }

    #[test]
    fn hex_decode_valid() {
        let hex = "aa".repeat(32);
        let result = hex_decode_32(&hex).unwrap();
        assert_eq!(result, [0xAA; 32]);
    }

    #[test]
    fn hex_decode_wrong_length() {
        assert!(hex_decode_32("aabb").is_err());
    }

    #[test]
    fn hex_decode_refuses_non_ascii_at_any_length_without_panicking() {
        // 64 bytes of text, 32 of them two-byte characters; then odd and
        // offset-by-one variants. Each must be an error, none a panic.
        for bad in [
            "é".repeat(32),
            format!("a{}", "é".repeat(32)),
            format!("a{}b", "é".repeat(31)),
            "+f".repeat(32),
        ] {
            assert!(hex_decode_exact::<32>(&bad).is_err(), "{bad:?}");
        }
        assert!(!Ed25519SigningKey::verify(
            b"x",
            &"é".repeat(64),
            &"ab".repeat(32)
        ));
        assert!(!Ed25519SigningKey::verify(
            b"x",
            &"ab".repeat(64),
            &"é".repeat(32)
        ));
        assert_eq!(hex_decode_exact::<2>("aBcD").unwrap(), [0xab, 0xcd]);
    }

    #[test]
    fn load_from_env_var() {
        // With LITATOLI_SIGNING_KEY set, load() resolves the hex key.
        // (No auto-generation fallback: an unset key is an error, not a
        // freshly minted per-host key.) Uses the shared, set-once test key so
        // it never mutates the env out from under a concurrent test.
        ensure_test_signing_key();
        let key = SigningKey::load().unwrap();
        assert_eq!(key.key_id().len(), 16);
        assert_eq!(
            key.key_id(),
            SigningKey::from_bytes(TEST_SIGNING_KEY_BYTES).key_id()
        );
    }

    #[test]
    fn generate_random_key_succeeds_with_entropy() {
        // On a normal Linux system /dev/urandom is always available.
        let key = generate_random_key().expect("entropy source must be available");
        // Key must not be all zeroes (astronomically unlikely with real entropy)
        assert_ne!(key, [0u8; 32]);
    }

    #[test]
    fn generate_random_key_returns_error_type() {
        // Verify the function returns Result — if entropy were unavailable
        // (e.g. in a restricted container with no /dev/urandom), this would
        // be an Err rather than silently producing a weak key.
        let result: Result<[u8; 32], crate::types::EvidenceError> = generate_random_key();
        assert!(
            result.is_ok(),
            "expected Ok on a normal system with /dev/urandom"
        );
    }

    // -----------------------------------------------------------------------
    // Which key signs: path resolution, presence, and length
    // -----------------------------------------------------------------------

    /// The 64-byte on-disk form of a keypair: 32-byte seed then 32-byte public
    /// key, exactly what `from_keypair_bytes` expects to read back.
    fn keypair_bytes(seed: [u8; 32]) -> [u8; 64] {
        let key = Ed25519SigningKey::from_seed(seed);
        let mut kp = [0u8; 64];
        kp[..32].copy_from_slice(&seed);
        kp[32..].copy_from_slice(&hex_decode_32(&key.public_key_hex()).unwrap());
        kp
    }

    use crate::test_scratch::dir as scratch;

    #[test]
    fn a_key_file_must_be_exactly_its_full_length() {
        // Accepting a short file and zero-padding it, or a long one and
        // truncating it, produces a DIFFERENT key that still signs perfectly.
        // Every entry then verifies against itself and against nothing else —
        // the mistake only surfaces the day an outsider checks the evidence.
        let p = Path::new("/keys/signing.key");
        assert_eq!(
            key_bytes_from_file::<32>("Key file", p, &[7u8; 32]).unwrap(),
            [7u8; 32]
        );
        assert_eq!(
            key_bytes_from_file::<64>("Ed25519 key file", p, &[9u8; 64]).unwrap(),
            [9u8; 64]
        );
        for wrong in [0usize, 31, 33, 64] {
            assert!(
                key_bytes_from_file::<32>("Key file", p, &vec![0u8; wrong]).is_err(),
                "{wrong} bytes must not be accepted as a 32-byte key"
            );
        }
        let err = key_bytes_from_file::<64>("Ed25519 key file", p, &[9u8; 63])
            .expect_err("63 bytes is not a 64-byte keypair");
        let msg = err.to_string();
        assert!(msg.contains("64"), "the rule is not stated: {msg}");
        assert!(msg.contains("63"), "what was found is not stated: {msg}");
        assert!(msg.contains("signing.key"), "the file is not named: {msg}");
        assert!(
            key_bytes_from_file::<64>("Ed25519 key file", p, &[9u8; 65]).is_err(),
            "a longer file must not be truncated into a key"
        );
    }

    #[test]
    fn the_key_file_path_follows_its_env_var_and_otherwise_sits_under_home() {
        // Resolving to the wrong path means signing with the wrong key, or
        // "no key configured" while the key is right there.
        with_env_vars(
            &[
                ("LITATOLI_KEY_FILE", Some("/srv/keys/mac.key")),
                ("LITATOLI_ED25519_KEY_FILE", Some("/srv/keys/ed.key")),
            ],
            || {
                assert_eq!(
                    SigningKey::default_key_path(),
                    Path::new("/srv/keys/mac.key")
                );
                assert_eq!(
                    Ed25519SigningKey::default_key_path(),
                    Path::new("/srv/keys/ed.key")
                );
            },
        );

        with_env_vars(
            &[
                ("LITATOLI_KEY_FILE", None),
                ("LITATOLI_ED25519_KEY_FILE", None),
                ("HOME", Some("/home/tester")),
            ],
            || {
                assert_eq!(
                    SigningKey::default_key_path(),
                    Path::new("/home/tester/.config/litatoli/signing.key")
                );
                assert_eq!(
                    Ed25519SigningKey::default_key_path(),
                    Path::new("/home/tester/.config/litatoli/ed25519.key")
                );
            },
        );

        // The two kinds must never resolve to the same file: a 32-byte MAC key
        // and a 64-byte keypair would overwrite each other.
        with_env_vars(
            &[
                ("LITATOLI_KEY_FILE", None),
                ("LITATOLI_ED25519_KEY_FILE", None),
            ],
            || {
                assert_ne!(
                    SigningKey::default_key_path(),
                    Ed25519SigningKey::default_key_path()
                );
            },
        );
    }

    #[test]
    fn an_ed25519_key_counts_as_configured_from_either_source_and_from_neither() {
        // `is_configured` decides whether entries get a public-key signature at
        // all. Answering "yes" with no key makes signing fail later with a
        // confusing error; answering "no" with a key silently downgrades the
        // log to BLAKE3-only — it still verifies, so nothing looks wrong.
        let dir = scratch("litatoli_edcfg");
        let present = dir.join("ed.key");
        std::fs::write(&present, [0u8; 64]).unwrap();
        let absent = dir.join("nope.key");

        let cases = [
            (None, &absent, false, "no env var and no file"),
            (Some("ab"), &absent, true, "env var alone"),
            (None, &present, true, "key file alone"),
            (Some("ab"), &present, true, "both"),
        ];
        for (env, file, expected, what) in cases {
            let got = with_env_vars(
                &[
                    ("LITATOLI_ED25519_KEY", env),
                    (
                        "LITATOLI_ED25519_KEY_FILE",
                        Some(&file.display().to_string()),
                    ),
                ],
                Ed25519SigningKey::is_configured,
            );
            assert_eq!(got, expected, "{what}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn loading_an_ed25519_key_prefers_the_env_var_and_returns_nothing_when_unconfigured() {
        // Ed25519 is optional, so "no key" is a legitimate answer — but it must
        // mean no key, not a key that failed to load. A resolver that always
        // says None drops the non-repudiable signature from every entry while
        // the log still verifies on its BLAKE3 MAC.
        let dir = scratch("litatoli_edload");
        let file_key = Ed25519SigningKey::from_seed([0x31; 32]);
        let env_key = Ed25519SigningKey::from_seed([0x77; 32]);
        let path = dir.join("ed.key");
        std::fs::write(&path, keypair_bytes([0x31; 32])).unwrap();
        let path_s = path.display().to_string();
        let env_hex: String = keypair_bytes([0x77; 32])
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect();

        // 1. Nothing configured -> Ok(None), not an error.
        let none = with_env_vars(
            &[
                ("LITATOLI_ED25519_KEY", None),
                (
                    "LITATOLI_ED25519_KEY_FILE",
                    Some(&dir.join("absent.key").display().to_string()),
                ),
            ],
            Ed25519SigningKey::load_optional,
        )
        .expect("an unconfigured key is not an error");
        assert!(none.is_none(), "a key appeared from nowhere");

        // 2. File only.
        let from_file = with_env_vars(
            &[
                ("LITATOLI_ED25519_KEY", None),
                ("LITATOLI_ED25519_KEY_FILE", Some(&path_s)),
            ],
            Ed25519SigningKey::load_optional,
        )
        .unwrap()
        .expect("the key file was ignored");
        assert_eq!(from_file.key_id(), file_key.key_id());

        // 3. Env var wins over the file — documented precedence, and the way a
        //    deployment overrides a stale key on disk.
        let from_env = with_env_vars(
            &[
                ("LITATOLI_ED25519_KEY", Some(&env_hex)),
                ("LITATOLI_ED25519_KEY_FILE", Some(&path_s)),
            ],
            Ed25519SigningKey::load_optional,
        )
        .unwrap()
        .expect("the env key was ignored");
        assert_eq!(from_env.key_id(), env_key.key_id());
        assert_ne!(
            from_env.key_id(),
            file_key.key_id(),
            "the file won over the env var"
        );

        // 4. A configured key file of the wrong length is an error, not None:
        //    silently continuing unsigned is how evidence loses its signer.
        // (`expect_err` is unavailable: the key type deliberately has no
        // `Debug`, so key material can never reach a panic message or a log.)
        std::fs::write(&path, [0u8; 63]).unwrap();
        let err = with_env_vars(
            &[
                ("LITATOLI_ED25519_KEY", None),
                ("LITATOLI_ED25519_KEY_FILE", Some(&path_s)),
            ],
            Ed25519SigningKey::load_optional,
        )
        .err()
        .expect("a malformed configured key must not be reported as absent");
        assert!(err.to_string().contains("64"), "{err}");

        // 5. `load` turns the absent case into an actionable error.
        let err = with_env_vars(
            &[
                ("LITATOLI_ED25519_KEY", None),
                (
                    "LITATOLI_ED25519_KEY_FILE",
                    Some(&dir.join("absent.key").display().to_string()),
                ),
            ],
            Ed25519SigningKey::load,
        )
        .err()
        .expect("load must refuse when nothing is configured");
        assert!(
            err.to_string().contains("keygen"),
            "no way out is offered: {err}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn an_ed25519_key_id_is_the_fingerprint_of_its_public_key() {
        // The key id is what a verifier matches an entry against, and what a
        // trust registry authorises. A constant id makes every key look like
        // the same key — a forgery under key B passes as key A.
        let a = Ed25519SigningKey::from_seed([0x01; 32]);
        let b = Ed25519SigningKey::from_seed([0x02; 32]);
        let pub_bytes = hex_decode_32(&a.public_key_hex()).unwrap();
        let expected = blake3::hash(&pub_bytes).to_hex()[..16].to_string();

        assert_eq!(
            a.key_id(),
            expected,
            "the id is not BLAKE3(public key)[..16]"
        );
        assert_eq!(a.key_id().len(), 16);
        assert_ne!(a.key_id(), b.key_id(), "two keys share one id");
        // Same key material, rebuilt: the id must be stable, or a restart
        // orphans everything signed before it.
        assert_eq!(
            a.key_id(),
            Ed25519SigningKey::from_seed([0x01; 32]).key_id()
        );
    }

    #[cfg(unix)]
    #[test]
    fn the_temporary_key_is_written_beside_the_key_it_will_become() {
        // The swap into place is a hard_link/rename, and both refuse to cross
        // filesystems. A temp file in the current directory would make key
        // generation fail on any machine where /tmp and $HOME differ — and
        // scatter key material into whatever directory the operator was in.
        assert_eq!(
            key_temp_dir(Path::new("/srv/keys/ed.key")),
            Path::new("/srv/keys")
        );
        assert_eq!(
            key_temp_dir(Path::new("relative/dir/ed.key")),
            Path::new("relative/dir")
        );
        // A bare filename has an empty parent; "." is the same directory.
        assert_eq!(key_temp_dir(Path::new("ed.key")), Path::new("."));
    }

    // -----------------------------------------------------------------------
    // Known answers: the bytes a signature or a digest must come out as
    // -----------------------------------------------------------------------

    /// RFC 8032 section 7.1, TEST 1, 2 and 3: seed, public key, message and
    /// signature, from the standard rather than from this code. Ed25519 is
    /// deterministic, so a library upgrade that changed any of these bytes
    /// would sign evidence no earlier verifier recognises.
    #[test]
    fn ed25519_matches_the_rfc_8032_vectors() {
        let vectors: [(&str, &str, &[u8], &str); 3] = [
            (
                "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
                "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
                b"",
                "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155\
                 5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
            ),
            (
                "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
                "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
                &[0x72],
                "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da\
                 085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
            ),
            (
                "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
                "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
                &[0xaf, 0x82],
                "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac\
                 18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
            ),
        ];
        for (seed, public, msg, sig) in vectors {
            let sig: String = sig.split_whitespace().collect();
            let key = Ed25519SigningKey::from_seed(hex_decode_32(seed).unwrap());
            assert_eq!(key.public_key_hex(), public);
            assert_eq!(key.sign(msg), sig);
            assert!(Ed25519SigningKey::verify(msg, &sig, public));
        }
    }

    /// Computed by Litatoli 0.1.0 (ed25519-dalek 2.2) before the move to
    /// ed25519-dalek 3: the public key, the key id and a signature for a fixed
    /// seed, exactly as an evidence entry carries them.
    #[test]
    fn ed25519_signs_exactly_as_0_1_0_did() {
        const PUBKEY: &str = "2152f8d19b791d24453242e15f2eab6cb7cffa7b6a5ed30097960e069881db12";
        const SIG: &str = "5567426bf3772aec10849aad5c89f144125a83aef2749f1ec853cab1de7c0959\
                           ae6b99463fad7ad7046509d97b88c406bbd6c15e942bc582c3246ddfd8f2f60e";
        let msg = b"litatoli:ed25519:kat\n";
        let key = Ed25519SigningKey::from_seed([0x42; 32]);
        assert_eq!(key.public_key_hex(), PUBKEY);
        assert_eq!(key.key_id(), "fef6dfa48b073924");
        assert_eq!(key.sign(msg), SIG);
        assert!(Ed25519SigningKey::verify(msg, SIG, PUBKEY));
        assert!(!Ed25519SigningKey::verify(
            b"litatoli:ed25519:kaT\n",
            SIG,
            PUBKEY
        ));
        // The on-disk keypair reads back as the same key.
        let kp = keypair_bytes([0x42; 32]);
        assert_eq!(Ed25519SigningKey::from_keypair_bytes(&kp).sign(msg), SIG);
    }

    /// FIPS 180-2 vectors, plus a million `a` so the digest crosses the 8 KiB
    /// read buffer many times over.
    #[test]
    fn sha256_file_matches_the_fips_vectors() {
        let dir = crate::test_scratch::unique("litatoli_sha256_fips");
        std::fs::create_dir_all(&dir).unwrap();
        let cases: [(&str, Vec<u8>, &str); 4] = [
            (
                "empty",
                Vec::new(),
                "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
            ),
            (
                "abc",
                b"abc".to_vec(),
                "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
            ),
            (
                "two-block",
                b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq".to_vec(),
                "248d6a61d20638b8e5c026930c3e6039a33ce45964ff2167f6ecedd419db06c1",
            ),
            (
                "million-a",
                vec![b'a'; 1_000_000],
                "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0",
            ),
        ];
        for (name, content, want) in cases {
            let file = dir.join(name);
            std::fs::write(&file, &content).unwrap();
            assert_eq!(sha256_file(&file).unwrap(), want, "{name}");
        }
        std::fs::remove_dir_all(&dir).ok();
    }
}
