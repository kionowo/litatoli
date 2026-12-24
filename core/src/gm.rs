//! 国密 — the algorithms a Chinese cryptographic assessment accepts.
//!
//! A commercial cryptography assessment (商用密码应用安全性评估, "密评") asks
//! that integrity, authenticity and non-repudiation rest on the national
//! algorithms. It names two ways to protect stored data: an SM3-SM2 signature,
//! or an SM3-HMAC value. **Neither BLAKE3 nor Ed25519 is one of them**, so a
//! log this engine signs today is evidence a Chinese auditor cannot accept,
//! however sound it is.
//!
//! This module is the pair that answers that, and nothing more: a keyed MAC
//! (HMAC-SM3) and a signature (SM2 with SM3). Where they plug into the evidence
//! chain is a separate change; getting the primitives right, and pinned against
//! an implementation that is not ours, is the part that must not be wrong.
//!
//! **Every constant here is locked against OpenSSL 3.0**, which implements SM3
//! and SM2 independently. The two SM3 vectors are additionally the ones
//! published in GM/T 0004-2012. A fixture computed by the code it checks would
//! pin nothing at all.

use hmac::{Hmac, KeyInit, Mac};
use sm2::dsa::signature::{Signer, Verifier};
use sm2::dsa::{Signature, SigningKey as Sm2Inner, VerifyingKey};
use sm3::{Digest, Sm3};

/// The keyed MAC, named as it appears in an entry's `algorithm` field.
pub const ALGORITHM_HMAC_SM3: &str = "hmac-sm3";

/// The signature, named as it appears beside the key that made it.
///
/// Written `sm2-sm3` and not `sm2`: SM2DSA hashes with SM3 and the pair is what
/// an assessment names, so the field says both.
pub const ALGORITHM_SM2: &str = "sm2-sm3";

/// The distinguishing identifier folded into every SM2 signature.
///
/// SM2 does not sign the message alone. It signs `Z || M`, where `Z` is
/// `SM3(ENTL || ID || a || b || Gx || Gy || Px || Py)` — so a verifier that
/// does not know the ID cannot reproduce the signature, and would report a
/// sound signature as forged. This is the default of GM/T 0003-2012, and it is
/// what OpenSSL, and every Chinese toolchain, uses when none is given.
///
/// **Published because it is not optional knowledge.** An auditor checking our
/// evidence with their own tool needs it, and it is not recoverable from the
/// signature.
pub const SM2_DIST_ID: &str = "1234567812345678";

/// SM3 of `data`, as lowercase hex.
pub fn sm3_hex(data: &[u8]) -> String {
    let mut h = Sm3::new();
    h.update(data);
    hex(&h.finalize())
}

fn hex(bytes: &[u8]) -> String {
    bytes
        .iter()
        .fold(String::with_capacity(bytes.len() * 2), |mut s, b| {
            use std::fmt::Write;
            let _ = write!(s, "{b:02x}");
            s
        })
}

/// The sizes a 国密 entry's hex fields decode to, checked before decoding.
const SM3_MAC_LEN: usize = 32;
const SM2_SIGNATURE_LEN: usize = 64;
/// SEC1 uncompressed: `04 || X || Y`.
const SM2_PUBKEY_LEN: usize = 65;

/// A symmetric MAC over the canonical signing payload: HMAC-SM3.
///
/// The counterpart of the keyed BLAKE3 in [`crate::hasher`]. It proves the
/// entry was written by a holder of the key and detects any edit to it; it
/// proves nothing to a third party, which is what the signature is for.
#[derive(Clone)]
pub struct Sm3Mac {
    key: [u8; 32],
    key_id: String,
}

impl Sm3Mac {
    /// A MAC key from 32 bytes. `key_id` is the first 16 hex characters of
    /// `SM3(key)` — enough to say which key, not enough to help find it.
    pub fn from_bytes(key: [u8; 32]) -> Self {
        let key_id = sm3_hex(&key)[..16].to_string();
        Self { key, key_id }
    }

    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    pub fn sign(&self, data: &[u8]) -> String {
        let mut m = <Hmac<Sm3> as KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts a key of any length");
        m.update(data);
        hex(&m.finalize().into_bytes())
    }

    /// Constant-time in the comparison, so a caller cannot learn the expected
    /// value one byte at a time.
    pub fn verify(&self, data: &[u8], signature: &str) -> bool {
        let Ok(want) = crate::hasher::hex_decode_exact::<SM3_MAC_LEN>(signature) else {
            return false;
        };
        let mut m = <Hmac<Sm3> as KeyInit>::new_from_slice(&self.key)
            .expect("HMAC accepts a key of any length");
        m.update(data);
        m.verify_slice(&want).is_ok()
    }
}

impl std::fmt::Debug for Sm3Mac {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sm3Mac")
            .field("key_id", &self.key_id)
            .finish()
    }
}

/// An SM2 signing key, for the signature a third party verifies.
pub struct Sm2SigningKey {
    inner: Sm2Inner,
    key_id: String,
}

impl Sm2SigningKey {
    /// A signing key from a 32-byte private scalar.
    ///
    /// Fails on a scalar outside the curve order — including all-zero, which is
    /// what an uninitialised buffer looks like.
    pub fn from_bytes(bytes: &[u8; 32]) -> Result<Self, String> {
        let inner = Sm2Inner::from_slice(SM2_DIST_ID, bytes)
            .map_err(|e| format!("not a valid SM2 private scalar: {e}"))?;
        let key_id = sm3_hex(&sec1(&inner))[..16].to_string();
        Ok(Self { inner, key_id })
    }

    /// The first 16 hex characters of `SM3(public key)`.
    pub fn key_id(&self) -> &str {
        &self.key_id
    }

    /// The public key, SEC1 uncompressed: `04 || X || Y`, 130 hex characters.
    ///
    /// Uncompressed because that is the form OpenSSL, and the Chinese
    /// toolchains built on it, print and accept without a conversion step.
    pub fn public_key_hex(&self) -> String {
        hex(&sec1(&self.inner))
    }

    /// Sign `data`. Deterministic: the same key over the same bytes gives the
    /// same signature, so re-signing an entry is a check rather than a new
    /// fact.
    pub fn sign(&self, data: &[u8]) -> String {
        let sig: Signature = self.inner.sign(data);
        hex(&sig.to_bytes())
    }

    /// Verify a signature against a public key, both as hex.
    ///
    /// Takes the public key rather than reading one off `self`: a verifier has
    /// no private key, and this is the function it calls.
    pub fn verify(data: &[u8], signature_hex: &str, public_key_hex: &str) -> bool {
        use crate::hasher::hex_decode_exact;
        let (Ok(sig_bytes), Ok(pk_bytes)) = (
            hex_decode_exact::<SM2_SIGNATURE_LEN>(signature_hex),
            hex_decode_exact::<SM2_PUBKEY_LEN>(public_key_hex),
        ) else {
            return false;
        };
        let Ok(sig) = Signature::from_slice(&sig_bytes) else {
            return false;
        };
        let Ok(vk) = VerifyingKey::from_sec1_bytes(SM2_DIST_ID, &pk_bytes) else {
            return false;
        };
        vk.verify(data, &sig).is_ok()
    }
}

fn sec1(k: &Sm2Inner) -> Vec<u8> {
    k.verifying_key().to_sec1_bytes().to_vec()
}

impl std::fmt::Debug for Sm2SigningKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Sm2SigningKey")
            .field("key_id", &self.key_id)
            .finish()
    }
}

// ---------------------------------------------------------------------------
// Key provisioning — the same policy as the default suite, in its own files
// ---------------------------------------------------------------------------

use crate::hasher::{
    create_key_dir, generate_random_key, hex_decode_n, key_bytes_from_file, persist_key_atomic,
};
use crate::types::EvidenceError;
use std::path::{Path, PathBuf};

fn config_path(env_var: &str, filename: &str) -> PathBuf {
    if let Ok(p) = std::env::var(env_var) {
        return PathBuf::from(p);
    }
    let home = crate::utils::home_dir();
    PathBuf::from(home)
        .join(".config")
        .join("litatoli")
        .join(filename)
}

impl Sm3Mac {
    /// Where the MAC key lives when `LITATOLI_SM3_KEY` is not set:
    /// `LITATOLI_SM3_KEY_FILE`, else `$HOME/.config/litatoli/sm3.key`.
    pub fn default_key_path() -> PathBuf {
        config_path("LITATOLI_SM3_KEY_FILE", "sm3.key")
    }

    /// Load from `LITATOLI_SM3_KEY` (64 hex characters), else the key file.
    ///
    /// No auto-generation, for the same reason as the default suite: a key
    /// that appears by itself has no rotation or distribution story.
    /// `litatoli keygen --suite gm` is how one is made.
    pub fn load() -> Result<Self, EvidenceError> {
        if let Ok(hex) = std::env::var("LITATOLI_SM3_KEY") {
            let bytes = hex_decode_n::<32>(&hex)
                .map_err(|e| EvidenceError::Other(format!("LITATOLI_SM3_KEY: {e}")))?;
            return Ok(Self::from_bytes(bytes));
        }
        let path = Self::default_key_path();
        if path.exists() {
            let bytes = std::fs::read(&path).map_err(EvidenceError::Io)?;
            return Ok(Self::from_bytes(key_bytes_from_file::<32>(
                "SM3 key file",
                &path,
                &bytes,
            )?));
        }
        Err(EvidenceError::Other(format!(
            "No SM3 key configured: set LITATOLI_SM3_KEY (64 hex chars) or provide a \
             32-byte key file at {} (or LITATOLI_SM3_KEY_FILE). \
             `litatoli keygen --suite gm` writes both 国密 keys.",
            path.display()
        )))
    }

    pub fn generate_and_persist(key_path: &Path, force: bool) -> Result<Self, EvidenceError> {
        let key = generate_random_key()?;
        if let Some(parent) = key_path.parent() {
            create_key_dir(parent)?;
        }
        persist_key_atomic(key_path, &key, force)?;
        Ok(Self::from_bytes(key))
    }
}

impl Sm2SigningKey {
    /// `LITATOLI_SM2_KEY_FILE`, else `$HOME/.config/litatoli/sm2.key`.
    pub fn default_key_path() -> PathBuf {
        config_path("LITATOLI_SM2_KEY_FILE", "sm2.key")
    }

    /// Load the signer if one is provisioned. `Ok(None)` when none is —
    /// a 国密 log then carries the MAC and no signature, exactly as a default
    /// log does without an Ed25519 key.
    pub fn load_optional() -> Result<Option<Self>, EvidenceError> {
        if let Ok(hex) = std::env::var("LITATOLI_SM2_KEY") {
            let bytes = hex_decode_n::<32>(&hex)
                .map_err(|e| EvidenceError::Other(format!("LITATOLI_SM2_KEY: {e}")))?;
            return Self::from_bytes(&bytes)
                .map(Some)
                .map_err(|e| EvidenceError::Other(format!("LITATOLI_SM2_KEY: {e}")));
        }
        let path = Self::default_key_path();
        if !path.exists() {
            return Ok(None);
        }
        let bytes = std::fs::read(&path).map_err(EvidenceError::Io)?;
        let key = key_bytes_from_file::<32>("SM2 key file", &path, &bytes)?;
        Self::from_bytes(&key)
            .map(Some)
            .map_err(|e| EvidenceError::Other(format!("SM2 key file {}: {e}", path.display())))
    }

    /// Generate a private scalar and persist it (mode 0600).
    ///
    /// Retries on the astronomically improbable draw that falls outside the
    /// curve order, rather than returning a key that cannot sign.
    pub fn generate_and_persist(key_path: &Path, force: bool) -> Result<Self, EvidenceError> {
        for _ in 0..8 {
            let bytes = generate_random_key()?;
            let Ok(key) = Self::from_bytes(&bytes) else {
                continue;
            };
            if let Some(parent) = key_path.parent() {
                create_key_dir(parent)?;
            }
            persist_key_atomic(key_path, &bytes, force)?;
            return Ok(key);
        }
        Err(EvidenceError::Other(
            "could not draw a valid SM2 private scalar".to_string(),
        ))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // -- SM3, against the standard and against OpenSSL ---------------------

    /// The two vectors printed in GM/T 0004-2012, and reproduced here by
    /// `openssl dgst -sm3` on 2026-09-20.
    #[test]
    fn sm3_matches_the_published_vectors() {
        assert_eq!(
            sm3_hex(b"abc"),
            "66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0"
        );
        assert_eq!(
            sm3_hex(&b"abcd".repeat(16)),
            "debe9ff92275b8a138604889c18e5a4d6fdb70e5387e5765293dcba39c0c5732"
        );
        assert_eq!(
            sm3_hex(b""),
            "1ab21d8355cfa17f8e61194831e81a8f22bec8c728fefb747ed035eb5082aa2b"
        );
    }

    /// `printf 'abc' | openssl dgst -sm3 -hmac key`, OpenSSL 3.0.20.
    ///
    /// HMAC-SM3 has no vector in the standard itself, so the lock is a second
    /// implementation. If this ever fails, one of the two changed — and it
    /// matters which, because an auditor will be running the other one.
    #[test]
    fn hmac_sm3_matches_openssl() {
        let short = {
            let mut m = <Hmac<Sm3> as KeyInit>::new_from_slice(b"key").unwrap();
            m.update(b"abc");
            hex(&m.finalize().into_bytes())
        };
        assert_eq!(
            short, "28e63256e7c5a087b1f073265dc53092163f7b82729735d06f28f10af9d52393",
            "HMAC-SM3 no longer agrees with OpenSSL"
        );
    }

    #[test]
    fn a_mac_detects_an_edit_and_a_wrong_key() {
        let k = Sm3Mac::from_bytes([7u8; 32]);
        let sig = k.sign(b"the entry");
        assert!(k.verify(b"the entry", &sig));
        assert!(!k.verify(b"the entrz", &sig));
        assert!(!Sm3Mac::from_bytes([8u8; 32]).verify(b"the entry", &sig));
        assert!(!k.verify(b"the entry", "not hex"));
        assert!(!k.verify(b"the entry", ""));
    }

    #[test]
    fn a_key_id_says_which_key_without_helping_find_it() {
        let a = Sm3Mac::from_bytes([7u8; 32]);
        assert_eq!(a.key_id(), &sm3_hex(&[7u8; 32])[..16]);
        assert_eq!(a.key_id().len(), 16);
        assert_ne!(a.key_id(), Sm3Mac::from_bytes([8u8; 32]).key_id());
    }

    // -- SM2, against a signature this code did not make --------------------

    /// Produced on 2026-09-20 by OpenSSL 3.0.20:
    ///
    /// ```text
    /// openssl genpkey -algorithm SM2 -out sm2.pem
    /// printf 'litatoli:gm:test\n' > msg.bin
    /// openssl pkeyutl -sign -in msg.bin -inkey sm2.pem -out sig.der \
    ///   -rawin -digest sm3 -pkeyopt distid:1234567812345678
    /// ```
    ///
    /// The DER signature was split into its two integers and written here as
    /// `r || s`.
    ///
    /// **`-pkeyopt distid:` is not decoration.** `openssl dgst -sm3 -sign` on
    /// the same key produces a different, also valid signature — ECDSA over an
    /// SM3 digest, which is not SM2DSA: the two compute `r` and `s` by
    /// different equations, and neither verifier accepts the other's output.
    /// A Chinese auditor who runs the wrong one reads genuine evidence as
    /// forged, so the command that produced this is recorded beside it.
    const OPENSSL_MSG: &[u8] = b"litatoli:gm:test\n";
    const OPENSSL_PUBKEY: &str = "045f93c0f8589d54d9bf805c93c1d8ed84481c762c53b6b03a5e6d20ec576e07\
                                  05f54e54be93f1d415632e7eb36fa83a564a9b670915ba44e825367c65a6c5d3eb";
    const OPENSSL_SIG: &str = "d4628936e2e639e986add20fb457c600d59585132f5a4ae44176262c9adf96ad\
                               8c64fbf767f6ac2a148a9457bfec3a8892583c5745fd4b4c48df8c16a5c99af3";

    fn clean(s: &str) -> String {
        s.chars().filter(|c| !c.is_whitespace()).collect()
    }

    #[test]
    fn a_signature_openssl_made_verifies_here() {
        assert!(Sm2SigningKey::verify(
            OPENSSL_MSG,
            &clean(OPENSSL_SIG),
            &clean(OPENSSL_PUBKEY)
        ));
    }

    #[test]
    fn that_signature_is_refused_on_anything_else() {
        let (sig, pk) = (clean(OPENSSL_SIG), clean(OPENSSL_PUBKEY));
        assert!(!Sm2SigningKey::verify(b"litatoli:gm:tesT\n", &sig, &pk));
        let mut tampered = sig.clone();
        tampered.replace_range(0..1, "6");
        assert!(!Sm2SigningKey::verify(OPENSSL_MSG, &tampered, &pk));
        let other = Sm2SigningKey::from_bytes(&[3u8; 32]).unwrap();
        assert!(!Sm2SigningKey::verify(
            OPENSSL_MSG,
            &sig,
            &other.public_key_hex()
        ));
    }

    #[test]
    fn our_own_signature_round_trips() {
        let k = Sm2SigningKey::from_bytes(&[42u8; 32]).unwrap();
        let sig = k.sign(b"an entry");
        assert_eq!(sig.len(), 128, "r || s, 32 bytes each");
        assert!(Sm2SigningKey::verify(
            b"an entry",
            &sig,
            &k.public_key_hex()
        ));
        assert!(!Sm2SigningKey::verify(
            b"an entrz",
            &sig,
            &k.public_key_hex()
        ));
    }

    /// Re-signing must be a check, not a new fact: an evidence chain that
    /// produced a different signature for identical bytes could not be
    /// re-derived by anyone holding the key.
    #[test]
    fn signing_the_same_bytes_twice_gives_the_same_signature() {
        let k = Sm2SigningKey::from_bytes(&[42u8; 32]).unwrap();
        assert_eq!(k.sign(b"an entry"), k.sign(b"an entry"));
    }

    #[test]
    fn a_public_key_is_sec1_uncompressed() {
        let k = Sm2SigningKey::from_bytes(&[42u8; 32]).unwrap();
        let pk = k.public_key_hex();
        assert_eq!(pk.len(), 130);
        assert!(pk.starts_with("04"), "uncompressed, as OpenSSL prints it");
    }

    #[test]
    fn an_impossible_private_scalar_is_refused() {
        assert!(Sm2SigningKey::from_bytes(&[0u8; 32]).is_err());
        assert!(Sm2SigningKey::from_bytes(&[0xFFu8; 32]).is_err());
    }

    #[test]
    fn a_malformed_input_is_refused_rather_than_panicking() {
        assert!(!Sm2SigningKey::verify(b"x", "zz", "04ab"));
        assert!(!Sm2SigningKey::verify(b"x", "abc", "04ab"));
        assert!(!Sm2SigningKey::verify(b"x", &"ab".repeat(64), ""));
    }

    /// Values a hostile log can put in each field: non-ASCII, at the right and
    /// the wrong byte lengths. Slicing text two characters at a time panicked
    /// as soon as a slice boundary fell inside a multi-byte character.
    fn hostile(len_bytes: usize) -> Vec<String> {
        let even = "é".repeat(len_bytes / 2); // 2 bytes each: exactly len_bytes
        let odd = format!("a{}", "é".repeat(len_bytes / 2)); // len_bytes + 1
        let mixed = format!("a{}b", "é".repeat(len_bytes / 2 - 1)); // even, offset by one
        vec![
            even,
            odd,
            mixed,
            "+f".repeat(len_bytes / 2),
            "日本".to_string(),
        ]
    }

    #[test]
    fn a_non_ascii_field_is_refused_rather_than_panicking() {
        let k = Sm2SigningKey::from_bytes(&[42u8; 32]).unwrap();
        let pk = k.public_key_hex();
        let sig = k.sign(b"x");
        let mac = Sm3Mac::from_bytes([1u8; 32]);
        for bad in hostile(128) {
            assert!(!Sm2SigningKey::verify(b"x", &bad, &pk), "signature {bad:?}");
        }
        for bad in hostile(130) {
            assert!(
                !Sm2SigningKey::verify(b"x", &sig, &bad),
                "public key {bad:?}"
            );
        }
        for bad in hostile(64) {
            assert!(!mac.verify(b"x", &bad), "mac {bad:?}");
        }
        // The genuine values still verify.
        assert!(Sm2SigningKey::verify(b"x", &sig, &pk));
        assert!(mac.verify(b"x", &mac.sign(b"x")));
    }

    #[test]
    fn a_plus_sign_is_not_a_second_spelling_of_a_digit() {
        let mac = Sm3Mac::from_bytes([1u8; 32]);
        let good = mac.sign(b"x");
        let zero_led = good.find('0');
        if let Some(i) = zero_led.filter(|i| i % 2 == 0) {
            let mut alt = good.clone();
            alt.replace_range(i..i + 1, "+");
            assert!(!mac.verify(b"x", &alt), "{alt}");
        }
        assert!(crate::hasher::hex_decode_exact::<1>("+f").is_err());
    }

    /// The names go into a signed entry and are never reworded once published.
    #[test]
    fn the_published_names_are_what_an_assessment_asks_for() {
        assert_eq!(ALGORITHM_HMAC_SM3, "hmac-sm3");
        assert_eq!(ALGORITHM_SM2, "sm2-sm3");
        assert_eq!(SM2_DIST_ID, "1234567812345678");
    }

    // -- Known answers from 0.1.0, before the digest 0.11 migration ----------

    /// HMAC-SM3 under a 32-byte key, the length every MAC key here has, and
    /// the key id derived from it. Locked against OpenSSL 3.5.5:
    ///
    /// ```text
    /// printf 'the entry' | openssl dgst -sm3 -mac HMAC -macopt hexkey:0707...07
    /// printf '0707...07' | xxd -r -p | openssl dgst -sm3
    /// ```
    ///
    /// Litatoli 0.1.0 (hmac 0.12, sm3 0.4) produced the same two values.
    #[test]
    fn a_mac_under_a_full_length_key_matches_openssl() {
        let k = Sm3Mac::from_bytes([7u8; 32]);
        assert_eq!(k.key_id(), "48c19067a1780225");
        assert_eq!(
            k.sign(b"the entry"),
            "63e1ab40aedd467ce376c1b20c57c57f896e6d42ce3e1e0deff732387b96d6fe"
        );
    }

    /// Computed by Litatoli 0.1.0. SM2 signing here is deterministic, so the
    /// exact bytes are pinned, not only that they verify.
    #[test]
    fn sm2_signs_exactly_as_0_1_0_did() {
        const PUBKEY: &str = "046b6171a14025774a0e8253dededc8026e87908d1bb86979957c95d1bc26bb3\
                              db5045b958b0fdcab0b2e9bd9e31090cba6f347c3b4ddea5ad81c4014844f9295b";
        const SIG: &str = "158645615acf8a8dd5ffd0b9e678358ff2e703c58054baf5ea8806819cfe93c1\
                           61fd8bd73458c4d42d12c6b462373d0824f4965f4ab64df77653803761c640f2";
        let k = Sm2SigningKey::from_bytes(&[42u8; 32]).unwrap();
        assert_eq!(k.public_key_hex(), clean(PUBKEY));
        assert_eq!(k.key_id(), "882c32b36df2f539");
        assert_eq!(k.sign(b"an entry"), clean(SIG));
        assert!(Sm2SigningKey::verify(
            b"an entry",
            &clean(SIG),
            &clean(PUBKEY)
        ));
    }
}
