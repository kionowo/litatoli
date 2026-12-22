//! An application package, and the question everyone asks about two of them.
//!
//! A HAP — the package a HarmonyOS application ships in — is a ZIP. So is an
//! APK. A ZIP records a date on every entry, so two builds of one unchanged
//! source produce two files with two different hashes. Comparing the hashes
//! answers "different" and teaches the reader nothing.
//!
//! What a reader actually wants to know is whether the *payload* is the same.
//! This module answers that, at three levels, and every answer says which level
//! produced it:
//!
//! | Level | What it reads | What it can say |
//! |---|---|---|
//! | [`Level::Identity`] | the tail of the file | which package, which version, which SDK compiled it |
//! | [`Level::Inventory`] | the central directory | that two packages DIFFER |
//! | [`Level::Content`] | every entry's bytes | that two packages are the SAME |
//!
//! **The inventory level may never claim identity.** It compares CRC-32, which
//! is 32 bits and is cheap to collide on purpose. A difference it finds is
//! real; an agreement it finds is a hint. Only [`Level::Content`], which hashes
//! the bytes with BLAKE3, asserts [`Verdict::Matched`].
//!
//! What normalisation drops is published in [`IGNORED_BY_NORMALISATION`] and
//! travels inside the attestation, not only in this documentation. A claim that
//! "only the envelope differs" is worth nothing unless the reader can see which
//! envelope was meant.

use crate::types::{EvidenceError, Finding};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::io::{Read, Seek, SeekFrom};
use std::path::Path;

/// Marks the end of a HarmonyOS signature block, in plain ASCII, immediately
/// before the central directory. The block's own length sits just before it.
const HAP_SIGN_MAGIC: &[u8; 16] = b"<hap sign block>";

const EOCD_SIG: [u8; 4] = [b'P', b'K', 5, 6];
const CENTRAL_SIG: [u8; 4] = [b'P', b'K', 1, 2];
const LOCAL_SIG: [u8; 4] = [b'P', b'K', 3, 4];
/// ZIP64 end-of-central-directory record, and the 20-byte locator that points
/// at it and sits immediately before the ordinary record.
const ZIP64_EOCD_SIG: [u8; 4] = [b'P', b'K', 6, 6];
const ZIP64_LOCATOR_SIG: [u8; 4] = [b'P', b'K', 6, 7];
/// The extra-field header id carrying an entry's 64-bit sizes and offset.
const ZIP64_EXTRA_ID: u16 = 0x0001;
/// A 32-bit field at this value means "the real one is in the ZIP64 record".
const U32_SENTINEL: u32 = 0xFFFF_FFFF;

/// How far back from the end of the file the end-of-central-directory record
/// may sit: its fixed part, the largest archive comment a ZIP can hold, and
/// room for the ZIP64 locator that precedes it.
const EOCD_SEARCH: u64 = 22 + 0xFFFF + 20;

/// Refused past this many entries rather than allocating for a crafted count.
/// Well above any real package: the two measured HAPs carry 28 and 30.
const MAX_ENTRIES: usize = 200_000;

/// What a package may make this reader hold or produce. Each one is checked
/// against the DECLARED size, before a byte is allocated or read: a ZIP64
/// field is eight bytes the packer chose, and a 200-byte archive could
/// declare an entry of 2^62 bytes and have the reader try to allocate it.
///
/// The central directory: tens of kilobytes in a real HAP or APK.
const MAX_CENTRAL_DIRECTORY_BYTES: u64 = 64 << 20;
/// `module.json`, compressed or not: a few kilobytes in practice.
const MAX_MANIFEST_BYTES: u64 = 4 << 20;
/// One entry's uncompressed bytes.
const MAX_ENTRY_EXPANDED_BYTES: u64 = 4 << 30;
/// Every entry's uncompressed bytes together.
const MAX_TOTAL_EXPANDED_BYTES: u64 = 16 << 30;

/// Work actually done hashing content: bytes read from the file plus bytes
/// produced by inflating them, per entry and in total.
///
/// The declared sizes above say what a package CLAIMS. They do not bound the
/// work: a thousand directory records may name one and the same data range,
/// and each is hashed again. This counts what is processed, as it is
/// processed, and stops the moment a budget is spent.
#[derive(Debug, Clone)]
pub(crate) struct WorkBudget {
    per_entry: u64,
    total: u64,
    used: u64,
}

impl WorkBudget {
    pub(crate) fn new(per_entry: u64, total: u64) -> Self {
        Self {
            per_entry,
            total,
            used: 0,
        }
    }

    fn standard() -> Self {
        // Reading and producing each count, so twice the expansion ceilings.
        Self::new(2 * MAX_ENTRY_EXPANDED_BYTES, 2 * MAX_TOTAL_EXPANDED_BYTES)
    }

    /// Charge `n` bytes to `entry_used` and the total; refuse once either
    /// budget is exceeded.
    fn charge(&mut self, entry_used: &mut u64, n: u64, name: &str) -> Result<(), Refusal> {
        *entry_used = entry_used.saturating_add(n);
        self.used = self.used.saturating_add(n);
        if *entry_used > self.per_entry {
            return Err(Refusal::too_large(
                &format!("hashing '{name}'"),
                *entry_used,
                self.per_entry,
            ));
        }
        if self.used > self.total {
            return Err(Refusal::too_large(
                "hashing the package's entries",
                self.used,
                self.total,
            ));
        }
        Ok(())
    }
}

/// What the normalised digests deliberately do not cover.
///
/// Published as part of every attestation. Each one varies between two builds
/// of identical source, or is metadata the payload does not depend on.
pub const IGNORED_BY_NORMALISATION: &[&str] = &[
    "entry_order",
    "dos_mtime",
    "compression_method",
    "general_purpose_flags",
    "zip_extra_fields",
    "external_attributes",
    "entry_comment",
    "archive_comment",
    "hap_sign_block",
];

/// How much of the package was read, and therefore what may be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Level {
    /// The declared identity only — who this package says it is.
    Identity,
    /// The central directory: names, CRC-32, sizes. Never asserts identity.
    Inventory,
    /// Every entry's bytes, hashed. The only level that asserts identity.
    Content,
}

impl Level {
    pub fn as_str(self) -> &'static str {
        match self {
            Level::Identity => "identity",
            Level::Inventory => "inventory",
            Level::Content => "content",
        }
    }
}

/// A refusal to attest, with the code a caller branches on.
///
/// The codes are registered in [`crate::reason_contract::PUBLISHED`], and a
/// test in this module fails the build if one of them is not.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Refusal {
    pub reason: &'static str,
    pub message: String,
}

impl Refusal {
    fn new(reason: &'static str, message: impl Into<String>) -> Self {
        Self {
            reason,
            message: message.into(),
        }
    }

    /// Every reason this module may refuse with.
    pub const REASONS: &'static [&'static str] = &[
        "package_unreadable",
        "package_entry_duplicated",
        "package_too_large",
    ];

    fn too_large(what: &str, declared: u64, limit: u64) -> Self {
        Self::new(
            "package_too_large",
            format!("{what} declares {declared} bytes, beyond the {limit} this reader accepts"),
        )
    }
}

impl From<Refusal> for EvidenceError {
    fn from(r: Refusal) -> Self {
        EvidenceError::Other(r.message)
    }
}

impl From<Refusal> for Finding {
    fn from(r: Refusal) -> Self {
        Finding::new(r.reason, r.message)
    }
}

/// Where the signature block sits, for a package that carries one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignBlock {
    pub offset: u64,
    pub size: u64,
}

/// One entry, as the central directory describes it.
#[derive(Debug, Clone)]
struct CentralEntry {
    name: Vec<u8>,
    crc: u32,
    uncompressed_size: u64,
    compressed_size: u64,
    method: u16,
    local_header_offset: u64,
    has_extra: bool,
}

/// What one package is, said so that two of them can be compared.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PackageAttestation {
    /// `hap`, `apk`, or `zip` when neither marker is present.
    pub format: String,
    /// How much was read. Decides what a comparison is allowed to claim.
    pub level: Level,
    /// BLAKE3 of the whole file, envelope included. Changes on every build.
    pub file_digest: String,
    pub entry_count: usize,
    /// Over `(name, crc32, size)`, sorted by name. Never asserts identity.
    pub inventory_digest: String,
    /// Over `(name, blake3(bytes), size)`, sorted by name. Absent below
    /// [`Level::Content`] — absent, not empty, because nobody looked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub content_digest: Option<String>,
    pub signed: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sign_block: Option<SignBlock>,
    /// Bytes of ZIP archive comment. Part of the envelope, recorded because it
    /// is a place where something can be hidden.
    pub archive_comment_bytes: usize,
    /// How many entries carry ZIP extra fields. Envelope, and normalisation
    /// drops it — counted so a reader can see how much envelope there was.
    pub entries_with_extra_fields: usize,
    /// Read from `module.json` for a HAP: bundle, version, and the SDK version
    /// that compiled it. Empty where the package declares none.
    pub identity: BTreeMap<String, serde_json::Value>,
    /// [`IGNORED_BY_NORMALISATION`], carried in the evidence itself.
    pub ignored: Vec<String>,
    /// Empty when the package is internally consistent.
    pub findings: Vec<Finding>,
}

impl PackageAttestation {
    /// False when any finding was raised: the package is readable but it is not
    /// one a claim should be built on.
    pub fn consistent(&self) -> bool {
        self.findings.is_empty()
    }
}

/// What comparing two attestations established.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    /// The payloads are the same. Only [`Level::Content`] may say this.
    Matched,
    /// The payloads differ. Any level may say this.
    Diverged,
    /// Nothing was found to differ, and identity was not established.
    NoDifferenceFound,
    /// The comparison did not run. `reason` says why.
    NotAttempted,
}

/// The result of comparing two packages, with the level that produced it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Comparison {
    pub verdict: Verdict,
    /// The weaker of the two levels — a comparison claims no more than its
    /// thinner side read.
    pub level: Level,
    /// Why, where the verdict is not self-explanatory.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<String>,
    /// True when the files differ byte for byte, which is the ordinary case for
    /// two builds of the same source.
    pub file_digest_differs: bool,
}

/// Compare two attestations without re-reading either package.
pub fn compare(a: &PackageAttestation, b: &PackageAttestation) -> Comparison {
    let level = if a.level == Level::Content && b.level == Level::Content {
        Level::Content
    } else if a.level == Level::Identity || b.level == Level::Identity {
        Level::Identity
    } else {
        Level::Inventory
    };
    let file_digest_differs = a.file_digest != b.file_digest;

    if !a.consistent() || !b.consistent() {
        return Comparison {
            verdict: Verdict::NotAttempted,
            level,
            reason: Some("a package is internally inconsistent; see its findings".into()),
            file_digest_differs,
        };
    }

    if level == Level::Identity {
        return Comparison {
            verdict: Verdict::NotAttempted,
            level,
            reason: Some("identity level reads no inventory, so it compares nothing".into()),
            file_digest_differs,
        };
    }

    if a.inventory_digest != b.inventory_digest {
        return Comparison {
            verdict: Verdict::Diverged,
            level,
            reason: Some("the inventories differ: names, CRC-32 or sizes are not the same".into()),
            file_digest_differs,
        };
    }

    match (level, &a.content_digest, &b.content_digest) {
        (Level::Content, Some(x), Some(y)) if x == y => Comparison {
            verdict: Verdict::Matched,
            level,
            reason: None,
            file_digest_differs,
        },
        (Level::Content, Some(_), Some(_)) => Comparison {
            verdict: Verdict::Diverged,
            level,
            reason: Some("the inventories agree and the contents do not".into()),
            file_digest_differs,
        },
        // CRC-32 is 32 bits and collides on demand. An agreement here is a
        // hint, and saying "matched" from it would be a false claim.
        _ => Comparison {
            verdict: Verdict::NoDifferenceFound,
            level,
            reason: Some(
                "the inventories agree; CRC-32 is not a proof of identity, \
                 so the content level is needed to assert it"
                    .into(),
            ),
            file_digest_differs,
        },
    }
}

/// Read a package and attest to it at `level`.
pub fn attest(path: &Path, level: Level) -> Result<PackageAttestation, Refusal> {
    attest_with_budget(path, level, &mut WorkBudget::standard())
}

/// [`attest`], with the work budget named — so a test can bound the work with
/// a few hundred bytes instead of gigabytes, and read what was spent.
pub(crate) fn attest_with_budget(
    path: &Path,
    level: Level,
    budget: &mut WorkBudget,
) -> Result<PackageAttestation, Refusal> {
    let mut f = std::fs::File::open(path).map_err(|e| {
        Refusal::new(
            "package_unreadable",
            format!("cannot open the package: {e}"),
        )
    })?;
    let size = f
        .metadata()
        .map_err(|e| {
            Refusal::new(
                "package_unreadable",
                format!("cannot size the package: {e}"),
            )
        })?
        .len();

    let (entries, central_offset, archive_comment_bytes) = read_central_directory(&mut f, size)?;
    let sign_block = find_sign_block(&mut f, central_offset)?;
    let mut findings = Vec::new();

    let inventory_digest = digest_lines(
        b"litatoli:app_package:inventory:1\n",
        entries.iter().map(|e| {
            let mut line = e.name.clone();
            line.push(0);
            line.extend_from_slice(format!("{:08x}", e.crc).as_bytes());
            line.push(0);
            line.extend_from_slice(e.uncompressed_size.to_string().as_bytes());
            line.push(b'\n');
            line
        }),
    );

    let content_digest = if level == Level::Content {
        Some(content_digest(
            &mut f,
            &entries,
            central_offset,
            &mut findings,
            budget,
        )?)
    } else {
        None
    };

    let identity = if level == Level::Identity || !entries.is_empty() {
        read_identity(&mut f, &entries, central_offset)?
    } else {
        BTreeMap::new()
    };

    Ok(PackageAttestation {
        format: detect_format(&entries).to_string(),
        level,
        file_digest: file_digest(&mut f)?,
        entry_count: entries.len(),
        inventory_digest,
        content_digest,
        signed: sign_block.is_some(),
        sign_block,
        archive_comment_bytes,
        entries_with_extra_fields: entries.iter().filter(|e| e.has_extra).count(),
        identity,
        ignored: IGNORED_BY_NORMALISATION
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        findings,
    })
}

fn detect_format(entries: &[CentralEntry]) -> &'static str {
    let has = |n: &str| entries.iter().any(|e| e.name == n.as_bytes());
    if has("module.json") && has("pack.info") {
        "hap"
    } else if has("AndroidManifest.xml") {
        "apk"
    } else {
        "zip"
    }
}

fn file_digest(f: &mut std::fs::File) -> Result<String, Refusal> {
    f.seek(SeekFrom::Start(0))
        .map_err(|e| Refusal::new("package_unreadable", format!("cannot rewind: {e}")))?;
    let mut h = blake3::Hasher::new();
    let mut buf = vec![0u8; 1 << 20];
    loop {
        let n = f
            .read(&mut buf)
            .map_err(|e| Refusal::new("package_unreadable", format!("cannot read: {e}")))?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(format!("blake3:{}", h.finalize().to_hex()))
}

fn digest_lines(domain: &[u8], lines: impl Iterator<Item = Vec<u8>>) -> String {
    let mut v: Vec<Vec<u8>> = lines.collect();
    // Sorted by the line, which begins with the NUL-terminated name. NUL is
    // below every other byte, so this is exactly ordering by name.
    v.sort();
    let mut h = blake3::Hasher::new();
    h.update(domain);
    for line in v {
        h.update(&line);
    }
    format!("blake3:{}", h.finalize().to_hex())
}

fn read_u16(b: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([b[at], b[at + 1]])
}

fn read_u32(b: &[u8], at: usize) -> u32 {
    u32::from_le_bytes([b[at], b[at + 1], b[at + 2], b[at + 3]])
}

fn read_u64(b: &[u8], at: usize) -> u64 {
    let mut v = [0u8; 8];
    v.copy_from_slice(&b[at..at + 8]);
    u64::from_le_bytes(v)
}

/// The 64-bit values a ZIP64 extra field carries, in the fixed order the
/// format defines: uncompressed size, compressed size, local header offset.
///
/// **Only the fields whose 32-bit slot held the sentinel are present**, and
/// they are not tagged — position is the whole encoding. Reading one that is
/// not there yields the next one's value, which is why `want` is passed in
/// rather than inferred.
fn zip64_extra(extra: &[u8], want: [bool; 3]) -> [Option<u64>; 3] {
    let mut out = [None; 3];
    let mut o = 0usize;
    while o + 4 <= extra.len() {
        let id = read_u16(extra, o);
        let len = read_u16(extra, o + 2) as usize;
        let body_at = o + 4;
        if body_at + len > extra.len() {
            break;
        }
        if id == ZIP64_EXTRA_ID {
            let body = &extra[body_at..body_at + len];
            let mut b = 0usize;
            for (slot, wanted) in out.iter_mut().zip(want) {
                if wanted && b + 8 <= body.len() {
                    *slot = Some(read_u64(body, b));
                    b += 8;
                }
            }
            break;
        }
        o = body_at + len;
    }
    out
}

/// Parse the end-of-central-directory record and every entry it points at.
///
/// Returns the entries, where the central directory begins, and how many bytes
/// of archive comment trail the record.
fn read_central_directory(
    f: &mut std::fs::File,
    size: u64,
) -> Result<(Vec<CentralEntry>, u64, usize), Refusal> {
    let window = EOCD_SEARCH.min(size);
    let from = size - window;
    f.seek(SeekFrom::Start(from))
        .map_err(|e| Refusal::new("package_unreadable", format!("cannot seek: {e}")))?;
    let mut tail = vec![0u8; window as usize];
    f.read_exact(&mut tail)
        .map_err(|e| Refusal::new("package_unreadable", format!("cannot read the tail: {e}")))?;

    let at = (0..tail.len().saturating_sub(21))
        .rev()
        .find(|&i| tail[i..i + 4] == EOCD_SIG)
        .ok_or_else(|| {
            Refusal::new(
                "package_unreadable",
                "no end-of-central-directory record: this is not a ZIP-shaped package",
            )
        })?;

    // Where the directory has to end: at the record that follows it. A directory
    // ending earlier leaves bytes that one reader lists and another does not.
    let mut directory_end = from + at as u64;
    let disk_count = read_u16(&tail, at + 8) as usize;
    let mut count = read_u16(&tail, at + 10) as usize;
    if disk_count != count {
        return Err(Refusal::new(
            "package_unreadable",
            format!("the package declares {count} entries, and {disk_count} on its only disk"),
        ));
    }
    let mut cd_size = read_u32(&tail, at + 12) as u64;
    let mut cd_offset = read_u32(&tail, at + 16) as u64;
    let comment_len = read_u16(&tail, at + 20) as usize;

    // ZIP64 puts sentinels in the 32-bit slots and the real values in a record
    // of its own, found through a 20-byte locator immediately before this one.
    // Some packers write the record whatever the sizes, so its presence is not
    // a statement that anything is large.
    if at >= 20 && tail[at - 20..at - 16] == ZIP64_LOCATOR_SIG {
        let record_at = read_u64(&tail, at - 12);
        directory_end = record_at;
        if record_at.checked_add(56).is_none_or(|end| end > size) {
            return Err(Refusal::new(
                "package_unreadable",
                "the ZIP64 record is declared outside the file",
            ));
        }
        f.seek(SeekFrom::Start(record_at))
            .map_err(|e| Refusal::new("package_unreadable", format!("cannot seek: {e}")))?;
        let mut rec = [0u8; 56];
        f.read_exact(&mut rec).map_err(|e| {
            Refusal::new(
                "package_unreadable",
                format!("cannot read the ZIP64 record: {e}"),
            )
        })?;
        if rec[0..4] != ZIP64_EOCD_SIG {
            return Err(Refusal::new(
                "package_unreadable",
                "the ZIP64 locator points at something that is not a ZIP64 record",
            ));
        }
        let n = read_u64(&rec, 32);
        if n > MAX_ENTRIES as u64 {
            return Err(Refusal::new(
                "package_unreadable",
                format!("the package declares {n} entries, beyond the {MAX_ENTRIES} accepted"),
            ));
        }
        count = n as usize;
        cd_size = read_u64(&rec, 40);
        cd_offset = read_u64(&rec, 48);
    } else if count == 0xFFFF || cd_size == U32_SENTINEL as u64 || cd_offset == U32_SENTINEL as u64
    {
        // Sentinels with no locator: the record that would explain them is
        // absent. Guessing would produce a confident wrong digest.
        return Err(Refusal::new(
            "package_unreadable",
            "the package carries ZIP64 sentinels and no ZIP64 locator",
        ));
    }
    if count > MAX_ENTRIES {
        return Err(Refusal::new(
            "package_unreadable",
            format!("the package declares {count} entries, beyond the {MAX_ENTRIES} accepted"),
        ));
    }
    if cd_offset.checked_add(cd_size).is_none_or(|end| end > size) {
        return Err(Refusal::new(
            "package_unreadable",
            "the central directory is declared outside the file",
        ));
    }
    if cd_offset + cd_size != directory_end {
        return Err(Refusal::new(
            "package_unreadable",
            "unexplained bytes sit between the central directory and the record closing it",
        ));
    }
    if cd_size > MAX_CENTRAL_DIRECTORY_BYTES {
        return Err(Refusal::too_large(
            "the central directory",
            cd_size,
            MAX_CENTRAL_DIRECTORY_BYTES,
        ));
    }

    f.seek(SeekFrom::Start(cd_offset))
        .map_err(|e| Refusal::new("package_unreadable", format!("cannot seek: {e}")))?;
    let mut cd = vec![0u8; cd_size as usize];
    f.read_exact(&mut cd).map_err(|e| {
        Refusal::new(
            "package_unreadable",
            format!("cannot read the central directory: {e}"),
        )
    })?;

    // Every entry header is at least 46 bytes, so the directory's own size
    // bounds how many there can be, whatever the count says.
    let count = count.min(cd.len() / 46 + 1);
    let mut entries = Vec::with_capacity(count);
    let mut seen = std::collections::HashSet::with_capacity(count);
    let mut total_expanded = 0u64;
    let mut o = 0usize;
    for _ in 0..count {
        if o + 46 > cd.len() || cd[o..o + 4] != CENTRAL_SIG {
            return Err(Refusal::new(
                "package_unreadable",
                "the central directory ends earlier than it declared",
            ));
        }
        let method = read_u16(&cd, o + 10);
        let crc = read_u32(&cd, o + 16);
        let raw_csize = read_u32(&cd, o + 20);
        let raw_usize = read_u32(&cd, o + 24);
        let name_len = read_u16(&cd, o + 28) as usize;
        let extra_len = read_u16(&cd, o + 30) as usize;
        let comment = read_u16(&cd, o + 32) as usize;
        let raw_offset = read_u32(&cd, o + 42);
        let end = o + 46 + name_len;
        if end > cd.len() {
            return Err(Refusal::new(
                "package_unreadable",
                "an entry name runs past the central directory",
            ));
        }
        let name = cd[o + 46..end].to_vec();
        // ZIP64 replaces a field with a sentinel and moves its real value into
        // the extra field, positionally. Ask for exactly the ones replaced.
        let want = [
            raw_usize == U32_SENTINEL,
            raw_csize == U32_SENTINEL,
            raw_offset == U32_SENTINEL,
        ];
        let big = if want.iter().any(|w| *w) {
            if end + extra_len > cd.len() {
                return Err(Refusal::new(
                    "package_unreadable",
                    "an entry's extra field runs past the central directory",
                ));
            }
            zip64_extra(&cd[end..end + extra_len], want)
        } else {
            [None; 3]
        };
        let uncompressed_size = big[0].unwrap_or(raw_usize as u64);
        let compressed_size = big[1].unwrap_or(raw_csize as u64);
        let local_header_offset = big[2].unwrap_or(raw_offset as u64);
        if want.iter().zip(big).any(|(w, b)| *w && b.is_none()) {
            return Err(Refusal::new(
                "package_unreadable",
                format!(
                    "'{}' declares a ZIP64 sentinel with no ZIP64 extra field to explain it",
                    String::from_utf8_lossy(&name)
                ),
            ));
        }
        // The entry's data has to sit inside the file, before the directory —
        // checked here, with arithmetic that cannot wrap, so no reader below
        // ever seeks or allocates for a range the file does not hold.
        let shown = String::from_utf8_lossy(&name).to_string();
        if local_header_offset
            .checked_add(30)
            .and_then(|x| x.checked_add(compressed_size))
            .is_none_or(|end| end > cd_offset)
        {
            return Err(Refusal::new(
                "package_unreadable",
                format!("'{shown}' declares data outside the file"),
            ));
        }
        if uncompressed_size > MAX_ENTRY_EXPANDED_BYTES {
            return Err(Refusal::too_large(
                &format!("'{shown}'"),
                uncompressed_size,
                MAX_ENTRY_EXPANDED_BYTES,
            ));
        }
        total_expanded = total_expanded.saturating_add(uncompressed_size);
        if total_expanded > MAX_TOTAL_EXPANDED_BYTES {
            return Err(Refusal::too_large(
                "the package's entries together",
                total_expanded,
                MAX_TOTAL_EXPANDED_BYTES,
            ));
        }
        if !seen.insert(name.clone()) {
            // Two entries with one name make the package ambiguous: two readers
            // can legitimately extract different bytes, and a digest over it
            // would attest to whichever one this reader happened to pick.
            return Err(Refusal::new(
                "package_entry_duplicated",
                format!(
                    "the entry '{}' appears more than once",
                    String::from_utf8_lossy(&name)
                ),
            ));
        }
        entries.push(CentralEntry {
            name,
            crc,
            uncompressed_size,
            compressed_size,
            method,
            local_header_offset,
            has_extra: extra_len > 0,
        });
        o = end + extra_len + comment;
    }

    // The count is a claim about the directory, not a limit on it. Stopping at
    // a low count would leave entries another reader extracts out of every
    // digest here, and two different packages would compare as identical.
    if o != cd.len() {
        return Err(Refusal::new(
            "package_unreadable",
            format!(
                "the central directory holds more than the {} entries it declares",
                entries.len()
            ),
        ));
    }

    Ok((entries, cd_offset, comment_len))
}

/// Locate a HarmonyOS signature block by its marker, and cross-check the length
/// it declares against where the central directory starts.
fn find_sign_block(
    f: &mut std::fs::File,
    central_offset: u64,
) -> Result<Option<SignBlock>, Refusal> {
    if central_offset < 28 {
        return Ok(None);
    }
    f.seek(SeekFrom::Start(central_offset - 28))
        .map_err(|e| Refusal::new("package_unreadable", format!("cannot seek: {e}")))?;
    let mut trailer = [0u8; 28];
    if f.read_exact(&mut trailer).is_err() {
        return Ok(None);
    }
    // The last 28 bytes of the block are, in order:
    //   [u32 total size][u32 reserved][magic 16][u32 version]
    // Read off a real signed HAP, where the size it declares (309 544) lands
    // exactly on the gap between the last entry and the central directory.
    if &trailer[8..24] != HAP_SIGN_MAGIC {
        return Ok(None);
    }
    let size = read_u32(&trailer, 0) as u64;
    if size == 0 || size > central_offset {
        return Ok(None);
    }
    Ok(Some(SignBlock {
        offset: central_offset - size,
        size,
    }))
}

/// Hash every entry's uncompressed bytes, checking as it goes that the package
/// says the same thing in both places it describes an entry.
fn content_digest(
    f: &mut std::fs::File,
    entries: &[CentralEntry],
    central_offset: u64,
    findings: &mut Vec<Finding>,
    budget: &mut WorkBudget,
) -> Result<String, Refusal> {
    let mut lines = Vec::with_capacity(entries.len());
    for e in entries {
        // A stored entry IS its bytes: the two sizes must agree. Otherwise
        // the uncompressed size checked against the limits says nothing about
        // how much would be read.
        if e.method == 0 && e.compressed_size != e.uncompressed_size {
            return Err(Refusal::new(
                "package_unreadable",
                format!(
                    "'{}' is stored, and declares {} bytes stored but {} uncompressed",
                    String::from_utf8_lossy(&e.name),
                    e.compressed_size,
                    e.uncompressed_size
                ),
            ));
        }
        let name = String::from_utf8_lossy(&e.name).to_string();
        f.seek(SeekFrom::Start(e.local_header_offset))
            .map_err(|x| Refusal::new("package_unreadable", format!("cannot seek: {x}")))?;
        let mut head = [0u8; 30];
        f.read_exact(&mut head).map_err(|x| {
            Refusal::new(
                "package_unreadable",
                format!("cannot read the local header of '{name}': {x}"),
            )
        })?;
        if head[0..4] != LOCAL_SIG {
            return Err(Refusal::new(
                "package_unreadable",
                format!("'{name}' has no local header where the directory says it is"),
            ));
        }
        let l_flags = read_u16(&head, 6);
        let l_method = read_u16(&head, 8);
        let l_crc = read_u32(&head, 14);
        let l_csize = read_u32(&head, 18);
        let l_usize = read_u32(&head, 22);
        let l_name_len = read_u16(&head, 26) as usize;
        let l_extra_len = read_u16(&head, 28) as usize;
        // The local header's own name and extra field move the data: check
        // again with them in, so the read below stays inside the file.
        if data_range_end(e, l_name_len, l_extra_len).is_none_or(|end| end > central_offset) {
            return Err(Refusal::new(
                "package_unreadable",
                format!("'{name}' declares data outside the file"),
            ));
        }

        let mut l_name = vec![0u8; l_name_len];
        f.read_exact(&mut l_name).map_err(|x| {
            Refusal::new(
                "package_unreadable",
                format!("cannot read the local name of '{name}': {x}"),
            )
        })?;
        let mut l_extra = vec![0u8; l_extra_len];
        f.read_exact(&mut l_extra).map_err(|x| {
            Refusal::new(
                "package_unreadable",
                format!("cannot read the local extra field of '{name}': {x}"),
            )
        })?;
        // The local header carries its own ZIP64 extra field, and the
        // comparison below is worth nothing if it reads a sentinel as a size.
        let l_want = [l_usize == U32_SENTINEL, l_csize == U32_SENTINEL, false];
        let l_big = zip64_extra(&l_extra, l_want);
        let l_usize = l_big[0].unwrap_or(l_usize as u64);
        let l_csize = l_big[1].unwrap_or(l_csize as u64);
        if l_name != e.name {
            findings.push(Finding::new(
                "package_header_mismatch",
                format!(
                    "'{name}' is named '{}' by its local header: two readers would extract \
                     different files",
                    String::from_utf8_lossy(&l_name)
                ),
            ));
        }
        if l_method != e.method {
            findings.push(Finding::new(
                "package_header_mismatch",
                format!(
                    "'{name}' declares compression {l_method} locally and {} centrally",
                    e.method
                ),
            ));
        }
        // Bit 3 means the sizes follow the data in a descriptor, so the local
        // header legitimately carries zeroes and the directory is authoritative.
        let streamed = l_flags & 0x08 != 0;
        if !streamed && (l_crc, l_csize, l_usize) != (e.crc, e.compressed_size, e.uncompressed_size)
        {
            findings.push(Finding::new(
                "package_header_mismatch",
                format!("'{name}' declares a different CRC or size locally than centrally"),
            ));
        }

        let (digest, actual_len, crc) = hash_entry(f, e, budget)?;
        if actual_len != e.uncompressed_size {
            findings.push(Finding::new(
                "package_content_mismatch",
                format!(
                    "'{name}' holds {actual_len} bytes where the directory declares {}",
                    e.uncompressed_size
                ),
            ));
        }
        if crc != e.crc {
            findings.push(Finding::new(
                "package_content_mismatch",
                format!("'{name}' does not match the CRC-32 the directory declares"),
            ));
        }

        let mut line = e.name.clone();
        line.push(0);
        line.extend_from_slice(digest.as_bytes());
        line.push(0);
        line.extend_from_slice(actual_len.to_string().as_bytes());
        line.push(b'\n');
        lines.push(line);
    }
    Ok(digest_lines(
        b"litatoli:app_package:content:1\n",
        lines.into_iter(),
    ))
}

/// Where an entry's compressed data ends, given its local header's variable
/// part; `None` when that does not fit in 64 bits.
fn data_range_end(e: &CentralEntry, l_name_len: usize, l_extra_len: usize) -> Option<u64> {
    e.local_header_offset
        .checked_add(30)?
        .checked_add(l_name_len as u64)?
        .checked_add(l_extra_len as u64)?
        .checked_add(e.compressed_size)
}

/// Hash one entry's uncompressed bytes. Returns `(blake3, length, crc32)`.
///
/// Inflation stops one byte past the declared size: a package that expands
/// further is refused rather than allowed to dictate how much memory is used.
fn hash_entry(
    f: &mut std::fs::File,
    e: &CentralEntry,
    budget: &mut WorkBudget,
) -> Result<(String, u64, u32), Refusal> {
    let mut h = blake3::Hasher::new();
    let mut crc = crc32::Hasher::new();
    let mut total = 0u64;
    let mut work = 0u64;
    let name = String::from_utf8_lossy(&e.name).to_string();

    match e.method {
        0 => {
            let mut left = e.compressed_size;
            let mut buf = vec![0u8; 1 << 20];
            while left > 0 {
                let want = left.min(buf.len() as u64) as usize;
                // Charged before reading: the read is the work.
                budget.charge(&mut work, want as u64, &name)?;
                f.read_exact(&mut buf[..want]).map_err(|x| {
                    Refusal::new(
                        "package_unreadable",
                        format!("'{name}' ends before its declared length: {x}"),
                    )
                })?;
                h.update(&buf[..want]);
                crc.update(&buf[..want]);
                total += want as u64;
                left -= want as u64;
            }
        }
        8 => {
            // Streamed from the file, never buffered whole: the compressed
            // length is the packer's to declare, and bounded by `take`.
            let limit = e.uncompressed_size.saturating_add(1);
            // What inflation will read is charged up front; what it produces
            // is charged as it comes.
            budget.charge(&mut work, e.compressed_size, &name)?;
            let src = std::io::BufReader::new((&mut *f).take(e.compressed_size));
            let mut out = flate2::bufread::DeflateDecoder::new(src).take(limit);
            let mut buf = vec![0u8; 1 << 20];
            loop {
                let n = out.read(&mut buf).map_err(|x| {
                    Refusal::new(
                        "package_unreadable",
                        format!("'{name}' does not inflate: {x}"),
                    )
                })?;
                if n == 0 {
                    break;
                }
                budget.charge(&mut work, n as u64, &name)?;
                h.update(&buf[..n]);
                crc.update(&buf[..n]);
                total += n as u64;
            }
        }
        other => {
            return Err(Refusal::new(
                "package_unreadable",
                format!(
                    "'{name}' uses compression method {other}, which this reader does not read"
                ),
            ));
        }
    }

    Ok((
        format!("blake3:{}", h.finalize().to_hex()),
        total,
        crc.finish(),
    ))
}

/// Read the package's own declaration of what it is.
///
/// For a HAP this is `module.json`, which carries `compileSdkVersion` — the SDK
/// that produced the bytecode. It is the one field that answers "which
/// toolchain built this", and it needs no toolchain to read.
fn read_identity(
    f: &mut std::fs::File,
    entries: &[CentralEntry],
    central_offset: u64,
) -> Result<BTreeMap<String, serde_json::Value>, Refusal> {
    const WANTED: &[&str] = &[
        "bundleName",
        "versionName",
        "versionCode",
        "compileSdkVersion",
        "compileSdkType",
        "targetAPIVersion",
        "minAPIVersion",
        "buildMode",
        "debug",
    ];
    let mut out = BTreeMap::new();
    let Some(e) = entries.iter().find(|e| e.name == b"module.json") else {
        return Ok(out);
    };
    // A manifest larger than this is not one, and reading it would be the
    // caller of an attestation tool choosing our memory for us.
    for declared in [e.uncompressed_size, e.compressed_size] {
        if declared > MAX_MANIFEST_BYTES {
            return Err(Refusal::too_large(
                "module.json",
                declared,
                MAX_MANIFEST_BYTES,
            ));
        }
    }
    if f.seek(SeekFrom::Start(e.local_header_offset)).is_err() {
        return Ok(out);
    }
    let mut head = [0u8; 30];
    if f.read_exact(&mut head).is_err() || head[0..4] != LOCAL_SIG {
        return Ok(out);
    }
    let (l_name, l_extra) = (read_u16(&head, 26) as usize, read_u16(&head, 28) as usize);
    if data_range_end(e, l_name, l_extra).is_none_or(|end| end > central_offset) {
        return Err(Refusal::new(
            "package_unreadable",
            "module.json declares data outside the file",
        ));
    }
    if f.seek(SeekFrom::Current((l_name + l_extra) as i64))
        .is_err()
    {
        return Ok(out);
    }
    // Streamed and capped on both sides: what is read from the file, and what
    // inflating it may produce.
    let src = (&mut *f).take(e.compressed_size);
    let mut bytes = Vec::new();
    let read = match e.method {
        0 => src.take(MAX_MANIFEST_BYTES + 1).read_to_end(&mut bytes),
        8 => flate2::bufread::DeflateDecoder::new(std::io::BufReader::new(src))
            .take(MAX_MANIFEST_BYTES + 1)
            .read_to_end(&mut bytes),
        _ => return Ok(out),
    };
    if read.is_err() {
        return Ok(out);
    }
    if bytes.len() as u64 > MAX_MANIFEST_BYTES {
        return Err(Refusal::too_large(
            "module.json, inflated,",
            bytes.len() as u64,
            MAX_MANIFEST_BYTES,
        ));
    }
    let Ok(json) = serde_json::from_slice::<serde_json::Value>(&bytes) else {
        return Ok(out);
    };
    let Some(app) = json.get("app").and_then(|a| a.as_object()) else {
        return Ok(out);
    };
    for k in WANTED {
        if let Some(v) = app.get(*k) {
            out.insert((*k).to_string(), v.clone());
        }
    }
    Ok(out)
}

/// CRC-32 as ZIP records it, so the declared value can be checked against the
/// bytes rather than trusted. Small enough that a dependency for it would cost
/// more than it saves.
mod crc32 {
    const POLY: u32 = 0xEDB8_8320;

    static TABLE: std::sync::OnceLock<[u32; 256]> = std::sync::OnceLock::new();

    fn table() -> &'static [u32; 256] {
        TABLE.get_or_init(|| {
            let mut t = [0u32; 256];
            for (i, slot) in t.iter_mut().enumerate() {
                let mut c = i as u32;
                for _ in 0..8 {
                    c = if c & 1 != 0 { POLY ^ (c >> 1) } else { c >> 1 };
                }
                *slot = c;
            }
            t
        })
    }

    pub struct Hasher(u32);

    impl Hasher {
        pub fn new() -> Self {
            Self(0xFFFF_FFFF)
        }
        pub fn update(&mut self, data: &[u8]) {
            let t = table();
            for b in data {
                self.0 = t[((self.0 ^ *b as u32) & 0xFF) as usize] ^ (self.0 >> 8);
            }
        }
        pub fn finish(self) -> u32 {
            self.0 ^ 0xFFFF_FFFF
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;

    /// A ZIP writer just large enough to build the packages a test needs,
    /// including the malformed ones no real tool would produce.
    struct Builder {
        files: Vec<(Vec<u8>, Vec<u8>, u16)>,
        dos_time: u16,
    }

    impl Builder {
        fn new(dos_time: u16) -> Self {
            Self {
                files: Vec::new(),
                dos_time,
            }
        }

        fn add(mut self, name: &str, body: &[u8]) -> Self {
            self.files
                .push((name.as_bytes().to_vec(), body.to_vec(), 0));
            self
        }

        fn add_deflated(mut self, name: &str, body: &[u8]) -> Self {
            let mut e =
                flate2::write::DeflateEncoder::new(Vec::new(), flate2::Compression::default());
            e.write_all(body).unwrap();
            let packed = e.finish().unwrap();
            self.files
                .push((name.as_bytes().to_vec(), body.to_vec(), 8));
            // stash the packed bytes alongside by replacing on build
            self.files.last_mut().unwrap().1 = body.to_vec();
            let _ = packed;
            self
        }

        fn build(&self) -> Vec<u8> {
            let mut out = Vec::new();
            let mut central = Vec::new();
            for (name, body, method) in &self.files {
                let stored: Vec<u8> = if *method == 8 {
                    let mut e = flate2::write::DeflateEncoder::new(
                        Vec::new(),
                        flate2::Compression::default(),
                    );
                    e.write_all(body).unwrap();
                    e.finish().unwrap()
                } else {
                    body.clone()
                };
                let mut c = crc32::Hasher::new();
                c.update(body);
                let crc = c.finish();
                let offset = out.len() as u32;
                out.extend_from_slice(&LOCAL_SIG);
                out.extend_from_slice(&20u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&method.to_le_bytes());
                out.extend_from_slice(&self.dos_time.to_le_bytes());
                out.extend_from_slice(&0x5A21u16.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&(stored.len() as u32).to_le_bytes());
                out.extend_from_slice(&(body.len() as u32).to_le_bytes());
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(name);
                out.extend_from_slice(&stored);

                central.extend_from_slice(&CENTRAL_SIG);
                central.extend_from_slice(&20u16.to_le_bytes());
                central.extend_from_slice(&20u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&method.to_le_bytes());
                central.extend_from_slice(&self.dos_time.to_le_bytes());
                central.extend_from_slice(&0x5A21u16.to_le_bytes());
                central.extend_from_slice(&crc.to_le_bytes());
                central.extend_from_slice(&(stored.len() as u32).to_le_bytes());
                central.extend_from_slice(&(body.len() as u32).to_le_bytes());
                central.extend_from_slice(&(name.len() as u16).to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u32.to_le_bytes());
                central.extend_from_slice(&offset.to_le_bytes());
                central.extend_from_slice(name);
            }
            let cd_offset = out.len() as u32;
            out.extend_from_slice(&central);
            out.extend_from_slice(&EOCD_SIG);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&(self.files.len() as u16).to_le_bytes());
            out.extend_from_slice(&(self.files.len() as u16).to_le_bytes());
            out.extend_from_slice(&(central.len() as u32).to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }

        /// The same entries, encoded the way a packer writes a large archive:
        /// every size and offset replaced by a sentinel, the real values in
        /// ZIP64 extra fields, and a ZIP64 record before the ordinary one.
        ///
        /// Built rather than measured because the alternative is a 4 GB
        /// fixture, and the encoding is what the reader has to handle — not
        /// the size that usually causes it. Some packers emit it regardless.
        fn build_zip64(&self) -> Vec<u8> {
            let mut out = Vec::new();
            let mut central = Vec::new();
            for (name, body, method) in &self.files {
                assert_eq!(*method, 0, "the fixture stores, for clarity");
                let mut c = crc32::Hasher::new();
                c.update(body);
                let crc = c.finish();
                let offset = out.len() as u64;

                let mut l_extra = Vec::new();
                l_extra.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
                l_extra.extend_from_slice(&16u16.to_le_bytes());
                l_extra.extend_from_slice(&(body.len() as u64).to_le_bytes());
                l_extra.extend_from_slice(&(body.len() as u64).to_le_bytes());

                out.extend_from_slice(&LOCAL_SIG);
                out.extend_from_slice(&45u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&0u16.to_le_bytes());
                out.extend_from_slice(&self.dos_time.to_le_bytes());
                out.extend_from_slice(&0x5A21u16.to_le_bytes());
                out.extend_from_slice(&crc.to_le_bytes());
                out.extend_from_slice(&U32_SENTINEL.to_le_bytes());
                out.extend_from_slice(&U32_SENTINEL.to_le_bytes());
                out.extend_from_slice(&(name.len() as u16).to_le_bytes());
                out.extend_from_slice(&(l_extra.len() as u16).to_le_bytes());
                out.extend_from_slice(name);
                out.extend_from_slice(&l_extra);
                out.extend_from_slice(body);

                let mut c_extra = Vec::new();
                c_extra.extend_from_slice(&ZIP64_EXTRA_ID.to_le_bytes());
                c_extra.extend_from_slice(&24u16.to_le_bytes());
                c_extra.extend_from_slice(&(body.len() as u64).to_le_bytes());
                c_extra.extend_from_slice(&(body.len() as u64).to_le_bytes());
                c_extra.extend_from_slice(&offset.to_le_bytes());

                central.extend_from_slice(&CENTRAL_SIG);
                central.extend_from_slice(&45u16.to_le_bytes());
                central.extend_from_slice(&45u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&self.dos_time.to_le_bytes());
                central.extend_from_slice(&0x5A21u16.to_le_bytes());
                central.extend_from_slice(&crc.to_le_bytes());
                central.extend_from_slice(&U32_SENTINEL.to_le_bytes());
                central.extend_from_slice(&U32_SENTINEL.to_le_bytes());
                central.extend_from_slice(&(name.len() as u16).to_le_bytes());
                central.extend_from_slice(&(c_extra.len() as u16).to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u16.to_le_bytes());
                central.extend_from_slice(&0u32.to_le_bytes());
                central.extend_from_slice(&U32_SENTINEL.to_le_bytes());
                central.extend_from_slice(name);
                central.extend_from_slice(&c_extra);
            }
            let cd_offset = out.len() as u64;
            out.extend_from_slice(&central);

            let record_at = out.len() as u64;
            out.extend_from_slice(&ZIP64_EOCD_SIG);
            out.extend_from_slice(&44u64.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&45u16.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&(self.files.len() as u64).to_le_bytes());
            out.extend_from_slice(&(self.files.len() as u64).to_le_bytes());
            out.extend_from_slice(&(central.len() as u64).to_le_bytes());
            out.extend_from_slice(&cd_offset.to_le_bytes());

            out.extend_from_slice(&ZIP64_LOCATOR_SIG);
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&record_at.to_le_bytes());
            out.extend_from_slice(&1u32.to_le_bytes());

            out.extend_from_slice(&EOCD_SIG);
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            out.extend_from_slice(&0xFFFFu16.to_le_bytes());
            out.extend_from_slice(&U32_SENTINEL.to_le_bytes());
            out.extend_from_slice(&U32_SENTINEL.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out
        }
    }

    fn write(dir: &Path, name: &str, bytes: &[u8]) -> std::path::PathBuf {
        let p = dir.join(name);
        std::fs::write(&p, bytes).unwrap();
        p
    }

    fn hap(dos_time: u16) -> Vec<u8> {
        Builder::new(dos_time)
            .add(
                "module.json",
                br#"{"app":{"bundleName":"com.example.app","versionName":"1.0.0",
                     "compileSdkVersion":"6.1.1.125","buildMode":"release","debug":false}}"#,
            )
            .add("pack.info", br#"{"summary":{}}"#)
            .add("ets/modules.abc", b"\x50\x41\x4e\x44\x41bytecode")
            .add("resources.index", b"\x00\x01\x02\x03")
            .build()
    }

    /// Insert a HarmonyOS signature block where a signer would put one.
    fn sign(zip: &[u8], body: &[u8]) -> Vec<u8> {
        let at = zip.windows(4).rposition(|w| w == EOCD_SIG).expect("eocd");
        let cd_offset = read_u32(zip, at + 16) as usize;
        let total = body.len() + 4 + 4 + 4 + 16 + 4;
        let mut block = body.to_vec();
        block.extend_from_slice(&3u32.to_le_bytes());
        block.extend_from_slice(&(total as u32).to_le_bytes());
        block.extend_from_slice(&0u32.to_le_bytes());
        block.extend_from_slice(HAP_SIGN_MAGIC);
        block.extend_from_slice(&3u32.to_le_bytes());
        assert_eq!(block.len(), total);

        let mut out = zip[..cd_offset].to_vec();
        out.extend_from_slice(&block);
        out.extend_from_slice(&zip[cd_offset..]);
        let at = out.windows(4).rposition(|w| w == EOCD_SIG).unwrap();
        let fixed = ((cd_offset + total) as u32).to_le_bytes();
        out[at + 16..at + 20].copy_from_slice(&fixed);
        out
    }

    // -- what the product exists to say ------------------------------------

    #[test]
    fn two_packings_of_one_payload_differ_as_files_and_agree_as_content() {
        const NAME: &str = "two_packings_of_one_payload_differ_as_files_and_agree_as_content";
        let d = tempdir(NAME);
        // The same four entries, packed at two different moments. This is what
        // two builds of one unchanged source produce.
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Content).unwrap();
        let b = attest(&write(&d, "b.hap", &hap(0x6000)), Level::Content).unwrap();

        assert_ne!(a.file_digest, b.file_digest, "the files must differ");
        assert_eq!(a.inventory_digest, b.inventory_digest);
        assert_eq!(a.content_digest, b.content_digest);

        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::Matched);
        assert_eq!(c.level, Level::Content);
        assert!(c.file_digest_differs);
    }

    #[test]
    fn signing_changes_the_file_and_not_the_payload() {
        const NAME: &str = "signing_changes_the_file_and_not_the_payload";
        let d = tempdir(NAME);
        let plain = hap(0x4000);
        let a = attest(&write(&d, "a.hap", &plain), Level::Content).unwrap();
        let s = attest(
            &write(&d, "s.hap", &sign(&plain, &[0xAB; 4096])),
            Level::Content,
        )
        .unwrap();

        assert!(!a.signed);
        assert!(s.signed);
        assert_eq!(s.sign_block.unwrap().size as usize, 4096 + 32);
        assert_ne!(a.file_digest, s.file_digest);
        assert_eq!(a.content_digest, s.content_digest);
        assert_eq!(compare(&a, &s).verdict, Verdict::Matched);
    }

    #[test]
    fn a_changed_payload_diverges() {
        const NAME: &str = "a_changed_payload_diverges";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Content).unwrap();
        let other = Builder::new(0x4000)
            .add(
                "module.json",
                br#"{"app":{"bundleName":"com.example.app"}}"#,
            )
            .add("pack.info", br#"{"summary":{}}"#)
            .add("ets/modules.abc", b"\x50\x41\x4e\x44\x41DIFFERENT")
            .add("resources.index", b"\x00\x01\x02\x03")
            .build();
        let b = attest(&write(&d, "b.hap", &other), Level::Content).unwrap();
        assert_eq!(compare(&a, &b).verdict, Verdict::Diverged);
    }

    /// The whole reason the inventory level exists, and the whole reason it is
    /// not allowed to conclude.
    #[test]
    fn the_inventory_level_never_claims_identity() {
        const NAME: &str = "the_inventory_level_never_claims_identity";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Inventory).unwrap();
        let b = attest(&write(&d, "b.hap", &hap(0x6000)), Level::Inventory).unwrap();
        assert_eq!(a.inventory_digest, b.inventory_digest);
        assert!(a.content_digest.is_none(), "absent, not empty");

        let c = compare(&a, &b);
        assert_eq!(c.verdict, Verdict::NoDifferenceFound);
        assert_ne!(c.verdict, Verdict::Matched);
        assert!(c.reason.unwrap().contains("CRC-32"));
    }

    #[test]
    fn a_divergence_found_at_the_inventory_level_is_conclusive() {
        const NAME: &str = "a_divergence_found_at_the_inventory_level_is_conclusive";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Inventory).unwrap();
        let other = Builder::new(0x4000).add("module.json", b"{}").build();
        let b = attest(&write(&d, "b.hap", &other), Level::Inventory).unwrap();
        assert_eq!(compare(&a, &b).verdict, Verdict::Diverged);
    }

    // -- what the package declares about itself ----------------------------

    #[test]
    fn the_sdk_that_compiled_it_is_read_without_any_sdk() {
        const NAME: &str = "the_sdk_that_compiled_it_is_read_without_any_sdk";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Identity).unwrap();
        assert_eq!(a.format, "hap");
        assert_eq!(a.identity["compileSdkVersion"], "6.1.1.125");
        assert_eq!(a.identity["buildMode"], "release");
        assert!(a.content_digest.is_none());
    }

    #[test]
    fn an_apk_is_read_by_the_same_reader() {
        const NAME: &str = "an_apk_is_read_by_the_same_reader";
        let d = tempdir(NAME);
        let apk = Builder::new(0x4000)
            .add("AndroidManifest.xml", b"\x03\x00\x08\x00binary axml")
            .add_deflated("classes.dex", &b"dex\n035".repeat(500))
            .build();
        let a = attest(&write(&d, "a.apk", &apk), Level::Content).unwrap();
        assert_eq!(a.format, "apk");
        assert!(a.consistent(), "{:?}", a.findings);
        assert!(a.identity.is_empty(), "an APK declares none of this here");
    }

    // -- the packages a claim must not be built on -------------------------

    #[test]
    fn a_name_that_appears_twice_is_refused() {
        const NAME: &str = "a_name_that_appears_twice_is_refused";
        let d = tempdir(NAME);
        let z = Builder::new(0x4000)
            .add("ets/modules.abc", b"one")
            .add("ets/modules.abc", b"two")
            .build();
        let e = attest(&write(&d, "dup.hap", &z), Level::Inventory).unwrap_err();
        assert_eq!(e.reason, "package_entry_duplicated");
    }

    #[test]
    fn a_local_header_that_disagrees_is_reported() {
        const NAME: &str = "a_local_header_that_disagrees_is_reported";
        let d = tempdir(NAME);
        let mut z = hap(0x4000);
        // Rename the first entry in its local header only. Both names are 11
        // bytes, so nothing else moves — which is what makes this cheap to do.
        let at = 30;
        assert_eq!(&z[at..at + 11], b"module.json");
        z[at..at + 11].copy_from_slice(b"module.jsoX");
        let a = attest(&write(&d, "x.hap", &z), Level::Content).unwrap();
        assert!(!a.consistent());
        assert_eq!(a.findings[0].reason, "package_header_mismatch");
    }

    #[test]
    fn bytes_that_do_not_match_the_declared_crc_are_reported() {
        const NAME: &str = "bytes_that_do_not_match_the_declared_crc_are_reported";
        let d = tempdir(NAME);
        let z = Builder::new(0x4000)
            .add("ets/modules.abc", b"bytecode")
            .build();
        let mut z = z;
        let at = 30 + "ets/modules.abc".len();
        z[at] ^= 0xFF;
        let a = attest(&write(&d, "c.hap", &z), Level::Content).unwrap();
        assert!(!a.consistent());
        assert!(a
            .findings
            .iter()
            .any(|f| f.reason == "package_content_mismatch"));
    }

    #[test]
    fn an_inconsistent_package_is_never_compared() {
        const NAME: &str = "an_inconsistent_package_is_never_compared";
        let d = tempdir(NAME);
        let good = attest(&write(&d, "g.hap", &hap(0x4000)), Level::Content).unwrap();
        let mut z = hap(0x4000);
        let at = 30;
        z[at..at + 11].copy_from_slice(b"module.jsoX");
        let bad = attest(&write(&d, "b.hap", &z), Level::Content).unwrap();
        assert_eq!(compare(&good, &bad).verdict, Verdict::NotAttempted);
    }

    #[test]
    fn something_that_is_not_an_archive_is_refused() {
        const NAME: &str = "something_that_is_not_an_archive_is_refused";
        let d = tempdir(NAME);
        let e = attest(
            &write(&d, "no.hap", b"this is not a ZIP at all"),
            Level::Identity,
        )
        .unwrap_err();
        assert_eq!(e.reason, "package_unreadable");
    }

    // -- the container's own encoding must not move the answer -------------

    /// A ZIP64 archive is the same payload in a different container encoding.
    /// If the digests moved, the tool would report a build as changed because
    /// the packer chose 64-bit fields.
    #[test]
    fn zip64_is_read_and_gives_the_same_digests() {
        const NAME: &str = "zip64_same";
        let d = tempdir(NAME);
        let b = Builder::new(0x4000)
            .add(
                "module.json",
                br#"{"app":{"bundleName":"com.example.big"}}"#,
            )
            .add("pack.info", br#"{"summary":{}}"#)
            .add("ets/modules.abc", b"\x50\x41\x4e\x44\x41bytecode");
        let plain = attest(&write(&d, "plain.hap", &b.build()), Level::Content).unwrap();
        let big = attest(&write(&d, "zip64.hap", &b.build_zip64()), Level::Content).unwrap();

        assert!(big.consistent(), "{:?}", big.findings);
        assert_eq!(big.entry_count, 3);
        assert_eq!(plain.inventory_digest, big.inventory_digest);
        assert_eq!(plain.content_digest, big.content_digest);
        assert_ne!(plain.file_digest, big.file_digest, "different containers");
        assert_eq!(compare(&plain, &big).verdict, Verdict::Matched);
        assert_eq!(big.identity["bundleName"], "com.example.big");
    }

    /// Sentinels with nothing to explain them is a crafted archive, not a
    /// large one. Guessing a size there would produce a confident wrong digest.
    #[test]
    fn zip64_sentinels_without_the_record_are_refused() {
        const NAME: &str = "zip64_no_record";
        let d = tempdir(NAME);
        let mut z = Builder::new(0x4000).add("a", b"x").build();
        let at = z.windows(4).rposition(|w| w == EOCD_SIG).unwrap();
        z[at + 12..at + 16].copy_from_slice(&U32_SENTINEL.to_le_bytes());
        let e = attest(&write(&d, "bad.hap", &z), Level::Inventory).unwrap_err();
        assert_eq!(e.reason, "package_unreadable");
        assert!(e.message.contains("no ZIP64 locator"), "{}", e.message);
    }

    // -- the contract around the codes --------------------------------------

    /// The scanner in `reason_contract` reads `Finding::new(` call sites, and a
    /// `Refusal` is not one. Without this test its codes could drift out of the
    /// published list unnoticed — which is the defect that list exists to stop.
    #[test]
    fn every_refusal_code_is_published() {
        for r in Refusal::REASONS {
            assert!(
                crate::reason_contract::PUBLISHED.contains(r),
                "{r} can reach a caller and is not in the published list"
            );
        }
    }

    #[test]
    fn what_normalisation_drops_travels_with_the_evidence() {
        const NAME: &str = "what_normalisation_drops_travels_with_the_evidence";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Content).unwrap();
        assert_eq!(a.ignored.len(), IGNORED_BY_NORMALISATION.len());
        assert!(a.ignored.iter().any(|x| x == "dos_mtime"));
        assert!(a.ignored.iter().any(|x| x == "hap_sign_block"));
    }

    /// An inventory digest and a content digest are computed over different
    /// facts; they must not be able to collide into one another.
    #[test]
    fn the_two_digests_are_separated_by_domain() {
        const NAME: &str = "the_two_digests_are_separated_by_domain";
        let d = tempdir(NAME);
        let a = attest(&write(&d, "a.hap", &hap(0x4000)), Level::Content).unwrap();
        assert_ne!(Some(a.inventory_digest), a.content_digest);
    }

    /// Each test gets its own directory: the scratch helper scopes by process
    /// id, not by thread, and the suite runs these in parallel.
    /// A small ZIP64 archive with one central entry's 64-bit fields rewritten
    /// to `(uncompressed, compressed, offset)` — each `None` left as built.
    fn crafted_zip64(fields: [Option<u64>; 3]) -> Vec<u8> {
        let mut z = Builder::new(0x4000).add("a.txt", b"hello").build_zip64();
        let cd = (0..z.len() - 4)
            .find(|&i| z[i..i + 4] == CENTRAL_SIG)
            .unwrap();
        let name_len = read_u16(&z, cd + 28) as usize;
        let body = cd + 46 + name_len + 4;
        for (k, v) in fields.iter().enumerate() {
            if let Some(v) = v {
                z[body + 8 * k..body + 8 * k + 8].copy_from_slice(&v.to_le_bytes());
            }
        }
        z
    }

    fn refusal(bytes: &[u8], name: &str) -> Refusal {
        let d = tempdir(name);
        let r = attest(&write(&d, "x.hap", bytes), Level::Content).expect_err("must be refused");
        std::fs::remove_dir_all(&d).ok();
        r
    }

    #[test]
    fn the_crafted_fixture_is_valid_before_it_is_crafted() {
        // The control for the three below: unmodified, it attests.
        let d = tempdir("zip64_control");
        attest(
            &write(&d, "x.hap", &crafted_zip64([None; 3])),
            Level::Content,
        )
        .unwrap();
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn an_oversized_compressed_length_is_refused_before_any_allocation() {
        // 2^62 bytes declared by an archive of a few hundred: the reader used
        // to allocate a buffer of the declared size to inflate from.
        let r = refusal(&crafted_zip64([None, Some(1 << 62), None]), "zip64_csize");
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
        assert!(r.message.contains("outside the file"), "{r:?}");
    }

    #[test]
    fn an_offset_that_overflows_is_refused_not_wrapped() {
        let r = refusal(
            &crafted_zip64([None, None, Some(u64::MAX - 10)]),
            "zip64_offset",
        );
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
    }

    #[test]
    fn an_entry_declaring_excessive_expansion_is_refused() {
        let r = refusal(
            &crafted_zip64([Some(1 << 40), None, None]),
            "zip64_expansion",
        );
        assert_eq!(r.reason, "package_too_large", "{r:?}");
    }

    #[test]
    fn entries_whose_total_expansion_is_excessive_are_refused() {
        // Each under the per-entry ceiling, together over the total one.
        let mut b = Builder::new(0x4000);
        for i in 0..5 {
            b = b.add(&format!("f{i}.bin"), b"x");
        }
        let mut z = b.build_zip64();
        let mut at = 0;
        while let Some(cd) = (at..z.len() - 4).find(|&i| z[i..i + 4] == CENTRAL_SIG) {
            let name_len = read_u16(&z, cd + 28) as usize;
            let body = cd + 46 + name_len + 4;
            z[body..body + 8].copy_from_slice(&(MAX_ENTRY_EXPANDED_BYTES - 1).to_le_bytes());
            at = cd + 4;
        }
        let r = refusal(&z, "zip64_total");
        assert_eq!(r.reason, "package_too_large", "{r:?}");
    }

    #[test]
    fn a_central_directory_declared_past_the_end_is_refused_not_wrapped() {
        let mut z = crafted_zip64([None; 3]);
        let rec = (0..z.len() - 4)
            .find(|&i| z[i..i + 4] == ZIP64_EOCD_SIG)
            .unwrap();
        // cd_size so large that cd_offset + cd_size wraps around to a small value.
        z[rec + 40..rec + 48].copy_from_slice(&(u64::MAX - 5).to_le_bytes());
        let r = refusal(&z, "zip64_cd_wrap");
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
    }

    /// The offset of the first central-directory record, and of the
    /// end-of-central-directory record, in a plain (non-ZIP64) archive.
    fn directory(z: &[u8]) -> (usize, usize) {
        let cd = (0..z.len() - 4)
            .find(|&i| z[i..i + 4] == CENTRAL_SIG)
            .unwrap();
        let eocd = (0..z.len() - 4)
            .rev()
            .find(|&i| z[i..i + 4] == EOCD_SIG)
            .unwrap();
        (cd, eocd)
    }

    #[test]
    fn a_stored_entry_whose_two_sizes_differ_is_refused_before_it_is_read() {
        // Declares 5 bytes uncompressed — under every limit — while its
        // stored data, what is actually read, is 1 000.
        let mut z = Builder::new(0x4000).add("a.bin", &[7u8; 1000]).build();
        let (cd, _) = directory(&z);
        z[cd + 24..cd + 28].copy_from_slice(&5u32.to_le_bytes());
        let mut budget = WorkBudget::new(u64::MAX, u64::MAX);
        let d = tempdir("stored_understated");
        let r = attest_with_budget(&write(&d, "x.hap", &z), Level::Content, &mut budget)
            .expect_err("refused");
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
        assert!(r.message.contains("stored"), "{r:?}");
        assert_eq!(budget.used, 0, "nothing was read");
        std::fs::remove_dir_all(&d).ok();
    }

    /// One 300-byte entry, and `refs` directory records naming its bytes.
    fn repeated_references(refs: usize) -> Vec<u8> {
        let mut z = Builder::new(0x4000).add("f00.bin", &[9u8; 300]).build();
        let (cd, eocd) = directory(&z);
        let record = z[cd..eocd].to_vec();
        let mut extra = Vec::new();
        for i in 1..refs {
            let mut r = record.clone();
            let name = format!("f{i:02}.bin");
            r[46..46 + name.len()].copy_from_slice(name.as_bytes());
            extra.extend_from_slice(&r);
        }
        let tail = z.split_off(eocd);
        z.extend_from_slice(&extra);
        let mut tail = tail;
        let count = refs as u16;
        tail[8..10].copy_from_slice(&count.to_le_bytes());
        tail[10..12].copy_from_slice(&count.to_le_bytes());
        let size = (record.len() * refs) as u32;
        tail[12..16].copy_from_slice(&size.to_le_bytes());
        z.extend_from_slice(&tail);
        z
    }

    #[test]
    fn repeated_references_to_one_range_cannot_multiply_the_work() {
        let d = tempdir("repeated_refs");
        let p = write(&d, "x.hap", &repeated_references(20));

        // The control: with room, all twenty are hashed — 6 000 bytes of work
        // from a file holding 300.
        let mut roomy = WorkBudget::new(1_000, 100_000);
        let a = attest_with_budget(&p, Level::Content, &mut roomy).expect("attests");
        assert_eq!(a.entry_count, 20);
        assert_eq!(roomy.used, 6_000);

        // With a total budget of 1 000, processing stops as soon as it is spent.
        let mut tight = WorkBudget::new(1_000, 1_000);
        let r = attest_with_budget(&p, Level::Content, &mut tight).expect_err("refused");
        assert_eq!(r.reason, "package_too_large", "{r:?}");
        assert!(
            tight.used <= 1_000 + 300,
            "stopped at the first entry past it: {}",
            tight.used
        );
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn an_entry_larger_than_its_budget_is_refused_before_it_is_read() {
        let d = tempdir("entry_budget");
        let z = Builder::new(0x4000).add("big.bin", &[1u8; 5_000]).build();
        let mut b = WorkBudget::new(1_000, u64::MAX);
        let r = attest_with_budget(&write(&d, "x.hap", &z), Level::Content, &mut b)
            .expect_err("refused");
        assert_eq!(r.reason, "package_too_large", "{r:?}");
        std::fs::remove_dir_all(&d).ok();
    }

    /// Lower the EOCD counts, leaving the directory itself whole.
    fn with_declared_count(mut zip: Vec<u8>, count: u16) -> Vec<u8> {
        let at = zip.len() - 22;
        assert_eq!(zip[at..at + 4], EOCD_SIG);
        zip[at + 8..at + 10].copy_from_slice(&count.to_le_bytes());
        zip[at + 10..at + 12].copy_from_slice(&count.to_le_bytes());
        zip
    }

    #[test]
    fn an_entry_hidden_behind_a_low_count_is_refused() {
        let d = tempdir("hidden_entry");
        let z = Builder::new(0x4000)
            .add("classes.dex", b"first")
            .add("hidden.txt", b"second")
            .build();
        let r = attest_with_budget(
            &write(&d, "x.hap", &with_declared_count(z, 1)),
            Level::Content,
            &mut WorkBudget::new(u64::MAX, u64::MAX),
        )
        .expect_err("refused");
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
        assert!(r.message.contains("more than the 1 entries"), "{r:?}");
        std::fs::remove_dir_all(&d).ok();
    }

    #[test]
    fn bytes_after_the_central_directory_are_refused() {
        let d = tempdir("directory_gap");
        let mut z = Builder::new(0x4000).add("classes.dex", b"first").build();
        let at = z.len() - 22;
        z.splice(at..at, *b"hidden");
        let r = attest_with_budget(
            &write(&d, "x.hap", &z),
            Level::Content,
            &mut WorkBudget::new(u64::MAX, u64::MAX),
        )
        .expect_err("refused");
        assert_eq!(r.reason, "package_unreadable", "{r:?}");
        std::fs::remove_dir_all(&d).ok();
    }

    fn tempdir(name: &str) -> std::path::PathBuf {
        crate::test_scratch::dir(&format!("app_package_{name}"))
    }
}
