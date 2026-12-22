//! Freshness witness — the second verification tier.
//!
//! Offline verification (the bundle + a pinned root) proves **integrity and
//! provenance**: what is present is authentic and unaltered. It cannot prove
//! **freshness** — that no *later* evidence was withheld by rolling the log back
//! to an earlier checkpoint (a truncated prefix is itself a valid state; proving
//! the absence of hidden entries is impossible from a self-contained file). That
//! is why every transparency system (Certificate Transparency, Rekor, …) uses an
//! external **witness**.
//!
//! A witness is a tiny **append-only, monotonic registry of heads**, keyed by
//! workload (the signed permit digest). The producer submits each checkpoint head;
//! an auditor compares a bundle's terminal checkpoint against the witnessed
//! latest head — a rolled-back bundle is *behind* the witness and is rejected.
//!
//! [`Witness`] is the seam; backends are interchangeable so the **end user
//! chooses whom to trust for freshness**: a self-hosted / managed witness
//! (this module's [`FileWitness`] + the HTTP client) or a public transparency
//! log (the Rekor backend). None of this couples to any other service.

use std::io::Write;
use std::path::PathBuf;

use serde::{Deserialize, Serialize};

use crate::hasher::Ed25519SigningKey;

/// A checkpoint head: the minimal, signed summary of an evidence log's tip that
/// a witness records and an auditor compares against.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct Head {
    /// The workload this head belongs to — the signed permit digest (`blake3:…`).
    pub workload_id: String,
    /// Seq of the terminal checkpoint entry.
    pub seq: u64,
    /// The checkpoint's Merkle root over all covered entries.
    pub merkle_root: String,
    /// The checkpoint entry's own `blake3_signature` — the chain head hash.
    pub head_hash: String,
    /// Public key (hex) of the evidence signer that produced the checkpoint.
    pub evidence_pubkey: String,
    /// The checkpoint's timestamp (`YYYY-MM-DDTHH:MM:SSZ`).
    pub timestamp: String,
}

/// The receipt format a witness signs (FORMAT.md §7.3). The signature covers
/// the head, the time the witness observed it, and the namespace it was
/// recorded in. A receipt carrying any other version, or none, is refused.
pub const RECEIPT_VERSION: u32 = 1;

/// The namespace a single-namespace witness (a `file:` registry) signs under
/// when its operator names none. `LITATOLI_WITNESS_NAMESPACE` overrides it.
pub const DEFAULT_NAMESPACE: &str = "default";

/// The bytes a receipt signs: sorted-key compact JSON of
/// `{"head": <Head>, "namespace": <string>, "observed_at": <string>,
/// "receipt_version": 1}`.
pub fn receipt_bytes(head: &Head, namespace: &str, observed_at: &str) -> Vec<u8> {
    let value = serde_json::json!({
        "head": serde_json::to_value(head).expect("Head serializes"),
        "namespace": namespace,
        "observed_at": observed_at,
        "receipt_version": RECEIPT_VERSION,
    });
    serde_json::to_vec(&value).expect("Value serializes")
}

/// A namespace a witness may sign under: non-empty, at most 255 bytes, no
/// whitespace or control characters — it is compared byte for byte, and a
/// value that prints the same as another must not be a different one.
pub fn check_namespace(namespace: &str) -> Result<(), WitnessError> {
    if namespace.is_empty()
        || namespace.len() > 255
        || namespace
            .chars()
            .any(|c| c.is_control() || c.is_whitespace())
    {
        return Err(WitnessError::Other(format!(
            "witness namespace {namespace:?} is empty, longer than 255 bytes, or contains \
             whitespace or control characters"
        )));
    }
    Ok(())
}

/// What a witness returns for the latest head: the recorded head, the time
/// the witness observed it, the namespace it was recorded in, and the
/// witness's signature over all three — so an auditor who pins the witness
/// key and knows the namespace can verify the witness attested to this head,
/// in that timeline, at `observed_at`.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WitnessedHead {
    pub head: Head,
    /// The witness's Ed25519 public key (hex).
    pub witness_pubkey: String,
    /// Ed25519 by `witness_pubkey` over [`receipt_bytes`].
    pub witness_signature: String,
    /// When the witness signed this response (`YYYY-MM-DDTHH:MM:SSZ`).
    pub observed_at: String,
    /// The receipt format: [`RECEIPT_VERSION`].
    pub receipt_version: u32,
    /// The timeline this head was recorded in — on a multi-tenant witness,
    /// the tenant the submitter authenticated as. Set by the witness from its
    /// own context, never from the submitted head: one witness key serves
    /// several tenants, and without it a head one tenant recorded under a
    /// workload id would verify as another tenant's.
    pub namespace: String,
}

impl WitnessedHead {
    /// Sign `head` now, as recorded in `namespace`. The namespace comes from
    /// the witness's own context — the tenant the submitter authenticated as,
    /// or the registry's configured one — and never from the head.
    pub fn sign(
        head: Head,
        key: &Ed25519SigningKey,
        namespace: &str,
    ) -> Result<Self, WitnessError> {
        check_namespace(namespace)?;
        let observed_at = crate::utils::now_iso();
        let witness_signature = key.sign(&receipt_bytes(&head, namespace, &observed_at));
        Ok(Self {
            head,
            witness_pubkey: key.public_key_hex(),
            witness_signature,
            observed_at,
            receipt_version: RECEIPT_VERSION,
            namespace: namespace.to_string(),
        })
    }

    /// Check the signature against `pubkey`. A receipt version this build
    /// does not know is refused, never read as another one.
    pub fn verify(&self, pubkey: &str) -> Result<(), String> {
        if self.receipt_version != RECEIPT_VERSION {
            return Err(format!(
                "receipt version {} is not one this build verifies",
                self.receipt_version
            ));
        }
        let bytes = receipt_bytes(&self.head, &self.namespace, &self.observed_at);
        if Ed25519SigningKey::verify(&bytes, &self.witness_signature, pubkey) {
            Ok(())
        } else {
            Err("witness signature does not verify over the receipt".to_string())
        }
    }
}

#[derive(Debug, thiserror::Error)]
pub enum WitnessError {
    #[error("witness io: {0}")]
    Io(String),
    #[error("non-monotonic submission: seq {submitted} <= recorded {recorded} for workload")]
    NonMonotonic { submitted: u64, recorded: u64 },
    #[error("witness: {0}")]
    Other(String),
}

/// The backend seam. A witness records heads (append-only, monotonic per
/// workload) and reports the latest it has seen, signed by its own key.
pub trait Witness {
    /// Record a head. Must reject a head whose `seq` is not strictly greater
    /// than the latest recorded for the same `workload_id` (append-only), and
    /// should authenticate the submitter out of band or by the head's own
    /// evidence signature (a public log records anything; the auditor checks the
    /// specific entry).
    fn submit(&self, head: &Head) -> Result<(), WitnessError>;

    /// The latest head recorded for `workload_id`, signed by the witness.
    fn latest(&self, workload_id: &str) -> Result<Option<WitnessedHead>, WitnessError>;
}

/// Reference witness: an append-only JSONL registry on disk, signing responses
/// with an Ed25519 key. This is what a self-hosted witness and the managed
/// (litatoli-saas) endpoint both are underneath; the HTTP backend is a thin
/// client in front of exactly this.
pub struct FileWitness {
    path: PathBuf,
    key: Ed25519SigningKey,
    /// The one namespace this registry signs under. A file registry has no
    /// tenants: whoever can write the file owns every workload in it.
    namespace: String,
}

impl FileWitness {
    pub fn new(
        path: impl Into<PathBuf>,
        key: Ed25519SigningKey,
        namespace: impl Into<String>,
    ) -> Result<Self, WitnessError> {
        let namespace = namespace.into();
        check_namespace(&namespace)?;
        Ok(Self {
            path: path.into(),
            key,
            namespace,
        })
    }

    /// Every record in the file, read from an already-locked handle.
    ///
    /// A record cut short — no final newline — is refused: under the lock no
    /// writer is mid-append, so a torn line is damage, not a race.
    fn read_all(file: &std::fs::File) -> Result<Vec<Head>, WitnessError> {
        use std::io::{Read, Seek, SeekFrom};
        let mut text = String::new();
        let mut f = file;
        f.seek(SeekFrom::Start(0))
            .and_then(|_| f.read_to_string(&mut text))
            .map_err(|e| WitnessError::Io(e.to_string()))?;
        if !text.is_empty() && !text.ends_with('\n') {
            return Err(WitnessError::Other(
                "corrupt witness record: the last record is cut short".to_string(),
            ));
        }
        let mut out = Vec::new();
        for line in text.lines() {
            if line.trim().is_empty() {
                continue;
            }
            let h: Head = serde_json::from_str(line)
                .map_err(|e| WitnessError::Other(format!("corrupt witness record: {e}")))?;
            out.push(h);
        }
        Ok(out)
    }

    /// The highest record for a workload.
    ///
    /// Two DIFFERENT records at one seq mean the file was written past the
    /// monotonicity check — by a writer that did not take the lock, or by
    /// hand. Choosing either would vouch for one of two contradictory heads,
    /// so it is refused. The same record twice is not a contradiction.
    fn latest_recorded(heads: &[Head], workload_id: &str) -> Result<Option<Head>, WitnessError> {
        let mut by_seq: std::collections::BTreeMap<u64, &Head> = Default::default();
        for h in heads.iter().filter(|h| h.workload_id == workload_id) {
            if let Some(prev) = by_seq.insert(h.seq, h) {
                if prev != h {
                    return Err(WitnessError::Other(format!(
                        "corrupt witness record: two different heads at seq {} for one workload",
                        h.seq
                    )));
                }
            }
        }
        Ok(by_seq.into_values().next_back().cloned())
    }

    fn open(&self, write: bool) -> Result<Option<std::fs::File>, WitnessError> {
        let mut o = std::fs::OpenOptions::new();
        o.read(true);
        if write {
            o.append(true).create(true);
        }
        match o.open(&self.path) {
            Ok(f) => Ok(Some(f)),
            Err(e) if !write && e.kind() == std::io::ErrorKind::NotFound => Ok(None),
            Err(e) => Err(WitnessError::Io(e.to_string())),
        }
    }
}

fn lock_err(e: crate::types::EvidenceError) -> WitnessError {
    WitnessError::Io(format!("cannot lock the witness registry: {e}"))
}

impl Witness for FileWitness {
    /// Read, check and append under one exclusive lock, held through the
    /// sync. Without it, two submissions at the same seq could both read the
    /// same state, both pass the check, and both be recorded — the
    /// equivocation the monotonicity rule exists to refuse.
    fn submit(&self, head: &Head) -> Result<(), WitnessError> {
        let file = self.open(true)?.expect("opened for writing");
        let _lock = crate::evidence_log::FileLock::acquire_exclusive(&file).map_err(lock_err)?;
        let heads = Self::read_all(&file)?;
        if let Some(prev) = Self::latest_recorded(&heads, &head.workload_id)? {
            // Append-only monotonicity: a witness must never move a workload's
            // head backward, and must never accept a *different* head at a seq it
            // already recorded (that would be equivocation).
            if head.seq <= prev.seq {
                return Err(WitnessError::NonMonotonic {
                    submitted: head.seq,
                    recorded: prev.seq,
                });
            }
        }
        let mut line = serde_json::to_string(head)
            .map_err(|e| WitnessError::Other(format!("serialize head: {e}")))?;
        line.push('\n');
        // One write of the whole record: the line is never split across calls.
        (&file)
            .write_all(line.as_bytes())
            .map_err(|e| WitnessError::Io(e.to_string()))?;
        file.sync_all()
            .map_err(|e| WitnessError::Io(e.to_string()))?;
        Ok(())
    }

    /// Read under a shared lock, so a record being appended is seen whole or
    /// not at all.
    fn latest(&self, workload_id: &str) -> Result<Option<WitnessedHead>, WitnessError> {
        let Some(file) = self.open(false)? else {
            return Ok(None);
        };
        let heads = {
            let _lock = crate::evidence_log::FileLock::acquire_shared(&file).map_err(lock_err)?;
            Self::read_all(&file)?
        };
        let Some(head) = Self::latest_recorded(&heads, workload_id)? else {
            return Ok(None);
        };
        Ok(Some(WitnessedHead::sign(head, &self.key, &self.namespace)?))
    }
}

/// HTTP witness client — a thin client in front of any endpoint speaking the
/// two-route protocol (`POST <url>/submit` with a `Head` JSON body;
/// `GET <url>/latest?workload_id=<id>` returning a `WitnessedHead` JSON or 404).
/// This is what a self-hosted witness server and the managed litatoli-saas
/// endpoint both expose. Uses `curl` at runtime (no HTTP dep), like RFC 3161.
pub struct HttpWitness {
    base_url: String,
    auth: WitnessAuth,
}

/// How an HTTP witness client proves who it is.
///
/// Explicit, because the two mistakes it prevents are both silent: a client
/// that sends nothing to a witness requiring a tenant token gets 401 on every
/// call, and one that sends a token to a public witness hands a credential to
/// a server that did not ask for it.
#[derive(Clone)]
pub enum WitnessAuth {
    /// `Authorization: Bearer <token>` on every request.
    Bearer(String),
    /// No credential: a witness its operator declared public.
    Public,
}

impl std::fmt::Debug for WitnessAuth {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            WitnessAuth::Bearer(_) => f.write_str("Bearer(<redacted>)"),
            WitnessAuth::Public => f.write_str("Public"),
        }
    }
}

impl WitnessAuth {
    /// The credential to use. `public` — the caller declared the witness
    /// public — is [`Self::Public`] and nothing is read from the environment:
    /// a token left in the environment for another witness must not reach a
    /// server that never asked for one. Otherwise `LITATOLI_WITNESS_TOKEN`,
    /// else the file `LITATOLI_WITNESS_TOKEN_FILE` names, else `None`, which
    /// an HTTP witness refuses to open.
    ///
    /// Never from an argument: a command line is readable by every user on the
    /// host in `/proc/<pid>/cmdline`.
    pub fn from_env(public: bool) -> Result<Option<Self>, WitnessError> {
        if public {
            return Ok(Some(Self::Public));
        }
        let token = match std::env::var("LITATOLI_WITNESS_TOKEN") {
            Ok(t) if !t.trim().is_empty() => Some(t),
            _ => match std::env::var("LITATOLI_WITNESS_TOKEN_FILE") {
                Ok(path) if !path.is_empty() => {
                    Some(std::fs::read_to_string(&path).map_err(|e| {
                        WitnessError::Io(format!("LITATOLI_WITNESS_TOKEN_FILE {path}: {e}"))
                    })?)
                }
                _ => None,
            },
        };
        token.map(|t| Self::bearer(t.trim())).transpose()
    }

    /// A bearer credential, refused when it could smuggle a second header.
    pub fn bearer(token: &str) -> Result<Self, WitnessError> {
        if token.is_empty() || token.chars().any(|c| c.is_control() || c == ' ') {
            return Err(WitnessError::Other(
                "the witness token is empty or contains spaces or control characters".to_string(),
            ));
        }
        Ok(Self::Bearer(token.to_string()))
    }

    fn token(&self) -> Option<&str> {
        match self {
            WitnessAuth::Bearer(t) => Some(t),
            WitnessAuth::Public => None,
        }
    }
}

impl HttpWitness {
    pub fn new(base_url: impl Into<String>, auth: WitnessAuth) -> Result<Self, WitnessError> {
        let base_url = base_url.into();
        if !(base_url.starts_with("http://") || base_url.starts_with("https://")) {
            return Err(WitnessError::Other(format!(
                "witness URL must start with http(s):// (got {base_url:?})"
            )));
        }
        // A bearer token over plain http crosses the network in clear, and a
        // mistyped scheme is all it takes. Loopback stays allowed: a witness
        // on the same host never leaves it.
        if matches!(auth, WitnessAuth::Bearer(_))
            && base_url.starts_with("http://")
            && !is_loopback_url(&base_url)
        {
            return Err(WitnessError::Other(format!(
                "refusing to send the witness token over plain http to {base_url}: \
                 use https://, or --public-witness for a witness that needs no token"
            )));
        }
        Ok(Self {
            base_url: base_url.trim_end_matches('/').to_string(),
            auth,
        })
    }
}

/// Whether an `http(s)://` URL names this host: `localhost`, or a loopback
/// address (`127.0.0.0/8`, `[::1]`). The host is what follows any userinfo, so
/// `http://localhost@witness.example` names `witness.example`.
fn is_loopback_url(url: &str) -> bool {
    let rest = url
        .strip_prefix("http://")
        .or_else(|| url.strip_prefix("https://"))
        .unwrap_or(url);
    let authority = rest.split(['/', '?', '#']).next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("");
    let host = match host_port.strip_prefix('[') {
        Some(v6) => v6.split(']').next().unwrap_or(""),
        None => host_port.split(':').next().unwrap_or(""),
    };
    host.eq_ignore_ascii_case("localhost")
        || host
            .parse::<std::net::IpAddr>()
            .is_ok_and(|ip| ip.is_loopback())
}

/// Minimal `curl` wrapper shared by the HTTP witness client and the Rekor
/// backend (no HTTP dep in the crate, same policy as RFC 3161 timestamping).
/// Returns `(http_status, body_bytes)`; the trailing `\n<code>` written by
/// `-w` is stripped from the body.
///
/// A curl that did not complete — a timeout, a refused connection, a reset
/// mid-body — is an error, never a status. Its `-w` still prints a code (often
/// `000`, sometimes the status of a response it then failed to read), so the
/// printed status alone cannot tell an answer from a transfer that died.
pub(crate) fn curl(args: &[&str], body: Option<&[u8]>) -> Result<(i32, Vec<u8>), WitnessError> {
    curl_with(args, body, None)
}

/// A file holding one request header, readable by its owner only, removed
/// when dropped. curl reads it with `-H @<path>`, so a credential reaches curl
/// without ever appearing in its argument list.
struct HeaderFile(std::path::PathBuf);

impl HeaderFile {
    fn bearer(token: &str) -> Result<Self, WitnessError> {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        let path = std::env::temp_dir().join(format!(
            "litatoli-witness-{}-{nanos}.hdr",
            std::process::id()
        ));
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        // Owner-only on Unix. On Windows the temp directory is inside the
        // user's profile, whose ACL already keeps other users out.
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut f = options
            .open(&path)
            .map_err(|e| WitnessError::Io(format!("credential header file: {e}")))?;
        let guard = HeaderFile(path);
        writeln!(f, "Authorization: Bearer {token}")
            .map_err(|e| WitnessError::Io(format!("credential header file: {e}")))?;
        Ok(guard)
    }
}

impl Drop for HeaderFile {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// [`curl`], with an optional bearer credential sent from a header file.
pub(crate) fn curl_with(
    args: &[&str],
    body: Option<&[u8]>,
    bearer: Option<&str>,
) -> Result<(i32, Vec<u8>), WitnessError> {
    use std::io::Write as _;
    use std::process::{Command, Stdio};
    let header = bearer.map(HeaderFile::bearer).transpose()?;
    let header_arg = header.as_ref().map(|h| format!("@{}", h.0.display()));
    let max_time = curl_max_time_secs().to_string();
    let mut cmd = Command::new("curl");
    cmd.args(["-sS", "--max-time", &max_time, "-w", "\n%{http_code}"]);
    if let Some(h) = &header_arg {
        cmd.args(["-H", h]);
    }
    cmd.args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd
        .spawn()
        .map_err(|e| WitnessError::Other(format!("could not run curl: {e}")))?;
    if let Some(b) = body {
        child
            .stdin
            .take()
            .unwrap()
            .write_all(b)
            .map_err(|e| WitnessError::Io(e.to_string()))?;
    }
    let out = child
        .wait_with_output()
        .map_err(|e| WitnessError::Io(e.to_string()))?;
    if !out.status.success() {
        let target = args.last().copied().unwrap_or("");
        return Err(WitnessError::Io(format!(
            "curl did not complete the request to {target} ({}): {}",
            match out.status.code() {
                Some(c) => format!("exit {c}"),
                None => "killed by a signal".to_string(),
            },
            String::from_utf8_lossy(&out.stderr).trim()
        )));
    }
    // last line = http code, rest = body
    let mut stdout = out.stdout;
    let code = {
        let text = String::from_utf8_lossy(&stdout);
        let last = text.rsplit('\n').next().unwrap_or("0").trim().to_string();
        last.parse::<i32>().unwrap_or(0)
    };
    // strip the trailing "\n<code>"
    if let Some(pos) = stdout.iter().rposition(|&b| b == b'\n') {
        stdout.truncate(pos);
    }
    Ok((code, stdout))
}

/// The per-request ceiling handed to curl. Twenty seconds; a test can lower it
/// on its own thread to exercise a server that never answers.
fn curl_max_time_secs() -> u64 {
    #[cfg(test)]
    if let Some(s) = CURL_MAX_TIME_OVERRIDE.with(|c| c.get()) {
        return s;
    }
    20
}

#[cfg(test)]
thread_local! {
    pub(crate) static CURL_MAX_TIME_OVERRIDE: std::cell::Cell<Option<u64>> =
        const { std::cell::Cell::new(None) };
}

impl Witness for HttpWitness {
    fn submit(&self, head: &Head) -> Result<(), WitnessError> {
        let body = serde_json::to_vec(head)
            .map_err(|e| WitnessError::Other(format!("serialize head: {e}")))?;
        let url = format!("{}/submit", self.base_url);
        let (code, resp) = curl_with(
            &[
                "-X",
                "POST",
                "-H",
                "Content-Type: application/json",
                "--data-binary",
                "@-",
                &url,
            ],
            Some(&body),
            self.auth.token(),
        )?;
        if !(200..300).contains(&code) {
            return Err(WitnessError::Other(format!(
                "witness submit failed (HTTP {code}): {}",
                String::from_utf8_lossy(&resp)
            )));
        }
        Ok(())
    }

    fn latest(&self, workload_id: &str) -> Result<Option<WitnessedHead>, WitnessError> {
        // workload_id is a `blake3:<hex>` digest — safe as a query value, but
        // URL-encode the ':' to be correct.
        let enc = workload_id.replace(':', "%3A");
        let url = format!("{}/latest?workload_id={}", self.base_url, enc);
        let (code, resp) = curl_with(&[&url], None, self.auth.token())?;
        if code == 404 {
            return Ok(None);
        }
        if !(200..300).contains(&code) {
            return Err(WitnessError::Other(format!(
                "witness latest failed (HTTP {code}): {}",
                String::from_utf8_lossy(&resp)
            )));
        }
        let wh: WitnessedHead = serde_json::from_slice(&resp)
            .map_err(|e| WitnessError::Other(format!("parse witnessed head: {e}")))?;
        Ok(Some(wh))
    }
}

/// Open a `Witness` from a backend spec:
/// - `file:<path>`  — the local append-only file registry (needs a key to sign
///   `latest`, from `LITATOLI_ED25519_KEY[_FILE]`);
/// - `http(s)://…`  — an HTTP witness (self-hosted or managed), which needs
///   `auth`: a bearer credential, or [`WitnessAuth::Public`] for a witness
///   declared public. `None` is refused rather than tried, because the
///   managed witness answers every unauthenticated call with 401.
///
/// (The Rekor public-log backend has a different proof model — see
/// [`crate::rekor`] — and is dispatched separately by the CLI.)
pub fn open_witness(
    spec: &str,
    auth: Option<WitnessAuth>,
) -> Result<Box<dyn Witness>, WitnessError> {
    open_witness_in(spec, auth, None)
}

/// The namespace a `file:` registry signs under: `LITATOLI_WITNESS_NAMESPACE`,
/// else [`DEFAULT_NAMESPACE`].
pub fn file_namespace_from_env() -> String {
    match std::env::var("LITATOLI_WITNESS_NAMESPACE") {
        Ok(ns) if !ns.trim().is_empty() => ns.trim().to_string(),
        _ => DEFAULT_NAMESPACE.to_string(),
    }
}

/// [`open_witness`], with the namespace a `file:` registry signs under given
/// explicitly (`None`: [`file_namespace_from_env`]). An HTTP witness signs
/// under its own namespace, which the client does not choose.
pub fn open_witness_in(
    spec: &str,
    auth: Option<WitnessAuth>,
    file_namespace: Option<&str>,
) -> Result<Box<dyn Witness>, WitnessError> {
    if let Some(path) = spec.strip_prefix("file:") {
        let key = Ed25519SigningKey::load()
            .map_err(|e| WitnessError::Other(format!("witness signing key: {e}")))?;
        let namespace = file_namespace
            .map(str::to_string)
            .unwrap_or_else(file_namespace_from_env);
        Ok(Box::new(FileWitness::new(path, key, namespace)?))
    } else if spec.starts_with("http://") || spec.starts_with("https://") {
        let auth = auth.ok_or_else(|| {
            WitnessError::Other(format!(
                "the witness at {spec} needs a credential: set LITATOLI_WITNESS_TOKEN (or \
                 LITATOLI_WITNESS_TOKEN_FILE), or pass --public-witness for a witness its \
                 operator declared public"
            ))
        })?;
        Ok(Box::new(HttpWitness::new(spec, auth)?))
    } else {
        Err(WitnessError::Other(format!(
            "unknown witness backend {spec:?} (use file:<path> or http(s)://…)"
        )))
    }
}

/// Outcome of comparing a bundle's head against a witness's latest.
#[derive(Debug, Clone, Serialize)]
pub struct FreshnessReport {
    pub ok: bool,
    /// One of: `ok`, `ok_bundle_ahead`, `rollback`, `fork`, `no_record`,
    /// `bad_witness_signature`, `wrong_witness_key`.
    pub status: String,
    pub detail: String,
    pub witnessed_seq: Option<u64>,
    pub bundle_seq: u64,
    /// When the witness observed its head — present once the receipt's
    /// signature and namespace have been checked.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub observed_at: Option<String>,
    /// The namespace the witness signed — present once it has been checked
    /// against the expected one.
    #[serde(skip_serializing_if = "Option::is_none")]
    pub namespace: Option<String>,
}

/// Check a bundle head for freshness against a witness's latest head.
///
/// `pinned_witness_pubkey` is the witness key the auditor trusts (pinned out of
/// band, exactly like the root). `expected_namespace` is the timeline the
/// auditor expects the head to come from — on a multi-tenant witness, the
/// producer's tenant — configured out of band too, never read off the receipt.
/// Verdicts:
/// - witness has no record for the workload -> `no_record` (cannot prove freshness);
/// - witness signature invalid / wrong key -> reject;
/// - no expected namespace -> `namespace_unpinned`;
/// - a receipt from another namespace -> `wrong_namespace`;
/// - witnessed seq > bundle seq -> **rollback** (bundle is behind) -> reject;
/// - witnessed seq == bundle seq but merkle differs -> **fork** (equivocation) -> reject;
/// - witnessed seq == bundle seq and merkle matches -> fresh -> ok;
/// - witnessed seq < bundle seq -> `ok_bundle_ahead` (bundle is newer than the
///   witness has seen — not a rollback; note the witness may be lagging).
pub fn check_freshness(
    bundle_head: &Head,
    witnessed: Option<&WitnessedHead>,
    pinned_witness_pubkey: &str,
    expected_namespace: Option<&str>,
) -> FreshnessReport {
    let report = freshness_verdict(bundle_head, witnessed, pinned_witness_pubkey);
    let Some(w) = witnessed else {
        return report;
    };
    // The namespace is looked at only once the signature over it has been
    // checked against the pin.
    if matches!(
        report.status.as_str(),
        "wrong_witness_key" | "bad_witness_signature"
    ) {
        return report;
    }
    let refuse = |status: &str, detail: String| FreshnessReport {
        ok: false,
        status: status.to_string(),
        detail,
        witnessed_seq: report.witnessed_seq,
        bundle_seq: report.bundle_seq,
        observed_at: None,
        namespace: None,
    };
    match expected_namespace.map(str::trim).filter(|n| !n.is_empty()) {
        None => refuse(
            "namespace_unpinned",
            format!(
                "the witness signed this head as recorded in namespace {:?}, and no expected \
                 namespace was given: a head another tenant of the same witness recorded would \
                 verify the same way (pass --witness-namespace)",
                w.namespace
            ),
        ),
        Some(expected) if expected != w.namespace => refuse(
            "wrong_namespace",
            format!(
                "the witness recorded this head in namespace {:?}, not the expected {expected:?}",
                w.namespace
            ),
        ),
        Some(_) => FreshnessReport {
            observed_at: Some(w.observed_at.clone()),
            namespace: Some(w.namespace.clone()),
            ..report
        },
    }
}

fn freshness_verdict(
    bundle_head: &Head,
    witnessed: Option<&WitnessedHead>,
    pinned_witness_pubkey: &str,
) -> FreshnessReport {
    let bundle_seq = bundle_head.seq;
    let Some(w) = witnessed else {
        return FreshnessReport {
            ok: false,
            status: "no_record".to_string(),
            detail: "witness has no head for this workload; cannot prove freshness".to_string(),
            witnessed_seq: None,
            bundle_seq,
            observed_at: None,
            namespace: None,
        };
    };

    let pin = pinned_witness_pubkey.trim().to_ascii_lowercase();
    if w.witness_pubkey.trim().to_ascii_lowercase() != pin {
        return FreshnessReport {
            ok: false,
            status: "wrong_witness_key".to_string(),
            detail: format!(
                "witnessed by {} but pinned witness is {}",
                w.witness_pubkey, pinned_witness_pubkey
            ),
            witnessed_seq: Some(w.head.seq),
            bundle_seq,
            observed_at: None,
            namespace: None,
        };
    }
    if let Err(why) = w.verify(&pin) {
        return FreshnessReport {
            ok: false,
            status: "bad_witness_signature".to_string(),
            detail: why,
            witnessed_seq: Some(w.head.seq),
            bundle_seq,
            observed_at: None,
            namespace: None,
        };
    }
    // The witnessed head must be for the SAME workload.
    if w.head.workload_id != bundle_head.workload_id {
        return FreshnessReport {
            ok: false,
            status: "fork".to_string(),
            detail: "witnessed head is for a different workload_id".to_string(),
            witnessed_seq: Some(w.head.seq),
            bundle_seq,
            observed_at: None,
            namespace: None,
        };
    }

    use std::cmp::Ordering;
    match w.head.seq.cmp(&bundle_seq) {
        Ordering::Greater => FreshnessReport {
            ok: false,
            status: "rollback".to_string(),
            detail: format!(
                "witness latest seq {} > bundle seq {} — later evidence was truncated (rollback)",
                w.head.seq, bundle_seq
            ),
            witnessed_seq: Some(w.head.seq),
            bundle_seq,
            observed_at: None,
            namespace: None,
        },
        Ordering::Equal => {
            if w.head.merkle_root == bundle_head.merkle_root
                && w.head.head_hash == bundle_head.head_hash
            {
                FreshnessReport {
                    ok: true,
                    status: "ok".to_string(),
                    detail: "bundle head equals the witnessed latest head".to_string(),
                    witnessed_seq: Some(w.head.seq),
                    bundle_seq,
                    observed_at: None,
                    namespace: None,
                }
            } else {
                FreshnessReport {
                    ok: false,
                    status: "fork".to_string(),
                    detail: "same seq but different head — witness equivocation / a forked log"
                        .to_string(),
                    witnessed_seq: Some(w.head.seq),
                    bundle_seq,
                    observed_at: None,
                    namespace: None,
                }
            }
        }
        Ordering::Less => FreshnessReport {
            ok: true,
            status: "ok_bundle_ahead".to_string(),
            detail: format!(
                "bundle seq {} is ahead of the witness (seq {}); not a rollback — \
                 ensure the latest head was submitted to the witness",
                bundle_seq, w.head.seq
            ),
            witnessed_seq: Some(w.head.seq),
            bundle_seq,
            observed_at: None,
            namespace: None,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn head(workload: &str, seq: u64, merkle: &str) -> Head {
        Head {
            workload_id: workload.to_string(),
            seq,
            merkle_root: merkle.to_string(),
            head_hash: format!("hash-{seq}"),
            evidence_pubkey: "ev".to_string(),
            timestamp: "2026-07-10T00:00:00Z".to_string(),
        }
    }

    fn tmp(name: &str) -> PathBuf {
        let p = std::env::temp_dir().join(format!("litatoli_witness_{name}"));
        let _ = std::fs::remove_file(&p);
        p
    }

    #[test]
    fn submit_is_monotonic_and_latest_is_signed() {
        let w = FileWitness::new(
            tmp("mono"),
            Ed25519SigningKey::from_seed([7u8; 32]),
            "tenant-a",
        )
        .unwrap();
        w.submit(&head("blake3:wl", 5, "blake3:aaa")).unwrap();
        w.submit(&head("blake3:wl", 12, "blake3:bbb")).unwrap();
        // going backward or repeating a seq is rejected
        assert!(matches!(
            w.submit(&head("blake3:wl", 12, "blake3:ccc")),
            Err(WitnessError::NonMonotonic { .. })
        ));
        assert!(matches!(
            w.submit(&head("blake3:wl", 3, "blake3:ddd")),
            Err(WitnessError::NonMonotonic { .. })
        ));

        let latest = w.latest("blake3:wl").unwrap().unwrap();
        assert_eq!(latest.head.seq, 12);
        assert_eq!(latest.witness_pubkey, w.key.public_key_hex());
        assert_eq!(latest.receipt_version, RECEIPT_VERSION);
        assert_eq!(latest.namespace, "tenant-a");
        assert_eq!(latest.verify(&latest.witness_pubkey), Ok(()));
        assert!(w.latest("blake3:other").unwrap().is_none());
    }

    #[test]
    fn freshness_detects_rollback_fork_and_ok() {
        let w = FileWitness::new(
            tmp("fresh"),
            Ed25519SigningKey::from_seed([9u8; 32]),
            "tenant-a",
        )
        .unwrap();
        w.submit(&head("blake3:wl", 24, "blake3:root24")).unwrap();
        let pin = w.key.public_key_hex();
        let latest = w.latest("blake3:wl").unwrap();

        // A rolled-back bundle (seq 6) is rejected against a witness at seq 24.
        let rolled = head("blake3:wl", 6, "blake3:root6");
        let r = check_freshness(&rolled, latest.as_ref(), &pin, Some("tenant-a"));
        assert!(!r.ok && r.status == "rollback", "{r:?}");

        // The genuine latest bundle passes.
        let ok_head = head("blake3:wl", 24, "blake3:root24");
        let r = check_freshness(&ok_head, latest.as_ref(), &pin, Some("tenant-a"));
        assert!(r.ok && r.status == "ok", "{r:?}");

        // Same seq, different merkle = equivocation/fork.
        let forked = head("blake3:wl", 24, "blake3:DIFFERENT");
        let r = check_freshness(&forked, latest.as_ref(), &pin, Some("tenant-a"));
        assert!(!r.ok && r.status == "fork", "{r:?}");

        // No record for the workload -> cannot prove freshness.
        let r = check_freshness(&ok_head, None, &pin, Some("tenant-a"));
        assert!(!r.ok && r.status == "no_record", "{r:?}");

        // Wrong pinned witness key is rejected.
        let other = Ed25519SigningKey::from_seed([1u8; 32]).public_key_hex();
        let r = check_freshness(&ok_head, latest.as_ref(), &other, Some("tenant-a"));
        assert!(!r.ok && r.status == "wrong_witness_key", "{r:?}");
    }

    #[test]
    fn contradictory_records_at_one_seq_are_refused_not_resolved() {
        // Written past the lock — by hand, or by an older build. A reader that
        // picked one would vouch for one of two heads at the same position.
        let dir = crate::test_scratch::unique("litatoli_witness_contradiction");
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("w.jsonl");
        let mk = |hash: &str| Head {
            workload_id: "wl".to_string(),
            seq: 4,
            merkle_root: "blake3:r".to_string(),
            head_hash: hash.to_string(),
            evidence_pubkey: "ab".repeat(32),
            timestamp: "2026-10-13T00:00:00Z".to_string(),
        };
        let line = |h: &Head| serde_json::to_string(h).unwrap() + "\n";
        let w = FileWitness::new(&path, Ed25519SigningKey::from_seed([3; 32]), "tenant-a").unwrap();

        // The same record twice is no contradiction.
        std::fs::write(&path, line(&mk("a")) + &line(&mk("a"))).unwrap();
        assert_eq!(w.latest("wl").unwrap().unwrap().head.head_hash, "a");

        std::fs::write(&path, line(&mk("a")) + &line(&mk("b"))).unwrap();
        let e = w.latest("wl").unwrap_err().to_string();
        assert!(e.contains("two different heads at seq 4"), "{e}");
        let next = Head { seq: 5, ..mk("c") };
        assert!(w.submit(&next).is_err(), "a corrupt registry must not grow");

        // A record cut short is damage, not something to skip past.
        std::fs::write(&path, line(&mk("a")) + "{\"workload_id\":\"wl\"").unwrap();
        assert!(w.latest("wl").is_err());
        std::fs::remove_dir_all(&dir).ok();
    }

    #[test]
    fn changing_only_observed_at_breaks_the_receipt() {
        let key = Ed25519SigningKey::from_seed([5u8; 32]);
        let pin = key.public_key_hex();
        let bundle = head("blake3:wl", 4, "blake3:r4");
        let mut w = WitnessedHead::sign(bundle.clone(), &key, "tenant-a").unwrap();
        let good = check_freshness(&bundle, Some(&w), &pin, Some("tenant-a"));
        assert!(good.ok, "{good:?}");
        assert_eq!(good.observed_at.as_deref(), Some(w.observed_at.as_str()));
        assert_eq!(good.namespace.as_deref(), Some("tenant-a"));

        w.observed_at = "2020-01-01T00:00:00Z".to_string();
        let r = check_freshness(&bundle, Some(&w), &pin, Some("tenant-a"));
        assert!(!r.ok);
        assert_eq!(r.status, "bad_witness_signature", "{r:?}");
        assert_eq!(r.observed_at, None);
    }

    #[test]
    fn a_bearer_token_that_could_add_a_header_is_refused() {
        assert!(WitnessAuth::bearer("abc.def").is_ok());
        for bad in ["", "a b", "tok\r\nX-Evil: 1", "tok\n"] {
            assert!(WitnessAuth::bearer(bad).is_err(), "{bad:?}");
        }
        assert_eq!(
            format!("{:?}", WitnessAuth::bearer("s3cret").unwrap()),
            "Bearer(<redacted>)"
        );
    }

    #[test]
    fn an_http_witness_without_a_credential_is_refused_rather_than_tried() {
        let e = open_witness("https://witness.example", None).err().unwrap();
        assert!(e.to_string().contains("LITATOLI_WITNESS_TOKEN"), "{e}");
        assert!(open_witness("https://witness.example", Some(WitnessAuth::Public)).is_ok());
    }

    #[test]
    fn a_token_is_never_sent_over_plain_http_off_this_host() {
        let token = || Some(WitnessAuth::bearer("s3cret").unwrap());
        for remote in [
            "http://witness.example",
            "http://witness.example:8080/v1",
            "http://10.0.0.7",
            "http://localhost.witness.example",
            "http://127.0.0.1.witness.example",
            // userinfo is not the host
            "http://localhost@witness.example",
            "http://127.0.0.1:80@witness.example/",
        ] {
            match open_witness(remote, token()) {
                Ok(_) => panic!("{remote}: the token would cross the network in clear"),
                Err(e) => assert!(e.to_string().contains("plain http"), "{remote}: {e}"),
            }
        }
        // https carries it; loopback never leaves the host; a public witness
        // has no token to leak.
        for ok in [
            "https://witness.example",
            "http://127.0.0.1:8080",
            "http://127.1.2.3/v1",
            "http://localhost:9000",
            "http://LOCALHOST",
            "http://[::1]:8080/",
        ] {
            assert!(open_witness(ok, token()).is_ok(), "{ok}");
        }
        assert!(open_witness("http://witness.example", Some(WitnessAuth::Public)).is_ok());
    }

    #[test]
    fn a_receipt_from_another_namespace_does_not_establish_freshness() {
        // One witness key, two tenants. B records an OLD head for the same
        // workload id in its own timeline and obtains a valid receipt for it.
        // Shown to A's auditor, it must not pass as A's latest head.
        let key = Ed25519SigningKey::from_seed([8u8; 32]);
        let pin = key.public_key_hex();
        let old = head("blake3:wl", 3, "blake3:r3");
        let from_b = WitnessedHead::sign(old.clone(), &key, "tenant-b").unwrap();
        assert_eq!(from_b.verify(&pin), Ok(()));

        let r = check_freshness(&old, Some(&from_b), &pin, Some("tenant-a"));
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "wrong_namespace");

        // Without an expected namespace nothing tells the two apart.
        let r = check_freshness(&old, Some(&from_b), &pin, None);
        assert!(!r.ok, "{r:?}");
        assert_eq!(r.status, "namespace_unpinned");

        // Relabelling the receipt breaks its signature.
        let relabelled = WitnessedHead {
            namespace: "tenant-a".to_string(),
            ..from_b.clone()
        };
        let r = check_freshness(&old, Some(&relabelled), &pin, Some("tenant-a"));
        assert_eq!(r.status, "bad_witness_signature", "{r:?}");

        // A version this build does not know is refused, never read as this one.
        let unknown = WitnessedHead {
            receipt_version: 2,
            ..from_b.clone()
        };
        assert!(unknown.verify(&pin).is_err());

        // A receipt without a namespace or a version does not even parse.
        let mut bare = serde_json::to_value(&from_b).unwrap();
        bare.as_object_mut().unwrap().remove("namespace");
        assert!(serde_json::from_value::<WitnessedHead>(bare).is_err());
        let mut bare = serde_json::to_value(&from_b).unwrap();
        bare.as_object_mut().unwrap().remove("receipt_version");
        assert!(serde_json::from_value::<WitnessedHead>(bare).is_err());
    }

    #[test]
    fn a_public_witness_never_reads_a_token_from_the_environment() {
        // The environment is process-wide: this test only reads it while a
        // token is set, and restores it after.
        std::env::set_var("LITATOLI_WITNESS_TOKEN", "left-for-another-witness");
        let public = WitnessAuth::from_env(true).unwrap();
        let private = WitnessAuth::from_env(false).unwrap();
        std::env::remove_var("LITATOLI_WITNESS_TOKEN");
        assert!(matches!(public, Some(WitnessAuth::Public)), "{public:?}");
        assert!(
            matches!(private, Some(WitnessAuth::Bearer(_))),
            "{private:?}"
        );
    }
}
