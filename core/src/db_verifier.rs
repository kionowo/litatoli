//! Database state verifier — runs a query via `psql` or `sqlite3` and hashes
//! the output for comparison against an expected SHA-256 digest.

use std::process::Command;

use sha2::{Digest, Sha256};

use crate::types::{DbStateResult, EvidenceError};

/// A short identifier for a connection string, safe to print.
///
/// Built from an **allowlist** — host, port, database — and never by editing
/// the original text. Redacting meant recognising every way a password can be
/// written, and the recogniser lost: a quoted `password = 'two words'` left
/// `words'` in the report, a URI's `?password=` survived whole. A field that is
/// not on the list cannot appear, however the string spells it.
///
/// Returns e.g. `psql:db.example.com:5432/app` or `sqlite3:/path/to/file.db`;
/// `psql:(unparseable connection string)` when the string does not parse, and
/// nothing of the string itself.
pub fn redact_connection_string(connection_string: &str) -> String {
    let backend = detect_backend(connection_string);
    if backend == "sqlite3" {
        return format!("sqlite3:{}", sqlite_path(connection_string));
    }
    match parse_pg(connection_string) {
        Ok(conn) => conn.identifier(),
        Err(_) => "psql:(unparseable connection string)".to_string(),
    }
}

fn sqlite_path(connection_string: &str) -> &str {
    connection_string
        .strip_prefix("sqlite:///")
        .or_else(|| connection_string.strip_prefix("sqlite://"))
        .or_else(|| connection_string.strip_prefix("sqlite:"))
        .unwrap_or(connection_string)
}

/// A PostgreSQL connection string, read the way libpq reads it.
#[derive(Debug, PartialEq, Eq)]
struct PgConn {
    /// Every `(keyword, value)` it sets, values decoded, in order.
    params: Vec<(String, String)>,
    /// The string to hand `psql -d`, with every password removed.
    sanitized: String,
}

/// Keywords whose value is a secret. `password` goes to `PGPASSWORD`;
/// `sslpassword` has no environment channel in libpq, so a string carrying it
/// is refused rather than passed on a command line.
const SECRET_KEYWORDS: &[&str] = &["password", "sslpassword"];

impl PgConn {
    /// The value libpq would use: the last one set wins.
    fn get(&self, key: &str) -> Option<&str> {
        self.params
            .iter()
            .rev()
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    fn password(&self) -> Option<&str> {
        self.get("password")
    }

    fn identifier(&self) -> String {
        let host = self
            .get("host")
            .or_else(|| self.get("hostaddr"))
            .unwrap_or("(default host)");
        let port = self
            .get("port")
            .map(|p| format!(":{p}"))
            .unwrap_or_default();
        let db = self.get("dbname").unwrap_or("");
        format!("psql:{host}{port}/{db}")
    }
}

/// Parse a PostgreSQL connection string: a `postgres://` / `postgresql://`
/// URI, a `keyword=value` string, or — as libpq does with a string containing
/// neither — a bare database name.
///
/// The error never contains the input: it is printed, and the input may hold a
/// password.
fn parse_pg(s: &str) -> Result<PgConn, String> {
    if s.starts_with("postgresql://") || s.starts_with("postgres://") {
        parse_pg_uri(s)
    } else if s.contains('=') {
        parse_pg_keyvalue(s)
    } else {
        Ok(PgConn {
            params: vec![("dbname".to_string(), s.to_string())],
            sanitized: s.to_string(),
        })
    }
}

/// libpq's `keyword = value` syntax: whitespace allowed around `=`; a value is
/// either single-quoted, where `\'` and `\\` are escapes, or a run of
/// non-blank characters, where a backslash escapes the next one.
fn parse_pg_keyvalue(s: &str) -> Result<PgConn, String> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut params = Vec::new();
    loop {
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i == chars.len() {
            break;
        }
        let start = i;
        while i < chars.len() && !chars[i].is_whitespace() && chars[i] != '=' {
            i += 1;
        }
        let key: String = chars[start..i].iter().collect();
        if key.is_empty() {
            return Err("a keyword is missing before '='".to_string());
        }
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        if i == chars.len() || chars[i] != '=' {
            return Err(format!("missing '=' after keyword {key:?}"));
        }
        i += 1;
        while i < chars.len() && chars[i].is_whitespace() {
            i += 1;
        }
        let mut value = String::new();
        if i < chars.len() && chars[i] == '\'' {
            i += 1;
            loop {
                match chars.get(i) {
                    None => return Err(format!("unterminated quoted value for {key:?}")),
                    Some('\\') => {
                        if let Some(c) = chars.get(i + 1) {
                            value.push(*c);
                        }
                        i += 2;
                    }
                    Some('\'') => {
                        i += 1;
                        break;
                    }
                    Some(c) => {
                        value.push(*c);
                        i += 1;
                    }
                }
            }
        } else {
            while i < chars.len() && !chars[i].is_whitespace() {
                if chars[i] == '\\' {
                    if let Some(c) = chars.get(i + 1) {
                        value.push(*c);
                    }
                    i += 2;
                } else {
                    value.push(chars[i]);
                    i += 1;
                }
            }
        }
        params.push((key, value));
    }
    let sanitized = params
        .iter()
        .filter(|(k, _)| !SECRET_KEYWORDS.contains(&k.as_str()))
        .map(|(k, v)| format!("{k}={}", quote_pg_value(v)))
        .collect::<Vec<_>>()
        .join(" ");
    Ok(PgConn { params, sanitized })
}

/// A value quoted for a `keyword=value` string, whatever it contains.
fn quote_pg_value(v: &str) -> String {
    let mut out = String::with_capacity(v.len() + 2);
    out.push('\'');
    for c in v.chars() {
        if c == '\'' || c == '\\' {
            out.push('\\');
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// `postgres[ql]://[user[:password]@][host[:port][,…]][/dbname][?param=value&…]`,
/// percent-encoded throughout. A password may sit in the userinfo, in the
/// query string, or in both — libpq uses the query's.
fn parse_pg_uri(s: &str) -> Result<PgConn, String> {
    let (scheme, rest) = s.split_once("://").ok_or_else(|| "not a URI".to_string())?;
    let (before_query, query) = match rest.split_once('?') {
        Some((a, q)) => (a, Some(q)),
        None => (rest, None),
    };
    let (authority, path) = match before_query.find('/') {
        Some(i) => (&before_query[..i], Some(&before_query[i + 1..])),
        None => (before_query, None),
    };
    let mut params = Vec::new();
    let (userinfo, hostspec) = match authority.rfind('@') {
        Some(i) => (Some(&authority[..i]), &authority[i + 1..]),
        None => (None, authority),
    };
    let mut user_raw = None;
    if let Some(ui) = userinfo {
        let (u, p) = match ui.split_once(':') {
            Some((u, p)) => (u, Some(p)),
            None => (ui, None),
        };
        if !u.is_empty() {
            params.push(("user".to_string(), percent_decode(u)));
            user_raw = Some(u);
        }
        if let Some(p) = p {
            params.push(("password".to_string(), percent_decode(p)));
        }
    }
    if !hostspec.is_empty() {
        let mut hosts = Vec::new();
        let mut ports = Vec::new();
        for item in hostspec.split(',') {
            let (h, p) = if let Some(after) = item.strip_prefix('[') {
                let close = after
                    .find(']')
                    .ok_or_else(|| "an IPv6 host is missing its ']'".to_string())?;
                let port = after[close + 1..].strip_prefix(':');
                (&after[..close], port)
            } else {
                match item.rsplit_once(':') {
                    Some((h, p)) => (h, Some(p)),
                    None => (item, None),
                }
            };
            hosts.push(percent_decode(h));
            ports.push(p.map(percent_decode).unwrap_or_default());
        }
        if hosts.iter().any(|h| !h.is_empty()) {
            params.push(("host".to_string(), hosts.join(",")));
        }
        if ports.iter().any(|p| !p.is_empty()) {
            params.push(("port".to_string(), ports.join(",")));
        }
    }
    if let Some(db) = path.filter(|d| !d.is_empty()) {
        params.push(("dbname".to_string(), percent_decode(db)));
    }
    let mut kept_query = Vec::new();
    for pair in query.unwrap_or("").split('&').filter(|p| !p.is_empty()) {
        let (k, v) = pair
            .split_once('=')
            .ok_or_else(|| "a query parameter has no '='".to_string())?;
        let key = percent_decode(k);
        if !SECRET_KEYWORDS.contains(&key.as_str()) {
            kept_query.push(pair);
        }
        params.push((key, percent_decode(v)));
    }

    // Rebuilt from the original pieces, so every encoding is the caller's
    // own; only the secrets are left out.
    let mut sanitized = format!("{scheme}://");
    if let Some(u) = user_raw {
        sanitized.push_str(u);
        sanitized.push('@');
    }
    sanitized.push_str(hostspec);
    if let Some(p) = path {
        sanitized.push('/');
        sanitized.push_str(p);
    }
    if !kept_query.is_empty() {
        sanitized.push('?');
        sanitized.push_str(&kept_query.join("&"));
    }
    Ok(PgConn { params, sanitized })
}

/// Detect the DB backend from the connection string.
///
/// An explicit scheme decides first, then the shape of a libpq keyword string,
/// and only then a filename suffix. The suffix used to come first: a
/// PostgreSQL URL or keyword string ending in `.db`, `.sqlite` or `.sqlite3`
/// (a database named `app.db`) was sent to sqlite3 and printed as a path —
/// password included, because only the PostgreSQL path goes through
/// [`parse_pg`].
fn detect_backend(connection_string: &str) -> &'static str {
    let lower = connection_string.trim_start().to_lowercase();
    if lower.starts_with("postgres://") || lower.starts_with("postgresql://") {
        "psql"
    } else if lower.starts_with("sqlite:") {
        "sqlite3"
    } else if connection_string.contains('=') {
        // libpq reads any string with '=' as `keyword=value` pairs.
        "psql"
    } else if lower.ends_with(".db") || lower.ends_with(".sqlite") || lower.ends_with(".sqlite3") {
        "sqlite3"
    } else {
        "psql"
    }
}

/// Run a SQL query against the database identified by `connection_string` and
/// return a [`DbStateResult`] containing the SHA-256 hash of the raw output.
pub fn run_db_query_and_hash(
    connection_string: &str,
    query: &str,
) -> Result<DbStateResult, EvidenceError> {
    run_with(connection_string, query, "psql", "sqlite3")
}

/// The same, with the client programs named — so a test can make the one the
/// string selects fail to start, which is a failure path that prints.
fn run_with(
    connection_string: &str,
    query: &str,
    psql: &str,
    sqlite3: &str,
) -> Result<DbStateResult, EvidenceError> {
    let backend = detect_backend(connection_string);

    let output = match backend {
        "sqlite3" => {
            let path = sqlite_path(connection_string);

            // A leading '-' would be parsed by sqlite3 as an option (e.g.
            // `-cmd`), turning a read-only query into arbitrary dot-command
            // execution. Reject it (mirrors git.rs's argument hardening).
            if path.starts_with('-') {
                return Err(EvidenceError::Other(
                    "sqlite path must not start with '-'".to_string(),
                ));
            }

            Command::new(sqlite3)
                .arg(path)
                .arg(query)
                .output()
                .map_err(|e| EvidenceError::Other(format!("Failed to execute sqlite3: {e}")))?
        }
        _ => {
            // The password reaches psql through PGPASSWORD, never through an
            // argument: arguments are readable by every user on the host in
            // /proc/<pid>/cmdline.
            let conn = parse_pg(connection_string).map_err(|why| {
                EvidenceError::Other(format!(
                    "the PostgreSQL connection string does not parse ({why})"
                ))
            })?;
            if conn.get("sslpassword").is_some() {
                return Err(EvidenceError::Other(
                    "sslpassword cannot be passed to psql without putting it on its command \
                     line; use a client key without a passphrase, or a service file"
                        .to_string(),
                ));
            }
            let mut cmd = Command::new(psql);
            cmd.arg("-d")
                .arg(&conn.sanitized)
                .arg("-t")
                .arg("-A")
                .arg("-c")
                .arg(query);
            if let Some(pw) = conn.password() {
                cmd.env("PGPASSWORD", pw);
            }
            cmd.output()
                .map_err(|e| EvidenceError::Other(format!("Failed to execute psql: {e}")))?
        }
    };

    if !output.status.success() {
        let stderr = String::from_utf8_lossy(&output.stderr);
        return Err(EvidenceError::VerificationFailed(format!(
            "{backend} exited with code {}: {stderr}",
            output.status.code().unwrap_or(-1)
        )));
    }

    let stdout_bytes = &output.stdout;
    // Lowercase hex, two digits per byte: what `{:x}` printed before
    // digest 0.11's output type dropped `LowerHex`.
    let actual_hash: String = Sha256::digest(stdout_bytes)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect();
    let raw_output = String::from_utf8_lossy(stdout_bytes);
    let preview: String = raw_output.chars().take(200).collect();

    Ok(DbStateResult {
        connection_string_redacted: redact_connection_string(connection_string),
        query: query.to_string(),
        expected_hash: String::new(), // caller fills this
        actual_hash,
        hash_match: false, // caller fills this
        raw_output_preview: preview,
        db_backend: backend.to_string(),
    })
}

/// Percent-decode a URL component (`%XX` → byte). Invalid escapes are left
/// verbatim. Used to recover the real password from URL userinfo.
fn percent_decode(s: &str) -> String {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' && i + 2 < bytes.len() {
            let hi = (bytes[i + 1] as char).to_digit(16);
            let lo = (bytes[i + 2] as char).to_digit(16);
            if let (Some(hi), Some(lo)) = (hi, lo) {
                out.push((hi * 16 + lo) as u8);
                i += 3;
                continue;
            }
        }
        out.push(bytes[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Each case: a connection string, the password libpq would use, and what
    /// must never be printed or passed as an argument.
    const CASES: &[(&str, &str)] = &[
        // Plain.
        (
            "host=localhost port=5432 dbname=mydb user=admin password=s3cr3t",
            "s3cr3t",
        ),
        // Quoted, several words: whitespace splitting kept `words'`.
        (
            "host=db dbname=app password='correct horse battery'",
            "correct horse battery",
        ),
        // Whitespace around '=': the token `password` had no '=' and the value
        // was a token of its own.
        ("host=db password = hunter2bis dbname=app", "hunter2bis"),
        ("host=db password= 'spaced out' dbname=app", "spaced out"),
        // Escapes, quoted and unquoted.
        (r"host=db password='it\'s \\ ok' dbname=app", r"it's \ ok"),
        (r"host=db password=back\ slash dbname=app", "back slash"),
        // URI userinfo, percent-encoded.
        ("postgresql://u:se%40cr%2Fet@host/db", "se@cr/et"),
        ("postgres://user:p@ss@db.example.com:5432/mydb", "p@ss"),
        // URI query string: the URL splitter kept it whole.
        (
            "postgresql://u@db.example.com:5432/app?sslmode=require&password=qu%3Dery",
            "qu=ery",
        ),
        // Both: the query's wins.
        ("postgres://u:first@h/d?password=second", "second"),
    ];

    #[test]
    fn the_password_libpq_would_use_is_found_and_left_out_of_the_arguments() {
        for (dsn, password) in CASES {
            let conn = parse_pg(dsn).unwrap_or_else(|e| panic!("{dsn}: {e}"));
            assert_eq!(conn.password(), Some(*password), "{dsn}");
            assert!(
                !conn.sanitized.contains(password),
                "{dsn}: the argument still carries the password: {}",
                conn.sanitized
            );
            assert!(!conn.sanitized.contains("password"), "{}", conn.sanitized);
        }
    }

    #[test]
    fn the_printed_identifier_carries_no_password() {
        for (dsn, password) in CASES {
            let id = redact_connection_string(dsn);
            assert!(!id.contains(password), "{dsn} → {id}");
            // Not even a fragment: the multi-word one leaked its last word.
            for word in password.split_whitespace() {
                assert!(!id.contains(word), "{dsn} → {id}");
            }
        }
    }

    #[test]
    fn the_identifier_names_host_port_and_database() {
        assert_eq!(
            redact_connection_string("host=db.example.com port=5433 dbname=app password=x"),
            "psql:db.example.com:5433/app"
        );
        assert_eq!(
            redact_connection_string("postgresql://u:x@[::1]:5432/app?password=y"),
            "psql:::1:5432/app"
        );
        assert_eq!(
            redact_connection_string("sqlite:////tmp/x.db"),
            "sqlite3:/tmp/x.db"
        );
    }

    #[test]
    fn a_string_that_does_not_parse_is_named_and_never_echoed() {
        for dsn in [
            "host=db password='never closed",
            "host=db password",
            "postgres://u:pw@h/d?password",
        ] {
            assert_eq!(
                redact_connection_string(dsn),
                "psql:(unparseable connection string)"
            );
            let err = run_db_query_and_hash(dsn, "select 1")
                .unwrap_err()
                .to_string();
            assert!(!err.contains("never") && !err.contains("pw@"), "{err}");
        }
    }

    #[test]
    fn values_are_requoted_so_psql_reads_what_the_caller_wrote() {
        let conn = parse_pg("host=db dbname='my app' application_name=it\\'s").unwrap();
        assert_eq!(
            conn.sanitized,
            r"host='db' dbname='my app' application_name='it\'s'"
        );
        assert_eq!(
            parse_pg_keyvalue(&conn.sanitized).unwrap().params,
            conn.params
        );
    }

    #[test]
    fn a_uri_keeps_its_own_encoding_minus_the_secrets() {
        let conn =
            parse_pg("postgresql://us%40r:pw@h1:5432,h2/d%20b?sslmode=require&password=x").unwrap();
        assert_eq!(
            conn.sanitized,
            "postgresql://us%40r@h1:5432,h2/d%20b?sslmode=require"
        );
        assert_eq!(conn.get("user"), Some("us@r"));
        assert_eq!(conn.get("dbname"), Some("d b"));
        assert_eq!(conn.get("host"), Some("h1,h2"));
    }

    #[test]
    fn sslpassword_is_refused_rather_than_passed_on_a_command_line() {
        let err = run_db_query_and_hash("host=db sslpassword=k3y dbname=a", "select 1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("sslpassword"), "{err}");
        assert!(!err.contains("k3y"), "{err}");
    }

    #[test]
    fn a_bare_name_is_a_database() {
        let conn = parse_pg("mydb").unwrap();
        assert_eq!(conn.get("dbname"), Some("mydb"));
        assert_eq!(conn.password(), None);
    }

    /// PostgreSQL strings that end like a SQLite file. Each names a database
    /// `app.<suffix>` and carries a password.
    const SUFFIXED: &[(&str, &str)] = &[
        ("postgresql://u:pw-url-db@127.0.0.1:1/app.db", "pw-url-db"),
        (
            "postgres://u:pw-url-sqlite@127.0.0.1:1/app.sqlite",
            "pw-url-sqlite",
        ),
        (
            "postgresql://u@127.0.0.1:1/x?password=pw-q-s3&dbname=app.sqlite3",
            "pw-q-s3",
        ),
        (
            "host=127.0.0.1 port=1 password=pw-kv-db dbname=app.db",
            "pw-kv-db",
        ),
        (
            "host=127.0.0.1 port=1 password='kvpw two' dbname=app.sqlite",
            "kvpw two",
        ),
        (
            "host=127.0.0.1 port=1 password = pw-kv-s3 dbname=app.sqlite3",
            "pw-kv-s3",
        ),
    ];

    #[test]
    fn a_postgres_string_ending_like_a_sqlite_file_is_postgres() {
        for (dsn, password) in SUFFIXED {
            assert_eq!(detect_backend(dsn), "psql", "{dsn}");
            let id = redact_connection_string(dsn);
            assert!(id.starts_with("psql:"), "{dsn} → {id}");
            for word in password.split_whitespace() {
                assert!(!id.contains(word), "{dsn} → {id}");
            }
        }
        // And a file is still a file.
        for path in [
            "data/app.db",
            "/tmp/x.sqlite",
            "x.sqlite3",
            "sqlite:///x.db",
        ] {
            assert_eq!(detect_backend(path), "sqlite3", "{path}");
        }
    }

    #[test]
    fn no_password_escapes_when_the_selected_client_cannot_start() {
        for (dsn, password) in SUFFIXED {
            let err = run_with(dsn, "select 1", "/nonexistent/psql", "/nonexistent/sqlite3")
                .unwrap_err()
                .to_string();
            assert!(
                err.contains("psql"),
                "the PostgreSQL client was selected: {err}"
            );
            for word in password.split_whitespace() {
                assert!(!err.contains(word), "{dsn}: {err}");
            }
        }
    }
}
