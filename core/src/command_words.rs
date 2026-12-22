//! Shell words only: no expansion or shell interpretation. Shared by execution and proof matching.

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ShellParseError {
    UnterminatedQuote(char),
    EmptyCommand,
}

impl std::fmt::Display for ShellParseError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::UnterminatedQuote(c) => write!(f, "No closing quotation: {c}"),
            Self::EmptyCommand => write!(f, "Empty command"),
        }
    }
}

/// Split words, preserving quoted empty arguments and treating metacharacters as data.
pub fn shell_split(input: &str) -> Result<Vec<String>, ShellParseError> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut chars = input.chars().peekable();
    let mut quote = None;
    let mut started = false;
    while let Some(ch) = chars.next() {
        match (quote, ch) {
            (Some('\''), '\'') | (Some('"'), '"') => quote = None,
            (Some('\''), c) => current.push(c),
            (Some('"'), '\\') => match chars.peek().copied() {
                Some(c @ ('"' | '\\' | '$' | '`' | '\n')) => {
                    chars.next();
                    if c != '\n' {
                        current.push(c);
                    }
                }
                _ => current.push('\\'),
            },
            (Some('"'), c) => current.push(c),
            (None, c @ ('\'' | '"')) => {
                quote = Some(c);
                started = true;
            }
            (None, '\\') => {
                if let Some(c) = chars.next() {
                    if c != '\n' {
                        current.push(c);
                        started = true;
                    }
                }
            }
            (None, ' ' | '\t' | '\n' | '\r') => {
                if started {
                    tokens.push(std::mem::take(&mut current));
                    started = false;
                }
            }
            (None, c) => {
                current.push(c);
                started = true;
            }
            _ => unreachable!("only single and double quotes are tracked"),
        }
    }
    if let Some(c) = quote {
        return Err(ShellParseError::UnterminatedQuote(c));
    }
    if started {
        tokens.push(current);
    }
    if tokens.is_empty() {
        Err(ShellParseError::EmptyCommand)
    } else {
        Ok(tokens)
    }
}

/// A display spelling that preserves every argv boundary when split again.
pub fn display_argv(argv: &[String]) -> String {
    argv.iter()
        .map(|t| {
            if !t.is_empty()
                && t.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_./=:@%+,".contains(c))
            {
                t.clone()
            } else {
                format!("'{}'", t.replace('\'', "'\\''"))
            }
        })
        .collect::<Vec<_>>()
        .join(" ")
}

/// The program a word names: its last path component (`/` or `\`), without
/// a Windows `.exe`. `C:\Program Files\Git\cmd\git.exe` and `/usr/bin/git`
/// are both `git`.
pub fn program_name(word: &str) -> &str {
    let base = word.rsplit(['/', '\\']).next().unwrap_or(word);
    match base.len().checked_sub(4) {
        Some(i) if base.is_char_boundary(i) && base[i..].eq_ignore_ascii_case(".exe") => &base[..i],
        _ => base,
    }
}

/// The argv a wrapper finally executes, with the wrapper removed.
///
/// Wrappers are peeled by name. Each lists the options under which it still
/// runs its operand — those taking a value, then plain flags — and any other
/// option is an error: `nice --help cargo check` exits 0 without running
/// cargo, and `sudo -u x rm f` must not become a command checked on its exit
/// code alone. A wrapper that reaches a shell (`sh -c`) is not followed — what
/// runs there is a string, not an argv.
pub fn peel_wrappers(argv: &[String]) -> Result<&[String], String> {
    type Wrapper = (
        &'static str,
        &'static [&'static str],
        &'static [&'static str],
    );
    const WRAPPERS: &[Wrapper] = &[
        ("env", &["-u", "--unset"], &[]),
        (
            "sudo",
            &[
                "-u",
                "--user",
                "-g",
                "--group",
                "-p",
                "--prompt",
                "-C",
                "--close-from",
                "-D",
                "--chdir",
                "-R",
                "--chroot",
                "-T",
                "--command-timeout",
            ],
            &[
                "-E",
                "--preserve-env",
                "-H",
                "--set-home",
                "-n",
                "--non-interactive",
                "-P",
                "--preserve-groups",
                "-S",
                "--stdin",
            ],
        ),
        ("nice", &["-n", "--adjustment"], &[]),
        ("nohup", &[], &[]),
        ("command", &[], &["-p"]),
        (
            "time",
            &["-f", "--format", "-o", "--output"],
            &[
                "-a",
                "--append",
                "-p",
                "--portability",
                "-v",
                "--verbose",
                "-q",
                "--quiet",
            ],
        ),
        (
            "timeout",
            &["-k", "--kill-after", "-s", "--signal"],
            &["--preserve-status", "--foreground", "-v", "--verbose"],
        ),
    ];
    let mut rest = argv;
    loop {
        let Some(first) = rest.first() else {
            return Ok(rest);
        };
        let name = program_name(first);
        let Some((name, valued, flags)) = WRAPPERS.iter().find(|(w, _, _)| *w == name) else {
            return Ok(rest);
        };
        // `--opt=value`, or a short option with its value attached (`-n10`).
        let attached = |tok: &str| {
            valued.iter().any(|v| {
                if v.starts_with("--") {
                    tok.strip_prefix(v).is_some_and(|r| r.starts_with('='))
                } else {
                    tok.len() > v.len() && tok.starts_with(v)
                }
            })
        };
        let mut i = 1;
        while let Some(tok) = rest.get(i) {
            // env re-tokenizes this value itself (not POSIX shlex). Never
            // mistake its value or the next operand for the executed program.
            if *name == "env"
                && (tok == "-S"
                    || tok == "--split-string"
                    || tok.starts_with("--split-string=")
                    || tok.starts_with("-S"))
            {
                return Err("Cannot independently verify env --split-string; use an explicit argv or --no-verify".into());
            }
            if *name == "env"
                && tok.starts_with('-')
                && tok != "--"
                && ![
                    "-i",
                    "--ignore-environment",
                    "-v",
                    "--debug",
                    "-u",
                    "--unset",
                ]
                .contains(&tok.as_str())
                && !tok.starts_with("--unset=")
                && !tok.starts_with("-u")
            {
                return Err(format!("Cannot independently verify env option {tok:?}; use an explicit argv or --no-verify"));
            }
            if tok == "--" {
                i += 1;
                break;
            }
            if valued.contains(&tok.as_str()) {
                i += 2;
            } else if flags.contains(&tok.as_str())
                || attached(tok)
                || (*name == "nice"
                    && tok.len() > 1
                    && tok[1..].chars().all(|c| c.is_ascii_digit()))
                || (*name == "env" && (tok.starts_with('-') || tok.contains('=')))
            {
                // env's own options were checked above.
                i += 1;
            } else if tok.starts_with('-') {
                return Err(format!(
                    "Cannot independently verify {name} option {tok:?}: {name} may not run its \
                     operand under it; use an explicit argv or --no-verify"
                ));
            } else {
                break;
            }
        }
        if *name == "timeout" {
            i += 1; // the duration
        }
        if i >= rest.len() {
            return Ok(rest);
        }
        rest = &rest[i..];
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn quoted_empty_words_are_arguments_not_whitespace() {
        assert_eq!(
            shell_split("x '' \"\" a''b ''c d''").unwrap(),
            ["x", "", "", "ab", "c", "d"]
        );
        assert_eq!(shell_split("''").unwrap(), [""]);
        assert_eq!(shell_split("x \\\n y").unwrap(), ["x", "y"]);
        let argv = vec!["x".into(), "".into(), "a b".into(), "a'b".into()];
        assert_eq!(shell_split(&display_argv(&argv)).unwrap(), argv);
    }
}
