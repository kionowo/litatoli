//! A descendant that leaves the process group and keeps an output pipe open.
//!
//! Its own test binary, so this process runs nothing else while it counts its
//! threads and descriptors: the reader threads of a timed-out run must be
//! stopped and joined, and their pipes closed, even though a process outside
//! the group still holds the write end. Before, each such run left a thread
//! blocked in `read`, its buffer and its descriptor, for as long as the
//! escaped process lived.
#![cfg(unix)] // the executor exists on Unix only

use std::path::Path;
use std::time::{Duration, Instant};

use litatoli_core::executor::run_command;

fn count(dir: &str) -> usize {
    std::fs::read_dir(dir).unwrap().count()
}

/// The escaped process's pid, from the partial output the timeout reports.
fn escaped_pid(message: &str, stream: &str) -> i32 {
    message
        .split(&format!("--- {stream} (last 4 KiB) ---\n"))
        .nth(1)
        .and_then(|s| s.lines().next())
        .and_then(|l| l.trim().parse().ok())
        .unwrap_or_else(|| panic!("no pid on {stream} in: {message}"))
}

#[test]
fn readers_of_a_timed_out_run_are_stopped_even_when_an_escaped_process_holds_the_pipe() {
    std::env::set_var("LITATOLI_SIGNING_KEY", "ab".repeat(32));
    let cwd = Path::new("/tmp");
    let sh = |script: &str, timeout| {
        run_command(
            "sh",
            &["-c".to_string(), script.to_string()],
            cwd,
            timeout,
            None,
            None,
        )
    };

    // Warm up whatever a first run initialises once, then take the baseline.
    sh("echo warm", Some(5)).expect("a plain run");
    let (threads, fds) = (count("/proc/self/task"), count("/proc/self/fd"));

    // `setsid` puts the sleeper in a session of its own, out of reach of the
    // group kill, still holding the pipe it inherited.
    let cases = [
        ("setsid sleep 30 & echo $!", "stdout"),
        ("setsid sleep 30 >/dev/null & echo $! >&2", "stderr"),
        ("setsid sleep 30 2>/dev/null & echo $!", "stdout"),
    ];
    let mut escaped = Vec::new();
    for (script, stream) in cases {
        let t = Instant::now();
        let err = sh(script, Some(1)).expect_err("the pipe is still open at the deadline");
        let took = t.elapsed();
        let msg = err.to_string();
        escaped.push(escaped_pid(&msg, stream));
        assert!(took < Duration::from_secs(10), "{script}: took {took:?}");
        assert!(msg.contains("timed out"), "{msg}");
    }

    let after = (count("/proc/self/task"), count("/proc/self/fd"));

    // Clean up the escaped sleepers before asserting, so a failure leaves
    // nothing behind.
    for pid in &escaped {
        let _ = nix::sys::signal::kill(nix::unistd::Pid::from_raw(*pid), nix::sys::signal::SIGKILL);
    }

    assert_eq!(
        after,
        (threads, fds),
        "threads and descriptors after three escaped runs"
    );
}
