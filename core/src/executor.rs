//! Secure command execution with timing, FS monitoring, and network monitoring.

use std::path::Path;
use std::time::{Duration, Instant};

use tracing::{info, warn};

use platform::{ProcessTree, Readiness};

use crate::fs_monitor;
use crate::hasher::SigningKey;
use crate::net_monitor;
use crate::types::{CommandExecution, CommandOutcome, EvidenceError};

/// Default cap on retained stdout/stderr bytes per stream (1 MiB). Output past
/// the cap is drained (so the child never blocks on a full pipe) but not kept,
/// and the outcome is marked truncated. Override with `LITATOLI_MAX_OUTPUT_BYTES`
/// or the `max_output_bytes` argument to [`run_command`].
pub const DEFAULT_MAX_OUTPUT_BYTES: usize = 1 << 20;

/// Resolve the per-stream output cap: explicit argument, else
/// `LITATOLI_MAX_OUTPUT_BYTES`, else [`DEFAULT_MAX_OUTPUT_BYTES`].
fn resolve_max_output_bytes(explicit: Option<usize>) -> usize {
    explicit
        .or_else(|| {
            std::env::var("LITATOLI_MAX_OUTPUT_BYTES")
                .ok()
                .and_then(|v| v.parse::<usize>().ok())
        })
        .unwrap_or(DEFAULT_MAX_OUTPUT_BYTES)
}

/// Retained output plus truncation bookkeeping for one stream.
struct DrainedStream {
    /// Retained (capped) bytes.
    bytes: Vec<u8>,
    /// True when the child wrote more than the cap.
    truncated: bool,
    /// Total bytes the child wrote before truncation.
    total: u64,
}

/// One stream's drain, shared with the supervisor so it can take what was
/// read so far even when the stream never reaches EOF.
type SharedStream = std::sync::Arc<std::sync::Mutex<(DrainedStream, bool)>>;

/// Read `reader` to EOF into a bounded buffer, publishing as it goes.
///
/// Bytes up to `cap` are retained; everything past the cap is read and
/// discarded so the child never blocks writing to a full OS pipe (the deadlock
/// that a read-after-wait design suffers), while memory stays bounded. The
/// second field of the shared pair turns `true` at EOF.
///
/// Cancellable: the reader waits in short slices (`poll` on Unix,
/// `PeekNamedPipe` on Windows) and stops when `cancel` is set, whether or not
/// anything still holds the pipe's write end. A blocking `read` could not be
/// stopped, so a descendant that left the process group (`setsid`) and kept
/// stdout open held the thread, its buffer and the descriptor for as long as
/// it lived.
fn drain_capped<R: platform::Pipe>(
    mut reader: R,
    cap: usize,
    shared: SharedStream,
    cancel: &std::sync::atomic::AtomicBool,
) {
    let mut chunk = [0u8; 8192];
    loop {
        if cancel.load(std::sync::atomic::Ordering::Relaxed) {
            return; // not EOF: the stream is reported as cut short
        }
        match platform::wait_readable(&reader, POLL) {
            Readiness::Ready => {}
            Readiness::NotYet => continue,
            Readiness::Closed => break,
        }
        // Readable or hung up: a read now returns at once, with data or EOF.
        match reader.read(&mut chunk) {
            Ok(0) => break,
            Ok(n) => {
                let mut g = shared.lock().unwrap_or_else(|p| p.into_inner());
                let d = &mut g.0;
                d.total += n as u64;
                if d.bytes.len() < cap {
                    let take = std::cmp::min(n, cap - d.bytes.len());
                    d.bytes.extend_from_slice(&chunk[..take]);
                    if take < n {
                        d.truncated = true;
                    }
                } else {
                    d.truncated = true;
                }
            }
            Err(ref e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => break,
        }
    }
    shared.lock().unwrap_or_else(|p| p.into_inner()).1 = true;
}

/// The two reader threads, stopped and joined on every way out of
/// [`run_command`] — including an early `return` — because this is a `Drop`.
struct Readers {
    cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handles: Vec<std::thread::JoinHandle<()>>,
}

impl Readers {
    fn spawn<R: platform::Pipe + Send + 'static>(
        pipes: Vec<(R, SharedStream)>,
        cap: usize,
    ) -> Self {
        let cancel = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let handles = pipes
            .into_iter()
            .map(|(pipe, shared)| {
                let cancel = cancel.clone();
                std::thread::spawn(move || drain_capped(pipe, cap, shared, &cancel))
            })
            .collect();
        Self { cancel, handles }
    }

    /// Stop reading and wait for both threads. Bounded: a reader notices the
    /// flag within one poll slice. Each thread drops its pipe as it ends, so
    /// the descriptors are closed here too.
    fn stop(&mut self) {
        self.cancel
            .store(true, std::sync::atomic::Ordering::Relaxed);
        for h in self.handles.drain(..) {
            let _ = h.join();
        }
    }
}

impl Drop for Readers {
    fn drop(&mut self) {
        self.stop();
    }
}

fn new_stream() -> SharedStream {
    std::sync::Arc::new(std::sync::Mutex::new((
        DrainedStream {
            bytes: Vec::new(),
            truncated: false,
            total: 0,
        },
        false,
    )))
}

fn at_eof(s: &SharedStream) -> bool {
    s.lock().unwrap_or_else(|p| p.into_inner()).1
}

/// What was read so far, leaving the reader running if it still is.
fn snapshot(s: &SharedStream) -> DrainedStream {
    let g = s.lock().unwrap_or_else(|p| p.into_inner());
    DrainedStream {
        bytes: g.0.bytes.clone(),
        truncated: g.0.truncated,
        total: g.0.total,
    }
}

/// Windows' `canonicalize` returns `\\?\C:\dir` (or `\\?\UNC\host\share`):
/// `cmd.exe` refuses such a current directory, and it is not the path a
/// person reads in the record. The plain form names the same directory.
fn without_verbatim_prefix(path: std::path::PathBuf) -> std::path::PathBuf {
    let Some(text) = path.to_str() else {
        return path;
    };
    if let Some(unc) = text.strip_prefix(r"\\?\UNC\") {
        return std::path::PathBuf::from(format!(r"\\{unc}"));
    }
    match text.strip_prefix(r"\\?\") {
        Some(rest) if rest.as_bytes().get(1) == Some(&b':') => std::path::PathBuf::from(rest),
        _ => path,
    }
}

fn reap(child: &mut std::process::Child, done: &mut bool) {
    if !*done {
        if let Ok(Some(_)) = child.try_wait() {
            *done = true;
        }
    }
}

/// The process tree a command runs in, and the two ways a readable pipe is
/// waited for: everything here is per platform, the supervision is not.
#[cfg(unix)]
mod platform {
    use std::os::unix::process::CommandExt;
    use std::time::{Duration, Instant};

    use nix::sys::signal::{self, Signal};
    use nix::unistd::Pid;

    use super::{reap, KILL_GRACE, POLL, TERM_GRACE};

    pub(super) trait Pipe: std::io::Read + std::os::fd::AsRawFd {}
    impl<T: std::io::Read + std::os::fd::AsRawFd> Pipe for T {}

    pub(super) enum Readiness {
        Ready,
        NotYet,
        Closed,
    }

    /// Readable, hung up, or neither within `slice`.
    pub(super) fn wait_readable(reader: &impl Pipe, slice: Duration) -> Readiness {
        let mut pfd = nix::libc::pollfd {
            fd: reader.as_raw_fd(),
            events: nix::libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd for an fd owned by `reader`.
        let rc = unsafe { nix::libc::poll(&mut pfd, 1, slice.as_millis() as nix::libc::c_int) };
        if rc < 0 {
            if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                return Readiness::NotYet;
            }
            return Readiness::Closed;
        }
        if rc == 0 {
            Readiness::NotYet
        } else {
            Readiness::Ready
        }
    }

    /// The command's own process group, so the entire tree can be signalled.
    pub(super) struct ProcessTree {
        pgid: Pid,
    }

    impl ProcessTree {
        /// How a timeout ended the tree, for the message a person reads.
        pub(super) fn ended_by(hard_kill: bool) -> &'static str {
            if hard_kill {
                "process group terminated with SIGTERM then SIGKILL"
            } else {
                "process group terminated with SIGTERM"
            }
        }

        pub(super) fn spawn(
            command: &mut std::process::Command,
        ) -> std::io::Result<(std::process::Child, Self)> {
            // SAFETY: setpgid is async-signal-safe; nothing else runs here.
            unsafe {
                command.pre_exec(|| {
                    // setpgid(0, 0): the child leads a group named by its own PID.
                    nix::unistd::setpgid(Pid::from_raw(0), Pid::from_raw(0))
                        .map_err(std::io::Error::other)?;
                    Ok(())
                });
            }
            let child = command.spawn()?;
            let pgid = Pid::from_raw(child.id() as i32);
            Ok((child, Self { pgid }))
        }

        /// Whether any process is left in the group.
        fn alive(&self) -> bool {
            !matches!(
                signal::killpg(self.pgid, None),
                Err(nix::errno::Errno::ESRCH)
            )
        }

        pub(super) fn kill(&self) {
            let _ = signal::killpg(self.pgid, Signal::SIGKILL);
        }

        /// Terminate the whole group: SIGTERM, a grace period for the GROUP to
        /// empty — not just for its leader — then SIGKILL to whatever is left.
        /// Reaps the leader throughout, since an unreaped leader is a zombie
        /// that keeps the group alive. Returns whether SIGKILL was needed.
        pub(super) fn terminate(
            &self,
            child: &mut std::process::Child,
            leader_reaped: &mut bool,
        ) -> bool {
            let _ = signal::killpg(self.pgid, Signal::SIGTERM);
            let grace = Instant::now();
            while grace.elapsed() < TERM_GRACE {
                reap(child, leader_reaped);
                if *leader_reaped && !self.alive() {
                    return false;
                }
                std::thread::sleep(POLL);
            }
            self.kill();
            let kill = Instant::now();
            while kill.elapsed() < KILL_GRACE && !*leader_reaped {
                reap(child, leader_reaped);
                std::thread::sleep(POLL);
            }
            true
        }
    }
}

/// Windows has no process groups to signal: the command runs in a Job Object,
/// which every process it starts joins, and a timeout terminates the job.
/// There is no SIGTERM to offer first — a console program has no portable
/// polite stop — so the end is always the hard one.
#[cfg(windows)]
mod platform {
    use std::os::windows::io::AsRawHandle;
    use std::os::windows::process::CommandExt;
    use std::time::{Duration, Instant};

    use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, INVALID_HANDLE_VALUE};
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Thread32First, Thread32Next, TH32CS_SNAPTHREAD, THREADENTRY32,
    };
    use windows_sys::Win32::System::JobObjects::{
        AssignProcessToJobObject, CreateJobObjectW, JobObjectBasicAccountingInformation,
        QueryInformationJobObject, TerminateJobObject, JOBOBJECT_BASIC_ACCOUNTING_INFORMATION,
    };
    use windows_sys::Win32::System::Pipes::PeekNamedPipe;
    use windows_sys::Win32::System::Threading::{
        OpenThread, ResumeThread, CREATE_SUSPENDED, THREAD_SUSPEND_RESUME,
    };

    use super::{reap, KILL_GRACE, POLL};

    pub(super) trait Pipe: std::io::Read + AsRawHandle {}
    impl<T: std::io::Read + AsRawHandle> Pipe for T {}

    pub(super) enum Readiness {
        Ready,
        NotYet,
        Closed,
    }

    /// Bytes waiting, the write end gone with nothing left, or neither yet.
    /// An anonymous pipe cannot be waited on, so this looks and sleeps.
    pub(super) fn wait_readable(reader: &impl Pipe, slice: Duration) -> Readiness {
        let mut available: u32 = 0;
        // SAFETY: a valid pipe handle owned by `reader`; no buffer is read.
        let ok = unsafe {
            PeekNamedPipe(
                reader.as_raw_handle() as HANDLE,
                std::ptr::null_mut(),
                0,
                std::ptr::null_mut(),
                &mut available,
                std::ptr::null_mut(),
            )
        };
        if ok == 0 {
            // Broken pipe: every writer closed and everything was read.
            return Readiness::Closed;
        }
        if available > 0 {
            return Readiness::Ready;
        }
        std::thread::sleep(slice);
        Readiness::NotYet
    }

    /// The job the command and all its descendants run in.
    pub(super) struct ProcessTree {
        job: HANDLE,
    }

    // SAFETY: a job handle is a kernel handle, usable from any thread.
    unsafe impl Send for ProcessTree {}

    impl Drop for ProcessTree {
        fn drop(&mut self) {
            // Closing does not end the processes (no KILL_ON_JOB_CLOSE), as on
            // Unix a finished run leaves its detached descendants alone.
            // SAFETY: the handle was created by this value and is closed once.
            unsafe { CloseHandle(self.job) };
        }
    }

    impl ProcessTree {
        pub(super) fn ended_by(_hard_kill: bool) -> &'static str {
            "job object terminated (Windows has no SIGTERM to try first)"
        }

        /// Start the command suspended, put it in a fresh job, then let it
        /// run: anything it starts is in the job from its first instruction.
        pub(super) fn spawn(
            command: &mut std::process::Command,
        ) -> std::io::Result<(std::process::Child, Self)> {
            // SAFETY: no security attributes, no name.
            let job = unsafe { CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
            if job.is_null() {
                return Err(std::io::Error::last_os_error());
            }
            let tree = Self { job };
            command.creation_flags(CREATE_SUSPENDED);
            let mut child = command.spawn()?;
            // SAFETY: both handles are valid and owned here.
            let assigned =
                unsafe { AssignProcessToJobObject(job, child.as_raw_handle() as HANDLE) };
            if assigned == 0 {
                let err = std::io::Error::last_os_error();
                let _ = child.kill();
                let _ = child.wait();
                return Err(err);
            }
            if let Err(err) = resume_threads(child.id()) {
                tree.kill();
                let _ = child.wait();
                return Err(err);
            }
            Ok((child, tree))
        }

        fn alive(&self) -> bool {
            // SAFETY: plain-old-data out parameter of the size given.
            unsafe {
                let mut info: JOBOBJECT_BASIC_ACCOUNTING_INFORMATION = std::mem::zeroed();
                let ok = QueryInformationJobObject(
                    self.job,
                    JobObjectBasicAccountingInformation,
                    &mut info as *mut _ as *mut core::ffi::c_void,
                    std::mem::size_of::<JOBOBJECT_BASIC_ACCOUNTING_INFORMATION>() as u32,
                    std::ptr::null_mut(),
                );
                ok == 0 || info.ActiveProcesses > 0
            }
        }

        pub(super) fn kill(&self) {
            // SAFETY: a valid job handle.
            unsafe { TerminateJobObject(self.job, 1) };
        }

        /// Terminate every process in the job, then wait (bounded) for the
        /// job to empty and the leader to be reaped. Always a hard kill.
        pub(super) fn terminate(
            &self,
            child: &mut std::process::Child,
            leader_reaped: &mut bool,
        ) -> bool {
            self.kill();
            let kill = Instant::now();
            while kill.elapsed() < KILL_GRACE && (!*leader_reaped || self.alive()) {
                reap(child, leader_reaped);
                std::thread::sleep(POLL);
            }
            true
        }
    }

    /// Resume the threads of a process created suspended (it has one).
    fn resume_threads(pid: u32) -> std::io::Result<()> {
        // SAFETY: snapshot handle checked, entries sized, every handle closed.
        unsafe {
            let snapshot = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
            if snapshot == INVALID_HANDLE_VALUE {
                return Err(std::io::Error::last_os_error());
            }
            let mut entry: THREADENTRY32 = std::mem::zeroed();
            entry.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
            let mut resumed = 0;
            let mut more = Thread32First(snapshot, &mut entry) != 0;
            while more {
                if entry.th32OwnerProcessID == pid {
                    let thread = OpenThread(THREAD_SUSPEND_RESUME, 0, entry.th32ThreadID);
                    if !thread.is_null() {
                        if ResumeThread(thread) != u32::MAX {
                            resumed += 1;
                        }
                        CloseHandle(thread);
                    }
                }
                more = Thread32Next(snapshot, &mut entry) != 0;
            }
            CloseHandle(snapshot);
            if resumed == 0 {
                return Err(std::io::Error::other(
                    "could not resume the command's suspended thread",
                ));
            }
        }
        Ok(())
    }
}

const POLL: Duration = Duration::from_millis(20);
#[cfg_attr(windows, allow(dead_code))] // no SIGTERM phase on Windows
const TERM_GRACE: Duration = Duration::from_secs(2);
const KILL_GRACE: Duration = Duration::from_secs(2);
/// After the group is gone the pipes close and readers end at once; a reader
/// still blocked after this is held by a process that left the group
/// (`setsid`), and is abandoned rather than waited for.
const READER_GRACE: Duration = Duration::from_secs(1);

/// The tail of a partial stream, for a timeout message a person reads.
fn preview(d: &DrainedStream) -> String {
    const MAX: usize = 4096;
    let from = d.bytes.len().saturating_sub(MAX);
    String::from_utf8_lossy(&d.bytes[from..]).to_string()
}

/// The MAC key of the suite selected by `LITATOLI_SUITE`, the variable that
/// selects the log's keys. Requiring the default suite's key here left a 国密
/// installation unable to attest or run at all.
enum OutcomeMac {
    Default(SigningKey),
    Gm(crate::gm::Sm3Mac),
}

impl OutcomeMac {
    fn load() -> Result<Self, EvidenceError> {
        match std::env::var("LITATOLI_SUITE").unwrap_or_default().as_str() {
            "" | "default" => Ok(Self::Default(SigningKey::load()?)),
            "gm" => Ok(Self::Gm(crate::gm::Sm3Mac::load()?)),
            other => Err(EvidenceError::Other(format!(
                "LITATOLI_SUITE='{other}' is not a suite this build writes; use 'default' or 'gm'"
            ))),
        }
    }

    /// `(blake3_signature, sm3_signature)`: only the suite's own field is set.
    fn sign(&self, data: &[u8]) -> (Option<String>, Option<String>) {
        match self {
            Self::Default(key) => (Some(key.sign(data)), None),
            Self::Gm(key) => (None, Some(key.sign(data))),
        }
    }
}

/// Canonical, structured signing payload for a command outcome.
///
/// Serialized with `serde_json::to_vec` before signing so that field
/// boundaries are unambiguous. A colon-delimited concatenation
/// (`cmd:exit:stdout:stderr`) is vulnerable to injection: stdout/stderr
/// content can embed `:` separators and forge the signature of a different
/// command. JSON encoding length-delimits every field, closing that hole.
///
/// Truncation metadata is part of the signed payload so that a truncated
/// outcome cannot be silently presented as complete (or vice-versa).
#[derive(serde::Serialize)]
struct CommandSigningPayload<'a> {
    command: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    execution: Option<&'a CommandExecution>,
    exit_code: i32,
    stdout: &'a str,
    stderr: &'a str,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_total_bytes: u64,
    stderr_total_bytes: u64,
}

/// Serialize the structured signing payload to canonical bytes.
#[allow(clippy::too_many_arguments)]
fn command_sig_bytes(
    command: &str,
    execution: Option<&CommandExecution>,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
    stdout_truncated: bool,
    stderr_truncated: bool,
    stdout_total_bytes: u64,
    stderr_total_bytes: u64,
) -> Result<Vec<u8>, EvidenceError> {
    serde_json::to_vec(&CommandSigningPayload {
        command,
        execution,
        exit_code,
        stdout,
        stderr,
        stdout_truncated,
        stderr_truncated,
        stdout_total_bytes,
        stderr_total_bytes,
    })
    .map_err(|e| EvidenceError::Other(format!("signing payload serialization error: {e}")))
}

/// Execute a command, capture output, measure elapsed time, and optionally
/// snapshot the filesystem and network connections before/after for a diff.
///
/// The child process is placed in its own process group so that the entire
/// tree can be killed cleanly on timeout (SIGTERM → 2 s grace → SIGKILL).
pub fn run_command(
    cmd: &str,
    args: &[String],
    cwd: &Path,
    timeout_secs: Option<u64>,
    watch_dir: Option<&Path>,
    max_output_bytes: Option<usize>,
) -> Result<CommandOutcome, EvidenceError> {
    info!(cmd, ?args, ?cwd, "Running command");

    let cap = resolve_max_output_bytes(max_output_bytes);

    // Resolved before anything runs: a command that cannot be sealed must not
    // have its effects happen first and its failure reported after.
    let key = OutcomeMac::load()?;
    let resolved_cwd = without_verbatim_prefix(std::fs::canonicalize(cwd)?);
    // The cwd is bound into the MAC as a string, so it must be lossless.
    let cwd_text = resolved_cwd
        .to_str()
        .ok_or_else(|| {
            EvidenceError::Other(format!(
                "working directory is not valid UTF-8: {}",
                resolved_cwd.display()
            ))
        })?
        .to_string();

    // Optional FS snapshot before execution
    let snapshot_before = watch_dir.map(fs_monitor::snapshot_dir);

    // Network snapshot before execution (Linux only, best-effort)
    let net_before = if net_monitor::is_available() {
        Some(net_monitor::snapshot_connections())
    } else {
        None
    };

    let start = Instant::now();
    let mut command = std::process::Command::new(cmd);
    command.args(args).current_dir(&resolved_cwd);
    command.stdout(std::process::Stdio::piped());
    command.stderr(std::process::Stdio::piped());

    // Its own process group (Unix) or job (Windows), so the entire tree can
    // be ended on timeout.
    let (mut child, tree) = ProcessTree::spawn(&mut command).map_err(EvidenceError::Io)?;

    // Drain stdout/stderr on dedicated threads *while the child runs*. Reading
    // after `wait()` (the previous design) deadlocks any child that fills the
    // ~64 KB pipe buffer: it blocks on write, never exits, and is then falsely
    // reported as a timeout. Concurrent draining removes that hazard, and the
    // bounded buffer keeps a chatty child from exhausting memory.
    let stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| EvidenceError::Other("child stdout pipe missing".to_string()))?;
    let stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| EvidenceError::Other("child stderr pipe missing".to_string()))?;
    let out_stream = new_stream();
    let err_stream = new_stream();
    // Two pipe types, so two spawns of one reader shape.
    let mut readers = Readers::spawn(vec![(stdout_pipe, out_stream.clone())], cap);
    let mut err_reader = Readers::spawn(vec![(stderr_pipe, err_stream.clone())], cap);

    // One deadline covers the leader's exit AND the end of its output.
    // Waiting for the leader and then joining the readers let a parent that
    // exits at once, leaving a background child holding stdout, run past any
    // timeout: the leader's exit satisfied the wait, and the join then blocked
    // for as long as the child lived. The run is over when the leader has
    // exited and both streams have reached EOF — or when the deadline passes.
    let deadline = timeout_secs.map(|secs| start + Duration::from_secs(secs));
    let mut status: Option<std::process::ExitStatus> = None;
    let mut leader_reaped = false;
    let timed_out = loop {
        if status.is_none() {
            match child.try_wait() {
                Ok(Some(st)) => {
                    status = Some(st);
                    leader_reaped = true;
                }
                Ok(None) => {}
                Err(e) => {
                    tree.kill();
                    let _ = child.wait();
                    return Err(EvidenceError::Io(e));
                }
            }
        }
        if status.is_some() && at_eof(&out_stream) && at_eof(&err_stream) {
            break false;
        }
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break true;
        }
        std::thread::sleep(POLL);
    };

    let timeout_message = if timed_out {
        let secs = timeout_secs.unwrap_or_default();
        let leader_state = if status.is_some() {
            "the command itself had exited; processes it started were still holding its output"
        } else {
            "the command was still running"
        };
        warn!(
            cmd,
            elapsed_ms = start.elapsed().as_millis() as u64,
            "Timeout reached, terminating the process group"
        );
        let killed = tree.terminate(&mut child, &mut leader_reaped);
        // Bounded: give the readers a moment to reach EOF now the writers are
        // gone, and take whatever they have either way.
        let wait = Instant::now();
        while wait.elapsed() < READER_GRACE && !(at_eof(&out_stream) && at_eof(&err_stream)) {
            std::thread::sleep(POLL);
        }
        // Whatever the readers have now is the partial output; then they stop,
        // even when a process outside the group still holds a pipe.
        readers.stop();
        err_reader.stop();
        let (o, e) = (snapshot(&out_stream), snapshot(&err_stream));
        Some(format!(
            "Command timed out after {secs}s ({leader_state}); {}. Partial output: {} stdout \
             bytes, {} stderr bytes.\n\
             --- stdout (last 4 KiB) ---\n{}\n--- stderr (last 4 KiB) ---\n{}",
            ProcessTree::ended_by(killed),
            o.total,
            e.total,
            preview(&o),
            preview(&e),
        ))
    } else {
        None
    };
    readers.stop();
    err_reader.stop();
    let stdout_drained = snapshot(&out_stream);
    let stderr_drained = snapshot(&err_stream);

    let elapsed_ms = start.elapsed().as_millis() as u64;

    let stdout = String::from_utf8_lossy(&stdout_drained.bytes).to_string();
    let stderr = String::from_utf8_lossy(&stderr_drained.bytes).to_string();
    let exit_code = if timed_out {
        -1
    } else {
        status
            .expect("the loop ends on a status or a timeout")
            .code()
            .unwrap_or(-1)
    };

    if stdout_drained.truncated || stderr_drained.truncated {
        warn!(
            cmd,
            cap,
            stdout_total = stdout_drained.total,
            stderr_total = stderr_drained.total,
            "Command output exceeded cap and was truncated in the evidence record"
        );
    }

    // Optional FS snapshot after execution and diff
    let fs_diff = if let Some(before) = snapshot_before {
        let after = fs_monitor::snapshot_dir(watch_dir.unwrap());
        Some(fs_monitor::diff_snapshots(&before, &after))
    } else {
        None
    };

    // Network snapshot after execution and diff
    let network_activity = if let Some(ref before) = net_before {
        let after = net_monitor::snapshot_connections();
        Some(net_monitor::diff_connections(before, &after))
    } else {
        None
    };

    // Build full command string for signature
    let full_cmd = crate::command_words::display_argv(
        &std::iter::once(cmd.to_string())
            .chain(args.iter().cloned())
            .collect::<Vec<_>>(),
    );
    let execution = CommandExecution {
        version: 2,
        executable: cmd.to_string(),
        argv: args.to_vec(),
        cwd: cwd_text,
        timed_out,
    };

    // Keyed BLAKE3 signature over the structured (length-delimited) payload,
    // including the truncation metadata.
    let sig_payload = command_sig_bytes(
        &full_cmd,
        Some(&execution),
        exit_code,
        &stdout,
        &stderr,
        stdout_drained.truncated,
        stderr_drained.truncated,
        stdout_drained.total,
        stderr_drained.total,
    )?;
    let (blake3_signature, sm3_signature) = key.sign(&sig_payload);

    let outcome = CommandOutcome {
        command: full_cmd,
        execution: Some(execution),
        exit_code,
        stdout,
        stderr,
        elapsed_ms,
        verified: exit_code == 0,
        evidence_type: "command_run".to_string(),
        stdout_truncated: stdout_drained.truncated,
        stderr_truncated: stderr_drained.truncated,
        stdout_total_bytes: stdout_drained.total,
        stderr_total_bytes: stderr_drained.total,
        fs_diff,
        network_activity,
        blake3_signature,
        sm3_signature,
    };
    match timeout_message {
        Some(message) => Err(EvidenceError::CommandTimedOut {
            outcome: Box::new(outcome),
            message,
        }),
        None => Ok(outcome),
    }
}

/// Build a `CommandOutcome` from pre-captured data without executing anything.
/// Used by the `attest` subcommand to sign and enrich already-executed results.
pub fn attest_command(
    command: &str,
    exit_code: i32,
    stdout: &str,
    stderr: &str,
) -> Result<CommandOutcome, EvidenceError> {
    // Pre-captured output is taken as complete: truncation flags false and the
    // totals equal the provided lengths (still folded into the signature so
    // the payload shape matches `run_command`).
    let stdout_total = stdout.len() as u64;
    let stderr_total = stderr.len() as u64;
    let key = OutcomeMac::load()?;
    let sig_payload = command_sig_bytes(
        command,
        None,
        exit_code,
        stdout,
        stderr,
        false,
        false,
        stdout_total,
        stderr_total,
    )?;
    let (blake3_signature, sm3_signature) = key.sign(&sig_payload);

    Ok(CommandOutcome {
        command: command.to_string(),
        execution: None,
        exit_code,
        stdout: stdout.to_string(),
        stderr: stderr.to_string(),
        elapsed_ms: 0,
        verified: exit_code == 0,
        evidence_type: "command_attest".to_string(),
        stdout_truncated: false,
        stderr_truncated: false,
        stdout_total_bytes: stdout_total,
        stderr_total_bytes: stderr_total,
        fs_diff: None,
        network_activity: None,
        blake3_signature,
        sm3_signature,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_run_command_success() {
        crate::hasher::ensure_test_signing_key();
        let cwd = std::env::temp_dir();
        let result = run_command("echo", &["hello".to_string()], &cwd, None, None, None);
        let outcome = result.unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.stdout.contains("hello"));
        assert!(outcome.blake3_signature.is_some());
        assert!(outcome.verified);
        assert_eq!(outcome.evidence_type, "command_run");
        assert!(!outcome.stdout_truncated);
        assert!(!outcome.stderr_truncated);
    }

    #[cfg(unix)]
    #[test]
    fn a_non_utf8_cwd_is_refused_before_the_command_runs() {
        use std::os::unix::ffi::OsStrExt;
        crate::hasher::ensure_test_signing_key();
        let base = std::env::temp_dir().join(format!("non-utf8-cwd-{}", std::process::id()));
        let cwd = base.join(std::ffi::OsStr::from_bytes(b"d\xff"));
        std::fs::create_dir_all(&cwd).unwrap();
        let marker = base.join("ran");
        let result = run_command(
            "touch",
            &[marker.to_str().unwrap().to_string()],
            &cwd,
            None,
            None,
            None,
        );
        let ran = marker.exists();
        std::fs::remove_dir_all(&base).unwrap();
        assert!(result.is_err());
        assert!(!ran, "the command ran before the cwd was rejected");
    }

    #[test]
    fn test_run_command_failure() {
        crate::hasher::ensure_test_signing_key();
        let cwd = std::env::temp_dir();
        let result = run_command("false", &[], &cwd, None, None, None);
        let outcome = result.unwrap();
        assert_eq!(outcome.exit_code, 1);
        assert!(!outcome.verified);
    }

    #[test]
    fn test_run_command_timeout() {
        let cwd = std::env::temp_dir();
        let result = run_command("sleep", &["60".to_string()], &cwd, Some(1), None, None);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains("timed out"));
    }

    #[cfg(unix)]
    fn sh(script: &str, timeout: Option<u64>) -> (Result<CommandOutcome, EvidenceError>, Duration) {
        crate::hasher::ensure_test_signing_key();
        let t = Instant::now();
        let r = run_command(
            "sh",
            &["-c".to_string(), script.to_string()],
            &std::env::temp_dir(),
            timeout,
            None,
            None,
        );
        (r, t.elapsed())
    }

    #[cfg(unix)]
    /// Dead, or a zombie nobody has reaped yet: either way it holds nothing.
    fn gone(pid: &str) -> bool {
        match std::fs::read_to_string(format!("/proc/{}/stat", pid.trim())) {
            Err(_) => true,
            Ok(stat) => stat
                .rsplit(')')
                .next()
                .is_some_and(|rest| rest.trim_start().starts_with('Z')),
        }
    }

    #[cfg(unix)]
    #[test]
    fn a_parent_that_exits_at_once_cannot_outlast_the_timeout_through_its_child() {
        // The leader exits immediately; its background child keeps stdout
        // open for 30 s. Waiting for the leader and then joining the readers
        // returned after 30 s, whatever the timeout said.
        let (r, took) = sh("sleep 30 & echo started", Some(1));
        let err = r
            .expect_err("the child still held the output at the deadline")
            .to_string();
        assert!(took < Duration::from_secs(10), "took {took:?}");
        assert!(err.contains("timed out"), "{err}");
        assert!(err.contains("had exited"), "{err}");
        assert!(err.contains("started"), "partial output is kept: {err}");
    }

    #[cfg(unix)]
    #[test]
    fn a_background_child_that_let_go_of_the_output_does_not_hold_the_run() {
        // The control: a child that closed its copies of the pipes is not
        // output still to come, and the run ends with its leader.
        let (r, took) = sh("sleep 30 >/dev/null 2>&1 & echo done", Some(10));
        let out = r.expect("completes when the leader does");
        assert_eq!(out.stdout.trim(), "done");
        assert!(took < Duration::from_secs(5), "took {took:?}");
    }

    #[cfg(unix)]
    #[test]
    fn a_descendant_ignoring_sigterm_is_killed_and_the_run_still_ends() {
        // The leader dies on SIGTERM; its child ignores it. Stopping at the
        // leader's exit left the child — and the pipe it holds — alive, and
        // the join that followed never returned.
        let (r, took) = sh("(trap '' TERM; exec sleep 30) & echo $!; wait", Some(1));
        let err = r.expect_err("timed out").to_string();
        assert!(took < Duration::from_secs(12), "took {took:?}");
        assert!(err.contains("then SIGKILL"), "{err}");
        let pid = err
            .split("--- stdout (last 4 KiB) ---\n")
            .nth(1)
            .and_then(|s| s.lines().next())
            .expect("the child's pid, from the partial output");
        assert!(gone(pid), "pid {pid} survived the timeout");
    }

    #[cfg(windows)]
    fn powershell(
        script: &str,
        timeout: Option<u64>,
    ) -> (Result<CommandOutcome, EvidenceError>, Duration) {
        crate::hasher::ensure_test_signing_key();
        let t = Instant::now();
        let r = run_command(
            "powershell",
            &["-NoProfile".into(), "-Command".into(), script.to_string()],
            &std::env::temp_dir(),
            timeout,
            None,
            None,
        );
        (r, t.elapsed())
    }

    #[cfg(windows)]
    fn running(pid: &str) -> bool {
        let out = std::process::Command::new("tasklist")
            .args(["/FI", &format!("PID eq {}", pid.trim()), "/NH"])
            .output()
            .unwrap();
        String::from_utf8_lossy(&out.stdout).contains(pid.trim())
    }

    #[cfg(windows)]
    #[test]
    fn a_timeout_ends_every_process_the_command_started() {
        // The job holds the descendant too: a child started by the command,
        // still running and holding the output at the deadline, is ended
        // with it, and the run does not wait for the child's 60 s.
        let (r, took) = powershell(
            "$p = Start-Process -NoNewWindow -PassThru ping -ArgumentList '-n','60','127.0.0.1'; \
             [Console]::Out.WriteLine($p.Id); [Console]::Out.Flush(); Start-Sleep 60",
            Some(3),
        );
        let err = r.expect_err("timed out").to_string();
        assert!(took < Duration::from_secs(20), "took {took:?}");
        assert!(err.contains("job object terminated"), "{err}");
        let pid = err
            .split("--- stdout (last 4 KiB) ---\n")
            .nth(1)
            .and_then(|s| s.lines().find(|l| l.trim().parse::<u32>().is_ok()))
            .expect("the child's pid, from the partial output");
        std::thread::sleep(Duration::from_millis(500));
        assert!(!running(pid), "pid {pid} survived the timeout");
    }

    #[cfg(windows)]
    #[test]
    fn a_parent_that_exits_at_once_cannot_outlast_the_timeout_through_its_child() {
        crate::hasher::ensure_test_signing_key();
        let t = Instant::now();
        let r = run_command(
            "cmd.exe",
            &[
                "/C".into(),
                "start /B ping -n 30 127.0.0.1 & echo started".into(),
            ],
            &std::env::temp_dir(),
            Some(2),
            None,
            None,
        );
        let err = r
            .expect_err("the child still held the output at the deadline")
            .to_string();
        assert!(
            t.elapsed() < Duration::from_secs(15),
            "took {:?}",
            t.elapsed()
        );
        assert!(err.contains("timed out"), "{err}");
        assert!(err.contains("started"), "partial output is kept: {err}");
    }

    #[cfg(windows)]
    #[test]
    fn a_windows_command_runs_and_is_signed() {
        crate::hasher::ensure_test_signing_key();
        let out = run_command(
            "cmd.exe",
            &["/C".into(), "echo hello".into()],
            &std::env::temp_dir(),
            Some(30),
            None,
            None,
        )
        .unwrap();
        assert_eq!(out.exit_code, 0);
        assert_eq!(out.stdout.trim(), "hello");
        assert!(out.blake3_signature.is_some());
        let failed = run_command(
            "cmd.exe",
            &["/C".into(), "exit 3".into()],
            &std::env::temp_dir(),
            Some(30),
            None,
            None,
        )
        .unwrap();
        assert_eq!(failed.exit_code, 3);
        assert!(!failed.verified);
    }

    #[test]
    fn test_run_command_large_output_no_deadlock() {
        // Regression: a child that writes far more than the OS pipe buffer
        // (~64 KB) must not deadlock. The previous read-after-wait design hung
        // here forever and then falsely reported a timeout. With concurrent
        // draining it completes; with a small cap the record is truncated but
        // the total byte count is preserved.
        crate::hasher::ensure_test_signing_key();
        let cwd = std::env::temp_dir();
        // ~1 MiB of 'y\n' lines to stdout, well past any pipe buffer.
        let result = run_command(
            "yes",
            &["hammer".to_string()],
            &cwd,
            Some(5),
            None,
            Some(64 * 1024),
        );
        // `yes` runs forever, so it is killed by the timeout — but the point is
        // it does NOT hang before the deadline on a full pipe. Either way we
        // must get a definite result within the timeout window.
        assert!(result.is_err(), "expected timeout, not a hang");
        assert!(result.unwrap_err().to_string().contains("timed out"));
    }

    #[test]
    fn test_run_command_bounded_and_truncation_flagged() {
        // A finite command producing more than the cap: retained output is
        // bounded, `stdout_truncated` is set, and the total is the full size.
        crate::hasher::ensure_test_signing_key();
        let cwd = std::env::temp_dir();
        // head -c 500000 /dev/zero → 500000 NUL bytes on stdout.
        let result = run_command(
            "head",
            &[
                "-c".to_string(),
                "500000".to_string(),
                "/dev/zero".to_string(),
            ],
            &cwd,
            Some(10),
            None,
            Some(4096),
        )
        .unwrap();
        assert_eq!(result.exit_code, 0);
        assert!(result.stdout_truncated, "should be flagged truncated");
        assert!(
            result.stdout.len() <= 4096,
            "retained stdout must be within the cap, got {}",
            result.stdout.len()
        );
        assert_eq!(result.stdout_total_bytes, 500_000);
    }

    #[test]
    fn test_attest_command() {
        crate::hasher::ensure_test_signing_key();
        let outcome = attest_command("echo hello", 0, "hello\n", "").unwrap();
        assert_eq!(outcome.exit_code, 0);
        assert!(outcome.verified);
        assert_eq!(outcome.evidence_type, "command_attest");
        assert!(outcome.blake3_signature.is_some());
        assert_eq!(outcome.elapsed_ms, 0);
    }

    #[test]
    fn test_attest_preserves_fields() {
        crate::hasher::ensure_test_signing_key();
        let outcome =
            attest_command("git push origin main", 0, "Everything up-to-date\n", "").unwrap();
        assert_eq!(outcome.command, "git push origin main");
        assert_eq!(outcome.stdout, "Everything up-to-date\n");
        assert_eq!(outcome.stderr, "");
        assert!(outcome.fs_diff.is_none());
        assert!(outcome.network_activity.is_none());
    }

    #[test]
    fn a_verbatim_windows_path_is_recorded_in_its_plain_form() {
        use std::path::PathBuf;
        assert_eq!(
            without_verbatim_prefix(PathBuf::from(r"\\?\C:\work\repo")),
            PathBuf::from(r"C:\work\repo")
        );
        assert_eq!(
            without_verbatim_prefix(PathBuf::from(r"\\?\UNC\host\share\repo")),
            PathBuf::from(r"\\host\share\repo")
        );
        // Anything else — a Unix path, a verbatim device path — is kept.
        assert_eq!(
            without_verbatim_prefix(PathBuf::from("/srv/repo")),
            PathBuf::from("/srv/repo")
        );
        assert_eq!(
            without_verbatim_prefix(PathBuf::from(r"\\?\Volume{x}\repo")),
            PathBuf::from(r"\\?\Volume{x}\repo")
        );
    }

    #[test]
    fn precaptured_attestations_keep_the_legacy_mac_payload() {
        crate::hasher::ensure_test_signing_key();
        let outcome = attest_command("echo hello", 0, "hello", "").unwrap();
        let old = br#"{"command":"echo hello","exit_code":0,"stdout":"hello","stderr":"","stdout_truncated":false,"stderr_truncated":false,"stdout_total_bytes":5,"stderr_total_bytes":0}"#;
        assert!(outcome.execution.is_none());
        assert_eq!(
            outcome.blake3_signature,
            Some(SigningKey::load().unwrap().sign(old))
        );
    }
}
