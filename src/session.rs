use std::collections::{HashMap, VecDeque};
use std::ffi::{OsStr, OsString};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, TryLockError, WaitTimeoutResult};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use deno_task_shell::parser::{self, CommandInner, PipelineInner, Sequence, Word, WordPart};
use grep_matcher::Matcher;
use grep_regex::{RegexMatcher, RegexMatcherBuilder};

use crate::output;
use crate::runner_win::{self, ChildHooks, ChildMode, ManagedChild, OwnedHandle, PipeSink};
use crate::shell::{self, BatchJob, CancelHandle, OutputTap, RunOutput};
use crate::workspace_cache;

const MAX_SESSION_BUF_BYTES: usize = 1024 * 1024;
const STDIN_STALL_MS: u64 = 10_000;
/// Longest wait a caller can ask for: it ends before clients that drop a call after 180 s.
const MAX_REQUESTED_WAIT_MS: u64 = 170_000;
/// `wait_for` value that means "until the session is over".
const WAIT_FOR_EXIT: &str = "@exit";
const RECENT_HISTORY_BYTES: usize = 64 * 1024;
const EOF_DRAIN_GRACE_MS: u64 = 100;
const MAX_SESSIONS: usize = 32;
/// A command that went on as a session without being asked to ends when nobody has read it for
/// this long. In recorded agent work the longest pause between two reads was 12 minutes.
pub(crate) const UNREAD_LIMIT: Duration = Duration::from_secs(15 * 60);
/// How long one output stream waits for the other to end its line.
const LINE_GRACE: Duration = Duration::from_millis(100);
/// How long `kill` waits for such a command to end.
const ADOPTED_KILL_WAIT: Duration = Duration::from_secs(3);
const REGEX_SCAN_OVERLAP_BYTES: usize = 2048;
/// Re-scan bound for `wait_for` regexes that can match `\n` (multi-line patterns such as `\r?\n`,
/// `\s+`, `(?s).*`, or CRLF `^`/`$` anchors): keeps each incremental window O(1) in buffer size.
const REGEX_SCAN_MULTILINE_OVERLAP_BYTES: usize = 16 * 1024;

const ENV_ASSIGN_CMD_FALLBACK_ERR: &str = "session command combines inline `KEY=VAL` env assignments with a background `&` (not supported by cmd.exe fallback); drop the `&` (a session already runs in the background)";

fn lock_unpoisoned<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}

fn wait_timeout_unpoisoned<'a>(
    cvar: &Condvar,
    mut guard: MutexGuard<'a, SessionOutputState>,
    dur: Duration,
) -> (MutexGuard<'a, SessionOutputState>, WaitTimeoutResult) {
    let end = Instant::now() + dur;
    loop {
        let left = end.saturating_duration_since(Instant::now());
        let step = match guard.held_since {
            Some(_) => left.min(LINE_GRACE),
            None => left,
        };
        let (next, res) = cvar
            .wait_timeout(guard, step)
            .unwrap_or_else(|e| e.into_inner());
        guard = next;
        if guard.release_overdue() || !res.timed_out() || step == left {
            return (guard, res);
        }
    }
}

enum WaitForSpec {
    Port(u16),
    Regex(Arc<RegexMatcher>),
    Exit,
}

const WAIT_FOR_CACHE_MAX: usize = 32;
const WAIT_FOR_CACHE_MAX_PATTERN_BYTES: usize = 1024;

enum SessionLaunch {
    Direct(PathBuf, Vec<OsString>, HashMap<OsString, OsString>),
    CmdRaw(String),
    Plan(String),
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
enum CloseReason {
    #[default]
    Open,
    Killed,
    Reaped,
}

impl CloseReason {
    fn is_closed(self) -> bool {
        self != Self::Open
    }

    fn error_message(self, id: &str) -> String {
        match self {
            Self::Reaped => format!("session '{id}' exited and was reaped"),
            Self::Killed | Self::Open => format!("session '{id}' was killed"),
        }
    }
}

/// One of the two output streams of a command.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Stream {
    Stdout,
    Stderr,
}

impl Stream {
    fn other(self) -> Self {
        match self {
            Self::Stdout => Self::Stderr,
            Self::Stderr => Self::Stdout,
        }
    }
}

struct SessionOutputState {
    buf: VecDeque<u8>,
    /// The stream whose unfinished line is the end of `buf`, and when it last wrote.
    open_line: Option<(Stream, Instant)>,
    /// What the other stream wrote since then. Programs such as Python send a line and its end
    /// separately, so without this a warning lands in the middle of a line of normal output.
    held: Vec<u8>,
    held_since: Option<Instant>,
    recent_history: VecDeque<u8>,
    recent_history_prev_byte: u8,
    base_offset: u64,
    wait_history_since: u64,
    /// The session is over: every process it owns is gone and its output is complete.
    exited: bool,
    exit_code: Option<i32>,
    /// Exit code of the main process, known while helpers or output may still remain.
    main_exit: Option<i32>,
    /// The single job of a direct session, used to count helpers that are still running.
    job: Option<Arc<OwnedHandle>>,
    stdout_eof: bool,
    stderr_eof: bool,
    generation: u64,
    consumer_queue: VecDeque<u64>,
    next_consumer_id: u64,
    close_reason: CloseReason,
    last_read: Option<Instant>,
}

impl Default for SessionOutputState {
    fn default() -> Self {
        Self::new(0)
    }
}

impl SessionOutputState {
    fn new(capacity: usize) -> Self {
        Self {
            buf: VecDeque::with_capacity(capacity),
            open_line: None,
            held: Vec::new(),
            held_since: None,
            recent_history: VecDeque::with_capacity(capacity),
            recent_history_prev_byte: b'\n',
            base_offset: 0,
            wait_history_since: 0,
            exited: false,
            exit_code: None,
            main_exit: None,
            job: None,
            stdout_eof: false,
            stderr_eof: false,
            generation: 0,
            consumer_queue: VecDeque::new(),
            next_consumer_id: 0,
            close_reason: CloseReason::Open,
            last_read: None,
        }
    }

    fn is_closing(&self) -> bool {
        self.close_reason.is_closed()
    }

    fn is_fully_finished(&self) -> bool {
        self.exited && self.stdout_eof && self.stderr_eof
    }

    /// What keeps a session running after its main process has ended.
    fn unfinished_note(&self) -> Option<String> {
        let code = self.main_exit.filter(|_| !self.exited)?;
        let helpers = self.job.as_deref().map_or(0, runner_win::live_helper_count);
        let rest = match helpers {
            0 => "finishing".to_string(),
            1 => "1 helper still running".to_string(),
            n => format!("{n} helpers still running"),
        };
        // Not worded as "exited <code>", which is reserved for a finished session.
        Some(format!("main process ended (code {code}), {rest}"))
    }

    fn end_offset(&self) -> u64 {
        self.base_offset.saturating_add(self.buf.len() as u64)
    }

    fn trim_deque_front_utf8_continuations(deque: &mut VecDeque<u8>) -> usize {
        let mut popped = 0usize;
        while popped < 3 {
            match deque.front() {
                Some(&b) if (b & 0b1100_0000) == 0b1000_0000 => {
                    deque.pop_front();
                    popped += 1;
                }
                _ => break,
            }
        }
        popped
    }

    fn push_recent_history(&mut self, data: &[u8]) {
        if data.is_empty() || RECENT_HISTORY_BYTES == 0 {
            return;
        }
        if data.len() >= RECENT_HISTORY_BYTES {
            let skip = data.len() - RECENT_HISTORY_BYTES;
            let mut prev = if skip > 0 {
                data[skip - 1]
            } else if let Some(&last_old) = self.recent_history.back() {
                last_old
            } else {
                self.recent_history_prev_byte
            };
            self.recent_history.clear();
            self.recent_history.extend(&data[skip..]);
            if Self::trim_deque_front_utf8_continuations(&mut self.recent_history) > 0 {
                prev = b'x';
            }
            self.recent_history_prev_byte = prev;
            return;
        }
        let total = self.recent_history.len() + data.len();
        if total > RECENT_HISTORY_BYTES {
            let drop_n = total - RECENT_HISTORY_BYTES;
            let mut prev = if drop_n <= self.recent_history.len() {
                self.recent_history[drop_n - 1]
            } else {
                data[drop_n - self.recent_history.len() - 1]
            };
            self.recent_history.drain(..drop_n);
            self.recent_history.extend(data);
            if Self::trim_deque_front_utf8_continuations(&mut self.recent_history) > 0 {
                prev = b'x';
            }
            self.recent_history_prev_byte = prev;
        } else {
            self.recent_history.extend(data);
        }
    }

    #[cfg(test)]
    fn push_bytes(&mut self, data: &[u8]) {
        self.push_bytes_with_cap(data, MAX_SESSION_BUF_BYTES);
    }

    /// Adds output of one stream without breaking a line of the other. A stream that leaves its
    /// line open, such as a prompt or a row of dots, holds the other up for `LINE_GRACE` at most.
    fn push_stream(&mut self, stream: Stream, data: &[u8], cap: usize) {
        if data.is_empty() {
            return;
        }
        self.release_overdue();
        if self.open_line.is_some_and(|(open, _)| open != stream) {
            self.held.extend_from_slice(data);
            self.held_since.get_or_insert_with(Instant::now);
            if self.held.len() > 64 * 1024 {
                self.release_held();
            }
            return;
        }
        let whole = memchr::memrchr(b'\n', data).map_or(0, |i| i + 1);
        if whole > 0 && self.held_since.is_some() {
            self.push_bytes_with_cap(&data[..whole], cap);
            self.open_line = None;
            let held = std::mem::take(&mut self.held);
            self.held_since = None;
            let (lines, rest) =
                held.split_at(memchr::memrchr(b'\n', &held).map_or(0, |i| i + 1));
            self.push_bytes_with_cap(lines, cap);
            self.append(stream, &data[whole..], cap);
            self.push_stream(stream.other(), rest, cap);
        } else {
            self.append(stream, data, cap);
        }
    }

    fn append(&mut self, stream: Stream, data: &[u8], cap: usize) {
        if let Some(last) = data.last() {
            self.push_bytes_with_cap(data, cap);
            self.open_line = (*last != b'\n').then(|| (stream, Instant::now()));
        }
    }

    fn release_held(&mut self) {
        self.held_since = None;
        let held = std::mem::take(&mut self.held);
        if let Some((open, _)) = self.open_line {
            self.append(open.other(), &held, usize::MAX);
        }
    }

    /// Returns whether output became visible.
    fn release_overdue(&mut self) -> bool {
        let due = self.held_since.is_some_and(|t| t.elapsed() >= LINE_GRACE);
        if due {
            self.release_held();
        }
        due
    }

    fn end_stream(&mut self, stream: Stream) {
        if self.open_line.is_some_and(|(open, _)| open == stream) {
            self.release_held();
        }
        match stream {
            Stream::Stdout => self.stdout_eof = true,
            Stream::Stderr => self.stderr_eof = true,
        }
        self.generation = self.generation.wrapping_add(1);
    }

    fn end_both_streams(&mut self) {
        self.end_stream(Stream::Stdout);
        self.end_stream(Stream::Stderr);
    }

    fn push_bytes_with_cap(&mut self, data: &[u8], cap: usize) {
        if data.is_empty() || cap == 0 {
            return;
        }
        self.generation = self.generation.wrapping_add(1);
        self.push_recent_history(data);
        if data.len() >= cap {
            let drop_old = self.buf.len();
            let skip_new = data.len() - cap;
            self.buf.clear();
            self.buf.extend(&data[skip_new..]);
            let extra = Self::trim_deque_front_utf8_continuations(&mut self.buf);
            self.base_offset = self
                .base_offset
                .saturating_add((drop_old + skip_new + extra) as u64);
            return;
        }
        let total = self.buf.len() + data.len();
        if total > cap {
            let drop_n = total - cap;
            self.buf.drain(..drop_n);
            self.buf.extend(data);
            let extra = Self::trim_deque_front_utf8_continuations(&mut self.buf);
            self.base_offset = self.base_offset.saturating_add((drop_n + extra) as u64);
        } else {
            self.buf.extend(data);
        }
    }

    fn history_string(&self) -> String {
        if self.recent_history.is_empty() {
            return String::new();
        }
        let mut bytes = Vec::with_capacity(self.recent_history.len());
        let (a, b) = self.recent_history.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }

    fn wait_history_window(&self) -> (String, u8) {
        let end = self.end_offset();
        let avail = (end.saturating_sub(self.wait_history_since) as usize)
            .min(self.recent_history.len());
        if avail == 0 {
            return (String::new(), b'\n');
        }
        let mut skip = self.recent_history.len() - avail;
        let mut skipped = 0usize;
        while skip < self.recent_history.len() && skipped < 3 {
            if (self.recent_history[skip] & 0b1100_0000) == 0b1000_0000 {
                skip += 1;
                skipped += 1;
            } else {
                break;
            }
        }
        let raw_prev = if skip > 0 {
            self.recent_history[skip - 1]
        } else {
            self.recent_history_prev_byte
        };
        let prev_byte = if raw_prev == b'\n' {
            b'\n'
        } else if raw_prev.is_ascii() && raw_prev != 0x1b {
            raw_prev
        } else {
            b'x'
        };
        let mut bytes = Vec::with_capacity(self.recent_history.len() - skip);
        let (a, b) = self.recent_history.as_slices();
        if skip < a.len() {
            bytes.extend_from_slice(&a[skip..]);
            bytes.extend_from_slice(b);
        } else {
            bytes.extend_from_slice(&b[skip - a.len()..]);
        }
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        (
            crate::encoding::decode_vec_smart(bytes, pref, true).text,
            prev_byte,
        )
    }

    /// Extracts raw bytes for an incremental window starting before `cursor`, clamped at
    /// `floor_offset`, aligned to a UTF-8 char boundary.
    /// Returns `(raw_bytes, window_start_offset, prev_byte_or_nl, end_offset, generation)`.
    fn snapshot_window_raw_from(
        &self,
        cursor: u64,
        floor_offset: u64,
        multiline: bool,
    ) -> (Vec<u8>, u64, u8, u64, u64) {
        let end = self.end_offset();
        if self.buf.is_empty() || cursor >= end {
            return (Vec::new(), end, b'\n', end, self.generation);
        }
        let overlap = if multiline {
            REGEX_SCAN_MULTILINE_OVERLAP_BYTES
        } else {
            REGEX_SCAN_OVERLAP_BYTES
        };
        let floor = floor_offset.max(self.base_offset);
        let mut floor_idx = (floor - self.base_offset).min(self.buf.len() as u64) as usize;
        // Align `floor_idx` itself to a UTF-8 char boundary so multiline backtracking can never
        // revert `start_idx` back onto a continuation byte.
        let mut floor_skipped = 0usize;
        while floor_idx < self.buf.len() && floor_skipped < 3 {
            if (self.buf[floor_idx] & 0b1100_0000) == 0b1000_0000 {
                floor_idx += 1;
                floor_skipped += 1;
            } else {
                break;
            }
        }
        let raw_from = cursor
            .saturating_sub(overlap as u64)
            .max(floor);
        let mut start_idx = ((raw_from - self.base_offset) as usize).max(floor_idx);
        let cursor_idx = (cursor.max(self.base_offset) - self.base_offset)
            .min(self.buf.len() as u64) as usize;

        // Skip up to 3 leading UTF-8 continuation bytes so we start on a char boundary.
        let mut skipped = 0usize;
        while start_idx < self.buf.len() && skipped < 3 {
            if (self.buf[start_idx] & 0b1100_0000) == 0b1000_0000 {
                start_idx += 1;
                skipped += 1;
            } else {
                break;
            }
        }

        if multiline {
            // Widen backwards (bounded, never crossing `floor_idx`) to the preceding `\n` so no
            // ANSI CSI sequence is split across the window start, keeping that terminator inside
            // the window for `\r?\n` / `\r\n` patterns.
            if start_idx > floor_idx && self.buf[start_idx - 1] != b'\n' {
                let lo = start_idx
                    .saturating_sub(REGEX_SCAN_OVERLAP_BYTES)
                    .max(floor_idx);
                match (lo..start_idx).rev().find(|&idx| self.buf[idx] == b'\n') {
                    Some(nl) => start_idx = nl,
                    None if lo == floor_idx => start_idx = floor_idx,
                    None => {}
                }
            }
            // Never split a `\r\n` pair at the window start, while never crossing `floor_idx`.
            if start_idx > floor_idx
                && start_idx < self.buf.len()
                && self.buf[start_idx] == b'\n'
                && self.buf[start_idx - 1] == b'\r'
            {
                start_idx -= 1;
            }
        } else if start_idx > floor_idx && self.buf[start_idx - 1] != b'\n' {
            // Align to a newline inside [start_idx .. cursor_idx] so multi-line `^` anchors stay
            // exact and no ANSI CSI sequence is split across the window start.
            if let Some(rel_nl) = (start_idx..cursor_idx).position(|idx| self.buf[idx] == b'\n') {
                start_idx += rel_nl + 1;
            }
        }

        let at_line_start = start_idx == 0 || self.buf[start_idx - 1] == b'\n';
        let prev_byte = if !at_line_start {
            let b = self.buf[start_idx - 1];
            if b.is_ascii() && b != 0x1b { b } else { b'x' }
        } else {
            b'\n'
        };

        let mut bytes = Vec::with_capacity(self.buf.len() - start_idx);
        let (a, b) = self.buf.as_slices();
        if start_idx < a.len() {
            bytes.extend_from_slice(&a[start_idx..]);
            bytes.extend_from_slice(b);
        } else {
            bytes.extend_from_slice(&b[start_idx - a.len()..]);
        }
        let window_start_offset = self.base_offset.saturating_add(start_idx as u64);
        (bytes, window_start_offset, prev_byte, end, self.generation)
    }

    #[cfg(test)]
    fn snapshot_window_from(
        &self,
        cursor: u64,
        floor_offset: u64,
        multiline: bool,
    ) -> (String, u8, u64, u64) {
        let (bytes, _, prev_byte, end, gen) =
            self.snapshot_window_raw_from(cursor, floor_offset, multiline);
        if bytes.is_empty() {
            return (String::new(), prev_byte, end, gen);
        }
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        (
            crate::encoding::decode_vec_smart(bytes, pref, true).text,
            prev_byte,
            end,
            gen,
        )
    }

    #[cfg(test)]
    fn snapshot_string(&self) -> String {
        if self.buf.is_empty() {
            return String::new();
        }
        let mut bytes = Vec::with_capacity(self.buf.len());
        let (a, b) = self.buf.as_slices();
        bytes.extend_from_slice(a);
        bytes.extend_from_slice(b);
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }

    fn drainable_len(&self, pref: crate::encoding::FallbackPreference) -> usize {
        if self.buf.is_empty() {
            return 0;
        }
        // When the process is still running and no explicit legacy fallback encoding is selected,
        // hold back any trailing incomplete multi-byte UTF-8 sequence (1..=3 bytes) so chunk
        // boundaries never emit spurious U+FFFD replacements or falsely signal settled output.
        let drain_len = self.buf.len();
        if self.is_fully_finished()
            || matches!(pref, crate::encoding::FallbackPreference::Explicit(_))
        {
            return drain_len;
        }
        let max_back = drain_len.min(3);
        let mut lead_idx = None;
        for back in 1..=max_back {
            let idx = drain_len - back;
            if (self.buf[idx] & 0b1100_0000) != 0b1000_0000 {
                lead_idx = Some(idx);
                break;
            }
        }
        if let Some(start) = lead_idx {
            let rem_len = drain_len - start;
            let mut tail = [0u8; 4];
            for (k, slot) in tail.iter_mut().take(rem_len).enumerate() {
                *slot = self.buf[start + k];
            }
            if let Err(e) = std::str::from_utf8(&tail[..rem_len]) {
                if e.error_len().is_none() {
                    return start;
                }
            }
        }
        drain_len
    }

    fn has_drainable_output(&self, pref: crate::encoding::FallbackPreference) -> bool {
        self.drainable_len(pref) > 0
    }

    fn drain_string(&mut self) -> String {
        let pref = crate::encoding::fallback_preference_from_env_map(None);
        self.drain_string_with_pref(pref)
    }

    fn drain_string_with_pref(&mut self, pref: crate::encoding::FallbackPreference) -> String {
        let drain_len = self.drainable_len(pref);
        if drain_len == 0 {
            return String::new();
        }
        let bytes: Vec<u8> = self.buf.drain(..drain_len).collect();
        self.base_offset = self.base_offset.saturating_add(drain_len as u64);
        crate::encoding::decode_vec_smart(bytes, pref, true).text
    }
}

struct SessionInput {
    handle: OwnedHandle,
    shutdown_event: Arc<OwnedHandle>,
    stdin_desynced: Option<(usize, usize)>,
    failure: &'static str,
}

impl SessionInput {
    fn ensure_writable(&self, id: &str) -> Result<(), String> {
        if let Some((written, total)) = self.stdin_desynced {
            return Err(format!(
                "session '{id}' stdin is desynchronized: previous write {} after {written}/{total} bytes confirmed. Read or kill the session and start a new one before writing again.",
                self.failure
            ));
        }
        Ok(())
    }

    fn deliver(
        &mut self,
        id: &str,
        input: &[u8],
        stall_timeout: Duration,
        cancel: Option<&AtomicBool>,
    ) -> Result<(), String> {
        use runner_win::WriteAbortReason;
        self.ensure_writable(id)?;
        if let Err(err) = runner_win::write_all_handle_overlapped_timeout(
            &self.handle,
            input,
            stall_timeout,
            cancel,
            Some(&self.shutdown_event),
        ) {
            // EOF can cause a shell to execute an unfinished command. Keep the handle
            // open and forbid appending to any prefix the child may have received.
            let status = if err.bytes_written != 0 || err.delivery_uncertain {
                self.stdin_desynced = Some((err.bytes_written, input.len()));
                self.failure = match err.reason {
                    WriteAbortReason::TimedOut => "timed out",
                    WriteAbortReason::Cancelled => "was cancelled",
                    WriteAbortReason::Shutdown => "was interrupted by shutdown",
                    WriteAbortReason::Io => "failed",
                };
                "delivery may be incomplete, further writes disabled. Read or kill the session"
            } else {
                "input not sent"
            };
            return Err(format!(
                "session '{id}' stdin {} ({}/{} bytes confirmed, {status})",
                err.message,
                err.bytes_written,
                input.len()
            ));
        }
        Ok(())
    }
}

struct Session {
    pid: u32,
    target_label: Option<String>,
    job: Option<Arc<OwnedHandle>>,
    active_jobs: Arc<Mutex<Vec<Arc<OwnedHandle>>>>,
    stdin_write: Arc<Mutex<Option<SessionInput>>>,
    shared: Arc<(Mutex<SessionOutputState>, Condvar)>,
    abort_flag: Arc<AtomicBool>,
    shutdown_event: Arc<OwnedHandle>,
    pump_thread: Option<JoinHandle<()>>,
    adopted: Option<Adopted>,
    orig_cmd: String,
    orig_cwd: Option<String>,
    orig_target: Option<String>,
    orig_root: Option<PathBuf>,
}

/// A `run` or `run_batch` command that goes on as a session.
struct Adopted {
    cancel: CancelHandle,
    label: CommandLabel,
}

/// Command text and working directory as the caller gave them.
type CommandLabel = (String, Option<String>);

/// Snapshot returned when a running command is adopted as a session.
pub(crate) struct AdoptedSession {
    pub(crate) id: String,
    pub(crate) text: String,
    pub(crate) dropped: u64,
}

/// The output of a running command in the form that sessions read.
#[derive(Clone)]
pub(crate) struct RunningOutput(Arc<(Mutex<SessionOutputState>, Condvar)>);

impl RunningOutput {
    pub(crate) fn new() -> Self {
        Self(Arc::default())
    }

    pub(crate) fn tap(&self) -> OutputTap {
        let shared = self.0.clone();
        // As much as `run` itself keeps, so a handover loses nothing that `run` would show.
        OutputTap::new(move |stream, chunk| {
            lock_unpoisoned(&shared.0).push_stream(
                stream,
                chunk,
                runner_win::MAX_PIPE_CAPTURE_BYTES,
            );
            shared.1.notify_all();
        })
    }

    /// The output so far, and how many bytes before it were dropped.
    pub(crate) fn take_text(&self) -> (String, u64) {
        let mut state = lock_unpoisoned(&self.0 .0);
        state.last_read = Some(Instant::now());
        let dropped = state.base_offset;
        // A line that is just being written belongs to the rest.
        let whole = match state.open_line {
            Some((_, at)) if at.elapsed() < LINE_GRACE => state
                .buf
                .iter()
                .rposition(|b| *b == b'\n')
                .map_or(0, |i| i + 1),
            _ => state.buf.len(),
        };
        let rest = state.buf.split_off(whole);
        let text = state.drain_string();
        state.buf.extend(rest);
        (text, dropped)
    }

    fn finish(&self, res: anyhow::Result<RunOutput>, unread: bool, killed: bool) {
        let (lock, cvar) = &*self.0;
        let mut state = lock_unpoisoned(lock);
        state.end_both_streams();
        let untapped = state.end_offset() == 0;
        // Without a cap: what nobody has read yet must not make room for a closing note.
        let mut add = |text: &str| state.push_bytes_with_cap(text.as_bytes(), usize::MAX);
        let code = match res {
            Ok(out) => {
                // Built-ins without live output hand it over in one piece.
                if untapped {
                    add(&out.stdout);
                    add(&out.stderr);
                }
                if out.timed_out && !killed {
                    add("\n[wyldsh: ended by its timeout_ms]\n");
                }
                out.exit_code
            }
            Err(e) => {
                add(&format!("{e}\n"));
                1
            }
        };
        if unread {
            let minutes = UNREAD_LIMIT.as_secs() / 60;
            add(&format!(
                "\n[wyldsh: ended because nobody read it for {minutes} minutes]\n"
            ));
        }
        state.exited = true;
        state.exit_code = Some(code);
        cvar.notify_all();
    }
}

type SessionSnapshotRow = (
    String,
    u32,
    Option<String>,
    Arc<(Mutex<SessionOutputState>, Condvar)>,
);

/// Manages long-running background sessions separately from one-shot `run` / `run_batch`.
pub struct SessionManager {
    sessions: Mutex<HashMap<String, Session>>,
    next_id: AtomicU64,
    max_sessions: usize,
    wait_for_cache: Mutex<HashMap<String, Arc<RegexMatcher>>>,
    unread_limit: Duration,
    remote_policy: crate::remote::RemotePolicy,
}

impl Default for SessionManager {
    fn default() -> Self {
        Self::new()
    }
}

struct SessionConsumerGuard {
    shared: Arc<(Mutex<SessionOutputState>, Condvar)>,
    ticket: u64,
}

impl Drop for SessionConsumerGuard {
    fn drop(&mut self) {
        let (lock, cvar) = &*self.shared;
        let mut guard = lock_unpoisoned(lock);
        if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == self.ticket) {
            guard.consumer_queue.remove(pos);
        }
        cvar.notify_all();
    }
}

enum ConsumerAcquire {
    Acquired(SessionConsumerGuard),
    TimedOut { exited: bool, exit_code: Option<i32> },
    Cancelled,
    Closing(CloseReason),
}

#[derive(Debug)]
enum WaitOutcome {
    Done {
        text: String,
        exited: bool,
        exit_code: Option<i32>,
        matched: bool,
    },
    Cancelled,
    Closed(CloseReason),
}

fn reserve_initial_consumer_turn(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
) -> SessionConsumerGuard {
    let (lock, _) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    let ticket = guard.next_consumer_id;
    guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
    guard.consumer_queue.push_back(ticket);
    drop(guard);
    SessionConsumerGuard {
        shared: shared.clone(),
        ticket,
    }
}

fn acquire_consumer_turn(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    deadline: Instant,
    cancel: Option<&AtomicBool>,
) -> ConsumerAcquire {
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if is_cancelled(cancel) {
        return ConsumerAcquire::Cancelled;
    }
    if guard.is_closing() {
        return ConsumerAcquire::Closing(guard.close_reason);
    }
    if guard.consumer_queue.is_empty() {
        let ticket = guard.next_consumer_id;
        guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
        guard.consumer_queue.push_back(ticket);
        drop(guard);
        return ConsumerAcquire::Acquired(SessionConsumerGuard {
            shared: shared.clone(),
            ticket,
        });
    }
    if Instant::now() >= deadline {
        return ConsumerAcquire::TimedOut {
            exited: guard.exited,
            exit_code: guard.exit_code,
        };
    }
    let ticket = guard.next_consumer_id;
    guard.next_consumer_id = guard.next_consumer_id.wrapping_add(1);
    guard.consumer_queue.push_back(ticket);
    loop {
        if guard.is_closing() {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::Closing(guard.close_reason);
        }
        if is_cancelled(cancel) {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::Cancelled;
        }
        if guard.consumer_queue.front() == Some(&ticket) {
            guard.release_overdue();
            drop(guard);
            return ConsumerAcquire::Acquired(SessionConsumerGuard {
                shared: shared.clone(),
                ticket,
            });
        }
        let now = Instant::now();
        if now >= deadline {
            if let Some(pos) = guard.consumer_queue.iter().position(|&t| t == ticket) {
                guard.consumer_queue.remove(pos);
            }
            cvar.notify_all();
            return ConsumerAcquire::TimedOut {
                exited: guard.exited,
                exit_code: guard.exit_code,
            };
        }
        let rem = deadline.duration_since(now);
        let step = if cancel.is_some() {
            rem.min(Duration::from_millis(25))
        } else {
            rem
        };
        let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
        guard = ng;
    }
}

fn write_busy(id: &str, cap_ms: u64) -> String {
    format!(
        "session '{id}' busy: timed out after {cap_ms}ms waiting for another read/write (input not sent); retry later, or omit wait_for/wait_ms/timeout_ms to send without waiting for output"
    )
}

/// A fire-and-forget writer (no output ticket) can own stdin while its `WriteFile` blocks, so this
/// never blocks on that mutex: it polls on contention with neither the output nor the sessions lock
/// held. The admission deadline only governs contention. An uncontended stdin can
/// still send immediately, even when the caller requests a zero-length output poll.
fn write_session_input(
    id: &str,
    input: &str,
    stdin: &Mutex<Option<SessionInput>>,
    shared: &(Mutex<SessionOutputState>, Condvar),
    (deadline, cap_ms): (Instant, u64),
    stall_timeout: Duration,
    cancel: Option<&AtomicBool>,
) -> Result<u64, String> {
    loop {
        let writer = match stdin.try_lock() {
            Ok(guard) => Some(guard),
            Err(TryLockError::Poisoned(err)) => Some(err.into_inner()),
            Err(TryLockError::WouldBlock) => None,
        };
        let state = lock_unpoisoned(&shared.0);
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        if state.is_closing() {
            return Err(state.close_reason.error_message(id));
        }
        if let Some(mut writer) = writer {
            let stdin = writer
                .as_mut()
                .ok_or_else(|| format!("session '{id}' stdin is closed"))?;
            let cursor = state.end_offset();
            drop(state);
            stdin.deliver(id, input.as_bytes(), stall_timeout, cancel)?;
            drop(writer);
            if !input.is_empty() {
                let mut state = lock_unpoisoned(&shared.0);
                state.wait_history_since = state.wait_history_since.max(cursor);
            }
            return Ok(cursor);
        }
        let remaining = deadline.saturating_duration_since(Instant::now());
        if remaining.is_zero() {
            return Err(write_busy(id, cap_ms));
        }
        let retry = Duration::from_millis(5).min(remaining);
        drop(state);
        thread::sleep(retry);
    }
}

fn unknown_session(id: &str) -> String {
    format!(
        "unknown session '{id}'. Sessions do not survive a wyldsh server restart. \
         Use session(action: list) to check current IDs before starting work again."
    )
}

fn shutdown_session(mut sess: Session, reason: CloseReason) {
    {
        let (lock, cvar) = &*sess.shared;
        let mut guard = lock_unpoisoned(lock);
        if !guard.is_closing() {
            guard.close_reason = reason;
        }
        cvar.notify_all();
    }
    // Terminate the child's job BEFORE signalling shutdown and taking stdin_write, so any
    // blocked WriteFile unblocks with ERROR_BROKEN_PIPE.
    if let Some(ref job) = sess.job {
        runner_win::terminate_job(job, 1);
    }
    // For a script session, publish cancellation and wake the evaluator BEFORE terminating its
    // child jobs, so an exited child can never race into executing the next command in a loop.
    sess.abort_flag.store(true, Ordering::SeqCst);
    runner_win::signal_event(&sess.shutdown_event);
    {
        let jobs = lock_unpoisoned(&sess.active_jobs);
        for j in jobs.iter() {
            runner_win::terminate_job(j, 1);
        }
    }
    drop(lock_unpoisoned(&sess.stdin_write).take());
    if let Some(adopted) = &sess.adopted {
        adopted.cancel.cancel();
        let (lock, cvar) = &*sess.shared;
        let end = Instant::now() + ADOPTED_KILL_WAIT;
        let mut state = lock_unpoisoned(lock);
        while !state.exited && Instant::now() < end {
            let left = end.saturating_duration_since(Instant::now());
            state = wait_timeout_unpoisoned(cvar, state, left).0;
        }
    }
    if let Some(handle) = sess.pump_thread.take() {
        let _ = handle.join();
    }
    drop(sess.job);
}

fn is_loopback_port_listening(port: u16, probe_timeout: Duration) -> bool {
    let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, port));
    let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, port));
    TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok()
        || TcpStream::connect_timeout(&addr_v6, probe_timeout).is_ok()
}

impl SessionManager {
    pub fn new() -> Self {
        Self::with_remote_policy(crate::remote::RemotePolicy::default())
    }

    pub fn with_remote_policy(remote_policy: crate::remote::RemotePolicy) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: MAX_SESSIONS,
            wait_for_cache: Mutex::new(HashMap::new()),
            unread_limit: UNREAD_LIMIT,
            remote_policy,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_unread_limit(unread_limit: Duration) -> Self {
        let mut manager = Self::new();
        manager.unread_limit = unread_limit;
        manager
    }

    #[cfg(test)]
    pub(crate) fn with_max_sessions(max_sessions: usize) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            next_id: AtomicU64::new(1),
            max_sessions: max_sessions.max(1),
            wait_for_cache: Mutex::new(HashMap::new()),
            unread_limit: UNREAD_LIMIT,
            remote_policy: crate::remote::RemotePolicy::default(),
        }
    }

    fn parse_wait_for_cached(&self, wait_for: &str) -> Result<WaitForSpec, String> {
        if wait_for == WAIT_FOR_EXIT
            || wait_for.starts_with("port:")
            || wait_for.len() > WAIT_FOR_CACHE_MAX_PATTERN_BYTES
        {
            return parse_wait_for(wait_for);
        }
        {
            let cache = lock_unpoisoned(&self.wait_for_cache);
            if let Some(matcher) = cache.get(wait_for) {
                return Ok(WaitForSpec::Regex(Arc::clone(matcher)));
            }
        }
        let matcher = Arc::new(build_regex_matcher(wait_for)?);
        {
            let mut cache = lock_unpoisoned(&self.wait_for_cache);
            if cache.len() >= WAIT_FOR_CACHE_MAX {
                cache.clear();
            }
            cache.insert(wait_for.to_string(), Arc::clone(&matcher));
        }
        Ok(WaitForSpec::Regex(matcher))
    }

    fn reap_exited_locked(guard: &mut HashMap<String, Session>) -> Vec<Session> {
        let exited_ids: Vec<String> = guard
            .iter()
            .filter_map(|(id, sess)| {
                let (lock, _) = &*sess.shared;
                let st = lock_unpoisoned(lock);
                if st.exited {
                    Some(id.clone())
                } else {
                    None
                }
            })
            .collect();
        let mut reaped = Vec::with_capacity(exited_ids.len());
        for id in exited_ids {
            if let Some(sess) = guard.remove(&id) {
                reaped.push(sess);
            }
        }
        reaped
    }

    fn ensure_capacity_before_spawn(&self) -> Result<(), String> {
        let reaped = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() < self.max_sessions {
                return Ok(());
            }
            let reaped = Self::reap_exited_locked(&mut guard);
            if guard.len() >= self.max_sessions {
                drop(guard);
                for sess in reaped {
                    shutdown_session(sess, CloseReason::Reaped);
                }
                return Err(format!(
                    "maximum active sessions ({}) reached; kill or wait for an existing session first",
                    self.max_sessions
                ));
            }
            reaped
        };
        for sess in reaped {
            shutdown_session(sess, CloseReason::Reaped);
        }
        Ok(())
    }

    /// Registers a command that is still running and returns its new session id together with the
    /// initial output drained before publication, or `None` when every session slot is taken.
    #[allow(dead_code)]
    pub(crate) fn adopt(
        &self,
        output: &RunningOutput,
        cancel: &CancelHandle,
        label: CommandLabel,
        root: Option<PathBuf>,
    ) -> Option<AdoptedSession> {
        self.adopt_with_target(output, cancel, label, root, None)
    }

    pub(crate) fn adopt_with_target(
        &self,
        output: &RunningOutput,
        cancel: &CancelHandle,
        label: CommandLabel,
        root: Option<PathBuf>,
        target_label: Option<String>,
    ) -> Option<AdoptedSession> {
        self.ensure_capacity_before_spawn().ok()?;
        let shutdown_event = Arc::new(runner_win::create_manual_reset_event().ok()?);
        let orig_cmd = label.0.clone();
        let orig_cwd = label.1.clone();
        let session = Session {
            pid: 0,
            target_label,
            job: None,
            active_jobs: Arc::default(),
            stdin_write: Arc::default(),
            shared: output.0.clone(),
            abort_flag: Arc::default(),
            shutdown_event,
            pump_thread: None,
            adopted: Some(Adopted {
                cancel: cancel.clone(),
                label,
            }),
            orig_cmd,
            orig_cwd,
            orig_target: None,
            orig_root: root,
        };
        let mut sessions = lock_unpoisoned(&self.sessions);
        if sessions.len() >= self.max_sessions {
            return None;
        }
        // Drain initial bytes while holding `self.sessions` and before inserting the session so a
        // concurrent reader cannot race with the handover prefix.
        let (text, dropped) = output.take_text();
        let id = format!("s{}", self.next_id.fetch_add(1, Ordering::Relaxed));
        sessions.insert(id.clone(), session);
        Some(AdoptedSession { id, text, dropped })
    }

    /// Reports the end of an adopted command to its session, and ends it when nobody reads it.
    pub(crate) fn follow(
        &self,
        output: RunningOutput,
        cancel: CancelHandle,
        mut task: tokio::task::JoinHandle<anyhow::Result<RunOutput>>,
    ) {
        let limit = self.unread_limit;
        tokio::spawn(async move {
            let mut unread = false;
            let res = loop {
                let last = lock_unpoisoned(&output.0 .0).last_read;
                let end = last.unwrap_or_else(Instant::now) + limit;
                tokio::select! {
                    res = &mut task => break res,
                    _ = tokio::time::sleep_until(end.into()), if !unread => {
                        let last = lock_unpoisoned(&output.0 .0).last_read;
                        if last.is_none_or(|at| at.elapsed() >= limit) {
                            unread = true;
                            cancel.cancel();
                        }
                    }
                }
            };
            let killed = cancel.is_cancelled();
            output.finish(res.unwrap_or_else(|e| Err(e.into())), unread, killed);
        });
    }

    /// The session in which the same command still runs after a handover.
    pub(crate) fn still_running(&self, label: &CommandLabel) -> Option<String> {
        let sessions = lock_unpoisoned(&self.sessions);
        let twin = sessions.iter().find(|(_, s)| {
            s.adopted.as_ref().is_some_and(|a| a.label == *label)
                && !lock_unpoisoned(&s.shared.0).exited
        });
        twin.map(|(id, _)| id.clone())
    }

    #[cfg(test)]
    pub fn list(&self) -> Result<String, String> {
        self.list_cap(None)
    }

    pub fn list_cap(&self, max_output_bytes: Option<usize>) -> Result<String, String> {
        let t0 = Instant::now();
        let snap: Vec<SessionSnapshotRow> = {
            let guard = lock_unpoisoned(&self.sessions);
            guard
                .iter()
                .map(|(id, s)| (id.clone(), s.pid, s.target_label.clone(), s.shared.clone()))
                .collect()
        };
        let mut rows: Vec<(u64, String, u32, Option<String>, String, usize)> =
            Vec::with_capacity(snap.len());
        for (id, pid, target_label, shared) in snap {
            let num = id
                .strip_prefix('s')
                .and_then(|n| n.parse::<u64>().ok())
                .unwrap_or(u64::MAX);
            let (lock, _) = &*shared;
            let st = lock_unpoisoned(lock);
            let status = if st.exited {
                format!("exited {}", st.exit_code.unwrap_or(1))
            } else {
                match st.unfinished_note() {
                    Some(note) => format!("running · {note}"),
                    None => "running".to_string(),
                }
            };
            rows.push((num, id, pid, target_label, status, st.buf.len()));
        }
        rows.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
        let ms = t0.elapsed().as_millis();
        let cap = resolve_session_cap(max_output_bytes);
        if rows.is_empty() {
            return Ok(output::cap_strict_envelope(
                format!("no active sessions\n[{ms}ms · 0 sessions]"),
                cap,
            ));
        }
        let mut out = String::new();
        for (_, id, pid, target_label, status, buf_len) in &rows {
            match target_label {
                Some(t) => {
                    out.push_str(&format!("{id} · pid {pid} · {t} · {status} · buffered {buf_len}B\n"));
                }
                None => {
                    out.push_str(&format!("{id} · pid {pid} · {status} · buffered {buf_len}B\n"));
                }
            }
        }
        let plural = if rows.len() == 1 { "" } else { "s" };
        out.push_str(&format!("[{ms}ms · {} session{plural}]", rows.len()));
        Ok(output::cap_strict_envelope(out, cap))
    }

    #[cfg(test)]
    pub fn start_with_root_opts(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.start_with_root_opts_cancel(cmd, cwd, root, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn start_with_root_env_opts(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        env: HashMap<OsString, OsString>,
    ) -> Result<String, String> {
        self.start_with_id_root_opts_cancel_cap(
            None,
            cmd,
            cwd,
            None,
            root,
            wait_for,
            timeout_ms,
            None,
            None,
            Some(env),
        )
    }

    #[cfg(test)]
    pub fn start_with_root_opts_cancel(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.start_with_root_opts_cancel_cap(cmd, cwd, root, wait_for, timeout_ms, cancel, None)
    }

    #[allow(clippy::too_many_arguments, dead_code)]
    pub fn start_with_root_opts_cancel_cap(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        self.start_target_with_root_opts_cancel_cap(
            cmd,
            cwd,
            None,
            root,
            wait_for,
            timeout_ms,
            cancel,
            max_output_bytes,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn start_target_with_root_opts_cancel_cap(
        &self,
        cmd: &str,
        cwd: Option<&str>,
        target: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        self.start_with_id_root_opts_cancel_cap(
            None,
            cmd,
            cwd,
            target,
            root,
            wait_for,
            timeout_ms,
            cancel,
            max_output_bytes,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn restart_with_opts_cancel_cap(
        &self,
        id: &str,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        let old = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if let Some(existing) = guard.get(id) {
                if existing.adopted.is_some() {
                    return Err(format!(
                        "session '{id}' was handed over from a running command and cannot be restarted; start a new session instead"
                    ));
                }
            }
            guard
                .remove(id)
                .ok_or_else(|| unknown_session(id))?
        };
        let orig_cmd = old.orig_cmd.clone();
        let orig_cwd = old.orig_cwd.clone();
        let orig_target = old.orig_target.clone();
        let orig_root = old.orig_root.clone();
        shutdown_session(old, CloseReason::Killed);

        self.start_with_id_root_opts_cancel_cap(
            Some(id.to_string()),
            &orig_cmd,
            orig_cwd.as_deref(),
            orig_target.as_deref(),
            orig_root.as_deref(),
            wait_for,
            timeout_ms,
            cancel,
            max_output_bytes,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn start_with_id_root_opts_cancel_cap(
        &self,
        reuse_id: Option<String>,
        cmd: &str,
        cwd: Option<&str>,
        target: Option<&str>,
        root: Option<&Path>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
        env_override: Option<HashMap<OsString, OsString>>,
    ) -> Result<String, String> {
        if is_cancelled(cancel) {
            return Err("session request cancelled".to_string());
        }
        let t0 = Instant::now();
        let target_spec = crate::remote::TargetSpec::parse(target)?;
        self.remote_policy.check_target(&target_spec, root)?;

        // Validate wait_for BEFORE spawning so an invalid regex or port:0 never leaks a child.
        let wait_spec = match wait_for {
            Some(pattern) => Some(self.parse_wait_for_cached(pattern)?),
            None => None,
        };

        if let Some(WaitForSpec::Port(port)) = wait_spec.as_ref() {
            if target_spec.is_ssh() {
                return Err(
                    "wait_for=\"port:<N>\" probes local 127.0.0.1/[::1] and cannot check remote SSH ports; match server readiness output with a regex instead"
                        .to_string(),
                );
            }
            if is_loopback_port_listening(*port, Duration::from_millis(12)) {
                return Err(format!(
                    "port {port} already has an active listener before session start"
                ));
            }
        }

        let env = env_override.unwrap_or_else(runner_win::cached_process_env);
        let clean_root =
            root.map(|r| shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf()));
        let (resolved_cwd, launch) = if !target_spec.is_local() {
            let plan = crate::remote::prepare_remote_launch(
                &target_spec,
                cmd,
                cwd,
                clean_root.as_deref(),
                self.remote_policy,
                &env,
                None,
                true,
            )?;
            self.ensure_capacity_before_spawn()?;
            (
                plan.host_cwd,
                SessionLaunch::Direct(plan.program, plan.args, plan.env),
            )
        } else {
            let resolved_cwd = match (root, cwd) {
                (Some(r), None) => shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf()),
                (Some(r), Some(raw)) if raw.trim().is_empty() => {
                    shell::canonicalize_clean(r).unwrap_or_else(|_| r.to_path_buf())
                }
                (Some(r), Some(raw)) => {
                    let p = shell::normalize_windows_path(raw.trim());
                    let candidate = if p.is_absolute() { p } else { r.join(p) };
                    shell::check_path_within_root(r, &candidate)?
                }
                (None, _) => shell::resolve_cwd(cwd).map_err(|e| e.to_string())?,
            };
            if !resolved_cwd.is_dir() {
                return Err(format!(
                    "session cwd is not an existing directory: {}",
                    resolved_cwd.display()
                ));
            }
            self.ensure_capacity_before_spawn()?;
            let launch = resolve_session_command_with_root_policy(
                cmd,
                &resolved_cwd,
                &env,
                clean_root.as_deref(),
                self.remote_policy,
            )?;
            (resolved_cwd, launch)
        };
        let target_label = target_spec.metric_verb().map(str::to_string);

        let abort_flag = Arc::new(AtomicBool::new(false));
        let shutdown_event = Arc::new(runner_win::create_manual_reset_event()?);
        let active_jobs: Arc<Mutex<Vec<Arc<OwnedHandle>>>> = Arc::new(Mutex::new(Vec::new()));

        let shared = Arc::new((Mutex::new(SessionOutputState::new(4096)), Condvar::new()));

        let (pid, job, stdin_opt, pump_thread) = match launch {
            SessionLaunch::Direct(..) | SessionLaunch::CmdRaw(_) => {
                let mut child = match &launch {
                    SessionLaunch::Direct(program, args, launch_env) => ManagedChild::spawn(
                        program,
                        args,
                        &resolved_cwd,
                        launch_env,
                        ChildMode::Session,
                    )?,
                    SessionLaunch::CmdRaw(raw_cmd) => {
                        ManagedChild::spawn_cmd_raw(raw_cmd, &resolved_cwd, &env)?
                    }
                    SessionLaunch::Plan(_) => unreachable!("script sessions own no single child"),
                };
                let pid = child.pid();
                let job = child.job().clone();
                lock_unpoisoned(&shared.0).job = Some(job.clone());
                let stdin_h = child.take_stdin_write().expect("stdin_write");

                let shared_pump = shared.clone();
                let abort_pump = abort_flag.clone();
                let event_pump = shutdown_event.clone();
                let pump_thread = thread::spawn(move || {
                    let sink = |stream: Stream| {
                        let sh = shared_pump.clone();
                        PipeSink::stream(move |chunk: &[u8]| {
                            let (lock, cvar) = &*sh;
                            let mut guard = lock_unpoisoned(lock);
                            guard.push_stream(stream, chunk, MAX_SESSION_BUF_BYTES);
                            cvar.notify_all();
                        })
                    };
                    let (mut stdout_sink, mut stderr_sink) =
                        (sink(Stream::Stdout), sink(Stream::Stderr));
                    let mut on_exit = {
                        let sh = shared_pump.clone();
                        move |code: i32| {
                            let (lock, cvar) = &*sh;
                            let mut guard = lock_unpoisoned(lock);
                            guard.main_exit = Some(code);
                            cvar.notify_all();
                        }
                    };
                    let mut on_stdout_eof = {
                        let sh = shared_pump.clone();
                        move || {
                            let (lock, cvar) = &*sh;
                            let mut guard = lock_unpoisoned(lock);
                            guard.end_stream(Stream::Stdout);
                            cvar.notify_all();
                        }
                    };
                    let mut on_stderr_eof = {
                        let sh = shared_pump.clone();
                        move || {
                            let (lock, cvar) = &*sh;
                            let mut guard = lock_unpoisoned(lock);
                            guard.end_stream(Stream::Stderr);
                            cvar.notify_all();
                        }
                    };

                    let outcome = child.drive(
                        ChildMode::Session,
                        &mut stdout_sink,
                        &mut stderr_sink,
                        None,
                        (&abort_pump, Some(&event_pump)),
                        ChildHooks {
                            on_primary_exit: Some(&mut on_exit),
                            on_stdout_eof: Some(&mut on_stdout_eof),
                            on_stderr_eof: Some(&mut on_stderr_eof),
                        },
                    );
                    drop(child);

                    let (lock, cvar) = &*shared_pump;
                    let mut guard = lock_unpoisoned(lock);
                    // `drive` returns once every process of the job is gone and both pipes are
                    // drained, so this is the first moment the session may be called exited.
                    guard.exited = true;
                    guard.exit_code = guard.main_exit.or(Some(outcome.exit_code));
                    guard.job = None;
                    guard.end_both_streams();
                    cvar.notify_all();
                });
                (pid, Some(job), Some(stdin_h), pump_thread)
            }
            SessionLaunch::Plan(plan_cmd) => {
                // Validate compound syntax upfront so malformed scripts error immediately before registering.
                shell::plan::validate_script(&plan_cmd)?;
                let shared_pump = shared.clone();
                let abort_pump = abort_flag.clone();
                let event_pump = shutdown_event.clone();
                let jobs_pump = active_jobs.clone();
                let cwd_pump = resolved_cwd.clone();
                let root_pump = clean_root.clone();
                let policy_pump = self.remote_policy;
                let env_pump = env.clone();
                let pump_thread = thread::spawn(move || {
                    let sh_live = shared_pump.clone();
                    let live_sink: shell::plan::LiveOutputFn =
                        Arc::new(move |chunk: &[u8], err| {
                            let (lock, cvar) = &*sh_live;
                            let mut guard = lock_unpoisoned(lock);
                            let stream = if err { Stream::Stderr } else { Stream::Stdout };
                            guard.push_stream(stream, chunk, MAX_SESSION_BUF_BYTES);
                            cvar.notify_all();
                        });
                    let sess_rt = shell::plan::SessionRuntime {
                        live_sink,
                        active_jobs: jobs_pump,
                        shutdown_event: event_pump,
                    };
                    let code = shell::plan::run_plan_in_session(
                        &plan_cmd,
                        cwd_pump,
                        env_pump,
                        root_pump,
                        policy_pump,
                        abort_pump,
                        sess_rt,
                    );
                    let (lock, cvar) = &*shared_pump;
                    let mut guard = lock_unpoisoned(lock);
                    guard.exited = true;
                    guard.exit_code = Some(code);
                    guard.end_both_streams();
                    cvar.notify_all();
                });
                (0u32, None, None, pump_thread)
            }
        };

        let is_restart = reuse_id.is_some();
        let id = reuse_id
            .unwrap_or_else(|| format!("s{}", self.next_id.fetch_add(1, Ordering::Relaxed)));
        let session = Session {
            pid,
            target_label,
            job,
            active_jobs,
            stdin_write: Arc::new(Mutex::new(stdin_opt.map(|handle| SessionInput {
                handle,
                shutdown_event: shutdown_event.clone(),
                stdin_desynced: None,
                failure: "",
            }))),
            shared: shared.clone(),
            abort_flag,
            shutdown_event,
            pump_thread: Some(pump_thread),
            adopted: None,
            orig_cmd: cmd.to_string(),
            orig_cwd: cwd.map(str::to_string),
            orig_target: target.map(str::to_string),
            orig_root: root.map(Path::to_path_buf),
        };

        // Reserve the initial consumer turn BEFORE exposing the session in `self.sessions`
        // so concurrent `read`/`write` calls queue behind `start`'s initial wait.
        let initial_consumer = reserve_initial_consumer_turn(&shared);

        // Register session BEFORE `wait_for` so concurrent list/drop/capacity checks see it.
        let mut reaped_for_cap = Vec::new();
        let rejected_session: Option<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            if guard.len() >= self.max_sessions {
                reaped_for_cap = Self::reap_exited_locked(&mut guard);
            }
            if guard.len() >= self.max_sessions {
                Some(session)
            } else {
                guard.insert(id.clone(), session);
                None
            }
        };
        for old_sess in reaped_for_cap {
            shutdown_session(old_sess, CloseReason::Reaped);
        }
        if let Some(rejected) = rejected_session {
            drop(initial_consumer);
            shutdown_session(rejected, CloseReason::Killed);
            return Err(format!(
                "maximum active sessions ({}) reached; kill or wait for an existing session first",
                self.max_sessions
            ));
        }

        // Start the initial wait budget AFTER registration so spawn/validation/probe latency
        // never eats into `timeout_ms` (keep `t0` for the total elapsed footer).
        // Hold `initial_consumer` across cancellation kills so no queued writer wakes before
        // `CloseReason::Killed` is recorded.
        let wait_t0 = Instant::now();
        let wait_outcome = if let Some(spec) = wait_spec.as_ref() {
            let cap_ms = timeout_ms
                .unwrap_or(10_000)
                .clamp(50, MAX_REQUESTED_WAIT_MS);
            let deadline = wait_t0 + Duration::from_millis(cap_ms);
            wait_for_session_condition_deadline(&shared, spec, deadline, None, cancel, true)
        } else {
            let cap_ms = timeout_ms.unwrap_or(50).min(5_000);
            let deadline = wait_t0 + Duration::from_millis(cap_ms);
            wait_until_output_or_exit_deadline(&shared, deadline, cap_ms > 0, cancel, true)
        };
        let (initial_output, exited, exit_code, matched) = match wait_outcome {
            WaitOutcome::Cancelled => {
                let _ = self.kill(&id);
                drop(initial_consumer);
                return Err("session request cancelled".to_string());
            }
            WaitOutcome::Closed(reason) => {
                drop(initial_consumer);
                return Err(reason.error_message(&id));
            }
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => {
                drop(initial_consumer);
                (text, exited, exit_code, matched)
            }
        };

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            &id,
            Some(pid),
            exited,
            exit_code,
            wait_for.is_some() && !matched,
            &shared,
        );
        let verb = if is_restart { "restarted" } else { "started" };
        let header = format!("session {id} {verb} (pid {pid})\n");
        let footer = format!("[{ms}ms · session {id} · {status}]");
        Ok(assemble_capped_session_output(
            &header,
            initial_output,
            &footer,
            max_output_bytes,
        ))
    }

    #[cfg(test)]
    pub fn read_opts(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.read_opts_cancel(id, wait_ms, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn read_opts_cancel(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.read_opts_cancel_cap(id, wait_ms, wait_for, timeout_ms, cancel, None)
    }

    #[cfg(test)]
    pub fn read_opts_cancel_cap(
        &self,
        id: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        self.read_with_opts_cancel(
            id,
            SessionReadOpts {
                wait_ms,
                wait_for,
                timeout_ms,
                peek: false,
                tail_lines: None,
                max_output_bytes,
                match_pattern: None,
                exclude_pattern: None,
            },
            cancel,
        )
    }

    pub fn read_with_opts_cancel(
        &self,
        id: &str,
        opts: SessionReadOpts<'_>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match opts.wait_for {
            Some(pattern) => Some(self.parse_wait_for_cached(pattern)?),
            None => None,
        };
        let match_re = match opts.match_pattern {
            Some(pat) if !pat.is_empty() => Some(build_regex_matcher(pat)?),
            _ => None,
        };
        let exclude_re = match opts.exclude_pattern {
            Some(pat) if !pat.is_empty() => Some(build_regex_matcher(pat)?),
            _ => None,
        };
        let shared = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard.get(id).ok_or_else(|| unknown_session(id))?;
            sess.shared.clone()
        };
        lock_unpoisoned(&shared.0).last_read = Some(Instant::now());

        let drain = !opts.peek;
        let cap_ms = if wait_spec.is_some() {
            opts.timeout_ms
                .or(opts.wait_ms)
                .unwrap_or(10_000)
                .clamp(50, MAX_REQUESTED_WAIT_MS)
        } else {
            opts.wait_ms
                .or(opts.timeout_ms)
                .unwrap_or(0)
                .min(MAX_REQUESTED_WAIT_MS)
        };
        let admission_deadline = t0 + Duration::from_millis(cap_ms);
        let consumer = if drain {
            match acquire_consumer_turn(&shared, admission_deadline, cancel) {
                ConsumerAcquire::Cancelled => return Err("session request cancelled".to_string()),
                ConsumerAcquire::Closing(reason) => return Err(reason.error_message(id)),
                ConsumerAcquire::TimedOut { exited, exit_code } => {
                    let ms = t0.elapsed().as_millis();
                    let status =
                        format_session_status(id, None, exited, exit_code, false, &shared);
                    return Ok(format!(
                        "[{ms}ms · session {id} · {status} · busy — another read/write is consuming output; retry]"
                    ));
                }
                ConsumerAcquire::Acquired(guard) => Some(guard),
            }
        } else {
            None
        };

        // Admission and output wait have separate budgets: time spent queued behind another
        // consumer never eats this read's own wait.
        let wait_deadline = Instant::now() + Duration::from_millis(cap_ms);
        let (outcome, settle_note) = if let Some(spec) = wait_spec.as_ref() {
            let outcome = wait_for_session_condition_deadline(
                &shared,
                spec,
                wait_deadline,
                None,
                cancel,
                drain,
            );
            (outcome, None)
        } else if drain && opts.wait_ms.is_none() && opts.timeout_ms.is_none() {
            wait_until_settled(&shared, 2_000, 250, 5_000, cancel)
        } else {
            let outcome = wait_until_output_or_exit_deadline(
                &shared,
                wait_deadline,
                cap_ms > 0,
                cancel,
                drain,
            );
            (outcome, None)
        };
        drop(consumer);
        let (text, exited, exit_code, matched) = match outcome {
            WaitOutcome::Cancelled => return Err("session request cancelled".to_string()),
            WaitOutcome::Closed(reason) => return Err(reason.error_message(id)),
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => (text, exited, exit_code, matched),
        };

        let text = if match_re.is_some() || exclude_re.is_some() {
            filter_session_lines(
                &output::strip_ansi(&text),
                match_re.as_ref(),
                exclude_re.as_ref(),
            )
        } else {
            text
        };
        let text = if let Some(n) = opts.tail_lines {
            tail_last_lines(&output::strip_ansi(&text), n)
        } else {
            text
        };

        let ms = t0.elapsed().as_millis();
        let mut status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            opts.wait_for.is_some() && !matched,
            &shared,
        );
        if !exited {
            if let Some(note) = settle_note {
                status.push_str(" · ");
                status.push_str(note);
            }
        }
        let footer = format!("[{ms}ms · session {id} · {status}]");
        Ok(assemble_capped_session_output(
            "",
            text,
            &footer,
            opts.max_output_bytes,
        ))
    }

    #[cfg(test)]
    pub fn write(&self, id: &str, input: &str) -> Result<String, String> {
        self.write_opts_cancel(id, input, None, None, None, None)
    }

    #[cfg(test)]
    pub fn write_opts(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
    ) -> Result<String, String> {
        self.write_opts_cancel(id, input, wait_ms, wait_for, timeout_ms, None)
    }

    #[cfg(test)]
    pub fn write_opts_cancel(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
    ) -> Result<String, String> {
        self.write_opts_cancel_cap(id, input, wait_ms, wait_for, timeout_ms, cancel, None)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn write_opts_cancel_cap(
        &self,
        id: &str,
        input: &str,
        wait_ms: Option<u64>,
        wait_for: Option<&str>,
        timeout_ms: Option<u64>,
        cancel: Option<&AtomicBool>,
        max_output_bytes: Option<usize>,
    ) -> Result<String, String> {
        let t0 = Instant::now();
        let wait_spec = match wait_for {
            Some(pattern) => Some(self.parse_wait_for_cached(pattern)?),
            None => None,
        };
        let (stdin_arc, shared) = {
            let guard = lock_unpoisoned(&self.sessions);
            let sess = guard
                .get(id)
                .ok_or_else(|| unknown_session(id))?;
            (sess.stdin_write.clone(), sess.shared.clone())
        };
        // Reject an already broken input stream before queueing for output. The
        // writer checks again under exclusive ownership after admission.
        if let Ok(writer) = stdin_arc.try_lock() {
            if let Some(stdin) = writer.as_ref() {
                stdin.ensure_writable(id)?;
            }
        }
        let stall_timeout = match timeout_ms {
            Some(0) | None => Duration::from_millis(STDIN_STALL_MS),
            Some(ms) => Duration::from_millis(ms.min(STDIN_STALL_MS)),
        };

        // Fire-and-forget write (no wait_for/wait_ms/timeout_ms): bypass the output consumer
        // queue so a caller can send stdin to wake a concurrently blocked `read(wait_for)`.
        if wait_for.is_none() && wait_ms.is_none() && timeout_ms.is_none() {
            write_session_input(
                id,
                input,
                &stdin_arc,
                &shared,
                (t0 + stall_timeout, STDIN_STALL_MS),
                stall_timeout,
                cancel,
            )?;
            let ms = t0.elapsed().as_millis();
            return Ok(output::cap_strict_envelope(
                format!(
                    "wrote {} bytes to session {id}\n[{ms}ms · session {id} · wrote {} bytes]",
                    input.len(),
                    input.len()
                ),
                resolve_session_cap(max_output_bytes),
            ));
        }

        let cap_ms = if wait_spec.is_some() {
            timeout_ms
                .or(wait_ms)
                .unwrap_or(10_000)
                .clamp(50, MAX_REQUESTED_WAIT_MS)
        } else {
            wait_ms
                .or(timeout_ms)
                .unwrap_or(200)
                .min(MAX_REQUESTED_WAIT_MS)
        };
        let admission_deadline = t0 + Duration::from_millis(cap_ms);

        let _consumer = match acquire_consumer_turn(&shared, admission_deadline, cancel) {
            ConsumerAcquire::Cancelled => return Err("session request cancelled".to_string()),
            ConsumerAcquire::Closing(reason) => return Err(reason.error_message(id)),
            ConsumerAcquire::TimedOut { .. } => return Err(write_busy(id, cap_ms)),
            ConsumerAcquire::Acquired(guard) => guard,
        };

        let start_cursor = write_session_input(
            id,
            input,
            &stdin_arc,
            &shared,
            (admission_deadline, cap_ms),
            stall_timeout,
            cancel,
        )?;

        let wait_deadline = Instant::now() + Duration::from_millis(cap_ms);
        let wait_outcome = if let Some(spec) = wait_spec.as_ref() {
            wait_for_session_condition_deadline(
                &shared,
                spec,
                wait_deadline,
                Some(start_cursor),
                cancel,
                true,
            )
        } else {
            wait_until_output_or_exit_deadline(&shared, wait_deadline, cap_ms > 0, cancel, true)
        };
        let (text, exited, exit_code, matched) = match wait_outcome {
            WaitOutcome::Cancelled => return Err("session request cancelled".to_string()),
            WaitOutcome::Closed(reason) => return Err(reason.error_message(id)),
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => (text, exited, exit_code, matched),
        };

        let ms = t0.elapsed().as_millis();
        let status = format_session_status(
            id,
            None,
            exited,
            exit_code,
            wait_for.is_some() && !matched,
            &shared,
        );
        let footer = format!("[{ms}ms · session {id} · {status}]");
        Ok(assemble_capped_session_output(
            "",
            text,
            &footer,
            max_output_bytes,
        ))
    }

    pub fn kill(&self, id: &str) -> Result<String, String> {
        self.kill_cap(id, None)
    }

    pub fn kill_cap(&self, id: &str, max_output_bytes: Option<usize>) -> Result<String, String> {
        let t0 = Instant::now();
        let sess = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard
                .remove(id)
                .ok_or_else(|| unknown_session(id))?
        };

        let pid = sess.pid;
        let shared = sess.shared.clone();
        let job = sess.job.clone();
        shutdown_session(sess, CloseReason::Killed);
        let left = job
            .as_deref()
            .and_then(runner_win::active_process_count)
            .unwrap_or(0);
        let left_note = match left {
            0 => String::new(),
            n => format!(" · {n} process(es) still ending"),
        };

        let tail = {
            let (lock, _) = &*shared;
            let mut guard = lock_unpoisoned(lock);
            guard.drain_string()
        };
        let ms = t0.elapsed().as_millis();
        let footer =
            format!("session {id} (pid {pid}) killed\n[{ms}ms · session {id} killed{left_note}]");
        Ok(assemble_capped_session_output(
            "",
            tail,
            &footer,
            max_output_bytes,
        ))
    }
}

pub struct SessionReadOpts<'a> {
    pub wait_ms: Option<u64>,
    pub wait_for: Option<&'a str>,
    pub timeout_ms: Option<u64>,
    pub peek: bool,
    pub tail_lines: Option<usize>,
    pub max_output_bytes: Option<usize>,
    pub match_pattern: Option<&'a str>,
    pub exclude_pattern: Option<&'a str>,
}

fn filter_session_lines(
    text: &str,
    match_re: Option<&RegexMatcher>,
    exclude_re: Option<&RegexMatcher>,
) -> String {
    if text.is_empty() {
        return String::new();
    }
    let had_trailing_nl = text.ends_with('\n');
    let kept: Vec<&str> = text
        .lines()
        .filter(|line| {
            let b = line.as_bytes();
            if let Some(m) = match_re {
                if !m.is_match(b).unwrap_or(false) {
                    return false;
                }
            }
            if let Some(ex) = exclude_re {
                if ex.is_match(b).unwrap_or(false) {
                    return false;
                }
            }
            true
        })
        .collect();
    if kept.is_empty() {
        return String::new();
    }
    let mut out = kept.join("\n");
    if had_trailing_nl {
        out.push('\n');
    }
    out
}

fn tail_last_lines(text: &str, max_lines: usize) -> String {
    if max_lines == 0 || text.is_empty() {
        return String::new();
    }
    let had_trailing_nl = text.ends_with('\n');
    let lines: Vec<&str> = text.lines().collect();
    if lines.len() <= max_lines {
        return text.to_string();
    }
    let mut out = lines[lines.len() - max_lines..].join("\n");
    if had_trailing_nl {
        out.push('\n');
    }
    out
}

fn resolve_session_cap(max_output_bytes: Option<usize>) -> usize {
    max_output_bytes
        .unwrap_or_else(|| output::configured_max_output_bytes(output::DEFAULT_RUN_MAX_OUTPUT_BYTES))
}

fn assemble_capped_session_output(
    header: &str,
    body: String,
    footer: &str,
    max_output_bytes: Option<usize>,
) -> String {
    let body = if output::redaction_enabled() {
        output::redact_secrets(&body)
    } else {
        body
    };
    let max_bytes = resolve_session_cap(max_output_bytes);
    if max_bytes == 0 {
        let clean_body = output::cap_strict_envelope(body, 0);
        let mut out = String::from(header);
        if !clean_body.is_empty() {
            out.push_str(&clean_body);
            if !out.ends_with('\n') {
                out.push('\n');
            }
        }
        out.push_str(footer);
        return out;
    }
    let overhead = header.len() + footer.len() + 2;
    let clean_body = if max_bytes > overhead && !body.is_empty() {
        cap_session_body(body, max_bytes, overhead, header, footer)
    } else {
        // Tiny budget: do not waste work or spill a body that cannot fit alongside header/footer.
        String::new()
    };
    let mut out = String::from(header);
    if !clean_body.is_empty() {
        out.push_str(&clean_body);
        if !out.ends_with('\n') {
            out.push('\n');
        }
    }
    out.push_str(footer);
    output::cap_strict_envelope(out, max_bytes)
}

/// Caps the body to what header and footer leave of both the raw and the JSON-escaped budget, so
/// the final envelope guard never has to cut the status footer.
fn cap_session_body(
    body: String,
    max_bytes: usize,
    overhead: usize,
    header: &str,
    footer: &str,
) -> String {
    let body_budget = max_bytes - overhead;
    let Some(wire_cap) = output::antigravity_wire_cap(max_bytes) else {
        return output::cap_mcp_output(body, body_budget);
    };
    let overhead_wire = output::json_escaped_len(header) + output::json_escaped_len(footer) + 4;
    let body_wire = wire_cap.saturating_sub(overhead_wire);
    if output::json_escaped_len(&body) <= body_wire {
        return output::cap_mcp_output(body, body_budget);
    }
    output::with_shared_spill(|| {
        output::enforce_wire_budget(body_budget, body_wire, |b| {
            output::cap_mcp_output(body.clone(), b)
        })
    })
}

fn format_session_status(
    id: &str,
    pid: Option<u32>,
    exited: bool,
    exit_code: Option<i32>,
    wait_for_timed_out: bool,
    shared: &(Mutex<SessionOutputState>, Condvar),
) -> String {
    if exited {
        return format!("exited {}", exit_code.unwrap_or(1));
    }
    let mut status = match pid {
        Some(p) => format!("pid {p}"),
        None => "running".to_string(),
    };
    if let Some(note) = lock_unpoisoned(&shared.0).unfinished_note() {
        status.push_str(" · ");
        status.push_str(&note);
    }
    if wait_for_timed_out {
        status.push_str(&format!(
            " · wait_for timed out — session still running; call session(action=\"kill\", id=\"{id}\") to stop"
        ));
    }
    status
}

fn parse_wait_for(wait_for: &str) -> Result<WaitForSpec, String> {
    if wait_for == WAIT_FOR_EXIT {
        return Ok(WaitForSpec::Exit);
    }
    if let Some(port_str) = wait_for.strip_prefix("port:") {
        let port: u16 = port_str
            .trim()
            .parse()
            .map_err(|_| format!("invalid port in wait_for '{wait_for}'"))?;
        if port == 0 {
            return Err("invalid port 0 in wait_for".to_string());
        }
        return Ok(WaitForSpec::Port(port));
    }
    Ok(WaitForSpec::Regex(Arc::new(build_regex_matcher(wait_for)?)))
}

fn build_regex_matcher(wait_for: &str) -> Result<RegexMatcher, String> {
    RegexMatcherBuilder::new()
        .multi_line(true)
        .crlf(true)
        // Clearing `line_terminator` AFTER `crlf(true)` keeps CRLF-aware `^`/`$` anchors while
        // allowing `\r?\n`, `\r\n`, `\n`, and multi-line `wait_for` regexes on raw session output.
        .line_terminator(None)
        .size_limit(2 * 1024 * 1024)
        .dfa_size_limit(2 * 1024 * 1024)
        .build(wait_for)
        .map_err(|e| format!("invalid wait_for regex '{wait_for}': {e}"))
}

/// Whether a compiled `wait_for` regex may consume `\n` (and so needs the wider multi-line scan
/// window).
fn regex_can_match_newline(matcher: &RegexMatcher) -> bool {
    matcher
        .non_matching_bytes()
        .is_none_or(|set| !set.contains(b'\n'))
}

fn is_cancelled(cancel: Option<&AtomicBool>) -> bool {
    cancel.is_some_and(|c| c.load(Ordering::Relaxed))
}

fn drain_eof_grace<'a>(
    mut guard: std::sync::MutexGuard<'a, SessionOutputState>,
    cvar: &Condvar,
    cancel: Option<&AtomicBool>,
) -> std::sync::MutexGuard<'a, SessionOutputState> {
    if guard.exited
        && !(guard.stdout_eof && guard.stderr_eof)
        && !guard.is_closing()
        && !is_cancelled(cancel)
    {
        let drain_dl = Instant::now() + Duration::from_millis(EOF_DRAIN_GRACE_MS);
        while !(guard.stdout_eof && guard.stderr_eof)
            && !guard.is_closing()
            && !is_cancelled(cancel)
        {
            let now = Instant::now();
            if now >= drain_dl {
                break;
            }
            let (ng, wr) = wait_timeout_unpoisoned(cvar, guard, drain_dl.duration_since(now));
            guard = ng;
            if wr.timed_out() {
                break;
            }
        }
    }
    guard
}

/// Final drain shared by every wait path: a kill or cancel leaves the buffer untouched (the
/// tail belongs to `kill` / the next consumer); otherwise drains it as this consumer's output.
fn finish_wait(
    mut guard: MutexGuard<'_, SessionOutputState>,
    cancel: Option<&AtomicBool>,
    matched: bool,
    drain: bool,
) -> WaitOutcome {
    if guard.is_closing() {
        return WaitOutcome::Closed(guard.close_reason);
    }
    if is_cancelled(cancel) {
        return WaitOutcome::Cancelled;
    }
    let text = if drain {
        guard.drain_string()
    } else {
        guard.history_string()
    };
    WaitOutcome::Done {
        text,
        exited: guard.exited,
        exit_code: guard.exit_code,
        matched,
    }
}

/// [`finish_wait`] for reads that return at once: reports the exit only after both output pipes
/// drained, so late bytes stay available to the next read instead of being cut off.
fn finish_wait_instant(
    guard: MutexGuard<'_, SessionOutputState>,
    cancel: Option<&AtomicBool>,
    drain: bool,
) -> WaitOutcome {
    let fully_done = guard.is_fully_finished();
    match finish_wait(guard, cancel, true, drain) {
        WaitOutcome::Done { text, .. } if !fully_done => WaitOutcome::Done {
            text,
            exited: false,
            exit_code: None,
            matched: true,
        },
        outcome => outcome,
    }
}

fn wait_until_output_or_exit_deadline(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    deadline: Instant,
    allow_wait: bool,
    cancel: Option<&AtomicBool>,
    drain: bool,
) -> WaitOutcome {
    let pref = crate::encoding::fallback_preference_from_env_map(None);
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if !allow_wait {
        // Instant read (`wait_ms: 0`): never block on EOF_DRAIN_GRACE_MS.
        return finish_wait_instant(guard, cancel, drain);
    }
    let needs_wait = |g: &SessionOutputState| {
        if drain {
            !g.has_drainable_output(pref)
        } else {
            !g.has_drainable_output(pref) && g.recent_history.is_empty()
        }
    };
    while needs_wait(&guard)
        && !guard.is_fully_finished()
        && !guard.is_closing()
        && !is_cancelled(cancel)
    {
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        let step = if cancel.is_some() {
            deadline.duration_since(now).min(Duration::from_millis(25))
        } else {
            deadline.duration_since(now)
        };
        let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
        guard = ng;
    }
    let guard = drain_eof_grace(guard, cvar, cancel);
    finish_wait(guard, cancel, true, drain)
}

/// Default adaptive wait for bare `session(action="read")` calls:
/// - Returns immediately (`0 ms`) if drainable unread bytes or full completion are already buffered.
/// - Otherwise waits up to `first_byte_cap_ms` for the first drainable byte or completion.
/// - Once bytes arrive, coalesces output until `idle_ms` of quiet, `total_cap_ms`, or completion.
fn wait_until_settled(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    first_byte_cap_ms: u64,
    idle_ms: u64,
    total_cap_ms: u64,
    cancel: Option<&AtomicBool>,
) -> (WaitOutcome, Option<&'static str>) {
    let pref = crate::encoding::fallback_preference_from_env_map(None);
    let (lock, cvar) = &**shared;
    let mut guard = lock_unpoisoned(lock);
    if guard.has_drainable_output(pref) || guard.is_fully_finished() {
        let fully_done = guard.is_fully_finished();
        let note = if fully_done { None } else { Some("settled") };
        return (finish_wait_instant(guard, cancel, true), note);
    }

    let t0 = Instant::now();
    let first_deadline = t0 + Duration::from_millis(first_byte_cap_ms);
    let total_deadline = t0 + Duration::from_millis(total_cap_ms);

    while !guard.has_drainable_output(pref)
        && !guard.is_fully_finished()
        && !guard.is_closing()
        && !is_cancelled(cancel)
    {
        let now = Instant::now();
        if now >= first_deadline {
            break;
        }
        let step = first_deadline
            .duration_since(now)
            .min(Duration::from_millis(25));
        let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
        guard = ng;
    }

    let mut settled_note: Option<&'static str> = if !guard.has_drainable_output(pref) {
        Some("settled 0B")
    } else {
        Some("settled 250ms idle")
    };

    if guard.has_drainable_output(pref)
        && !guard.is_fully_finished()
        && !guard.is_closing()
        && !is_cancelled(cancel)
    {
        let mut last_gen = guard.generation;
        let mut last_change = Instant::now();
        let idle_dur = Duration::from_millis(idle_ms);
        loop {
            if guard.is_fully_finished() || guard.is_closing() || is_cancelled(cancel) {
                break;
            }
            if guard.generation != last_gen {
                last_gen = guard.generation;
                last_change = Instant::now();
            }
            let now = Instant::now();
            if now >= total_deadline {
                settled_note = Some("still producing");
                break;
            }
            let since_change = now.saturating_duration_since(last_change);
            if since_change >= idle_dur {
                settled_note = Some("settled 250ms idle");
                break;
            }
            let rem_idle = idle_dur - since_change;
            let rem_total = total_deadline.saturating_duration_since(now);
            let step = rem_idle.min(rem_total).min(Duration::from_millis(25));
            let (ng, _) = wait_timeout_unpoisoned(cvar, guard, step);
            guard = ng;
        }
    }

    let guard = drain_eof_grace(guard, cvar, cancel);
    let note = if guard.exited { None } else { settled_note };
    (finish_wait(guard, cancel, true, true), note)
}

fn next_utf8_char_boundary(bytes: &[u8], pos: usize) -> usize {
    if pos >= bytes.len() {
        return bytes.len();
    }
    let mut next = pos + 1;
    while next < bytes.len() && (bytes[next] & 0b1100_0000) == 0b1000_0000 {
        next += 1;
    }
    next
}

fn decode_window_with_boundary(
    raw: Vec<u8>,
    raw_split: Option<usize>,
    pref: crate::encoding::FallbackPreference,
) -> (String, Option<usize>) {
    use crate::encoding::{self, FallbackPreference, SourceEncoding};
    let Some(split) = raw_split else {
        return (encoding::decode_vec_smart(raw, pref, true).text, None);
    };
    let split = split.min(raw.len());
    let utf8 = |text: String| {
        let mut boundary = split.min(text.len());
        while !text.is_char_boundary(boundary) {
            boundary -= 1;
        }
        (text, Some(boundary))
    };
    let explicit_utf16 =
        matches!(pref, FallbackPreference::Explicit(enc) if encoding::is_utf16_encoding(enc));
    let raw = if explicit_utf16 {
        raw
    } else {
        match String::from_utf8(raw) {
            Ok(text) => return utf8(text),
            Err(err) => {
                let invalid = err.utf8_error();
                let mut bytes = err.into_bytes();
                if invalid.error_len().is_none() {
                    let end = invalid.valid_up_to();
                    let suffix = bytes.split_off(end);
                    let (mut text, mut boundary) =
                        utf8(String::from_utf8(bytes).expect("validated UTF-8 prefix"));
                    let (tail, source) =
                        encoding::decode_bytes_smart_with_encoding(&suffix, pref, true);
                    if let (SourceEncoding::Codepage(enc), 0) = (source, tail.invalid_sequences) {
                        if split > end {
                            let prefix = &suffix[..split - end];
                            boundary = Some(end + decoded_prefix_len(enc, prefix));
                        }
                        text.push_str(&tail.text);
                    }
                    return (text, boundary);
                }
                bytes
            }
        }
    };

    let (full, source) = encoding::decode_bytes_smart_with_encoding(&raw, pref, true);
    let (enc, skip) = match source {
        SourceEncoding::Utf8 => (encoding_rs::UTF_8, 0),
        SourceEncoding::Codepage(enc) => (enc, 0),
        SourceEncoding::Utf16Le { bom } => (encoding_rs::UTF_16LE, usize::from(bom) * 2),
        SourceEncoding::Utf16Be { bom } => (encoding_rs::UTF_16BE, usize::from(bom) * 2),
    };
    let prefix = &raw[skip.min(split)..split];
    (full.text, Some(decoded_prefix_len(enc, prefix)))
}

fn decoded_prefix_len(enc: &'static encoding_rs::Encoding, prefix: &[u8]) -> usize {
    let mut decoder = enc.new_decoder_without_bom_handling();
    let capacity = decoder
        .max_utf8_buffer_length(prefix.len())
        .expect("bounded session snapshot");
    let mut decoded = String::with_capacity(capacity);
    let (_, read, _) = decoder.decode_to_string(prefix, &mut decoded, false);
    debug_assert_eq!(read, prefix.len());
    decoded.len()
}

#[cfg(test)]
fn regex_matches_with_min_pos_counted(
    matcher: &RegexMatcher,
    haystack: &[u8],
    search_from: usize,
    min_new_pos: Option<usize>,
    find_at_calls: &mut usize,
) -> bool {
    regex_matches_with_min_pos(matcher, haystack, search_from, min_new_pos, || {
        *find_at_calls += 1;
        true
    })
}

fn regex_matches_with_min_pos(
    matcher: &RegexMatcher,
    haystack: &[u8],
    search_from: usize,
    min_new_pos: Option<usize>,
    mut can_probe: impl FnMut() -> bool,
) -> bool {
    let Some(min_pos) = min_new_pos else {
        return if search_from == 0 {
            matcher.is_match(haystack).unwrap_or(false)
        } else {
            can_probe() && matcher.find_at(haystack, search_from).ok().flatten().is_some()
        };
    };
    let mut window_floor = search_from.max(min_pos.saturating_sub(REGEX_SCAN_OVERLAP_BYTES));
    while window_floor > search_from
        && window_floor < haystack.len()
        && (haystack[window_floor] & 0b1100_0000) == 0b1000_0000
    {
        window_floor -= 1;
    }
    let mut pos = search_from;
    while pos <= haystack.len() && can_probe() {
        let Ok(Some(m)) = matcher.find_at(haystack, pos) else {
            return false;
        };
        let covers_new = if m.start() == m.end() {
            m.start() >= min_pos
        } else {
            m.end() > min_pos
        };
        if covers_new {
            return true;
        }
        if m.start() >= haystack.len() {
            return false;
        }
        let next_pos = next_utf8_char_boundary(haystack, m.start()).max(window_floor);
        if next_pos <= pos {
            return false;
        }
        pos = next_pos;
    }
    false
}

fn matches_with_prev_byte(matcher: &RegexMatcher, text: &str, prev_byte: u8) -> bool {
    if prev_byte == b'\n' {
        matcher.is_match(text.as_bytes()).unwrap_or(false)
    } else {
        let mut guarded = Vec::with_capacity(text.len() + 1);
        guarded.push(prev_byte);
        guarded.extend_from_slice(text.as_bytes());
        matcher.find_at(&guarded, 1).ok().flatten().is_some()
    }
}

#[cfg(test)]
fn wait_for_session_condition(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    cap_ms: u64,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
) -> (String, bool, Option<i32>, bool) {
    wait_for_session_condition_ex(shared, spec, cap_ms, start_cursor, cancel, true)
}

#[cfg(test)]
fn wait_for_session_condition_ex(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    cap_ms: u64,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
    drain: bool,
) -> (String, bool, Option<i32>, bool) {
    let deadline = Instant::now() + Duration::from_millis(cap_ms);
    match wait_for_session_condition_deadline(shared, spec, deadline, start_cursor, cancel, drain) {
        WaitOutcome::Done {
            text,
            exited,
            exit_code,
            matched,
        } => (text, exited, exit_code, matched),
        WaitOutcome::Cancelled | WaitOutcome::Closed(_) => {
            let guard = lock_unpoisoned(&shared.0);
            (String::new(), guard.exited, guard.exit_code, false)
        }
    }
}

#[cfg(test)]
fn wait_until_output_or_exit_ex(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    wait_ms: u64,
    cancel: Option<&AtomicBool>,
    drain: bool,
) -> (String, bool, Option<i32>, bool) {
    let deadline = Instant::now() + Duration::from_millis(wait_ms);
    match wait_until_output_or_exit_deadline(shared, deadline, wait_ms > 0, cancel, drain) {
        WaitOutcome::Done {
            text,
            exited,
            exit_code,
            matched,
        } => (text, exited, exit_code, matched),
        WaitOutcome::Cancelled | WaitOutcome::Closed(_) => {
            let guard = lock_unpoisoned(&shared.0);
            (String::new(), guard.exited, guard.exit_code, false)
        }
    }
}

fn wait_for_session_condition_deadline(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    deadline: Instant,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
    drain: bool,
) -> WaitOutcome {
    wait_for_session_condition_inner(shared, spec, deadline, start_cursor, cancel, drain, None)
}

fn wait_for_session_condition_inner(
    shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
    spec: &WaitForSpec,
    deadline: Instant,
    start_cursor: Option<u64>,
    cancel: Option<&AtomicBool>,
    drain: bool,
    after_snapshot_hook: Option<&dyn Fn()>,
) -> WaitOutcome {
    let (lock, cvar) = &**shared;

    match spec {
        WaitForSpec::Exit => {
            let mut guard = lock_unpoisoned(lock);
            while !guard.is_fully_finished() && !guard.is_closing() && !is_cancelled(cancel) {
                let left = deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    break;
                }
                let step = match cancel {
                    Some(_) => left.min(Duration::from_millis(25)),
                    None => left,
                };
                guard = wait_timeout_unpoisoned(cvar, guard, step).0;
            }
            let finished = guard.is_fully_finished();
            finish_wait(guard, cancel, finished, drain)
        }
        WaitForSpec::Port(port) => {
            let addr_v4 = SocketAddr::from((Ipv4Addr::LOCALHOST, *port));
            let addr_v6 = SocketAddr::from((Ipv6Addr::LOCALHOST, *port));
            let mut connected = false;
            loop {
                if is_cancelled(cancel) {
                    return WaitOutcome::Cancelled;
                }
                {
                    let guard = lock_unpoisoned(lock);
                    if guard.is_closing() {
                        return WaitOutcome::Closed(guard.close_reason);
                    }
                    if guard.exited {
                        break;
                    }
                }
                let rem = deadline.saturating_duration_since(Instant::now());
                if rem.is_zero() {
                    break;
                }
                let probe_timeout = rem.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                let v4_ok = TcpStream::connect_timeout(&addr_v4, probe_timeout).is_ok();
                let v6_ok = if !v4_ok && !is_cancelled(cancel) {
                    let rem_v6 = deadline.saturating_duration_since(Instant::now());
                    let (exited, close_reason) = {
                        let g = lock_unpoisoned(lock);
                        (g.exited, g.close_reason)
                    };
                    if close_reason.is_closed() {
                        return WaitOutcome::Closed(close_reason);
                    }
                    if exited || rem_v6.is_zero() {
                        false
                    } else {
                        let t6 = rem_v6.min(Duration::from_millis(10)).max(Duration::from_millis(1));
                        TcpStream::connect_timeout(&addr_v6, t6).is_ok()
                    }
                } else {
                    false
                };
                if v4_ok || v6_ok {
                    let guard = lock_unpoisoned(lock);
                    if guard.is_closing() {
                        return WaitOutcome::Closed(guard.close_reason);
                    }
                    if !guard.exited {
                        connected = true;
                    }
                    break;
                }
                let now = Instant::now();
                if now >= deadline || is_cancelled(cancel) {
                    break;
                }
                let next_probe = (now + Duration::from_millis(25)).min(deadline);
                let mut guard = lock_unpoisoned(lock);
                while !guard.exited && !guard.is_closing() && !is_cancelled(cancel) {
                    let cur = Instant::now();
                    if cur >= next_probe {
                        break;
                    }
                    let (ng, wr) =
                        wait_timeout_unpoisoned(cvar, guard, next_probe.duration_since(cur));
                    guard = ng;
                    if wr.timed_out() {
                        break;
                    }
                }
                if guard.is_closing() {
                    return WaitOutcome::Closed(guard.close_reason);
                }
                if guard.exited || is_cancelled(cancel) || Instant::now() >= deadline {
                    break;
                }
            }
            let guard = lock_unpoisoned(lock);
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let mut guard = drain_eof_grace(guard, cvar, cancel);
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let text = if drain {
                guard.drain_string()
            } else {
                guard.history_string()
            };
            WaitOutcome::Done {
                text,
                exited: guard.exited,
                exit_code: guard.exit_code,
                matched: connected,
            }
        }
        WaitForSpec::Regex(matcher) => {
            let matched;
            let multiline = regex_can_match_newline(matcher);
            let mut guard = lock_unpoisoned(lock);
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if start_cursor.is_none() {
                let (hist, hist_prev_byte) = guard.wait_history_window();
                if !hist.is_empty() {
                    drop(guard);
                    let cleaned_hist = output::strip_ansi_only(&hist);
                    let hist_hit = matches_with_prev_byte(matcher, &cleaned_hist, hist_prev_byte);
                    guard = lock_unpoisoned(lock);
                    if guard.is_closing() {
                        return WaitOutcome::Closed(guard.close_reason);
                    }
                    if is_cancelled(cancel) {
                        return WaitOutcome::Cancelled;
                    }
                    if hist_hit {
                        let text = if drain {
                            guard.drain_string()
                        } else {
                            guard.history_string()
                        };
                        return WaitOutcome::Done {
                            text,
                            exited: guard.exited,
                            exit_code: guard.exit_code,
                            matched: true,
                        };
                    }
                }
            }
            // When `start_cursor` is Some (write + wait_for), allow lookback into pre-write overlap
            // while excluding complete pre-write markers via `raw_split` + `regex_matches_with_min_pos`.
            let floor_offset = if start_cursor.is_some() {
                guard.base_offset
            } else {
                guard.wait_history_since.max(guard.base_offset)
            };
            let mut scan_cursor = start_cursor
                .unwrap_or(guard.wait_history_since)
                .max(guard.base_offset);
            let mut last_gen: Option<u64> = None;
            loop {
                if guard.is_closing() {
                    return WaitOutcome::Closed(guard.close_reason);
                }
                if is_cancelled(cancel) {
                    return WaitOutcome::Cancelled;
                }
                if last_gen.is_some() && Instant::now() >= deadline {
                    matched = false;
                    break;
                }
                let current_gen = guard.generation;
                if last_gen != Some(current_gen) {
                    let (raw, window_start_offset, prev_byte, end_offset, snap_gen) =
                        guard.snapshot_window_raw_from(scan_cursor, floor_offset, multiline);
                    // For non-draining `peek(wait_for)`, a concurrent draining consumer may have
                    // emptied `buf` (including between chunks of a split marker, leaving
                    // `base_offset == scan_cursor` with no pre-drain overlap left in `buf`);
                    // also snapshot `recent_history` whenever `base_offset` moved past the
                    // desired lookback floor.
                    let overlap = if multiline {
                        REGEX_SCAN_MULTILINE_OVERLAP_BYTES
                    } else {
                        REGEX_SCAN_OVERLAP_BYTES
                    };
                    let desired_floor = scan_cursor
                        .saturating_sub(overlap as u64)
                        .max(guard.wait_history_since);
                    let peek_history = if !drain
                        && start_cursor.is_none()
                        && (raw.is_empty() || guard.base_offset > desired_floor)
                    {
                        Some(guard.wait_history_window())
                    } else {
                        None
                    };
                    last_gen = Some(snap_gen);
                    let has_peek_history = peek_history.as_ref().is_some_and(|(h, _)| !h.is_empty());
                    if !raw.is_empty() || has_peek_history {
                        drop(guard);
                        if let Some(hook) = after_snapshot_hook {
                            hook();
                        }
                        let mut is_hit = false;
                        if !raw.is_empty() {
                            let raw_split = start_cursor.map(|fixed_start| {
                                if fixed_start <= window_start_offset {
                                    0
                                } else {
                                    (fixed_start - window_start_offset).min(raw.len() as u64)
                                        as usize
                                }
                            });
                            let pref = crate::encoding::fallback_preference_from_env_map(None);
                            let (decoded, decoded_split) =
                                decode_window_with_boundary(raw, raw_split, pref);
                            let (cleaned, cleaned_split) = match decoded_split {
                                Some(split) => {
                                    let (c, s) =
                                        output::strip_ansi_only_with_offset(&decoded, split);
                                    (c, Some(s))
                                }
                                None => (output::strip_ansi_only(&decoded), None),
                            };
                            let mut first = true;
                            let can_probe = || {
                                !is_cancelled(cancel)
                                    && (std::mem::take(&mut first) || Instant::now() < deadline)
                            };
                            is_hit = if prev_byte == b'\n' {
                                regex_matches_with_min_pos(
                                    matcher,
                                    cleaned.as_bytes(),
                                    0,
                                    cleaned_split,
                                    can_probe,
                                )
                            } else {
                                let mut guarded = Vec::with_capacity(cleaned.len() + 1);
                                guarded.push(prev_byte);
                                guarded.extend_from_slice(cleaned.as_bytes());
                                regex_matches_with_min_pos(
                                    matcher,
                                    &guarded,
                                    1,
                                    cleaned_split.map(|s| s + 1),
                                    can_probe,
                                )
                            };
                        }
                        if !is_hit {
                            if let Some((hist, hist_prev_byte)) = peek_history {
                                if !hist.is_empty() {
                                    let cleaned_hist = output::strip_ansi_only(&hist);
                                    is_hit = matches_with_prev_byte(
                                        matcher,
                                        &cleaned_hist,
                                        hist_prev_byte,
                                    );
                                }
                            }
                        }
                        if is_hit {
                            guard = lock_unpoisoned(lock);
                            if guard.is_closing() {
                                return WaitOutcome::Closed(guard.close_reason);
                            }
                            if is_cancelled(cancel) {
                                return WaitOutcome::Cancelled;
                            }
                            matched = true;
                            break;
                        }
                        scan_cursor = end_offset;
                        guard = lock_unpoisoned(lock);
                        if guard.is_closing() {
                            return WaitOutcome::Closed(guard.close_reason);
                        }
                        if is_cancelled(cancel) {
                            return WaitOutcome::Cancelled;
                        }
                        if guard.generation != snap_gen {
                            continue;
                        }
                    } else {
                        scan_cursor = end_offset;
                    }
                }
                if guard.is_fully_finished() {
                    matched = false;
                    break;
                }
                let now = Instant::now();
                if now >= deadline {
                    matched = false;
                    break;
                }
                let rem = deadline.saturating_duration_since(now);
                let wait_step = if cancel.is_some() {
                    rem.min(Duration::from_millis(25))
                } else {
                    rem
                };
                let (ng, _) = wait_timeout_unpoisoned(cvar, guard, wait_step);
                guard = ng;
            }
            if guard.is_closing() {
                return WaitOutcome::Closed(guard.close_reason);
            }
            if is_cancelled(cancel) {
                return WaitOutcome::Cancelled;
            }
            let text = if drain {
                guard.drain_string()
            } else {
                guard.history_string()
            };
            WaitOutcome::Done {
                text,
                exited: guard.exited,
                exit_code: guard.exit_code,
                matched,
            }
        }
    }
}

impl Drop for SessionManager {
    fn drop(&mut self) {
        let mut drained: Vec<Session> = {
            let mut guard = lock_unpoisoned(&self.sessions);
            guard.drain().map(|(_, s)| s).collect()
        };
        // Nobody reads their last output, so do not wait for them one by one. The job objects
        // end with this process in any case.
        for sess in &mut drained {
            if let Some(adopted) = sess.adopted.take() {
                adopted.cancel.cancel();
            }
        }
        for sess in drained {
            shutdown_session(sess, CloseReason::Killed);
        }
    }
}

fn get_env_case_insensitive(env: &HashMap<OsString, OsString>, key: &str) -> Option<String> {
    env.iter()
        .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case(key))
        .map(|(_, v)| v.to_string_lossy().into_owned())
}

fn set_env_case_insensitive(env: &mut HashMap<OsString, OsString>, key: &str, val: &str) {
    let existing: Vec<OsString> = env
        .keys()
        .filter(|k| k.to_string_lossy().eq_ignore_ascii_case(key))
        .cloned()
        .collect();
    for k in existing {
        env.remove(&k);
    }
    env.insert(OsString::from(key), OsString::from(val));
}

fn eval_session_word(word: &Word, env: &HashMap<OsString, OsString>) -> Option<String> {
    let mut s = String::new();
    for part in word.parts() {
        match part {
            WordPart::Text(t) => s.push_str(t),
            WordPart::Quoted(inner) => {
                for p in inner {
                    match p {
                        WordPart::Text(t) => s.push_str(t),
                        WordPart::Variable(name) => {
                            if let Some(val) = get_env_case_insensitive(env, name) {
                                s.push_str(&val);
                            }
                        }
                        _ => return None,
                    }
                }
            }
            WordPart::Variable(name) => {
                if let Some(val) = get_env_case_insensitive(env, name) {
                    s.push_str(&val);
                }
            }
            _ => return None,
        }
    }
    Some(s)
}

fn try_session_args(words: &[Word], env: &HashMap<OsString, OsString>) -> Option<Vec<String>> {
    let mut out = Vec::with_capacity(words.len());
    for w in words {
        out.push(eval_session_word(w, env)?);
    }
    Some(out)
}

fn is_valid_env_key(key: &str) -> bool {
    !key.is_empty()
        && !key.bytes().next().is_some_and(|b| b.is_ascii_digit())
        && key.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn is_blocked_root_session_env_key(key: &str) -> bool {
    key.eq_ignore_ascii_case("PATH")
        || key.eq_ignore_ascii_case("PATHEXT")
        || key.eq_ignore_ascii_case("COMSPEC")
}

/// Which of the simple command's words were written single-quoted, aligned with its parsed
/// arguments.
fn session_verbatim_mask(normalized: &str, env_count: usize, arg_count: usize) -> Vec<bool> {
    let mut starts: Vec<bool> = Vec::new();
    let bytes = normalized.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        while i < bytes.len() && matches!(bytes[i], b' ' | b'\t' | b'\n' | b'\r') {
            i += 1;
        }
        if i >= bytes.len() {
            break;
        }
        starts.push(bytes[i] == b'\'');
        while i < bytes.len() {
            match bytes[i] {
                b' ' | b'\t' | b'\n' | b'\r' => break,
                b'\'' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'\'' {
                        i += 1;
                    }
                    i = (i + 1).min(bytes.len());
                }
                b'"' => {
                    i += 1;
                    while i < bytes.len() && bytes[i] != b'"' {
                        if bytes[i] == b'\\' {
                            i += 1;
                        }
                        i = (i + 1).min(bytes.len());
                    }
                    i = (i + 1).min(bytes.len());
                }
                b'\\' => i = (i + 2).min(bytes.len()),
                _ => i += 1,
            }
        }
    }
    match starts.get(env_count..env_count + arg_count) {
        Some(mask) => mask.to_vec(),
        None => vec![false; arg_count],
    }
}

#[cfg(test)]
fn resolve_session_command(
    cmd: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
) -> Result<SessionLaunch, String> {
    resolve_session_command_with_root_policy(
        cmd,
        cwd,
        env,
        None,
        crate::remote::RemotePolicy::default(),
    )
}

#[cfg(test)]
#[allow(dead_code)]
fn resolve_session_command_with_root(
    cmd: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    root: Option<&Path>,
) -> Result<SessionLaunch, String> {
    resolve_session_command_with_root_policy(
        cmd,
        cwd,
        env,
        root,
        crate::remote::RemotePolicy::default(),
    )
}

/// Decides what a session starts. Under `root` the rules are those of `run`: built-ins and
/// redirections go through the evaluator, which checks every path, a program named by a path
/// outside is refused, `PATH`/`PATHEXT`/`COMSPEC` overrides are blocked, and so is text that
/// only cmd.exe could run.
fn resolve_session_command_with_root_policy(
    cmd: &str,
    cwd: &Path,
    env: &HashMap<OsString, OsString>,
    root: Option<&Path>,
    remote_policy: crate::remote::RemotePolicy,
) -> Result<SessionLaunch, String> {
    let normalized = shell::preprocess_command(cmd);
    if let Ok(list) = parser::parse(&normalized) {
        if list.items.len() == 1 && !list.items[0].is_async {
            match &list.items[0].sequence {
                Sequence::ShellVar(_) => {
                    return Err(
                        "session command has environment assignments without an executable"
                            .to_string(),
                    );
                }
                Sequence::Pipeline(p) => {
                    if !p.negated {
                        if let PipelineInner::Command(c) = &p.inner {
                            if c.redirect.is_none() {
                                if let CommandInner::Simple(s) = &c.inner {
                                    if s.args.is_empty() {
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command has environment assignments without an executable"
                                                    .to_string(),
                                            );
                                        }
                                    } else {
                                        let mut eff_env = env.clone();
                                        let mut env_eval_ok = true;
                                        for ev in &s.env_vars {
                                            if root.is_some()
                                                && is_blocked_root_session_env_key(&ev.name)
                                            {
                                                return Err(format!(
                                                    "[blocked by --root: session command cannot override '{}' under --root]",
                                                    ev.name
                                                ));
                                            }
                                            if let Some(val) = eval_session_word(&ev.value, &eff_env) {
                                                set_env_case_insensitive(&mut eff_env, &ev.name, &val);
                                            } else {
                                                env_eval_ok = false;
                                                break;
                                            }
                                        }
                                        if env_eval_ok {
                                            if let Some(mut parts) = try_session_args(&s.args, &eff_env) {
                                                let mut verbatim = session_verbatim_mask(
                                                    &normalized,
                                                    s.env_vars.len(),
                                                    parts.len(),
                                                );
                                                if parts[0].eq_ignore_ascii_case("env")
                                                    && parts.len() > 1
                                                    && parts[1]
                                                        .split_once('=')
                                                        .is_some_and(|(k, _)| is_valid_env_key(k))
                                                {
                                                    let mut idx = 1usize;
                                                    while idx < parts.len() {
                                                        if let Some((k, v)) = parts[idx].split_once('=')
                                                        {
                                                            if is_valid_env_key(k) {
                                                                if root.is_some()
                                                                    && is_blocked_root_session_env_key(k)
                                                                {
                                                                    return Err(format!(
                                                                        "[blocked by --root: session command cannot override '{k}' under --root]"
                                                                    ));
                                                                }
                                                                set_env_case_insensitive(
                                                                    &mut eff_env,
                                                                    k,
                                                                    v,
                                                                );
                                                                idx += 1;
                                                                continue;
                                                            }
                                                        }
                                                        break;
                                                    }
                                                    if idx >= parts.len() {
                                                        return Err(
                                                            "session command has environment assignments without an executable"
                                                                .to_string(),
                                                        );
                                                    }
                                                    parts.drain(..idx);
                                                    verbatim.drain(..idx);
                                                }
                                                let has_sep = parts[0].contains('/')
                                                    || parts[0].contains('\\')
                                                    || parts[0].contains(':');
                                                if let Some(r) = root {
                                                    if has_sep {
                                                        let p = shell::normalize_windows_path(&parts[0]);
                                                        let cand = if p.is_absolute() {
                                                            p
                                                        } else {
                                                            cwd.join(p)
                                                        };
                                                        shell::check_path_within_root(r, &cand)?;
                                                    }
                                                }
                                                let found = runner_win::resolve_executable(
                                                    OsStr::new(&parts[0]),
                                                    cwd,
                                                    &eff_env,
                                                );
                                                // Without a real program of that name, a file
                                                // in the current folder is not a stand-in.
                                                if shell::is_builtin_name(
                                                    &parts[0].to_ascii_lowercase(),
                                                ) && (root.is_some()
                                                    || found.as_ref().map_or(true, |exe| {
                                                        runner_win::only_in_cwd(exe, cwd, &eff_env)
                                                    }))
                                                {
                                                    return Ok(SessionLaunch::Plan(cmd.to_string()));
                                                }
                                                let prog = found?;
                                                if let Some(refusal) =
                                                    shell::refuse_program_outside_root(
                                                        &parts[0],
                                                        &prog,
                                                        root,
                                                        remote_policy,
                                                    )
                                                {
                                                    return Err(refusal);
                                                }
                                                if let Some(r) = root {
                                                    if has_sep {
                                                        shell::check_path_within_root(r, &prog)?;
                                                    }
                                                }
                                                let keep_posix =
                                                    crate::remote::preserves_posix_args(&parts[0], &prog);
                                                let mut ssh_tracker =
                                                    crate::remote::OpenSshKind::from_cmd_or_exe(
                                                        &parts[0], &prog,
                                                    )
                                                    .map(crate::remote::OpenSshArgTracker::new);
                                                let args: Vec<OsString> = parts
                                                    .into_iter()
                                                    .zip(verbatim)
                                                    .skip(1)
                                                    .map(|(a, verbatim)| {
                                                        let allow_native = match ssh_tracker.as_mut()
                                                        {
                                                            Some(tracker) => tracker.advance(&a),
                                                            None => !keep_posix,
                                                        };
                                                        if verbatim || !allow_native {
                                                            OsString::from(a)
                                                        } else {
                                                            OsString::from(&*shell::to_native_program_arg(&a))
                                                        }
                                                    })
                                                    .collect();
                                                return Ok(SessionLaunch::Direct(prog, args, eff_env));
                                            }
                                        }
                                        if !s.env_vars.is_empty() {
                                            return Err(
                                                "session command with env assignments contains unsupported shell expansion"
                                                    .to_string(),
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                Sequence::BooleanList(_) => {}
            }
        }
    }

    // Route compound or multiline scripts with `&` through the script evaluator/router
    // (which dispatches POSIX bash scripts to Git Bash, multiline cmd scripts to cmd.exe,
    // and enforces `--root` by refusing external shells) before cmd.exe fallback guards.
    if shell::plan::has_background_job(cmd) {
        if shell::plan::background_script_is_posix_compound(cmd) || cmd.contains(['\n', '\r']) {
            return Ok(SessionLaunch::Plan(cmd.to_string()));
        }
        // Fail closed (#133): cmd.exe cannot apply POSIX env prefixes and would report
        // `'KEY' is not recognized`.
        if starts_with_env_assignment(&normalized) || starts_with_env_assignment(cmd) {
            return Err(ENV_ASSIGN_CMD_FALLBACK_ERR.to_string());
        }
        if root.is_some() {
            return Err("[blocked by --root: `&` hands the command to cmd.exe, which the fence cannot limit; nothing ran. Start each program in a session of its own]".to_string());
        }
        return Ok(SessionLaunch::CmdRaw(shell::cmd_without_comments(cmd)?));
    }

    let trimmed_low = cmd.trim_start().to_ascii_lowercase();
    let typed_cmd = ["cmd /c ", "cmd.exe /c ", "cmd /d ", "cmd.exe /d "]
        .iter()
        .any(|start| trimmed_low.starts_with(start));
    if typed_cmd && root.is_none() && !cmd.contains(['\n', '\r']) {
        return Ok(SessionLaunch::CmdRaw(shell::cmd_without_comments(cmd)?));
    }
    Ok(SessionLaunch::Plan(cmd.to_string()))
}

/// Whether `cmd` begins with a POSIX `KEY=` assignment word (`[A-Za-z_][A-Za-z0-9_]*=`).
fn starts_with_env_assignment(cmd: &str) -> bool {
    cmd.trim_start()
        .split_once('=')
        .is_some_and(|(key, _)| is_valid_env_key(key))
}

struct DoctorTempFixture {
    path: PathBuf,
}

impl DoctorTempFixture {
    fn create() -> Option<Self> {
        static DOCTOR_SEQ: AtomicU64 = AtomicU64::new(1);
        let pid = std::process::id();
        let seq = DOCTOR_SEQ.fetch_add(1, Ordering::Relaxed);
        let dir = std::env::temp_dir().join(format!("wyldsh_doctor_{pid}_{seq}"));
        let _ = std::fs::remove_dir_all(&dir);
        let sub = dir.join("src");
        std::fs::create_dir_all(&sub).ok()?;
        std::fs::write(
            sub.join("main.rs"),
            "fn main() {\n    println!(\"wyldsh doctor probe\");\n}\n",
        )
        .ok()?;
        std::fs::write(
            sub.join("lib.rs"),
            "pub const NAME: &str = \"wyldsh\";\npub fn check() -> bool { true }\n",
        )
        .ok()?;
        std::fs::write(
            dir.join("README.md"),
            "# wyldsh fixture\nDisposable probe directory for wyldsh doctor.\n",
        )
        .ok()?;
        Some(Self { path: dir })
    }
}

impl Drop for DoctorTempFixture {
    fn drop(&mut self) {
        workspace_cache::global().unwatch_root(&self.path);
        workspace_cache::global().invalidate_tree(&self.path);
        if let Ok(canon) = shell::canonicalize_clean(&self.path) {
            if canon != self.path {
                workspace_cache::global().unwatch_root(&canon);
                workspace_cache::global().invalidate_tree(&canon);
            }
        }
        for attempt in 0..10 {
            match std::fs::remove_dir_all(&self.path) {
                Ok(()) => break,
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => break,
                Err(_) if attempt + 1 < 10 => {
                    std::thread::sleep(Duration::from_millis(10 * (attempt + 1)));
                }
                Err(_) => break,
            }
        }
    }
}

fn is_windowsapps_alias(path: &Path) -> bool {
    let norm = path.to_string_lossy().to_ascii_lowercase().replace('/', "\\");
    norm.contains("\\windowsapps\\")
}

const SCCACHE_NOT_RUNNING_WARNING: &str = "sccache: configured as rustc-wrapper, server not running (each cargo run inside wyldsh will spawn and reap a fresh server; start sccache --start-server outside wyldsh with SCCACHE_IDLE_TIMEOUT=0)";

#[derive(Debug, Clone, PartialEq, Eq)]
struct SccacheStatus {
    configured: bool,
    config_source: Option<&'static str>,
    running: Option<bool>,
    idle_timeout_zero: bool,
}

fn strip_toml_comment(line: &str) -> &str {
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        match quote {
            Some('"') => {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    quote = None;
                }
            }
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                }
            }
            Some(_) => {}
            None => match ch {
                '"' | '\'' => quote = Some(ch),
                '#' => return &line[..idx],
                _ => {}
            },
        }
    }
    line
}

fn is_sccache_wrapper_value(val: &str) -> bool {
    let trimmed = val.trim();
    if trimmed.is_empty() {
        return false;
    }
    let base = trimmed
        .rsplit(['\\', '/'])
        .next()
        .unwrap_or(trimmed)
        .to_ascii_lowercase();
    base == "sccache" || base == "sccache.exe"
}

/// Parses Cargo config TOML text for `[build] rustc-wrapper` (also accepting top-level
/// `rustc-wrapper` before any `[table]` header). Returns `Some(true)` if configured to `sccache`,
/// `Some(false)` if explicitly set to something else (including `""`), or `None` if absent.
fn parse_cargo_config_sccache_wrapper(content: &str) -> Option<bool> {
    let mut in_build_or_root = true;
    let mut result = None;
    for raw_line in content.lines() {
        let line = strip_toml_comment(raw_line).trim();
        if line.is_empty() {
            continue;
        }
        if let Some(rest) = line.strip_prefix('[') {
            if let Some(table) = rest.strip_suffix(']') {
                in_build_or_root = table.trim().eq_ignore_ascii_case("build");
                continue;
            }
        }
        if !in_build_or_root {
            continue;
        }
        if let Some((key, val)) = line.split_once('=') {
            if key.trim().eq_ignore_ascii_case("rustc-wrapper") {
                let raw_val = val.trim();
                let unquoted = if raw_val.len() >= 2
                    && ((raw_val.starts_with('"') && raw_val.ends_with('"'))
                        || (raw_val.starts_with('\'') && raw_val.ends_with('\'')))
                {
                    &raw_val[1..raw_val.len() - 1]
                } else {
                    raw_val
                };
                result = Some(is_sccache_wrapper_value(unquoted));
            }
        }
    }
    result
}

fn detect_sccache_config_in_dirs(
    rustc_wrapper_env: Option<&str>,
    cargo_build_rustc_wrapper_env: Option<&str>,
    cargo_home: Option<&Path>,
) -> Option<&'static str> {
    // Cargo treats an explicitly set env var (including empty `""`) as overriding lower layers.
    if let Some(val) = rustc_wrapper_env {
        return is_sccache_wrapper_value(val).then_some("RUSTC_WRAPPER");
    }
    if let Some(val) = cargo_build_rustc_wrapper_env {
        return is_sccache_wrapper_value(val).then_some("CARGO_BUILD_RUSTC_WRAPPER");
    }
    if let Some(home) = cargo_home {
        for (file_name, source) in [
            ("config.toml", "cargo config.toml"),
            ("config", "cargo config"),
        ] {
            if let Ok(text) = std::fs::read_to_string(home.join(file_name)) {
                if let Some(uses_sccache) = parse_cargo_config_sccache_wrapper(&text) {
                    return uses_sccache.then_some(source);
                }
            }
        }
    }
    None
}

fn resolve_cargo_home(
    cargo_home_env: Option<OsString>,
    userprofile_env: Option<OsString>,
    home_env: Option<OsString>,
) -> Option<PathBuf> {
    cargo_home_env
        .filter(|v| !v.is_empty())
        .map(PathBuf::from)
        .or_else(|| {
            userprofile_env
                .filter(|v| !v.is_empty())
                .or_else(|| home_env.filter(|v| !v.is_empty()))
                .map(|home| PathBuf::from(home).join(".cargo"))
        })
}

fn is_process_running_exact(exe_name: &str) -> Option<bool> {
    use windows_sys::Win32::System::Diagnostics::ToolHelp::{
        CreateToolhelp32Snapshot, Process32FirstW, Process32NextW, PROCESSENTRY32W,
        TH32CS_SNAPPROCESS,
    };
    let snapshot = OwnedHandle(unsafe { CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0) });
    if !snapshot.is_valid() {
        return None;
    }
    let mut entry = PROCESSENTRY32W {
        dwSize: std::mem::size_of::<PROCESSENTRY32W>() as u32,
        ..Default::default()
    };
    let mut found = unsafe { Process32FirstW(snapshot.0, &mut entry) };
    while found != 0 {
        let len = entry
            .szExeFile
            .iter()
            .position(|&c| c == 0)
            .unwrap_or(entry.szExeFile.len());
        let name = String::from_utf16_lossy(&entry.szExeFile[..len]);
        if name.eq_ignore_ascii_case(exe_name) {
            return Some(true);
        }
        found = unsafe { Process32NextW(snapshot.0, &mut entry) };
    }
    Some(false)
}

fn probe_sccache_status() -> SccacheStatus {
    let rustc_wrapper_env = std::env::var("RUSTC_WRAPPER").ok();
    let cargo_build_rustc_wrapper_env = std::env::var("CARGO_BUILD_RUSTC_WRAPPER").ok();
    let cargo_home = resolve_cargo_home(
        std::env::var_os("CARGO_HOME"),
        std::env::var_os("USERPROFILE"),
        std::env::var_os("HOME"),
    );
    let config_source = detect_sccache_config_in_dirs(
        rustc_wrapper_env.as_deref(),
        cargo_build_rustc_wrapper_env.as_deref(),
        cargo_home.as_deref(),
    );
    let idle_timeout_zero = std::env::var("SCCACHE_IDLE_TIMEOUT")
        .ok()
        .is_some_and(|v| v.trim() == "0");
    if let Some(source) = config_source {
        SccacheStatus {
            configured: true,
            config_source: Some(source),
            running: is_process_running_exact("sccache.exe"),
            idle_timeout_zero,
        }
    } else {
        SccacheStatus {
            configured: false,
            config_source: None,
            running: None,
            idle_timeout_zero,
        }
    }
}

fn sccache_warning(status: &SccacheStatus) -> Option<&'static str> {
    (status.configured && status.running == Some(false)).then_some(SCCACHE_NOT_RUNNING_WARNING)
}

fn sccache_status_json(status: &SccacheStatus) -> serde_json::Value {
    serde_json::json!({
        "configured": status.configured,
        "config_source": status.config_source,
        "running": status.running,
        "idle_timeout_zero": status.idle_timeout_zero,
    })
}

fn format_sccache_doctor_line(status: &SccacheStatus) -> String {
    if !status.configured {
        "  sccache -> not configured\n".to_string()
    } else if status.running == Some(true) {
        "  sccache -> running (external server)\n".to_string()
    } else if status.running == Some(false) {
        format!("  {SCCACHE_NOT_RUNNING_WARNING}\n")
    } else {
        "  sccache -> configured as rustc-wrapper (process probe unavailable)\n".to_string()
    }
}

/// Runs a ~1-second latency profiler + Windows 11 Dev Drive & tool check. `json` reports the
/// same as JSON without personal paths.
pub async fn run_doctor(json: bool) -> String {
    fn passed<E>(res: &Result<shell::RunOutput, E>) -> bool {
        matches!(res, Ok(o) if o.exit_code == 0)
    }
    let total_start = Instant::now();
    let cpus = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(1);
    let exe_path = std::env::current_exe()
        .map(|p| p.display().to_string())
        .unwrap_or_else(|_| "unknown".to_string());
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));

    let mut report = String::new();
    report.push_str("wyldsh doctor\n");
    report.push_str("=============\n");
    report.push_str(&format!("Binary:   {exe_path}\n"));
    report.push_str(&format!("OS / CPU: Windows · {cpus} logical threads\n"));
    report.push_str(&format!("CWD:      {}\n", cwd.display()));
    report.push_str(&format!("Web search: {}\n", crate::web::search_provider_status()));

    let storage_info = runner_win::inspect_volume(&cwd);
    if let Some((ref root, ref fs_name, is_refs)) = storage_info {
        if is_refs {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} Dev Drive — optimal for fast builds & Defender async scan)\n"
            ));
        } else {
            report.push_str(&format!(
                "Storage:  {root} ({fs_name} — tip: a Windows 11 ReFS Dev Drive or Defender folder exclusion cuts antivirus scan pauses on tiny spawns)\n"
            ));
        }
    }

    // Isolate all filesystem probes inside a tiny disposable temp fixture so `wyldsh doctor`
    // never triggers repo-wide `rg` or `ls` walks on arbitrary `cwd`.
    let fixture = DoctorTempFixture::create();
    let probe_cwd: Option<String> = fixture
        .as_ref()
        .map(|f| f.path.to_string_lossy().into_owned())
        .or_else(|| Some(std::env::temp_dir().to_string_lossy().into_owned()));
    let probe_cwd_ref = probe_cwd.as_deref();

    // Warmup
    let _ = shell::run_command("echo ok", probe_cwd_ref, None).await;

    // 1. Built-in latency (5 runs)
    let mut builtin_samples = Vec::with_capacity(5);
    let mut builtin_ok = true;
    for _ in 0..5 {
        let t = Instant::now();
        builtin_ok &= passed(&shell::run_command("echo ok", probe_cwd_ref, None).await);
        builtin_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    builtin_samples.sort_by(|a, b| a.total_cmp(b));
    let builtin_med = builtin_samples[2];

    // 2. Built-in 12x parallel burst (against tiny disposable fixture)
    let jobs: Vec<BatchJob> = (0..12)
        .map(|_| BatchJob {
            id: None,
            cmd: "ls . | wc -l".to_string(),
            cwd: probe_cwd.clone(),
            target: None,
            timeout_ms: None,
            after: Vec::new(),
            after_any: Vec::new(),
            reserve_output_bytes: None,
        })
        .collect();
    let burst_out = shell::run_batch(jobs, None).await;

    // 2b. Piped rg self-check & 6x parallel rg (cold vs warm cache on tiny disposable fixture)
    let pipe_rg = shell::run_command("echo wyldsh_ok | rg wyldsh_ok", probe_cwd_ref, None).await;
    let pipe_ok = pipe_rg
        .map(|o| o.exit_code == 0 && o.stdout.trim() == "wyldsh_ok")
        .unwrap_or(false);
    let rg_jobs: Vec<BatchJob> = (0..6)
        .map(|_| BatchJob {
            id: None,
            cmd: "rg -c \"wyldsh\" .".to_string(),
            cwd: probe_cwd.clone(),
            target: None,
            timeout_ms: Some(5000),
            after: Vec::new(),
            after_any: Vec::new(),
            reserve_output_bytes: None,
        })
        .collect();
    let rg_cold = shell::run_batch(rg_jobs.clone(), None).await;
    let rg_warm = shell::run_batch(rg_jobs, None).await;

    let temp_cwd = std::env::temp_dir().to_string_lossy().into_owned();
    let temp_cwd_ref = Some(temp_cwd.as_str());

    // 3. External native spawn latency (5 runs — run in temp_dir so child CWD handles never lock `fixture`)
    let mut ext_samples = Vec::with_capacity(5);
    let mut ext_ok = true;
    for _ in 0..5 {
        let t = Instant::now();
        ext_ok &= passed(&shell::run_command("cmd /c exit 0", temp_cwd_ref, None).await);
        ext_samples.push(t.elapsed().as_secs_f64() * 1000.0);
    }
    ext_samples.sort_by(|a, b| a.total_cmp(b));
    let ext_med = ext_samples[2];

    // 4. PowerShell 5.1 baseline (1 run — run in temp_dir so powershell/conhost handles never lock `fixture`)
    let ps_t = Instant::now();
    let ps_res = shell::run_command(
        "powershell -NoProfile -NonInteractive -Command exit 0",
        temp_cwd_ref,
        Some(5000),
    )
    .await;
    let ps_ms = ps_t.elapsed().as_secs_f64() * 1000.0;
    let ps_ok = passed(&ps_res);
    let ps_note = if ps_ok {
        let ratio = ps_ms / builtin_med.max(0.05);
        format!("{ps_ms:.1} ms ({ratio:.0}x slower than wyldsh built-in)")
    } else {
        "unavailable".to_string()
    };

    let (tc, ec, lb, hits, misses) = workspace_cache::global().stats_summary();
    drop(fixture);

    let tool_names = ["git", "python", "node", "cargo"];
    let (wsl_bin, wsl_distro, ssh_bin) = crate::remote::doctor_transport_status();
    let resolved_tools: Vec<(&str, Option<PathBuf>)> = tool_names
        .iter()
        .map(|&tool| (tool, which::which(tool).ok()))
        .collect();
    let python_windowsapps = resolved_tools
        .iter()
        .find(|(name, _)| *name == "python")
        .and_then(|(_, path)| path.as_deref())
        .is_some_and(is_windowsapps_alias);
    let sccache_status = probe_sccache_status();
    let total_ms = total_start.elapsed().as_millis();

    if json {
        let mut tools = serde_json::Map::new();
        for (tool, path) in &resolved_tools {
            tools.insert((*tool).to_string(), serde_json::Value::Bool(path.is_some()));
        }
        let storage_json = storage_info.map(|(_, fs_name, is_refs)| {
            serde_json::json!({
                "filesystem": fs_name,
                "is_dev_drive": is_refs,
            })
        });
        let mut warnings: Vec<&'static str> = Vec::new();
        if python_windowsapps {
            warnings.push("python resolves to a Windows Store App Execution Alias (WindowsApps), which can escape Job Object timeout termination; install python.org Python or disable the alias in Settings -> App execution aliases");
        }
        if let Some(warning) = sccache_warning(&sccache_status) {
            warnings.push(warning);
        }
        let mut payload = serde_json::json!({
            "version": env!("CARGO_PKG_VERSION"),
            "os": "windows",
            "logical_threads": cpus,
            "total_ms": total_ms,
            "storage": storage_json,
            "checks": {
                "builtin_echo": { "ok": builtin_ok, "median_ms": (builtin_med * 100.0).round() / 100.0 },
                "builtin_parallel_burst": { "ok": burst_out.results.iter().all(passed), "elapsed_ms": burst_out.total_elapsed_ms },
                "rg_parallel_cold": { "ok": rg_cold.results.iter().all(passed), "elapsed_ms": rg_cold.total_elapsed_ms },
                "rg_parallel_warm": { "ok": rg_warm.results.iter().all(passed), "elapsed_ms": rg_warm.total_elapsed_ms },
                "piped_rg": { "ok": pipe_ok },
                "external_cmd": { "ok": ext_ok, "median_ms": (ext_med * 100.0).round() / 100.0 },
                "powershell_5_1": {
                    "ok": ps_ok,
                    "elapsed_ms": if ps_ok { Some((ps_ms * 10.0).round() / 10.0) } else { None },
                },
            },
            "workspace_cache": {
                "enabled": workspace_cache::global().is_enabled(),
                "trees": tc,
                "entries": ec,
                "lru_kb": lb / 1024,
                "hits": hits,
                "misses": misses,
            },
            "tools": tools,
            "sccache": sccache_status_json(&sccache_status),
            "transports": {
                "wsl": { "binary": wsl_bin, "default_distro": wsl_distro },
                "ssh": { "binary": ssh_bin },
            },
        });
        if !warnings.is_empty() {
            payload["warnings"] = serde_json::json!(warnings);
        }
        return serde_json::to_string_pretty(&payload).unwrap_or_else(|_| "{}".to_string());
    }

    report.push_str("\nLatency check:\n");
    report.push_str(&format!("  built-in (echo ok, median of 5): {builtin_med:.2} ms\n"));
    report.push_str(&format!(
        "  built-in 12x parallel burst:       {} ms\n",
        burst_out.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  6x parallel rg (cold -> warm):     {} ms -> {} ms\n",
        rg_cold.total_elapsed_ms, rg_warm.total_elapsed_ms
    ));
    report.push_str(&format!(
        "  piped `| rg` self-test:            {}\n",
        if pipe_ok { "PASS" } else { "FAIL" }
    ));
    report.push_str(&format!("  external (cmd /c exit, median 5):  {ext_med:.2} ms\n"));
    report.push_str(&format!("  powershell 5.1 (-NoProfile):       {ps_note}\n"));
    report.push_str(&format!(
        "  workspace cache:                   enabled={} (trees={}, entries={}, lru={}KB, hits={}, misses={})\n",
        workspace_cache::global().is_enabled(),
        tc,
        ec,
        lb / 1024,
        hits,
        misses
    ));

    report.push_str("\nTools on PATH:\n");
    for (tool, path) in &resolved_tools {
        match path {
            Some(p) => report.push_str(&format!("  {tool:<7} -> {}\n", p.display())),
            None => report.push_str(&format!("  {tool:<7} -> not found\n")),
        }
    }
    if python_windowsapps {
        report.push_str("  warning: python resolves inside WindowsApps (Store App Execution Alias) — child processes can escape Job Object termination on timeout; install python.org Python or disable the alias in Settings -> App execution aliases\n");
    }
    report.push_str(&format_sccache_doctor_line(&sccache_status));

    report.push_str("\nRemote transports:\n");
    let wsl_desc = match (wsl_bin, wsl_distro) {
        (true, true) => "ready (wsl.exe + default distro registered)",
        (true, false) => "installed (no default distro registered)",
        (false, _) => "not found",
    };
    let ssh_desc = if ssh_bin {
        "ready (Windows OpenSSH ssh.exe)"
    } else {
        "not found"
    };
    report.push_str(&format!("  wsl     -> {wsl_desc}\n"));
    report.push_str(&format!("  ssh     -> {ssh_desc}\n"));

    report.push_str(&format!("\n[{total_ms}ms · doctor]"));
    report
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn session_start_wait_for_banner_and_kill_work() {
        let mgr = SessionManager::new();
        let out = mgr
            .start_with_root_opts(
                "cmd /c echo BEFORE_TOKEN & ping -n 2 127.0.0.1 >nul",
                None,
                None,
                Some("BEFORE_TOKEN"),
                Some(3000),
            )
            .unwrap();
        assert!(out.contains("BEFORE_TOKEN"));
        assert!(!out.contains("wait_for timed out"));
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
    }

    #[test]
    fn kill_unblocks_full_stdin_pipe_writer_without_deadlock() {
        let mgr = Arc::new(SessionManager::new());
        let out = mgr
            .start_with_root_opts(
                "cmd /c ping -n 4 127.0.0.1 >nul",
                None,
                None,
                None,
                Some(200),
            )
            .unwrap();
        let id = out
            .split_whitespace()
            .nth(1)
            .expect("session id")
            .to_string();

        let mgr_writer = mgr.clone();
        let id_writer = id.clone();
        let writer_handle = thread::spawn(move || {
            let big = "x".repeat(128 * 1024);
            mgr_writer.write(&id_writer, &big)
        });

        thread::sleep(Duration::from_millis(120));
        let t0 = Instant::now();
        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"));
        assert!(
            t0.elapsed() < Duration::from_secs(3),
            "kill took too long ({:?})",
            t0.elapsed()
        );
        let write_res = writer_handle.join().unwrap();
        assert!(write_res.is_err(), "expected blocked write to fail once killed");
    }

    #[test]
    fn wait_for_port_rejects_preexisting_listener_and_exited_process_never_false_matches() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let port = listener.local_addr().unwrap().port();
        let mgr = SessionManager::new();

        // Pre-existing listener must fail before spawning.
        let err = mgr
            .start_with_root_opts(
                "cmd /c echo should_not_run",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(1000),
            )
            .unwrap_err();
        assert!(
            err.contains("already has an active listener"),
            "unexpected error: {err}"
        );
        drop(listener);

        // Exited process must NOT false-positive match even if a listener appears right after exit,
        // and must return exited promptly without 120ms/iter loopback SYN stalls.
        let t0 = Instant::now();
        let out = mgr
            .start_with_root_opts(
                "cmd /c exit 7",
                None,
                None,
                Some(&format!("port:{port}")),
                Some(2000),
            )
            .unwrap();
        assert!(out.contains("exited 7"), "expected exited 7, got: {out}");
        assert!(
            t0.elapsed() < Duration::from_millis(900),
            "port wait on exited process took too long: {:?}",
            t0.elapsed()
        );
    }

    #[test]
    fn max_sessions_enforced_auto_reaps_exited_and_list_works() {
        let mgr = SessionManager::with_max_sessions(2);
        assert!(mgr.list().unwrap().contains("0 sessions"));

        let s1 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id1 = s1.split_whitespace().nth(1).unwrap().to_string();
        let s2 = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let id2 = s2.split_whitespace().nth(1).unwrap().to_string();

        let listed = mgr.list().unwrap();
        assert!(listed.contains(&id1) && listed.contains(&id2) && listed.contains("running"));
        assert!(listed.contains("2 sessions"));

        // 3rd live session must fail with MAX_SESSIONS limit.
        let err = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap_err();
        assert!(err.contains("maximum active sessions"), "got: {err}");

        mgr.kill(&id1).unwrap();
        mgr.kill(&id2).unwrap();

        // Start 2 short-lived sessions that exit quickly, then start a 3rd: auto-reap must free slots!
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        let _ = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        // Wait briefly for watch_threads to record exit.
        let dl = Instant::now() + Duration::from_secs(2);
        while Instant::now() < dl {
            if mgr.list().map(|l| l.contains("exited 0")).unwrap_or(false) {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        let s5 = mgr
            .start_with_root_opts("cmd /c exit 0", None, None, None, Some(200))
            .unwrap();
        assert!(s5.contains("started"));
    }

    #[test]
    fn session_manager_drop_handles_poisoned_mutex_without_panic() {
        let mgr = Arc::new(SessionManager::new());
        let _ = mgr
            .start_with_root_opts("cmd /c ping -n 5 127.0.0.1 >nul", None, None, None, Some(20))
            .unwrap();
        let mgr_poison = mgr.clone();
        let _ = thread::spawn(move || {
            let _guard = mgr_poison.sessions.lock().unwrap();
            panic!("intentional poison");
        })
        .join();
        assert!(mgr.sessions.is_poisoned());
        // Dropping mgr must terminate child job via lock_unpoisoned without panicking.
        drop(mgr);
    }

    #[test]
    fn session_streams_stdout_and_stderr_and_records_fast_exit_via_managed_child() {
        let mgr = SessionManager::new();
        let mut combined = mgr
            .start_with_root_opts(
                "cmd /c \"echo SESS_OUT & echo SESS_ERR 1>&2 & exit 3\"",
                None,
                None,
                None,
                Some(1500),
            )
            .unwrap();
        let id = combined.split_whitespace().nth(1).unwrap().to_string();
        let dl = Instant::now() + Duration::from_secs(3);
        while !combined.contains("exited 3") && Instant::now() < dl {
            let chunk = mgr.read_opts(&id, Some(500), None, None).unwrap();
            combined.push('\n');
            combined.push_str(&chunk);
        }
        assert!(combined.contains("SESS_OUT"), "missing stdout: {combined:?}");
        assert!(combined.contains("SESS_ERR"), "missing stderr: {combined:?}");
        assert!(combined.contains("exited 3"), "expected exited 3: {combined:?}");
        let listed = mgr.list().unwrap();
        assert!(listed.contains("exited 3"), "list missing exited 3: {listed:?}");
    }

    #[test]
    fn session_interactive_write_and_read_roundtrip() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        let echoed = mgr
            .write_opts(
                &id,
                "echo PING_ROUNDTRIP\r\n",
                Some(2000),
                Some("PING_ROUNDTRIP"),
                Some(2000),
            )
            .unwrap();
        assert!(echoed.contains("PING_ROUNDTRIP"), "got: {echoed:?}");
        assert!(!echoed.contains("wait_for timed out"), "got: {echoed:?}");

        let killed = mgr.kill(&id).unwrap();
        assert!(killed.contains("killed"), "got: {killed:?}");
    }

    #[test]
    fn wait_for_timeout_footer_reminds_caller_session_still_running_on_start_read_write() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "cmd /c ping -n 5 127.0.0.1 >nul",
                None,
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        assert!(started.contains("wait_for timed out"), "got: {started:?}");
        assert!(started.contains("session still running"), "got: {started:?}");
        assert!(
            started.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {started:?}"
        );

        let read_out = mgr
            .read_opts(&id, None, Some("NEVER_MATCHES"), Some(80))
            .unwrap();
        assert!(read_out.contains("wait_for timed out"), "got: {read_out:?}");
        assert!(read_out.contains("session still running"), "got: {read_out:?}");
        assert!(
            read_out.contains(&format!("session(action=\"kill\", id=\"{id}\")")),
            "got: {read_out:?}"
        );
        mgr.kill(&id).unwrap();

        let repl = mgr
            .start_with_root_opts("cmd /q", None, None, None, Some(150))
            .unwrap();
        let repl_id = repl.split_whitespace().nth(1).unwrap().to_string();
        let write_out = mgr
            .write_opts(
                &repl_id,
                "rem quiet\r\n",
                None,
                Some("NEVER_MATCHES"),
                Some(80),
            )
            .unwrap();
        assert!(write_out.contains("wait_for timed out"), "got: {write_out:?}");
        assert!(write_out.contains("session still running"), "got: {write_out:?}");
        assert!(
            write_out.contains(&format!("session(action=\"kill\", id=\"{repl_id}\")")),
            "got: {write_out:?}"
        );
        mgr.kill(&repl_id).unwrap();

        // Exited process must report `exited <code>`, never `session still running`.
        let exited = mgr
            .start_with_root_opts("cmd /c exit 2", None, None, Some("NEVER_MATCHES"), Some(5000))
            .unwrap();
        assert!(exited.contains("exited 2"), "got: {exited:?}");
        assert!(!exited.contains("session still running"), "got: {exited:?}");
    }

    #[test]
    fn session_routes_env_vars_and_question_bracket_args_without_raw_cmd() {
        let base = std::env::temp_dir().join(format!(
            "wyldsh_session_route_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let npm_shim = base.join("npm.cmd");
        std::fs::write(&npm_shim, "@echo off\r\necho PORT=%PORT% ARGS=%*\r\n").unwrap();

        let mut env = runner_win::cached_process_env();
        let orig_path = env
            .iter()
            .find(|(k, _)| k.to_string_lossy().eq_ignore_ascii_case("PATH"))
            .map(|(_, v)| v.to_string_lossy().into_owned())
            .unwrap_or_default();
        let new_path = format!("{};{orig_path}", base.display());
        set_env_case_insensitive(&mut env, "PATH", &new_path);
        set_env_case_insensitive(&mut env, "port", "9999");

        match resolve_session_command("PORT=3000 npm run dev", &base, &env).unwrap() {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(
                    prog.file_name()
                        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case("npm.cmd")),
                    "unexpected prog: {}",
                    prog.display()
                );
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("3000")
                );
            }
            SessionLaunch::Plan(raw) | SessionLaunch::CmdRaw(raw) => {
                panic!("PORT=3000 npm run dev must NOT fall back to Plan/CmdRaw: {raw}");
            }
        }

        match resolve_session_command("env PORT=4567 HOST=127.0.0.1 npm run dev", &base, &env)
            .unwrap()
        {
            SessionLaunch::Direct(prog, args, launch_env) => {
                assert!(prog.ends_with("npm.cmd"));
                assert_eq!(
                    args,
                    vec![OsString::from("run"), OsString::from("dev")]
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "PORT").as_deref(),
                    Some("4567")
                );
                assert_eq!(
                    get_env_case_insensitive(&launch_env, "HOST").as_deref(),
                    Some("127.0.0.1")
                );
            }
            SessionLaunch::Plan(raw) | SessionLaunch::CmdRaw(raw) => {
                panic!("env prefix must route via Direct: {raw}");
            }
        }

        match resolve_session_command(
            "cmd /c echo http://127.0.0.1:3000/q?a=1 item[0]",
            &base,
            &env,
        )
        .unwrap()
        {
            SessionLaunch::Direct(_, args, _) => {
                assert_eq!(
                    args,
                    vec![
                        OsString::from("/c"),
                        OsString::from("echo"),
                        OsString::from("http://127.0.0.1:3000/q?a=1"),
                        OsString::from("item[0]"),
                    ]
                );
            }
            SessionLaunch::Plan(raw) | SessionLaunch::CmdRaw(raw) => {
                panic!("?/[ args must NOT fall back to Plan/CmdRaw: {raw}");
            }
        }

        assert!(
            resolve_session_command("PORT=3000", &base, &env).is_err(),
            "bare env assignment without command must error"
        );

        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "PORT=3456 cmd /c \"echo PORT=%PORT% & ping -n 2 127.0.0.1 >nul\"",
                None,
                None,
                Some("PORT=3456"),
                Some(3000),
            )
            .unwrap();
        assert!(started.contains("PORT=3456"), "got: {started:?}");
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        let _ = mgr.kill(&id);

        let qb = mgr
            .start_with_root_opts(
                "cmd /c echo query?x=1 arr[0]",
                None,
                None,
                Some(r"query\?x=1 arr\[0\]"),
                Some(3000),
            )
            .unwrap();
        assert!(qb.contains("query?x=1 arr[0]"), "got: {qb:?}");

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn ring_buffer_overflow_never_splits_multibyte_utf8_chars() {
        let mut st = SessionOutputState::default();

        // Mix 2-byte (`é`), 3-byte (`漢`), 4-byte (`🚀`), and ASCII across tiny ring cap.
        let chunks = ["aé漢", "🚀bc", "漢字é", "🚀xy"];
        for chunk in chunks {
            st.push_bytes_with_cap(chunk.as_bytes(), 10);
            let snap = st.snapshot_string();
            assert!(
                !snap.contains('\u{FFFD}'),
                "ring overflow split UTF-8 char: {snap:?}"
            );
            let raw: Vec<u8> = st.buf.iter().copied().collect();
            assert!(
                std::str::from_utf8(&raw).is_ok(),
                "ring buffer is not valid UTF-8: {raw:?}"
            );
        }

        // Single push larger than ring cap.
        let big = "漢🚀é".repeat(10);
        st.push_bytes_with_cap(big.as_bytes(), 16);
        let drained = st.drain_string();
        assert!(
            !drained.contains('\u{FFFD}'),
            "oversized push split UTF-8 char: {drained:?}"
        );
        assert!(st.buf.is_empty());

        // Split multi-byte char across two non-overflowing pushes stays intact.
        let han = "漢".as_bytes();
        st.push_bytes_with_cap(&han[..2], 64);
        st.push_bytes_with_cap(&han[2..], 64);
        assert_eq!(st.drain_string(), "漢");
    }

    #[test]
    fn incremental_regex_scan_cursor_handles_large_chunks_splits_ansi_and_anchors() {
        let mut st = SessionOutputState::default();

        // 1. Push 256 KB of noise in 1 KB chunks; incremental window stays bounded O(1) per chunk.
        let line = format!("{}\n", "noisy_log_line_0123456789abcdef".repeat(32));
        let mut cursor = 0u64;
        for _ in 0..256 {
            st.push_bytes(line.as_bytes());
            let (win, prev_byte, end, _) = st.snapshot_window_from(cursor, 0, false);
            assert_eq!(prev_byte, b'\n');
            assert!(
                win.len() <= REGEX_SCAN_OVERLAP_BYTES + line.len() + 256,
                "window unexpectedly grew to {} bytes (O(N^2) regression)",
                win.len()
            );
            cursor = end;
        }
        st.push_bytes(b"READY_TOKEN\n");
        let (win, prev_byte, _, _) = st.snapshot_window_from(cursor, 0, false);
        assert_eq!(prev_byte, b'\n');
        assert!(win.contains("READY_TOKEN"));

        // 2. Live wait_for_session_condition with split token, split ANSI, and ^-anchor.
        let shared = Arc::new((
            Mutex::new(SessionOutputState::default()),
            Condvar::new(),
        ));
        let sh_bg = shared.clone();
        let writer = thread::spawn(move || {
            let push = |bytes: &[u8]| {
                let (lock, cvar) = &*sh_bg;
                let mut g = lock_unpoisoned(lock);
                g.push_bytes(bytes);
                cvar.notify_all();
            };
            // Long >4 KB line containing "ANCHORED" mid-line must NOT match `^ANCHORED$`.
            let long_prefix = "x".repeat(5000);
            push(long_prefix.as_bytes());
            thread::sleep(Duration::from_millis(15));
            push(b"ANCHORED\n");
            thread::sleep(Duration::from_millis(15));
            // Split ANSI + token across chunks on its own line.
            push(b"\x1b[32");
            thread::sleep(Duration::from_millis(15));
            push(b"mANC");
            thread::sleep(Duration::from_millis(15));
            push(b"HORED\x1b[0m\n");
        });

        let spec = parse_wait_for("^ANCHORED$").unwrap();
        let (out, _, _, matched) = wait_for_session_condition(&shared, &spec, 2000, None, None);
        writer.join().unwrap();
        assert!(matched, "expected ^ANCHORED$ to match on its own line");
        assert!(out.contains("x".repeat(100).as_str()));
    }

    #[tokio::test]
    async fn doctor_is_isolated_from_cwd_and_excludes_domain_tools() {
        let json: serde_json::Value = serde_json::from_str(&run_doctor(true).await).unwrap();
        for (name, check) in json["checks"].as_object().unwrap() {
            assert_eq!(
                check["ok"],
                name != "powershell_5_1" || check["elapsed_ms"].is_number(),
                "{name}: {json}"
            );
        }
        assert!(!json.to_string().contains('\\'), "no paths: {json}");

        let report = run_doctor(false).await;
        assert!(report.contains("wyldsh doctor"), "got: {report}");
        assert!(
            report.contains("piped `| rg` self-test:") && report.contains("PASS"),
            "missing piped | rg PASS marker: {report}"
        );
        assert!(
            !report.to_ascii_lowercase().contains("rojo"),
            "domain-specific tool should be removed from doctor: {report}"
        );
        let leftover: Vec<_> = std::fs::read_dir(std::env::temp_dir())
            .into_iter()
            .flatten()
            .flatten()
            .filter(|e| {
                e.file_name()
                    .to_string_lossy()
                    .starts_with(&format!("wyldsh_doctor_{}_", std::process::id()))
            })
            .collect();
        assert!(
            leftover.is_empty(),
            "doctor left behind temp fixture(s): {leftover:?}"
        );
    }

    #[test]
    fn wait_for_respects_start_cursor_and_cancel_and_rejects_env_with_redirect() {
        let shared = Arc::new((
            Mutex::new(SessionOutputState::default()),
            Condvar::new(),
        ));
        {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_bytes(b"READY\n");
        }
        let cursor_after_old = lock_unpoisoned(&shared.0).end_offset();

        // Pre-existing "READY" before start_cursor must NOT match, and cancel unblocks promptly.
        let cancel = Arc::new(AtomicBool::new(false));
        let cancel_bg = cancel.clone();
        let bg = thread::spawn(move || {
            thread::sleep(Duration::from_millis(40));
            cancel_bg.store(true, Ordering::Relaxed);
        });
        let spec = parse_wait_for("READY").unwrap();
        let t0 = Instant::now();
        let (_, _, _, matched) =
            wait_for_session_condition(&shared, &spec, 5000, Some(cursor_after_old), Some(&cancel));
        bg.join().unwrap();
        assert!(!matched, "stale pre-cursor READY must not match");
        assert!(
            t0.elapsed() < Duration::from_secs(2),
            "cancellation should exit wait_for well before 5s cap"
        );

        // Inline KEY=VAL + shell redirect runs in the native evaluator, never in cmd.exe.
        let env = runner_win::cached_process_env();
        assert!(matches!(
            resolve_session_command("FOO=1 echo hi > out.txt", &std::env::temp_dir(), &env),
            Ok(SessionLaunch::Plan(_))
        ));
    }

    #[test]
    fn session_start_blocks_out_of_root_executable_paths() {
        let base = std::env::temp_dir().join(format!("wyldsh_sess_root_exec_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let root = base.join("sandbox");
        let outside = base.join("outside");
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        let marker = outside.join("ran.txt");
        let evil = outside.join("evil.cmd");
        std::fs::write(
            &evil,
            format!("@echo off\r\necho pwned > \"{}\"\r\n", marker.display()),
        )
        .unwrap();

        let mgr = SessionManager::new();
        let cwd = root.to_string_lossy().into_owned();
        let abs_evil = evil.to_string_lossy().replace('\\', "/");
        for cmd in [
            "../outside/evil.cmd".to_string(),
            format!("\"{abs_evil}\""),
        ] {
            let err = mgr
                .start_with_root_opts_cancel(&cmd, Some(&cwd), Some(&root), None, Some(1000), None)
                .expect_err(&format!("expected --root block for {cmd}"));
            assert!(
                err.contains("blocked by --root"),
                "{cmd}: unexpected error: {err}"
            );
            assert!(!marker.exists(), "{cmd}: evil.cmd should never execute");
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn wait_for_allows_cr_lf_and_multiline_regexes_while_keeping_crlf_anchors_issue96() {
        let expect_regex = |pat: &str| match parse_wait_for(pat).unwrap_or_else(|e| panic!("{pat}: {e}")) {
            WaitForSpec::Regex(m) => m,
            _ => panic!("expected regex for {pat}"),
        };

        let spec_opt = parse_wait_for(r"DONE_STEP\r?\nPS ").unwrap();
        let m_opt = match &spec_opt {
            WaitForSpec::Regex(m) => m,
            _ => panic!("expected regex"),
        };
        assert!(m_opt.is_match(b"DONE_STEP\r\nPS ").unwrap());
        assert!(m_opt.is_match(b"DONE_STEP\nPS ").unwrap());
        assert!(!m_opt.is_match(b"DONE_STEP PS ").unwrap());

        let m_crlf = expect_regex(r"DONE_STEP\r\nPS ");
        assert!(m_crlf.is_match(b"DONE_STEP\r\nPS ").unwrap());
        assert!(!m_crlf.is_match(b"DONE_STEP\nPS ").unwrap());

        let m_anch = expect_regex(r"^ANCHORED$");
        assert!(m_anch.is_match(b"ANCHORED\r\n").unwrap());
        assert!(m_anch.is_match(b"first\r\nANCHORED\r\nlast").unwrap());
        assert!(!m_anch.is_match(b"xANCHORED\r\n").unwrap());

        let shared = Arc::new((
            Mutex::new(SessionOutputState::default()),
            Condvar::new(),
        ));
        let sh_bg = shared.clone();
        let writer = thread::spawn(move || {
            let push = |bytes: &[u8]| {
                let (lock, cvar) = &*sh_bg;
                let mut g = lock_unpoisoned(lock);
                g.push_bytes(bytes);
                cvar.notify_all();
            };
            push(b"DONE_STEP\r");
            thread::sleep(Duration::from_millis(15));
            push(b"\n\x1b[32mPS \x1b[0m");
        });
        let (stream_out, _, _, matched) =
            wait_for_session_condition(&shared, &spec_opt, 2000, None, None);
        writer.join().unwrap();
        assert!(matched, "expected split CRLF + ANSI chunk to match DONE_STEP\\r?\\nPS ");
        assert!(stream_out.contains("DONE_STEP"), "got: {stream_out:?}");
    }

    #[test]
    fn wait_for_cache_reuses_matchers_and_still_rejects_invalid_patterns() {
        let mgr = SessionManager::new();
        let a = mgr.parse_wait_for_cached("READY[0-9]+").unwrap();
        let b = mgr.parse_wait_for_cached("READY[0-9]+").unwrap();
        match (&a, &b) {
            (WaitForSpec::Regex(ma), WaitForSpec::Regex(mb)) => {
                assert!(Arc::ptr_eq(ma, mb), "compiled matcher should be cached");
            }
            _ => panic!("expected regex wait_for spec"),
        }
        assert!(mgr.parse_wait_for_cached("port:0").is_err());
        assert!(mgr.parse_wait_for_cached("(unclosed").is_err());
        assert!(mgr.parse_wait_for_cached("READY[0-9]+").is_ok());
    }

    #[test]
    fn wait_for_multiline_window_respects_floor_offset() {
        let spec = parse_wait_for(r"DONE_STEP\r?\nPS ").unwrap();
        let mut st = SessionOutputState::default();
        // Complete pre-write multiline marker ends at or before `floor`; post-write output is unrelated.
        st.push_bytes(b"DONE_STEP\r\nPS ");
        let floor = st.end_offset();
        st.push_bytes(b"OTHER_OUTPUT\r\n");
        st.exited = true;
        st.stdout_eof = true;
        st.stderr_eof = true;
        let shared = Arc::new((Mutex::new(st), Condvar::new()));
        let (_, _, _, stale_matched) =
            wait_for_session_condition(&shared, &spec, 200, Some(floor), None);
        assert!(
            !stale_matched,
            "complete pre-write multiline marker ending at or before write cursor must not match"
        );

        // Also verify `snapshot_window_from` with `multiline = true` never steps back across
        // `floor_offset` even when `floor_offset` splits `\r\n` or `cursor` advances past overlap.
        let mut st2 = SessionOutputState::default();
        st2.push_bytes(b"STALE_PRE\r");
        let floor2 = st2.end_offset();
        st2.push_bytes(b"\nPOST_LINE\r\n");
        let (win2, _, _, _) = st2.snapshot_window_from(floor2, floor2, true);
        assert!(
            !win2.contains("STALE_PRE") && !win2.starts_with('\r'),
            "multiline window stepped back before floor_offset across CRLF: {win2:?}"
        );
    }

    #[test]
    fn session_recent_history_peek_tail_lines_and_max_output_zero_strips_ansi() {
        // 1. max_output_bytes == Some(0) disables truncation while still stripping ANSI and CR progress.
        let raw = "\x1b[32mStep 1\rStep 2\x1b[0m\n".repeat(400);
        let uncapped = assemble_capped_session_output("", raw, "", Some(0));
        assert!(!uncapped.contains('\x1b'), "ANSI leaked on max_output_bytes=0");
        assert!(!uncapped.contains("Step 1"), "CR progress bar not collapsed on max_output_bytes=0");
        assert_eq!(uncapped.matches("Step 2").count(), 400);

        // 2. tail_last_lines preserves trailing newline and clips cleanly.
        assert_eq!(tail_last_lines("a\nb\nc\nd\n", 2), "c\nd\n");
        assert_eq!(tail_last_lines("a\nb\nc", 2), "b\nc");
        assert_eq!(tail_last_lines("a\nb\n", 0), "");

        // 3. Recent history rescues already-drained banner on follow-up read(wait_for=...),
        //    while write advances wait_history_since so stale pre-write prompts never match.
        let mut st = SessionOutputState::new(0);
        st.push_bytes(b"SERVER_READY\nPROMPT>\n");
        let drained = st.drain_string();
        assert!(drained.contains("SERVER_READY"));
        assert!(st.buf.is_empty());

        let shared = Arc::new((Mutex::new(st), Condvar::new()));
        let ready_spec = parse_wait_for("SERVER_READY").unwrap();
        let (_, _, _, rescued) = wait_for_session_condition_ex(&shared, &ready_spec, 150, None, None, false);
        assert!(rescued, "follow-up read(wait_for) should rescue already-drained banner from recent_history");

        // Advance watermark as `write` does; stale PROMPT> must NOT match a subsequent read(wait_for).
        {
            let mut g = lock_unpoisoned(&shared.0);
            g.wait_history_since = g.end_offset();
            g.exited = true;
            g.stdout_eof = true;
            g.stderr_eof = true;
        }
        let prompt_spec = parse_wait_for("PROMPT>").unwrap();
        let (_, _, _, stale_hit) = wait_for_session_condition_ex(&shared, &prompt_spec, 150, None, None, true);
        assert!(!stale_hit, "post-write read(wait_for) must not match stale pre-write PROMPT>");

        // 4. peek returns recent_history without draining unread buf.
        let mut st_peek = SessionOutputState::new(0);
        st_peek.push_bytes(b"line1\nline2\nline3\n");
        let shared_peek = Arc::new((Mutex::new(st_peek), Condvar::new()));
        let (peeked, _, _, _) = wait_until_output_or_exit_ex(&shared_peek, 0, None, false);
        assert_eq!(peeked, "line1\nline2\nline3\n");
        assert!(!lock_unpoisoned(&shared_peek.0).buf.is_empty(), "peek must not drain unread buf");
    }

    #[test]
    fn session_wait_for_preserves_bare_cr_and_respects_wait_history_since_with_unread_buf() {
        // 1. Bare CR in output must not be collapsed before wait_for regex matching.
        let mut st_cr = SessionOutputState::new(0);
        st_cr.push_bytes(b"READY_TOKEN\rspinner 10%\n");
        st_cr.exited = true;
        st_cr.stdout_eof = true;
        st_cr.stderr_eof = true;
        let shared_cr = Arc::new((Mutex::new(st_cr), Condvar::new()));
        let spec_cr = parse_wait_for(r"READY_TOKEN\rspinner").unwrap();
        let (_, _, _, cr_matched) =
            wait_for_session_condition_ex(&shared_cr, &spec_cr, 200, None, None, true);
        assert!(
            cr_matched,
            "wait_for regex matching bare CR / overwritten line must match before CR collapse"
        );

        // 2. Unread pre-write bytes still sitting in `buf` must NOT match post-write read(wait_for).
        let mut st_unread = SessionOutputState::new(0);
        st_unread.push_bytes(b"PROMPT>\n");
        // Simulate `write`: advances wait_history_since WITHOUT draining `buf`.
        st_unread.wait_history_since = st_unread.end_offset();
        st_unread.exited = true;
        st_unread.stdout_eof = true;
        st_unread.stderr_eof = true;
        let shared_unread = Arc::new((Mutex::new(st_unread), Condvar::new()));
        let spec_prompt = parse_wait_for("PROMPT>").unwrap();
        let (_, _, _, stale_matched) =
            wait_for_session_condition_ex(&shared_unread, &spec_prompt, 200, None, None, true);
        assert!(
            !stale_matched,
            "post-write read(wait_for) must not match stale unread pre-write bytes in buf"
        );
    }

    #[test]
    fn wait_history_guards_caret_anchor_when_recent_history_wraps_mid_line() {
        let mut st = SessionOutputState::new(0);
        // Push "NOT_READY\n" followed by enough padding so recent_history (64 KiB) wraps
        // right in the middle of "NOT_READY\n", leaving "READY\n" at index 0.
        let prefix = b"NOT_";
        let suffix = b"READY\n";
        let tail_pad_len = RECENT_HISTORY_BYTES - suffix.len();
        let mut payload = Vec::with_capacity(prefix.len() + suffix.len() + tail_pad_len);
        payload.extend_from_slice(prefix);
        payload.extend_from_slice(suffix);
        payload.extend(std::iter::repeat_n(b'a', tail_pad_len));
        st.push_bytes(&payload);
        // Drain live `buf` so only `recent_history` contains the wrapped "READY\n...".
        let _ = st.drain_string();
        st.exited = true;
        st.stdout_eof = true;
        st.stderr_eof = true;

        let shared = Arc::new((Mutex::new(st), Condvar::new()));
        let spec = parse_wait_for("^READY$").unwrap();
        let (_, _, _, matched) =
            wait_for_session_condition_ex(&shared, &spec, 150, None, None, false);
        assert!(
            !matched,
            "wrapped recent_history starting mid-line ('NOT_|READY') must not match ^READY$"
        );
    }

    #[test]
    fn snapshot_window_from_multiline_does_not_revert_to_utf8_continuation_floor() {
        let mut st = SessionOutputState::new(0);
        // 'п' is 2 UTF-8 bytes [0xD0, 0xBF]; byte offset 1 is a continuation byte.
        st.push_bytes("привет\nREADY\n".as_bytes());
        let (snap, _, _, _) = st.snapshot_window_from(1, 1, true);
        assert!(
            !snap.contains('\u{FFFD}'),
            "multiline snapshot_window_from reverted onto UTF-8 continuation floor: {snap:?}"
        );
        assert!(
            snap.starts_with("ривет"),
            "expected window to start on next valid char boundary 'ривет', got: {snap:?}"
        );
    }

    #[test]
    fn session_filter_lines_and_restart_preserve_id() {
        let m = build_regex_matcher("ERROR|WARN").unwrap();
        let ex = build_regex_matcher("/health").unwrap();
        let raw = "INFO GET /health 200\nWARN slow /health\nERROR db timeout\nWARN cache miss\n";
        let filtered = filter_session_lines(raw, Some(&m), Some(&ex));
        assert_eq!(filtered, "ERROR db timeout\nWARN cache miss\n");

        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts_cancel_cap(
                "cmd /c echo BOOT_OK",
                None,
                None,
                Some("BOOT_OK"),
                Some(5_000),
                None,
                None,
            )
            .expect("start session");
        assert!(started.contains("session s1 started"), "{started}");
        let restarted = mgr
            .restart_with_opts_cancel_cap("s1", Some("BOOT_OK"), Some(5_000), None, None)
            .expect("restart session");
        assert!(restarted.contains("session s1 restarted"), "{restarted}");
        assert!(restarted.contains("BOOT_OK"), "{restarted}");
        let _ = mgr.kill("s1");
    }

    #[test]
    fn split_utf8_and_codepage_boundary_mapping_and_bounded_scan() {
        use crate::encoding::FallbackPreference::{Disabled, Explicit};
        let WaitForSpec::Regex(marker) = parse_wait_for("STALE").unwrap() else {
            unreachable!()
        };
        let old = "éSTALE";
        for pref in [Disabled, Explicit(encoding_rs::GBK)] {
            let mut raw = old.as_bytes().to_vec();
            for (chunk, fresh) in [
                (&[0xe4, 0xb8][..], false),
                (&[0xad], false),
                (b"STA", false),
                (b"LE", true),
            ] {
                raw.extend_from_slice(chunk);
                let (text, boundary) =
                    decode_window_with_boundary(raw.clone(), Some(old.len()), pref);
                assert_eq!(boundary, Some(old.len()));
                let hit = regex_matches_with_min_pos(&marker, text.as_bytes(), 0, boundary, || true);
                assert_eq!(hit, fresh, "{text:?}");
            }
        }

        // Bounded find_at calls on 16 KiB pre-write window with `(?s).*READY`
        let cap = REGEX_SCAN_OVERLAP_BYTES + 2;
        let mut hay = "a".repeat(16 * 1024);
        hay.push_str("READY\n");
        let min_pos = hay.len();
        hay.push_str("UNRELATED_POST_WRITE\n");
        let WaitForSpec::Regex(m_dot) = parse_wait_for("(?s).*READY").unwrap() else {
            unreachable!()
        };
        let mut calls = 0usize;
        let hit = regex_matches_with_min_pos_counted(&m_dot, hay.as_bytes(), 0, Some(min_pos), &mut calls);
        assert!(!hit);
        assert!(calls <= cap, "calls={calls} > cap={cap}");
    }

    #[test]
    fn write_wait_for_excludes_pre_write_markers_with_ansi_and_overlap() {
        let sh = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        {
            let mut st = lock_unpoisoned(&sh.0);
            st.push_bytes(b"OLD_HIT\n\x1b[32");
        }
        let cursor = lock_unpoisoned(&sh.0).end_offset();
        {
            let mut st = lock_unpoisoned(&sh.0);
            st.push_bytes(b"mNEW_HIT\n");
        }
        let (_, _, _, m_old) = wait_for_session_condition(
            &sh,
            &parse_wait_for("OLD_HIT").unwrap(),
            50,
            Some(cursor),
            None,
        );
        assert!(!m_old, "OLD_HIT before split ANSI must not match");

        // Overlapping `aba` across write boundary (`aba` pre + `ba` post) MUST match
        let sh_ov = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        lock_unpoisoned(&sh_ov.0).push_bytes(b"aba");
        let c_ov = lock_unpoisoned(&sh_ov.0).end_offset();
        lock_unpoisoned(&sh_ov.0).push_bytes(b"ba\n");
        let (_, _, _, m_ov) = wait_for_session_condition(
            &sh_ov,
            &parse_wait_for("aba").unwrap(),
            100,
            Some(c_ov),
            None,
        );
        assert!(m_ov, "overlapping match spanning write boundary must match");
    }

    #[test]
    fn session_fifo_consumer_queue_isolates_read_write_and_allows_fire_and_forget_wakeup() {
        let mgr = Arc::new(SessionManager::new());
        let started = mgr
            .start_with_root_opts(
                r#"cmd /Q /K "echo FIFO_READY""#,
                None,
                None,
                Some("FIFO_READY"),
                Some(5_000),
            )
            .expect("start cmd");
        let id = started.split_whitespace().nth(1).unwrap().to_string();

        // 1. A blocked read(wait_for) wakes up cleanly when a fire-and-forget write sends the marker.
        let m_read = mgr.clone();
        let id_read = id.clone();
        let reader = thread::spawn(move || {
            m_read.read_opts(&id_read, None, Some("WAKE_NOW"), Some(3_000))
        });
        thread::sleep(Duration::from_millis(80));

        // While reader holds the FIFO consumer turn, a waiting write with short timeout returns busy (input not sent).
        let busy_err = mgr
            .write_opts(&id, "echo SHOULD_NOT_SEND\r\n", Some(60), None, None)
            .unwrap_err();
        assert!(busy_err.contains("busy"), "got: {busy_err}");
        assert!(busy_err.contains("input not sent"), "got: {busy_err}");

        // Fire-and-forget write (no wait params) bypasses FIFO queue and wakes the blocked reader!
        mgr.write(&id, "echo WAKE_NOW\r\n").expect("fire-and-forget write");
        let read_out = reader.join().unwrap().expect("reader should wake up");
        assert!(read_out.contains("WAKE_NOW"), "got: {read_out}");
        assert!(!read_out.contains("SHOULD_NOT_SEND"), "timed-out busy write must not send input");

        // 2. Live write(wait_for) ignores stale marker already buffered before write.
        mgr.write(&id, "echo STALE_LIVE_99\r\n").expect("write stale");
        let dl = Instant::now() + Duration::from_secs(3);
        loop {
            let has_marker = {
                let g = lock_unpoisoned(&mgr.sessions);
                let sh = g.get(&id).unwrap().shared.clone();
                drop(g);
                let st = lock_unpoisoned(&sh.0);
                st.snapshot_string().contains("STALE_LIVE_99")
            };
            if has_marker {
                break;
            }
            assert!(Instant::now() < dl);
            thread::sleep(Duration::from_millis(10));
        }
        let stale_reply = mgr
            .write_opts(&id, "echo OTHER_LINE\r\n", None, Some("STALE_LIVE_99"), Some(300))
            .expect("write_opts stale");
        assert!(stale_reply.contains("wait_for timed out"), "got: {stale_reply}");

        let _ = mgr.kill(&id);
    }

    #[test]
    fn session_peek_wait_for_rescues_marker_after_concurrent_drain() {
        // 1. Whole marker pushed and drained concurrently before peek wakes.
        let sh = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        let sh_peek = sh.clone();
        let peeker = thread::spawn(move || {
            let spec = parse_wait_for("CONCURRENT_DRAIN_HIT").unwrap();
            wait_for_session_condition_ex(&sh_peek, &spec, 2_000, None, None, false)
        });
        thread::sleep(Duration::from_millis(40));
        {
            let mut st = lock_unpoisoned(&sh.0);
            st.push_bytes(b"CONCURRENT_DRAIN_HIT\n");
            let drained = st.drain_string();
            assert!(drained.contains("CONCURRENT_DRAIN_HIT"));
            assert!(st.buf.is_empty());
            sh.1.notify_all();
        }
        let (out, _, _, matched) = peeker.join().unwrap();
        assert!(matched, "peek(wait_for) must rescue marker even after concurrent drain");
        assert!(out.contains("CONCURRENT_DRAIN_HIT"), "got: {out:?}");

        // 2. Marker split across two chunks with a concurrent drain in between (`base_offset == scan_cursor`).
        let sh2 = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        let sh2_peek = sh2.clone();
        let peeker2 = thread::spawn(move || {
            let spec = parse_wait_for("SPLIT_DRAIN_HIT").unwrap();
            wait_for_session_condition_ex(&sh2_peek, &spec, 2_000, None, None, false)
        });
        thread::sleep(Duration::from_millis(40));
        {
            let mut st = lock_unpoisoned(&sh2.0);
            st.push_bytes(b"SPLIT_");
            sh2.1.notify_all();
        }
        thread::sleep(Duration::from_millis(40));
        {
            let mut st = lock_unpoisoned(&sh2.0);
            let _ = st.drain_string();
            st.push_bytes(b"DRAIN_HIT\n");
            sh2.1.notify_all();
        }
        let (out2, _, _, matched2) = peeker2.join().unwrap();
        assert!(
            matched2,
            "peek(wait_for) must rescue split marker when concurrent drain occurs between chunks"
        );
        assert!(out2.contains("SPLIT_DRAIN_HIT"), "got: {out2:?}");
    }

    #[test]
    fn session_fifo_strict_order_and_close_reason_wakeups() {
        // 1. Strict FIFO ordering across two queued consumers behind a holder.
        let sh = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        let ConsumerAcquire::Acquired(holder) =
            acquire_consumer_turn(&sh, Instant::now() + Duration::from_secs(2), None)
        else {
            panic!("holder must acquire initial turn");
        };
        let order = Arc::new(Mutex::new(Vec::<&'static str>::new()));

        let spawn_waiter = |label: &'static str,
                            sh: Arc<(Mutex<SessionOutputState>, Condvar)>,
                            order: Arc<Mutex<Vec<&'static str>>>| {
            thread::spawn(move || {
                let ConsumerAcquire::Acquired(guard) =
                    acquire_consumer_turn(&sh, Instant::now() + Duration::from_secs(2), None)
                else {
                    panic!("queued waiter {label} must acquire turn");
                };
                lock_unpoisoned(&order).push(label);
                drop(guard);
            })
        };
        let wait_queue_len = |want: usize| {
            let dl = Instant::now() + Duration::from_secs(2);
            while lock_unpoisoned(&sh.0).consumer_queue.len() < want {
                assert!(Instant::now() < dl, "timed out waiting for queue len {want}");
                thread::sleep(Duration::from_millis(5));
            }
        };

        let t_a = spawn_waiter("A", sh.clone(), order.clone());
        wait_queue_len(2);
        let t_b = spawn_waiter("B", sh.clone(), order.clone());
        wait_queue_len(3);
        drop(holder);
        t_a.join().unwrap();
        t_b.join().unwrap();
        assert_eq!(*lock_unpoisoned(&order), vec!["A", "B"]);

        // 2. CloseReason::Killed and CloseReason::Reaped wake queued consumers with expected messages.
        for (reason, expected_substr) in [
            (CloseReason::Killed, "was killed"),
            (CloseReason::Reaped, "exited and was reaped"),
        ] {
            let sh_c = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
            let ConsumerAcquire::Acquired(_hold) =
                acquire_consumer_turn(&sh_c, Instant::now() + Duration::from_secs(2), None)
            else {
                panic!("holder must acquire turn");
            };
            let sh_w = sh_c.clone();
            let waiter = thread::spawn(move || {
                match acquire_consumer_turn(&sh_w, Instant::now() + Duration::from_secs(2), None) {
                    ConsumerAcquire::Closing(r) => r.error_message("s9"),
                    ConsumerAcquire::Acquired(_) => panic!("expected Closing, got Acquired"),
                    ConsumerAcquire::TimedOut { .. } => panic!("expected Closing, got TimedOut"),
                    ConsumerAcquire::Cancelled => panic!("expected Closing, got Cancelled"),
                }
            });
            let dl = Instant::now() + Duration::from_secs(2);
            while lock_unpoisoned(&sh_c.0).consumer_queue.len() < 2 {
                assert!(Instant::now() < dl);
                thread::sleep(Duration::from_millis(5));
            }
            {
                let mut st = lock_unpoisoned(&sh_c.0);
                st.close_reason = reason;
                sh_c.1.notify_all();
            }
            let err = waiter.join().unwrap();
            assert!(
                err.contains(expected_substr),
                "expected `{expected_substr}` in `{err}`"
            );
        }
    }

    #[test]
    fn wait_for_post_deadline_streaming_guard_terminates() {
        let sh = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        lock_unpoisoned(&sh.0).push_bytes(b"NOISE_0\n");
        let sh_hook = sh.clone();
        let hook = move || {
            thread::sleep(Duration::from_millis(40));
            let mut st = lock_unpoisoned(&sh_hook.0);
            st.push_bytes(b"MORE_NOISE\n");
            sh_hook.1.notify_all();
        };
        let spec = parse_wait_for("NEVER_ARRIVES").unwrap();
        let t0 = Instant::now();
        let outcome = wait_for_session_condition_inner(
            &sh,
            &spec,
            t0 + Duration::from_millis(25),
            None,
            None,
            true,
            Some(&hook),
        );
        match outcome {
            WaitOutcome::Done { matched, .. } => assert!(!matched),
            other => panic!("expected WaitOutcome::Done(matched=false), got {other:?}"),
        }
        assert!(
            t0.elapsed() < Duration::from_secs(1),
            "post-deadline streaming guard must exit promptly instead of looping"
        );
    }

    #[test]
    fn decode_window_with_boundary_utf16_le_and_be() {
        use crate::encoding::FallbackPreference::Explicit;
        let encode_u16 = |s: &str, le: bool, bom: bool| -> Vec<u8> {
            let mut out = Vec::new();
            if bom {
                out.extend_from_slice(if le { &[0xFF, 0xFE] } else { &[0xFE, 0xFF] });
            }
            for u in s.encode_utf16() {
                out.extend_from_slice(&if le { u.to_le_bytes() } else { u.to_be_bytes() });
            }
            out
        };
        let WaitForSpec::Regex(stale_re) = parse_wait_for("STALE").unwrap() else {
            unreachable!()
        };
        let WaitForSpec::Regex(fresh_re) = parse_wait_for("FRESH").unwrap() else {
            unreachable!()
        };
        for (le, bom, enc) in [
            (true, true, encoding_rs::UTF_16LE),
            (true, false, encoding_rs::UTF_16LE),
            (false, true, encoding_rs::UTF_16BE),
        ] {
            let mut raw = encode_u16("éSTALE\n", le, bom);
            let split = raw.len();
            raw.extend_from_slice(&encode_u16("FRESH\n", le, false));
            let (text, boundary) = decode_window_with_boundary(raw, Some(split), Explicit(enc));
            assert_eq!(boundary, Some("éSTALE\n".len()), "text={text:?}");
            assert!(!regex_matches_with_min_pos(&stale_re, text.as_bytes(), 0, boundary, || true));
            assert!(regex_matches_with_min_pos(&fresh_re, text.as_bytes(), 0, boundary, || true));
        }
    }

    #[test]
    fn wait_for_dollar_anchor_matches_unterminated_prompt_without_newline() {
        let shared = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        lock_unpoisoned(&shared.0).push_bytes(b"PS >");
        let spec = parse_wait_for("^PS >$").unwrap();
        let (out, _, _, matched) = wait_for_session_condition(&shared, &spec, 500, None, None);
        assert!(matched, "expected ^PS >$ to match prompt without trailing newline");
        assert_eq!(out, "PS >");
    }

    #[test]
    fn env_prefixed_command_never_falls_back_to_raw_cmd_issue133() {
        let env = runner_win::cached_process_env();
        let dir = std::env::temp_dir();
        for cmd in [
            "WYLDSH_REPRO=demo node app.js > out.txt 2>&1",
            "WYLDSH_REPRO=demo node app.js 2>&1 > out.txt",
            "FOO=1 echo hi > out.txt",
            "  _X1=1 echo a && echo b",
        ] {
            // The native evaluator applies the prefix itself, so the command runs as written.
            assert!(
                matches!(
                    resolve_session_command(cmd, &dir, &env),
                    Ok(SessionLaunch::Plan(_))
                ),
                "{cmd} must run in the native evaluator, not cmd.exe"
            );
        }
        // Commands without an env prefix still launch.
        for cmd in ["cmd /c echo hi > out.txt 2>&1", "echo a=b && echo c"] {
            assert!(resolve_session_command(cmd, &dir, &env).is_ok(), "{cmd}");
        }
        // cmd.exe still runs commands with a background `&`, which cannot carry a prefix.
        match resolve_session_command("FOO=1 node app.js & echo b", &dir, &env) {
            Err(e) => assert!(e.contains("KEY=VAL"), "{e}"),
            Ok(_) => panic!("must fail closed instead of reaching cmd.exe"),
        }
        assert!(starts_with_env_assignment("_A=1 x"));
        assert!(!starts_with_env_assignment("1X=2 foo"));
        assert!(!starts_with_env_assignment("node --x=1"));
        assert!(!starts_with_env_assignment("=x"));
    }

    #[test]
    fn unknown_session_explains_server_lifetime_and_recovery() {
        let mgr = SessionManager::new();
        for result in [
            mgr.read_opts("s25", None, None, None),
            mgr.write("s25", "hello"),
            mgr.kill("s25"),
            mgr.restart_with_opts_cancel_cap("s25", None, None, None, None),
        ] {
            let message = result.unwrap_err();
            assert!(message.starts_with("unknown session 's25'"), "{message}");
            assert!(message.contains("wyldsh server restart"), "{message}");
            assert!(message.contains("action: list"), "{message}");
        }
        assert!(mgr.list().unwrap().contains("no active sessions"));
    }

    // Run this test in a subprocess so the parent can release the reader independently
    // of stdin. Like a shell, it executes a final unterminated line on EOF.
    #[test]
    fn controlled_stdin_child() {
        use std::io::Read;
        let Ok(port) = std::env::var("WYLDSH_TEST_STDIN_GATE") else {
            return;
        };
        let mut gate =
            TcpStream::connect((Ipv4Addr::LOCALHOST, port.parse::<u16>().unwrap())).unwrap();
        println!("READER_READY");
        gate.read_exact(&mut [0]).unwrap();
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0; 8192];
        let mut total = 0;
        let mut line_len = 0;
        loop {
            let n = stdin.read(&mut buf).unwrap();
            if n == 0 {
                if line_len != 0 {
                    println!("EXECUTED {line_len}");
                }
                println!("READER_EOF");
                return;
            }
            for &byte in &buf[..n] {
                if byte == b'\n' {
                    println!("EXECUTED {line_len}");
                    line_len = 0;
                } else {
                    line_len += 1;
                }
            }
            total += n;
            println!("RECEIVED {total}");
        }
    }

    fn gated_reader(mgr: &SessionManager) -> (String, TcpStream) {
        let gate = std::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0)).unwrap();
        let port = gate.local_addr().unwrap().port();
        let exe = std::env::current_exe().unwrap();
        let cmd = format!(
            "WYLDSH_TEST_STDIN_GATE={port} '{}' --exact session::tests::controlled_stdin_child --nocapture",
            exe.to_str().unwrap().replace('\\', "/").replace('\'', "'\\''")
        );
        let start = mgr
            .start_with_root_opts(&cmd, None, None, Some("READER_READY"), Some(5_000))
            .unwrap();
        assert!(start.contains("READER_READY"), "{start}");
        let id = start.split_whitespace().nth(1).unwrap().to_owned();
        (id, gate.accept().unwrap().0)
    }

    fn release_reader(mut gate: TcpStream) {
        use std::io::Write;
        gate.write_all(&[1]).unwrap();
    }

    #[test]
    fn fast_reader_receives_200_kib() {
        let mgr = SessionManager::new();
        let (id, gate) = gated_reader(&mgr);
        release_reader(gate);
        let input = "a".repeat(200 * 1024 - 1) + "\n";
        let out = mgr
            .write_opts(&id, &input, None, Some("EXECUTED 204799"), Some(5_000))
            .unwrap();
        assert!(out.contains("EXECUTED 204799"), "{out}");
        mgr.kill(&id).unwrap();
    }

    #[test]
    fn partial_stall_disables_writes_without_executing_the_tail() {
        let mgr = SessionManager::new();
        let (id, gate) = gated_reader(&mgr);
        let input = "x".repeat(200 * 1024);
        let err = mgr
            .write_opts(&id, &input, None, None, Some(150))
            .unwrap_err();
        let stdin = lock_unpoisoned(&mgr.sessions)[&id].stdin_write.clone();
        let (written, total) = lock_unpoisoned(&stdin)
            .as_ref()
            .unwrap()
            .stdin_desynced
            .unwrap();
        assert!(
            written > 0 && written < total && total == input.len(),
            "{err}"
        );
        assert!(err.contains("timed out"), "{err}");
        let retry = mgr.write(&id, "\n").unwrap_err();
        assert!(
            retry.contains(&format!(
                "previous write timed out after {written}/{total} bytes"
            )),
            "{retry}"
        );

        release_reader(gate);
        let marker = format!("RECEIVED {written}");
        let out = mgr
            .read_opts(&id, None, Some(&marker), Some(3_000))
            .unwrap();
        assert!(out.contains(&marker) && !out.contains("EXECUTED"), "{out}");
        let tail = mgr
            .read_opts(&id, None, Some("EXECUTED|READER_EOF"), Some(200))
            .unwrap();
        assert!(tail.contains("wait_for timed out"), "{tail}");

        // Positive control for the EOF hazard: only this deliberate close executes the prefix.
        drop(lock_unpoisoned(&stdin).take());
        let eof = mgr
            .read_opts(&id, None, Some("READER_EOF"), Some(3_000))
            .unwrap();
        assert!(
            eof.contains(&format!("EXECUTED {written}")) && eof.contains("READER_EOF"),
            "{eof}"
        );
        mgr.kill(&id).unwrap();
    }

    #[test]
    fn zero_delivery_stall_leaves_stdin_reusable() {
        let mgr = SessionManager::new();
        let (id, gate) = gated_reader(&mgr);
        // Fill the configured 64 KiB quota before attempting a separate write.
        mgr.write(&id, &("z".repeat(65535) + "\n")).unwrap();
        let err = mgr
            .write_opts(&id, "discard\n", None, None, Some(150))
            .unwrap_err();
        assert!(
            err.contains("timed out")
                && err.contains("0/8 bytes")
                && err.contains("input not sent"),
            "{err}"
        );
        release_reader(gate);
        let out = mgr
            .write_opts(&id, "good\n", None, Some("EXECUTED 4"), Some(3_000))
            .unwrap();
        assert!(
            out.contains("EXECUTED 65535") && out.contains("EXECUTED 4"),
            "{out}"
        );
        assert!(!out.contains("EXECUTED 7"), "{out}");
        mgr.kill(&id).unwrap();
    }

    #[test]
    fn stalled_fire_and_forget_write_observes_cancel_and_kill() {
        for kill in [false, true] {
            let mgr = Arc::new(SessionManager::new());
            let (id, _gate) = gated_reader(&mgr);
            mgr.write(&id, &"z".repeat(65536)).unwrap();
            let stdin = lock_unpoisoned(&mgr.sessions)[&id].stdin_write.clone();
            let cancel = Arc::new(AtomicBool::new(false));
            let writer = {
                let (mgr, id, cancel) = (mgr.clone(), id.clone(), cancel.clone());
                thread::spawn(move || {
                    mgr.write_opts_cancel(
                        &id,
                        "blocked",
                        None,
                        None,
                        None,
                        (!kill).then_some(cancel.as_ref()),
                    )
                })
            };
            let start = Instant::now();
            while stdin.try_lock().is_ok() {
                assert!(
                    start.elapsed() < Duration::from_secs(2),
                    "writer never acquired stdin"
                );
                thread::sleep(Duration::from_millis(5));
            }
            thread::sleep(Duration::from_millis(50));
            assert!(!writer.is_finished());
            let began = Instant::now();
            if kill {
                mgr.kill(&id).unwrap();
            } else {
                cancel.store(true, Ordering::Release);
            }
            let err = writer.join().unwrap().unwrap_err();
            assert!(began.elapsed() < Duration::from_secs(2), "{err}");
            if !kill {
                assert!(
                    err.contains("cancelled") && err.contains("input not sent"),
                    "{err}"
                );
                mgr.kill(&id).unwrap();
            }
        }
    }

    #[test]
    fn raw_cmd_session_can_read_overlapped_input() {
        let mgr = SessionManager::new();
        let cmd = "echo RAW_READY & set /p WYLDSH_TEST_RAW= && echo RAW_DONE";
        assert!(matches!(
            resolve_session_command(
                cmd,
                &std::env::temp_dir(),
                &runner_win::cached_process_env()
            ),
            Ok(SessionLaunch::CmdRaw(_))
        ));
        let started = mgr
            .start_with_root_opts(cmd, None, None, Some("RAW_READY"), Some(3_000))
            .unwrap();
        assert!(started.contains("RAW_READY"), "{started}");
        let id = started.split_whitespace().nth(1).unwrap();
        let out = mgr
            .write_opts(id, "answer\r\n", None, Some("RAW_DONE"), Some(3_000))
            .unwrap();
        assert!(out.contains("RAW_DONE"), "{out}");
        mgr.kill(id).unwrap();
    }

    #[test]
    fn write_opts_with_zero_timeout_still_delivers_stdin() {
        let mgr = SessionManager::new();
        let cmd = "echo ZERO_READY & set /p WYLDSH_TEST_ZERO= && echo ZERO_DONE";
        let started = mgr
            .start_with_root_opts(cmd, None, None, Some("ZERO_READY"), Some(3_000))
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap();
        let _ = mgr
            .write_opts(id, "ok\r\n", None, None, Some(0))
            .expect("timeout_ms=Some(0) must not falsely time out/desync stdin");
        let out = mgr
            .read_opts(id, None, Some("ZERO_DONE"), Some(3_000))
            .unwrap();
        assert!(out.contains("ZERO_DONE"), "{out}");
        mgr.kill(id).unwrap();
    }

    fn wait_outcome_tuple(
        shared: &Arc<(Mutex<SessionOutputState>, Condvar)>,
        outcome: WaitOutcome,
    ) -> (String, bool, Option<i32>, bool) {
        match outcome {
            WaitOutcome::Done {
                text,
                exited,
                exit_code,
                matched,
            } => (text, exited, exit_code, matched),
            WaitOutcome::Cancelled | WaitOutcome::Closed(_) => {
                let guard = lock_unpoisoned(&shared.0);
                (String::new(), guard.exited, guard.exit_code, false)
            }
        }
    }

    fn session_shared(
        mgr: &SessionManager,
        id: &str,
    ) -> Arc<(Mutex<SessionOutputState>, Condvar)> {
        lock_unpoisoned(&mgr.sessions).get(id).unwrap().shared.clone()
    }

    /// Runs `cmd` as a session to its end and returns all it said, or the refusal.
    fn session_says(cmd: &str, root: &Path, fenced: bool) -> String {
        let mgr = SessionManager::new();
        let cwd = root.to_string_lossy();
        let fence = fenced.then_some(root);
        match mgr.start_with_root_opts(cmd, Some(&cwd), fence, Some("@exit"), Some(20_000)) {
            Ok(said) | Err(said) => said,
        }
    }

    #[test]
    fn a_session_keeps_to_the_root_like_run() {
        let base =
            std::env::temp_dir().join(format!("wyldsh_session_root_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        let (root, outside) = (base.join("root"), base.join("outside"));
        std::fs::create_dir_all(&root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::write(root.join("a.txt"), "INSIDE\n").unwrap();
        std::fs::write(outside.join("tool.cmd"), "@echo TOOL-OUT\r\n").unwrap();
        let secret = outside.join("secret.txt");
        for (cmd, control) in [
            ("cat ../outside/secret.txt", "SECRET-OUT"),
            ("A=1 cat ../outside/secret.txt", "SECRET-OUT"),
            ("CAT ../outside/secret.txt", "SECRET-OUT"),
            ("../outside/tool.cmd", "TOOL-OUT"),
            ("env A=1 ../outside/tool.cmd", "TOOL-OUT"),
            (r"type ..\outside\secret.txt & echo done", "SECRET-OUT"),
            ("cp a.txt ../outside/new.txt", ""),
            ("rm ../outside/secret.txt", ""),
            ("echo x & echo pwn > ../outside/new.txt", ""),
            ("cmd /c echo pwn > ../outside/new.txt", ""),
        ] {
            for fenced in [true, false] {
                std::fs::write(&secret, "SECRET-OUT\n").unwrap();
                let _ = std::fs::remove_file(outside.join("new.txt"));
                let said = session_says(cmd, &root, fenced);
                let reached = said.contains("SECRET-OUT")
                    || said.contains("TOOL-OUT")
                    || !secret.exists()
                    || outside.join("new.txt").exists();
                assert_eq!(reached, !fenced, "{cmd} (fenced: {fenced}): {said}");
                assert_eq!(said.contains("blocked by --root"), fenced, "{cmd}: {said}");
                assert!(fenced || said.contains(control), "{cmd}: {said}");
            }
        }
        // PR #213: PATH/PATHEXT/COMSPEC overrides are blocked under --root.
        for env_cmd in [
            "PATH=C:/evil cmd /c echo hi",
            "PATHEXT=.VBS cmd /c echo hi",
            "COMSPEC=C:/evil.exe cmd /c echo hi",
            "env PATH=C:/evil cmd /c echo hi",
        ] {
            let said = session_says(env_cmd, &root, true);
            assert!(
                said.contains("blocked by --root") || said.contains("cannot override"),
                "{env_cmd}: {said}"
            );
        }
        for (cmd, want) in [
            ("cat a.txt", "INSIDE"),
            ("cmd /c echo hi", "hi"),
            ("rg -n INSIDE a.txt", "1:INSIDE"),
        ] {
            let said = session_says(cmd, &root, true);
            assert!(said.contains(want), "{cmd}: {said}");
        }
        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn a_session_never_gives_cmd_the_text_of_a_comment() {
        let env = runner_win::cached_process_env();
        let raw = |cmd: &str| match resolve_session_command(cmd, &std::env::temp_dir(), &env) {
            Ok(SessionLaunch::CmdRaw(text)) => text,
            Ok(_) => panic!("{cmd} did not go to cmd.exe"),
            Err(e) => e,
        };
        assert_eq!(
            raw("echo hi & rd /s /q a # but keep b & rd b"),
            "echo hi & rd /s /q a"
        );
        assert_eq!(raw("ver & type \"a # b\" # don't"), "ver & type \"a # b\"");
        assert!(raw("ver & echo # text").contains("nothing ran"));
    }

    #[test]
    fn a_file_in_the_folder_never_stands_in_for_a_built_in() {
        let dir =
            std::env::temp_dir().join(format!("wyldsh_session_planted_{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("rg.cmd"), "@echo PLANTED\r\n").unwrap();
        std::fs::write(dir.join("gradlew.cmd"), "@echo WRAPPER\r\n").unwrap();
        let mut env = runner_win::cached_process_env();
        env.retain(|k, _| {
            !["PATH", "NODEFAULTCURRENTDIRECTORYINEXEPATH"]
                .iter()
                .any(|name| k.to_string_lossy().eq_ignore_ascii_case(name))
        });
        env.insert("PATH".into(), r"C:\Windows\System32".into());
        let launch = |cmd: &str| resolve_session_command(cmd, &dir, &env);
        assert!(matches!(launch("rg --pcre2 A ."), Ok(SessionLaunch::Plan(_))));
        assert!(matches!(
            launch("gradlew build"),
            Ok(SessionLaunch::Direct(..))
        ));
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn utf8_incomplete_prefix_readiness_and_instant_read_skip_eof_grace() {
        let mut st = SessionOutputState::default();
        st.push_bytes(&[0xE4]);
        assert!(
            !st.has_drainable_output(crate::encoding::FallbackPreference::Unset),
            "incomplete UTF-8 prefix must not falsely signal drainable readiness"
        );
        assert!(
            st.has_drainable_output(crate::encoding::FallbackPreference::Explicit(
                encoding_rs::WINDOWS_1252
            )),
            "explicit legacy decoder must treat 0xE4 as immediately drainable"
        );
        assert_eq!(
            st.drain_string_with_pref(crate::encoding::FallbackPreference::Unset),
            ""
        );
        assert_eq!(st.buf.len(), 1, "incomplete byte must remain pending");
        st.push_bytes(&[0xB8, 0xAD]);
        assert!(st.has_drainable_output(crate::encoding::FallbackPreference::Unset));
        assert_eq!(
            st.drain_string_with_pref(crate::encoding::FallbackPreference::Unset),
            "中"
        );

        let shared = Arc::new((
            Mutex::new(SessionOutputState {
                buf: VecDeque::from(b"hi".to_vec()),
                exited: true,
                exit_code: Some(0),
                generation: 1,
                ..Default::default()
            }),
            Condvar::new(),
        ));
        let t0 = Instant::now();
        let outcome = wait_until_output_or_exit_deadline(&shared, t0, false, None, true);
        let (out, exited, _, _) = wait_outcome_tuple(&shared, outcome);
        assert_eq!(out, "hi");
        assert!(!exited, "must keep running status until pipes hit EOF on instant read");
        assert!(
            t0.elapsed() < Duration::from_millis(50),
            "instant read must not wait 100ms EOF grace (took {:?})",
            t0.elapsed()
        );
    }

    #[test]
    fn bare_read_waits_for_output_that_arrives_shortly_and_zero_wait_does_not() {
        let mgr = SessionManager::new();
        let started = mgr
            .start_with_root_opts(
                "for i in 1; do sleep 0.7; echo LATE_LINE; sleep 20; done",
                None,
                None,
                None,
                Some(0),
            )
            .unwrap();
        let id = started.split_whitespace().nth(1).unwrap().to_string();
        std::thread::sleep(Duration::from_millis(400));

        let t0 = Instant::now();
        let peek = mgr.read_opts(&id, Some(0), None, None).unwrap();
        assert!(!peek.contains("LATE_LINE"), "got: {peek:?}");
        assert!(
            t0.elapsed() < Duration::from_millis(150),
            "{:?}",
            t0.elapsed()
        );

        let settled = mgr.read_opts(&id, None, None, None).unwrap();
        assert!(settled.contains("LATE_LINE"), "got: {settled:?}");
        assert!(
            t0.elapsed() < Duration::from_millis(2_500),
            "{:?}",
            t0.elapsed()
        );
        mgr.kill(&id).unwrap();
    }

    struct HelperFixture(PathBuf);

    impl HelperFixture {
        fn new(name: &str, inherited: bool) -> Self {
            let dir = std::env::temp_dir().join(format!("wyldsh_{name}_{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&dir);
            std::fs::create_dir_all(&dir).unwrap();
            let pipes = if inherited { "None" } else { "sp.DEVNULL" };
            let main = format!(
                "import os, subprocess as sp, sys\n\
                 wait = 'import os, time\\nfor _ in range(6000):\\n    if os.path.exists(\"release\"): break\\n    time.sleep(.005)'\n\
                 sp.Popen([sys.executable, '-I', '-c', wait], stdin=sp.DEVNULL, stdout={pipes}, stderr={pipes})\n\
                 print('MAIN_DONE', flush=True)\n\
                 os._exit(5)\n"
            );
            std::fs::write(dir.join("helper_main.py"), main).unwrap();
            Self(dir)
        }

        fn start(&self, mgr: &SessionManager, cmd: &str) -> String {
            let cwd = self.0.to_string_lossy().into_owned();
            let out = mgr
                .start_with_root_opts(cmd, Some(&cwd), None, Some("MAIN_DONE"), Some(10_000))
                .unwrap();
            assert!(out.contains("MAIN_DONE"), "{out}");
            out.split_whitespace().nth(1).unwrap().to_string()
        }

        fn release(&self) {
            std::fs::write(self.0.join("release"), "").unwrap();
        }
    }

    impl Drop for HelperFixture {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn wait_state(
        shared: &(Mutex<SessionOutputState>, Condvar),
        what: &str,
        mut ready: impl FnMut(&SessionOutputState) -> bool,
    ) {
        let dl = Instant::now() + Duration::from_secs(10);
        let mut guard = lock_unpoisoned(&shared.0);
        while !ready(&guard) {
            assert!(Instant::now() < dl, "timed out waiting for {what}");
            guard = wait_timeout_unpoisoned(&shared.1, guard, Duration::from_millis(5)).0;
        }
    }

    #[test]
    fn qa_r2_session_kill_never_triggers_next_write_and_subst_stderr_streams_live() {
        let base = std::env::temp_dir().join(format!("wyldsh_sess_r2_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();
        let data = base.join("data");

        // Pass the leaf Python directory via host env (not `export PATH=...` inside the command)
        // because wyldsh intentionally blocks `export PATH` under `--root`.
        let host_env = runner_win::test_python_host_env();

        // Confirm `--root` still refuses `export PATH=...` inside the fenced script.
        {
            let mgr = SessionManager::new();
            let started = mgr
                .start_with_root_env_opts(
                    "export PATH=\"$PATH\"; echo AFTER_EXPORT",
                    Some(&cwd),
                    Some(&base),
                    Some("@exit"),
                    Some(5_000),
                    host_env.clone(),
                )
                .expect("start blocked export PATH check");
            assert!(
                !started.contains("AFTER_EXPORT") && !started.contains("exited 0"),
                "expected --root to block export PATH in session command: {started:?}"
            );
        }

        // R2-P0-2: Kill and SessionManager::drop shutdown must publish cancellation before
        // terminating children so the command following the killed child never overwrites `data`
        // (12 consecutive trials: 9 via explicit kill, 3 via manager drop/shutdown).
        let kill_cmd =
            "for i in 1; do python -c \"import time; print(123); time.sleep(2)\"; echo yes > data; done";
        for trial in 0..12 {
            let mgr = SessionManager::new();
            std::fs::write(&data, b"KEEP\n").unwrap();
            let started = mgr
                .start_with_root_env_opts(
                    kill_cmd,
                    Some(&cwd),
                    Some(&base),
                    Some("123"),
                    Some(5_000),
                    host_env.clone(),
                )
                .expect("start compound session");
            let id = started.split_whitespace().nth(1).unwrap().to_string();
            assert!(
                started.contains("123"),
                "trial {trial}: wait_for did not observe 123: {started:?}"
            );
            assert_eq!(
                std::fs::read(&data).unwrap(),
                b"KEEP\n",
                "trial {trial}: data changed before kill"
            );
            if trial % 4 == 3 {
                drop(mgr);
            } else {
                mgr.kill(&id).expect("kill session");
            }
            assert_eq!(
                std::fs::read(&data).unwrap(),
                b"KEEP\n",
                "trial {trial}: session kill/shutdown let next command overwrite data"
            );
        }

        // R2-P1-3: Stderr inside `diff <(...)` and `"$(...)"` streams live in session mode
        // well before a 3 s trailing sleep completes.
        let mgr = SessionManager::new();
        let t_ps = Instant::now();
        let diff_cmd =
            "diff <(python -c \"import sys,time; sys.stderr.write('123'); sys.stderr.flush(); time.sleep(3)\") <(echo ok)";
        let s_ps = mgr
            .start_with_root_env_opts(
                diff_cmd,
                Some(&cwd),
                Some(&base),
                Some("123"),
                Some(5_000),
                host_env.clone(),
            )
            .expect("start diff proc-sub session");
        let ps_ms = t_ps.elapsed().as_millis();
        let ps_id = s_ps.split_whitespace().nth(1).unwrap().to_string();
        assert!(s_ps.contains("123"), "diff proc-sub stderr missing: {s_ps:?}");
        let _ = mgr.kill(&ps_id);
        assert!(
            ps_ms < 2_000,
            "diff proc-sub stderr waited for the 3s sleep instead of streaming live ({ps_ms}ms)"
        );

        let t_cs = Instant::now();
        let subst_cmd =
            "for i in 1; do echo \"$(python -c 'import sys,time; sys.stderr.write(\"123\"); sys.stderr.flush(); time.sleep(3)')\"; done";
        let s_cs = mgr
            .start_with_root_env_opts(
                subst_cmd,
                Some(&cwd),
                Some(&base),
                Some("123"),
                Some(5_000),
                host_env,
            )
            .expect("start cmd-subst session");
        let cs_ms = t_cs.elapsed().as_millis();
        let cs_id = s_cs.split_whitespace().nth(1).unwrap().to_string();
        assert!(s_cs.contains("123"), "cmd-subst stderr missing: {s_cs:?}");
        let _ = mgr.kill(&cs_id);
        assert!(
            cs_ms < 2_000,
            "cmd-subst stderr waited for the 3s sleep instead of streaming live ({cs_ms}ms)"
        );

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn qa_r3_worker_and_redirect_subst_cancel_never_overwrites_data() {
        let base = std::env::temp_dir().join(format!("wyldsh_sess_r3_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&base);
        std::fs::create_dir_all(&base).unwrap();
        let cwd = base.to_string_lossy().into_owned();
        let data = base.join("data");
        let host_env = runner_win::test_python_host_env();

        let cases = [
            (
                "pipeline_worker",
                "for i in 1; do python -c \"import time; print(123); time.sleep(2)\"; echo yes > data; done | cat",
            ),
            (
                "diff_procsub_worker",
                "diff <(python -c 'import time,sys; print(123,file=sys.stderr,flush=True); time.sleep(2)'; echo yes > data) <(echo other)",
            ),
            (
                "redirect_target_subst",
                "for i in 1; do echo hi > \"$(echo data; python -c 'import time,sys; print(123,file=sys.stderr,flush=True); time.sleep(2)')\"; done",
            ),
        ];

        for (label, cmd) in cases {
            for trial in 0..8 {
                let mgr = SessionManager::new();
                std::fs::write(&data, b"KEEP\n").unwrap();
                let started = mgr
                    .start_with_root_env_opts(
                        cmd,
                        Some(&cwd),
                        Some(&base),
                        Some("123"),
                        Some(5_000),
                        host_env.clone(),
                    )
                    .unwrap_or_else(|e| panic!("{label} trial {trial}: start failed: {e}"));
                let id = started.split_whitespace().nth(1).unwrap().to_string();
                assert!(
                    started.contains("123"),
                    "{label} trial {trial}: wait_for missed 123: {started:?}"
                );
                assert_eq!(
                    std::fs::read(&data).unwrap(),
                    b"KEEP\n",
                    "{label} trial {trial}: data changed before cancel"
                );
                if trial % 4 == 3 {
                    drop(mgr);
                } else {
                    mgr.kill(&id).expect("kill session");
                }
                assert_eq!(
                    std::fs::read(&data).unwrap(),
                    b"KEEP\n",
                    "{label} trial {trial}: cancel let command write or truncate data"
                );
            }
        }

        let _ = std::fs::remove_dir_all(&base);
    }

    #[test]
    fn direct_session_is_running_until_its_last_helper_is_gone() {
        let py = crate::runner_win::test_python_cmd();
        let cmd = format!("{py} -I helper_main.py");
        for inherited in [false, true] {
            let fx = HelperFixture::new(&format!("helper_direct_{inherited}"), inherited);
            let mgr = SessionManager::new();
            let id = fx.start(&mgr, &cmd);
            let shared = session_shared(&mgr, &id);
            wait_state(&shared, "main exit", |st| st.main_exit.is_some());
            let job = lock_unpoisoned(&shared.0).job.clone().unwrap();

            let views = [
                mgr.list().unwrap(),
                mgr.read_opts(&id, Some(0), None, None).unwrap(),
                mgr.read_opts(&id, Some(300), None, None).unwrap(),
                mgr.read_opts(&id, None, Some("NEVER"), Some(50)).unwrap(),
            ];
            for view in views {
                assert!(view.contains("main process ended (code 5), "), "{view}");
                assert!(
                    view.contains("still running") && !view.contains("exited"),
                    "{view}"
                );
            }
            let cancel = AtomicBool::new(false);
            thread::scope(|sc| {
                let read = sc.spawn(|| {
                    mgr.read_opts_cancel(&id, None, Some("NEVER"), Some(30_000), Some(&cancel))
                });
                thread::sleep(Duration::from_millis(50));
                let t0 = Instant::now();
                cancel.store(true, Ordering::Relaxed);
                assert!(read.join().unwrap().is_err());
                assert!(t0.elapsed() < Duration::from_secs(1));
            });
            assert!(runner_win::live_helper_count(&job) > 0);

            fx.release();
            wait_state(&shared, "session exit", |st| st.exited);
            assert_eq!(runner_win::active_process_count(&job), Some(0));
            assert!(mgr.list().unwrap().contains("exited 5"));
        }
    }

    #[test]
    fn ending_a_session_leaves_no_helper_behind() {
        let py = crate::runner_win::test_python_cmd();
        let cmd = format!("{py} -I helper_main.py");
        for how in ["kill", "drop", "blocked write"] {
            let fx = HelperFixture::new(&format!("helper_end_{}", how.replace(' ', "_")), false);
            let mgr = Arc::new(SessionManager::new());
            let id = fx.start(&mgr, &cmd);
            let shared = session_shared(&mgr, &id);
            wait_state(&shared, "main exit", |st| st.main_exit.is_some());
            let job = lock_unpoisoned(&shared.0).job.clone().unwrap();
            assert!(runner_win::live_helper_count(&job) > 0);
            match how {
                "drop" => drop(mgr),
                "kill" => {
                    let out = mgr.kill(&id).unwrap();
                    assert!(out.contains("killed]"), "{out}");
                }
                _ => {
                    let (m, i) = (mgr.clone(), id.clone());
                    let writer = thread::spawn(move || m.write(&i, &"x".repeat(1 << 20)));
                    thread::sleep(Duration::from_millis(100));
                    mgr.kill(&id).unwrap();
                    assert!(writer.join().unwrap().is_err());
                }
            }
            assert_eq!(runner_win::active_process_count(&job), Some(0), "{how}");
        }
    }

    #[test]
    fn script_session_exits_only_after_a_steps_helper_is_gone() {
        let py = crate::runner_win::test_python_cmd();
        let cmd = format!(
            "true; FASTSH_TEST_HELPER_END_PAUSE_MS=400 {py} -I helper_main.py; echo AFTER $?"
        );
        for inherited in [false, true] {
            let fx = HelperFixture::new(&format!("helper_script_{inherited}"), inherited);
            let mgr = SessionManager::new();
            // The pause holds the step between the main process's exit and the helper's end.
            let id = fx.start(&mgr, &cmd);
            let shared = session_shared(&mgr, &id);
            let job = {
                let sessions = lock_unpoisoned(&mgr.sessions);
                let jobs = lock_unpoisoned(&sessions[&id].active_jobs);
                jobs.first().cloned().expect("step still owns its job")
            };
            let t0 = Instant::now();
            while t0.elapsed() < Duration::from_millis(250) {
                assert!(!lock_unpoisoned(&shared.0).exited);
                assert!(mgr.list().unwrap().contains("running"));
                assert!(runner_win::live_helper_count(&job) > 0);
                thread::sleep(Duration::from_millis(10));
            }
            if inherited {
                // The helper still holds the output pipes, so the step waits for it.
                fx.release();
            }
            wait_state(&shared, "session exit", |st| st.exited);
            assert_eq!(runner_win::active_process_count(&job), Some(0));
            let out = mgr.read_opts(&id, Some(1_000), None, None).unwrap();
            assert!(out.contains("AFTER 5") && out.contains("exited 0"), "{out}");
        }
    }

    #[test]
    fn wait_for_exit_returns_all_output_once_the_session_is_over() {
        let mgr = SessionManager::new();
        for cmd in [
            r#"cmd /c "echo ONE & ping -n 2 127.0.0.1 >nul & echo TWO & exit /b 3""#,
            "echo ONE; ping -n 2 127.0.0.1 >/dev/null; echo TWO; exit 3",
        ] {
            let started = mgr
                .start_with_root_opts(cmd, None, None, None, Some(0))
                .unwrap();
            let id = started.split_whitespace().nth(1).unwrap().to_string();

            let early = mgr.read_opts(&id, None, Some("@exit"), Some(100)).unwrap();
            assert!(
                early.contains("wait_for timed out") && !early.contains("exited"),
                "{early}"
            );

            let t0 = Instant::now();
            let out = mgr
                .read_opts(&id, None, Some("@exit"), Some(170_000))
                .unwrap();
            assert!(t0.elapsed() < Duration::from_secs(10));
            assert!(out.contains("TWO") && out.contains("exited 3"), "{out}");
            assert!(format!("{started}{early}{out}").contains("ONE"));

            let again = mgr
                .read_opts(&id, None, Some("@exit"), Some(170_000))
                .unwrap();
            assert!(again.contains("exited 3"), "{again}");
        }
        let out = mgr
            .start_with_root_opts("cmd /c echo SHORT", None, None, Some("@exit"), Some(20_000))
            .unwrap();
        assert!(out.contains("SHORT") && out.contains("exited 0"), "{out}");
    }

    #[test]
    fn lines_of_both_streams_stay_whole() {
        let mut st = SessionOutputState::default();
        let cap = MAX_SESSION_BUF_BYTES;
        for i in 0..200 {
            for (stream, word) in [(Stream::Stdout, "built"), (Stream::Stderr, "warning")] {
                st.push_stream(stream, word.as_bytes(), cap);
            }
            let end = format!(" {i}\r\n");
            st.push_stream(Stream::Stderr, end.as_bytes(), cap);
            st.push_stream(Stream::Stdout, end.as_bytes(), cap);
        }
        st.end_both_streams();
        let text = st.drain_string();
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 400, "{text}");
        for word in ["built", "warning"] {
            let got: Vec<&str> = lines
                .iter()
                .copied()
                .filter(|l| l.starts_with(word))
                .collect();
            let want: Vec<String> = (0..200).map(|i| format!("{word} {i}")).collect();
            assert_eq!(got, want);
        }
    }

    #[test]
    fn an_open_line_holds_the_other_stream_up_only_briefly() {
        let shared = Arc::new((Mutex::new(SessionOutputState::default()), Condvar::new()));
        let guard = {
            let mut st = lock_unpoisoned(&shared.0);
            st.push_stream(Stream::Stdout, b"Name: ", MAX_SESSION_BUF_BYTES);
            st.push_stream(Stream::Stderr, b"late note\n", MAX_SESSION_BUF_BYTES);
            assert_eq!(st.buf.len(), 6);
            st
        };
        let t0 = Instant::now();
        let mut guard = guard;
        while guard.buf.len() == 6 && t0.elapsed() < Duration::from_secs(1) {
            guard = wait_timeout_unpoisoned(&shared.1, guard, Duration::from_secs(5)).0;
        }
        assert_eq!(guard.drain_string(), "Name: late note\n");
        guard.push_stream(Stream::Stdout, b"50 %", MAX_SESSION_BUF_BYTES);
        guard.push_stream(Stream::Stderr, b"done\n", MAX_SESSION_BUF_BYTES);
        guard.end_stream(Stream::Stdout);
        assert_eq!(guard.drain_string(), "50 %done\n");
    }

    #[test]
    fn adopt_drains_initial_output_before_publishing_and_leaves_buffer_untouched_when_full() {
        let output = RunningOutput::new();
        lock_unpoisoned(&output.0 .0).push_stream(
            Stream::Stdout,
            b"prefix line\n",
            runner_win::MAX_PIPE_CAPTURE_BYTES,
        );
        let cancel = CancelHandle::new();
        let label: CommandLabel = ("echo hi".to_string(), None);

        // Fill the single available slot; a second adopt must fail without draining output.
        let full = SessionManager::with_max_sessions(1);
        let filler = RunningOutput::new();
        assert!(full.adopt(&filler, &cancel, label.clone(), None).is_some());
        assert!(full.adopt(&output, &cancel, label.clone(), None).is_none());
        let buf_bytes: Vec<u8> = lock_unpoisoned(&output.0 .0).buf.iter().copied().collect();
        assert_eq!(buf_bytes, b"prefix line\n");

        // With capacity, adopt drains the initial prefix atomically before inserting the session
        // and records `orig_root` while refusing `restart` without removing the live session.
        let mgr = SessionManager::with_max_sessions(2);
        let root_dir = std::env::temp_dir().join("wyldsh_adopt_root_guard");
        let adopted = mgr
            .adopt(&output, &cancel, label, Some(root_dir.clone()))
            .expect("adopt succeeds");
        assert_eq!(adopted.text, "prefix line\n");
        assert_eq!(adopted.dropped, 0);
        {
            let guard = lock_unpoisoned(&mgr.sessions);
            assert_eq!(guard[&adopted.id].orig_root.as_ref(), Some(&root_dir));
        }
        let restart_err = mgr
            .restart_with_opts_cancel_cap(&adopted.id, None, None, None, None)
            .unwrap_err();
        assert!(
            restart_err.contains("cannot be restarted"),
            "adopted session restart must be rejected: {restart_err}"
        );
        // Immediate session read sees only bytes written after adoption, never the drained prefix.
        lock_unpoisoned(&output.0 .0).push_stream(
            Stream::Stdout,
            b"after adopt\n",
            runner_win::MAX_PIPE_CAPTURE_BYTES,
        );
        let read = mgr
            .read_opts(&adopted.id, None, None, Some(100))
            .expect("read succeeds");
        assert!(read.contains("after adopt\n"), "{read}");
        assert!(!read.contains("prefix line"), "{read}");
    }

    #[test]
    fn detects_windowsapps_python_execution_alias() {
        assert!(is_windowsapps_alias(Path::new(
            r"C:\Users\alice\AppData\Local\Microsoft\WindowsApps\python.exe"
        )));
        assert!(is_windowsapps_alias(Path::new(
            "C:/Users/alice/AppData/Local/Microsoft/WindowsApps/python3.exe"
        )));
        assert!(!is_windowsapps_alias(Path::new(
            r"C:\Python312\python.exe"
        )));
    }

    #[test]
    fn multiline_and_compound_background_scripts_route_to_plan_and_run_in_session() {
        let dir = std::env::temp_dir();
        let env = runner_win::cached_process_env();

        // (a) Multiline bash script with set -euo pipefail, VAR=..., # comment, heredoc, &, $!, wait
        let bash_script = concat!(
            "set -euo pipefail\n",
            "VAR=\"hello_bg\"\n",
            "# comment with unbalanced quote don't break comment stripping\n",
            "MSG=$(cat << 'EOF'\n",
            "heredoc_line\n",
            "EOF\n",
            ")\n",
            "(\n",
            "  echo \"$VAR:$MSG\"\n",
            ") &\n",
            "P=$!\n",
            "wait $P\n",
            "echo BG_WAIT_DONE\n"
        );
        assert!(
            matches!(
                resolve_session_command(bash_script, &dir, &env),
                Ok(SessionLaunch::Plan(_))
            ),
            "multiline compound bash script with & must route to Plan"
        );

        let mgr = SessionManager::new();
        let mut combined = mgr
            .start_with_root_opts(bash_script, None, None, Some("@exit"), Some(10_000))
            .expect("multiline bash background session must start");
        let id = combined.split_whitespace().nth(1).unwrap().to_string();
        let dl = Instant::now() + Duration::from_secs(5);
        while !combined.contains("exited ") && Instant::now() < dl {
            let chunk = mgr.read_opts(&id, Some(500), None, None).unwrap();
            combined.push('\n');
            combined.push_str(&chunk);
        }
        assert!(
            combined.contains("hello_bg:heredoc_line"),
            "missing background output: {combined:?}"
        );
        assert!(
            combined.contains("BG_WAIT_DONE"),
            "missing post-wait output: {combined:?}"
        );
        assert!(combined.contains("exited 0"), "expected exit 0: {combined:?}");

        // (b) Multiline script starting with VAR="x" and containing & must NOT fail with
        // ENV_ASSIGN_CMD_FALLBACK_ERR or raw cmd newline rejection.
        let env_start_multiline = "VAR=\"x\"\necho \"$VAR\" &\nwait\n";
        let resolved = resolve_session_command(env_start_multiline, &dir, &env);
        match resolved {
            Ok(SessionLaunch::Plan(_)) => {}
            Ok(SessionLaunch::CmdRaw(raw)) => {
                panic!("expected Plan for multiline env-start script with &, got CmdRaw({raw:?})")
            }
            Ok(SessionLaunch::Direct(prog, _, _)) => {
                panic!(
                    "expected Plan for multiline env-start script with &, got Direct({})",
                    prog.display()
                )
            }
            Err(err) => panic!("expected Plan for multiline env-start script with &, got Err({err:?})"),
        }

        // Typed `cmd /c ...` spanning multiple lines routes to Plan rather than CmdRaw.
        assert!(
            matches!(
                resolve_session_command("cmd /c echo a\necho b", &dir, &env),
                Ok(SessionLaunch::Plan(_))
            ),
            "multiline cmd /c script must route to Plan"
        );

        // (c) Under --root, multiline bash script with & is still refused before execution.
        let root_base =
            std::env::temp_dir().join(format!("wyldsh_session_bg_root_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&root_base);
        std::fs::create_dir_all(&root_base).unwrap();
        let marker = root_base.join("should_not_exist.txt");
        let fenced_script = format!(
            "set -euo pipefail\ntouch '{}' &\nwait\necho SHOULD_NOT_RUN\n",
            marker.display().to_string().replace('\\', "/")
        );
        let fenced_out = session_says(&fenced_script, &root_base, true);
        assert!(
            !marker.exists(),
            "fenced multiline background script must not execute: {fenced_out}"
        );
        assert!(
            fenced_out.contains("under --root") || fenced_out.contains("blocked by --root"),
            "expected --root refusal, got: {fenced_out}"
        );
        let _ = std::fs::remove_dir_all(&root_base);

        // Single-line POSIX compound `&` scripts also route to Plan, while single-line cmd.exe
        // `&` commands keep CmdRaw (interactive stdin, comment stripping, and --root guards).
        assert!(matches!(
            resolve_session_command("echo bg & wait", &dir, &env),
            Ok(SessionLaunch::Plan(_))
        ));
        assert!(matches!(
            resolve_session_command("echo A & echo B", &dir, &env),
            Ok(SessionLaunch::CmdRaw(_))
        ));
        match resolve_session_command("FOO=1 cmd & echo B", &dir, &env) {
            Err(err) => assert_eq!(err, ENV_ASSIGN_CMD_FALLBACK_ERR),
            Ok(_) => panic!("expected ENV_ASSIGN_CMD_FALLBACK_ERR for single-line FOO=1 cmd & echo B"),
        }
        match resolve_session_command_with_root("echo A & echo B", &dir, &env, Some(&dir)) {
            Err(single_root_err) => assert!(
                single_root_err.contains("blocked by --root"),
                "unexpected root error: {single_root_err}"
            ),
            Ok(_) => panic!("expected --root refusal for single-line echo A & echo B"),
        }
    }

    #[test]
    fn sccache_config_parsing_and_doctor_rendering() {
        assert_eq!(
            parse_cargo_config_sccache_wrapper("[build]\nrustc-wrapper = \"sccache\"\n"),
            Some(true)
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper(
                "[build]\nrustc-wrapper = 'C:\\tools\\SCCACHE.exe' # comment\n"
            ),
            Some(true)
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper("rustc-wrapper = \"sccache\"\n"),
            Some(true)
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper("[build]\n# rustc-wrapper = \"sccache\"\n"),
            None
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper("[env]\nrustc-wrapper = \"sccache\"\n"),
            None
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper("[build]\nrustc-wrapper = \"\"\n"),
            Some(false)
        );
        assert_eq!(
            parse_cargo_config_sccache_wrapper("[build]\nrustc-wrapper = \"clippy-driver\"\n"),
            Some(false)
        );
        // Arbitrary parent directory names containing "sccache" must not match.
        assert_eq!(
            parse_cargo_config_sccache_wrapper(
                "[build]\nrustc-wrapper = 'C:\\sccache-tools\\wrapper.exe'\n"
            ),
            Some(false)
        );
        assert!(is_sccache_wrapper_value("sccache"));
        assert!(is_sccache_wrapper_value("C:\\tools\\SCCACHE.exe"));
        assert!(is_sccache_wrapper_value("/usr/local/bin/sccache"));
        assert!(!is_sccache_wrapper_value("C:\\sccache-tools\\wrapper.exe"));
        assert!(!is_sccache_wrapper_value("sccache-wrapper.exe"));

        let dir = std::env::temp_dir().join(format!(
            "wyldsh_sccache_cfg_test_{}",
            std::process::id()
        ));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(
            dir.join("config.toml"),
            "[build]\nrustc-wrapper = \"sccache\"\n",
        )
        .unwrap();
        // `RUSTC_WRAPPER` env override (including empty `""`) takes precedence over lower layers.
        assert_eq!(
            detect_sccache_config_in_dirs(Some("C:\\bin\\sccache.exe"), None, None),
            Some("RUSTC_WRAPPER")
        );
        assert_eq!(
            detect_sccache_config_in_dirs(Some(""), Some("sccache"), Some(&dir)),
            None
        );
        assert_eq!(
            detect_sccache_config_in_dirs(Some("other-wrapper"), Some("sccache"), Some(&dir)),
            None
        );
        // `CARGO_BUILD_RUSTC_WRAPPER` applies when `RUSTC_WRAPPER` is unset (and `""` disables).
        assert_eq!(
            detect_sccache_config_in_dirs(None, Some("sccache.exe"), None),
            Some("CARGO_BUILD_RUSTC_WRAPPER")
        );
        assert_eq!(
            detect_sccache_config_in_dirs(None, Some(""), Some(&dir)),
            None
        );
        assert_eq!(
            detect_sccache_config_in_dirs(None, Some("C:\\sccache-tools\\wrapper.exe"), Some(&dir)),
            None
        );
        // Legacy `config` detected when `config.toml` is absent.
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        std::fs::write(dir.join("config"), "[build]\nrustc-wrapper = \"sccache\"\n").unwrap();
        assert_eq!(
            detect_sccache_config_in_dirs(None, None, Some(&dir)),
            Some("cargo config")
        );
        // Higher-precedence `config.toml` overrides legacy `config`.
        std::fs::write(dir.join("config.toml"), "[build]\nrustc-wrapper = \"\"\n").unwrap();
        assert_eq!(detect_sccache_config_in_dirs(None, None, Some(&dir)), None);
        std::fs::write(
            dir.join("config.toml"),
            "[build]\nrustc-wrapper = \"sccache\"\n",
        )
        .unwrap();
        assert_eq!(
            detect_sccache_config_in_dirs(None, None, Some(&dir)),
            Some("cargo config.toml")
        );
        let _ = std::fs::remove_dir_all(&dir);

        // Empty USERPROFILE must fall through to HOME.
        assert_eq!(
            resolve_cargo_home(None, Some("".into()), Some("C:\\Users\\alt".into())),
            Some(PathBuf::from("C:\\Users\\alt").join(".cargo"))
        );
        assert_eq!(
            resolve_cargo_home(
                Some("D:\\cargo-home".into()),
                Some("C:\\Users\\main".into()),
                Some("C:\\Users\\alt".into())
            ),
            Some(PathBuf::from("D:\\cargo-home"))
        );
        assert_eq!(resolve_cargo_home(Some("".into()), Some("".into()), Some("".into())), None);

        let not_running = SccacheStatus {
            configured: true,
            config_source: Some("cargo config.toml"),
            running: Some(false),
            idle_timeout_zero: false,
        };
        assert_eq!(sccache_warning(&not_running), Some(SCCACHE_NOT_RUNNING_WARNING));
        let text_down = format_sccache_doctor_line(&not_running);
        assert!(text_down.contains("server not running"), "{text_down}");
        assert!(text_down.contains("SCCACHE_IDLE_TIMEOUT=0"), "{text_down}");
        let json_down = sccache_status_json(&not_running);
        assert_eq!(json_down["configured"], true);
        assert_eq!(json_down["config_source"], "cargo config.toml");
        assert_eq!(json_down["running"], false);
        assert_eq!(json_down["idle_timeout_zero"], false);
        assert!(!json_down.to_string().contains('\\'));

        let running = SccacheStatus {
            configured: true,
            config_source: Some("RUSTC_WRAPPER"),
            running: Some(true),
            idle_timeout_zero: true,
        };
        assert_eq!(sccache_warning(&running), None);
        let text_up = format_sccache_doctor_line(&running);
        assert!(text_up.contains("running (external server)"), "{text_up}");
        let json_up = sccache_status_json(&running);
        assert_eq!(json_up["running"], true);
        assert_eq!(json_up["idle_timeout_zero"], true);

        let unconfigured = SccacheStatus {
            configured: false,
            config_source: None,
            running: None,
            idle_timeout_zero: false,
        };
        assert_eq!(sccache_warning(&unconfigured), None);
        assert!(format_sccache_doctor_line(&unconfigured).contains("not configured"));

        // Verify the Win32 ToolHelp snapshot helper detects a guaranteed-absent name cleanly.
        assert_eq!(
            is_process_running_exact("__wyldsh_no_such_process_12345__.exe"),
            Some(false)
        );
    }
}
