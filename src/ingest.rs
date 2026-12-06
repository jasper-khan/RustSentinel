//! Log sources: one thread per jail source, matching lines where they are read and handing
//! only the hits to the engine. Files are followed through inotify through both kinds of
//! rotation; the journal is read through `journalctl` and resumed after its cursor.

use std::fs::File;
use std::io::{self, Read, Seek, SeekFrom};
use std::os::fd::{AsFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::process::{ChildStdin, Command, Stdio};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc::{SyncSender, TrySendError};
use std::sync::{Arc, Mutex, RwLock};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use inotify::{Inotify, WatchDescriptor, WatchMask};
use serde::Deserialize;

use crate::config::{Jail, Source as LogSource};
use crate::matcher::{Matcher, Scan};
use crate::state::{now_ms, Ms};
use crate::Msg;

/// A line longer than this is dropped whole, up to its newline; what follows is still read.
pub const MAX_LINE: usize = 32 * 1024;
const CHUNK: usize = 64 * 1024;
const TICK: Duration = Duration::from_millis(500);
/// Lines read in one wake-up above this mean the source is running ahead of rustsentinel.
const BACKLOG_LINES: usize = 50_000;
/// More than one malformed line per this many is not reported again.
const MALFORMED_EVERY: u64 = 1000;

/// The slot a reload swaps a jail's rules in while the source thread keeps running.
pub type Rules = Arc<RwLock<Arc<Matcher>>>;

/// Reads lines out of any stream through one reused buffer, never holding more than a chunk
/// and one line.
pub struct LineReader<R> {
    inner: R,
    chunk: Box<[u8]>,
    start: usize,
    end: usize,
    carry: Vec<u8>,
    line: Vec<u8>,
    discarding: bool,
    eof: bool,
    consumed: u64,
}

#[derive(Debug, PartialEq, Eq)]
pub enum Piece<'a> {
    Line(&'a [u8]),
    Eof,
}

impl<R: Read> LineReader<R> {
    pub fn new(inner: R) -> Self {
        LineReader {
            inner,
            chunk: vec![0; CHUNK].into_boxed_slice(),
            start: 0,
            end: 0,
            carry: Vec::new(),
            line: Vec::new(),
            discarding: false,
            eof: false,
            consumed: 0,
        }
    }

    pub fn get_ref(&self) -> &R {
        &self.inner
    }

    pub fn get_mut(&mut self) -> &mut R {
        &mut self.inner
    }

    /// Bytes of the file consumed so far, including bytes of a line still being assembled.
    pub fn consumed(&self) -> u64 {
        self.consumed
    }

    /// Forgets what was buffered and counts from `consumed` on: after the file was
    /// truncated, or to skip what precedes the position the file was opened at.
    pub fn reset(&mut self, consumed: u64) {
        (self.start, self.end, self.eof) = (0, 0, false);
        self.carry.clear();
        self.discarding = false;
        self.consumed = consumed;
    }

    pub fn read_line(&mut self) -> io::Result<Piece<'_>> {
        loop {
            let buffered = &self.chunk[self.start..self.end];
            let Some(newline) = buffered.iter().position(|&byte| byte == b'\n') else {
                let tail = &self.chunk[self.start..self.end];
                if !self.discarding && self.carry.len() + tail.len() > MAX_LINE {
                    self.carry.clear();
                    self.discarding = true;
                }
                if !self.discarding {
                    self.carry.extend_from_slice(tail);
                }
                // Count every byte, discarded or carried: the offset has to match the file
                // so a truncation is noticed even after an overlong line.
                self.consumed += tail.len() as u64;
                (self.start, self.end) = (0, 0);
                if self.eof {
                    // A last line without its newline is an unfinished record: dropped.
                    self.eof = false;
                    return Ok(Piece::Eof);
                }
                self.end = self.inner.read(&mut self.chunk)?;
                self.eof = self.end == 0;
                continue;
            };
            let complete = &buffered[..newline];
            let too_long = self.carry.len() + complete.len() > MAX_LINE;
            self.line.clear();
            if !self.discarding && !too_long {
                self.line.extend_from_slice(&self.carry);
                self.line.extend_from_slice(complete);
            }
            self.consumed += complete.len() as u64 + 1;
            self.carry.clear();
            self.start += newline + 1;
            if !too_long && !std::mem::take(&mut self.discarding) {
                return Ok(Piece::Line(&self.line));
            }
        }
    }
}

/// Opens a log for reading without ever blocking: a FIFO is refused instead of waited for.
pub fn open_log(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let file = File::from(rustix::fs::open(
        path,
        OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
        Mode::empty(),
    )?);
    match file.metadata()?.file_type().is_file() {
        true => Ok(file),
        false => Err(io::Error::other(format!(
            "{} is not a regular file",
            path.display()
        ))),
    }
}

/// Where journald's reader lives on this machine.
pub fn journalctl_path() -> Option<PathBuf> {
    ["/usr/bin/journalctl", "/bin/journalctl"]
        .iter()
        .map(PathBuf::from)
        .find(|path| path.is_file())
}

/// Whoever hears what a source thread runs into.
trait Notes {
    fn note(&mut self, text: String);
}

struct Silent;

impl Notes for Silent {
    fn note(&mut self, _text: String) {}
}

/// Per-source counters shown by `status` so a wrong unit name or format drift stands out.
#[derive(Default)]
pub struct SourceStats {
    lines: AtomicU64,
    hits: AtomicU64,
    malformed: AtomicU64,
}

impl SourceStats {
    pub fn snapshot(&self) -> (u64, u64, u64) {
        (
            self.lines.load(Ordering::Relaxed),
            self.hits.load(Ordering::Relaxed),
            self.malformed.load(Ordering::Relaxed),
        )
    }
}

struct Ctx {
    jail: Arc<str>,
    source: Arc<str>,
    rules: Rules,
    tx: SyncSender<Msg>,
    stop: Arc<AtomicBool>,
    stats: Arc<SourceStats>,
}

impl Notes for Ctx {
    /// A diagnostic, lost harmlessly when the engine is busy or shutting down.
    fn note(&mut self, text: String) {
        let _ = self.tx.try_send(Msg::Note {
            source: self.source.clone(),
            text,
        });
    }
}

impl Ctx {
    /// Back-pressure: wait for room in the queue, but not past a stop request. The engine
    /// thread that drains the queue is also the thread that waits for this one on reload,
    /// so an unbounded wait here would deadlock both.
    fn send(&self, msg: Msg) {
        let mut msg = msg;
        loop {
            match self.tx.try_send(msg) {
                Ok(()) | Err(TrySendError::Disconnected(_)) => return,
                Err(TrySendError::Full(returned)) => {
                    if self.stop.load(Ordering::Relaxed) {
                        return;
                    }
                    thread::sleep(TICK / 50);
                    msg = returned;
                }
            }
        }
    }

    fn scan_one(&mut self, line: &[u8]) {
        self.scan_one_at(line, None);
    }

    /// `at`: the source's own time for the line, when it has one (the journal's entry
    /// timestamp); otherwise the preset reads it out of the line.
    fn scan_one_at(&mut self, line: &[u8], at: Option<Ms>) {
        self.stats.lines.fetch_add(1, Ordering::Relaxed);
        let rules = self
            .rules
            .read()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        match rules.scan(line) {
            Scan::Hit(hit) => {
                self.stats.hits.fetch_add(1, Ordering::Relaxed);
                // The line's own time keeps `test` and the daemon in agreement: a backlog read
                // late is scored exactly like the same lines replayed offline. Only the ban
                // itself starts now, so it is not over before it was written.
                let at = at
                    .or_else(|| rules.sample_time(line))
                    .unwrap_or_else(now_ms);
                // Blocking on a full queue is the back-pressure: nothing is ever dropped
                // unless the source is being stopped.
                self.send(Msg::Hit {
                    jail: self.jail.clone(),
                    ip: hit.ip,
                    weight: hit.weight,
                    at,
                });
            }
            Scan::Malformed => {
                // The first one, then one per thousand: a wrong log format shows up at
                // once without flooding the journal.
                let total = self.stats.malformed.fetch_add(1, Ordering::Relaxed) + 1;
                if total == 1 || total.is_multiple_of(MALFORMED_EVERY) {
                    self.send(Msg::Malformed {
                        source: self.source.clone(),
                        total,
                    });
                }
            }
            Scan::Miss => {}
        }
    }
}

/// One followed log file.
struct Follow {
    path: PathBuf,
    inotify: Inotify,
    poll_fd: OwnedFd,
    events: Vec<u8>,
    dir_watch: Option<WatchDescriptor>,
    file_watch: Option<WatchDescriptor>,
    reader: Option<LineReader<File>>,
    /// The first open starts at the end: history is never scored.
    cold: bool,
    last_note: Option<String>,
}

impl Follow {
    /// Fails when the file cannot be read as a regular file right now.
    fn new(path: PathBuf) -> io::Result<Self> {
        let inotify = Inotify::init()?;
        let poll_fd = inotify.as_fd().try_clone_to_owned()?;
        let mut follow = Follow {
            path,
            inotify,
            poll_fd,
            events: vec![0; 8192],
            dir_watch: None,
            file_watch: None,
            reader: None,
            cold: true,
            last_note: None,
        };
        if !follow.open(&mut Silent)? {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                format!("{} does not exist", follow.path.display()),
            ));
        }
        follow.watch_dir();
        Ok(follow)
    }

    fn watch_dir(&mut self) {
        if self.dir_watch.is_some() {
            return;
        }
        let dir = self
            .path
            .parent()
            .filter(|dir| !dir.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        if let Ok(watch) = self.inotify.watches().add(
            dir,
            WatchMask::CREATE | WatchMask::MOVED_TO | WatchMask::MOVED_FROM | WatchMask::DELETE,
        ) {
            self.dir_watch = Some(watch);
        }
    }

    /// Opens the path. `Ok(false)`: it is not there; the directory watch says when it returns.
    fn open(&mut self, notes: &mut dyn Notes) -> io::Result<bool> {
        match open_log(&self.path) {
            Ok(mut file) => {
                let consumed = if self.cold {
                    let size = file.seek(SeekFrom::End(0))?;
                    self.cold = false;
                    size
                } else {
                    0
                };
                let mut reader = LineReader::new(file);
                reader.reset(consumed);
                self.file_watch = self
                    .inotify
                    .watches()
                    .add(
                        &self.path,
                        WatchMask::MODIFY | WatchMask::MOVE_SELF | WatchMask::DELETE_SELF,
                    )
                    .ok();
                self.reader = Some(reader);
                self.note(None, notes);
                Ok(true)
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => {
                self.note(
                    Some(format!(
                        "{} does not exist; waiting for it",
                        self.path.display()
                    )),
                    notes,
                );
                Ok(false)
            }
            Err(e) => Err(e),
        }
    }

    fn close(&mut self) {
        self.reader = None;
        if let Some(watch) = self.file_watch.take() {
            let _ = self.inotify.watches().remove(watch);
        }
    }

    /// Says something once per change of situation.
    fn note(&mut self, text: Option<String>, notes: &mut dyn Notes) {
        if self.last_note != text {
            if let Some(note) = text.as_ref() {
                notes.note(note.clone());
            }
            self.last_note = text;
        }
    }

    fn tick(&mut self, ctx: &mut Ctx, stop: &AtomicBool) -> io::Result<()> {
        for _ in 0..8 {
            if stop.load(Ordering::Relaxed) {
                return Ok(());
            }
            if self.reader.is_none() && !self.open(ctx)? {
                return Ok(());
            }
            let reader = self.reader.as_ref().unwrap();
            let (size, consumed) = (reader.get_ref().metadata()?.size(), reader.consumed());
            if size < consumed {
                // copytruncate: the same inode now ends before what was already read.
                let reader = self.reader.as_mut().unwrap();
                reader.get_mut().seek(SeekFrom::Start(0))?;
                reader.reset(0);
                self.note(
                    Some(format!(
                        "{} was truncated; reading it again from its start",
                        self.path.display()
                    )),
                    ctx,
                );
            }
            let mut read = 0;
            loop {
                // A writer can keep appending forever: a stop request must not wait for EOF.
                if stop.load(Ordering::Relaxed) {
                    return Ok(());
                }
                match self.reader.as_mut().unwrap().read_line() {
                    Ok(Piece::Line(line)) => ctx.scan_one(line),
                    Ok(Piece::Eof) => break,
                    Err(e) => return Err(e),
                }
                read += 1;
            }
            let current = self.reader.as_ref().unwrap().get_ref().metadata()?.ino();
            let path_inode = match std::fs::metadata(&self.path) {
                Ok(meta) => Some(meta.ino()),
                Err(e) if e.kind() == io::ErrorKind::NotFound => None,
                Err(e) => return Err(e),
            };
            if path_inode == Some(current) {
                if read >= BACKLOG_LINES {
                    ctx.note(format!(
                        "backlog: {read} lines were waiting in {}",
                        self.path.display()
                    ));
                }
                return Ok(());
            }
            // rename + create: the old file is drained, the new one is read from its start.
            self.close();
            self.watch_dir();
            if path_inode.is_none() {
                self.note(
                    Some(format!(
                        "{} was removed; waiting for it to come back",
                        self.path.display()
                    )),
                    ctx,
                );
                return Ok(());
            }
        }
        Ok(())
    }

    fn wait(&mut self) {
        let timeout = rustix::time::Timespec {
            tv_sec: 0,
            tv_nsec: TICK.as_millis() as i64 * 1_000_000,
        };
        let mut polls = [rustix::event::PollFd::new(
            &self.poll_fd,
            rustix::event::PollFlags::IN,
        )];
        let _ = rustix::event::poll(&mut polls, Some(&timeout));
        // Events only wake the tick up: it looks at the file itself.
        while self.inotify.read_events(&mut self.events).is_ok() {}
    }
}

fn file_loop(mut ctx: Ctx, mut follow: Follow, stop: Arc<AtomicBool>) {
    while !stop.load(Ordering::Relaxed) {
        if let Err(e) = follow.tick(&mut ctx, &stop) {
            let text = format!("cannot read {}: {e}", follow.path.display());
            follow.note(Some(text), &mut ctx);
            follow.close();
        }
        if stop.load(Ordering::Relaxed) {
            break;
        }
        follow.wait();
    }
}

/// The journal fields a follower needs. `MESSAGE` is a byte array when systemd cannot encode
/// it as a JSON string (invalid UTF-8 or control bytes), so both forms are kept.
#[derive(Deserialize)]
struct JournalEntry {
    #[serde(rename = "__CURSOR", default)]
    cursor: Option<String>,
    /// Microseconds since the epoch: the moment the line was written, not read.
    #[serde(rename = "__REALTIME_TIMESTAMP", default)]
    timestamp: Option<String>,
    #[serde(rename = "MESSAGE", default)]
    message: Option<JournalMessage>,
}

#[derive(Deserialize)]
#[serde(untagged)]
enum JournalMessage {
    Text(String),
    Bytes(Vec<u8>),
}

/// Reads one `journalctl` run to its end. `Ok(())` means a stop was asked for; otherwise the
/// reason it ended, with `cursor` left at the last entry read.
fn follow_journal(
    ctx: &mut Ctx,
    journalctl: &Path,
    unit: &str,
    cursor: &mut Option<String>,
    pipe: &Mutex<Option<ChildStdin>>,
    stop: &AtomicBool,
) -> Result<(), String> {
    let exe = std::env::current_exe().map_err(|e| e.to_string())?;
    let mut command = Command::new(exe);
    command
        .arg("__follow")
        .arg("--")
        .arg(journalctl)
        .args(["-f", "-n", "0", "-o", "json"]);
    if let Some(cursor) = cursor {
        command.arg(format!("--after-cursor={cursor}"));
    }
    // The unit is a match on the trusted `_SYSTEMD_UNIT` field. `-u` would also accept the
    // `UNIT=` field, which any local process can write into the journal.
    command
        .arg(format!("_SYSTEMD_UNIT={unit}"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|e| format!("cannot start the journal follower: {e}"))?;
    let stdout = child
        .stdout
        .take()
        .ok_or("journal follower stdout not captured")?;
    let mut stderr = child
        .stderr
        .take()
        .ok_or("journal follower stderr not captured")?;
    {
        let mut pipe = pipe.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
        *pipe = child.stdin.take();
        // A stop that arrived before the pipe was published must not be missed.
        if stop.load(Ordering::Relaxed) {
            *pipe = None;
        }
    }
    let mut reader = LineReader::new(stdout);
    while !stop.load(Ordering::Relaxed) {
        let line = match reader.read_line() {
            Ok(Piece::Line(line)) => line,
            Ok(Piece::Eof) => break,
            Err(e) => {
                ctx.note(format!("journalctl output could not be read: {e}"));
                break;
            }
        };
        let entry: JournalEntry = match serde_json::from_slice(line) {
            Ok(entry) => entry,
            Err(_) => {
                ctx.note("journalctl printed a line that is not a JSON entry".into());
                continue;
            }
        };
        // Kept for every entry, so a restart never replays what was already scored.
        if let Some(seen) = entry.cursor {
            *cursor = Some(seen);
        }
        // The journal knows exactly when the line was written; a MESSAGE alone may not.
        let at = entry
            .timestamp
            .and_then(|at| at.parse::<u64>().ok())
            .map(|micros| micros / 1000);
        match entry.message {
            Some(JournalMessage::Text(text)) => ctx.scan_one_at(text.as_bytes(), at),
            Some(JournalMessage::Bytes(bytes)) => ctx.scan_one_at(&bytes, at),
            None => {}
        }
    }
    // Closing the pipe makes the follower kill journalctl and exit.
    *pipe.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
    let mut complaint = String::new();
    let _ = stderr.read_to_string(&mut complaint);
    let status = child.wait().map_err(|e| e.to_string())?;
    if stop.load(Ordering::Relaxed) {
        return Ok(());
    }
    let complaint = complaint.trim();
    Err(match status.code() {
        Some(code) if complaint.is_empty() => format!("exit status {code}"),
        Some(code) => format!("exit status {code}: {complaint}"),
        None => "killed by a signal".into(),
    })
}

fn journal_loop(
    mut ctx: Ctx,
    journalctl: PathBuf,
    unit: String,
    pipe: Arc<Mutex<Option<ChildStdin>>>,
    stop: Arc<AtomicBool>,
) {
    let mut cursor = None;
    let mut backoff = Duration::from_secs(1);
    while !stop.load(Ordering::Relaxed) {
        let started = Instant::now();
        let ended = follow_journal(&mut ctx, &journalctl, &unit, &mut cursor, &pipe, &stop);
        if stop.load(Ordering::Relaxed) {
            break;
        }
        let Err(reason) = ended else { break };
        ctx.note(format!(
            "journalctl for _SYSTEMD_UNIT={unit} stopped ({reason}); restarting in {}s",
            backoff.as_secs()
        ));
        // Bounded back-off; a child that ran for a while starts the ladder again.
        backoff = if started.elapsed() > Duration::from_secs(60) {
            Duration::from_secs(1)
        } else {
            backoff.saturating_mul(2).min(Duration::from_secs(30))
        };
        let mut waited = Duration::ZERO;
        while waited < backoff && !stop.load(Ordering::Relaxed) {
            thread::sleep(Duration::from_millis(100));
            waited += Duration::from_millis(100);
        }
    }
}

/// A running source thread. Stopping it leaves no descriptor and no child process behind.
pub struct SourceHandle {
    pub jail: Arc<str>,
    pub source: LogSource,
    pub rules: Rules,
    pub stats: Arc<SourceStats>,
    stop: Arc<AtomicBool>,
    /// Closing this pipe tells the follower process to kill journalctl and exit.
    pipe: Arc<Mutex<Option<ChildStdin>>>,
    thread: Option<JoinHandle<()>>,
}

impl SourceHandle {
    /// Starts the thread. For a file it fails at once unless the file is readable now.
    pub fn start(jail: &Jail, tx: SyncSender<Msg>) -> io::Result<SourceHandle> {
        let source: Arc<str> = Arc::from(format!("jail '{}' ({})", jail.name, jail.source.label()));
        let stop = Arc::new(AtomicBool::new(false));
        let pipe = Arc::new(Mutex::new(None));
        let rules: Rules = Arc::new(RwLock::new(jail.matcher.clone()));
        let stats: Arc<SourceStats> = Arc::default();
        let ctx = Ctx {
            jail: jail.name.clone(),
            source,
            rules: rules.clone(),
            tx,
            stop: stop.clone(),
            stats: stats.clone(),
        };
        let thread = match &jail.source {
            LogSource::File(path) => {
                let follow = Follow::new(path.clone())?;
                let stop = stop.clone();
                thread::Builder::new()
                    .name("rustsentinel-tail".into())
                    .spawn(move || file_loop(ctx, follow, stop))?
            }
            LogSource::Journal(unit) => {
                let unit = unit.clone();
                let journalctl = journalctl_path()
                    .ok_or_else(|| io::Error::other("journalctl not found in /usr/bin or /bin"))?;
                let (stop, pipe) = (stop.clone(), pipe.clone());
                thread::Builder::new()
                    .name("rustsentinel-journal".into())
                    .spawn(move || journal_loop(ctx, journalctl, unit, pipe, stop))?
            }
        };
        Ok(SourceHandle {
            jail: jail.name.clone(),
            source: jail.source.clone(),
            rules,
            stats,
            stop,
            pipe,
            thread: Some(thread),
        })
    }

    /// Stops the thread and waits for it.
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        *self
            .pipe
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// `rustsentinel __follow -- CMD ARGS...`: runs CMD with the caller's stdio until it exits, or
/// until stdin closes (the parent is gone, or asked for a stop), then kills it. That is how
/// the daemon owns journalctl's lifetime without unsafe code: it only has to drop a pipe.
enum FollowEvent {
    Exit(io::Result<std::process::ExitStatus>),
    ParentGone,
}

pub fn follow(args: &[String]) -> i32 {
    let Some((program, args)) = args.split_first() else {
        eprintln!("rustsentinel __follow: no command given");
        return 2;
    };
    let mut command = Command::new(program);
    command.args(args).stdin(Stdio::null());
    let child = match command.spawn() {
        Ok(child) => child,
        Err(e) => {
            eprintln!("rustsentinel __follow: cannot start {program}: {e}");
            return 1;
        }
    };
    let pid = child.id();
    let (tx, rx) = std::sync::mpsc::channel();
    // Block on both events instead of polling: a wrapper that wakes ten times a second is
    // needless idle work.
    let waiter = tx.clone();
    thread::spawn(move || {
        let mut child = child;
        let _ = waiter.send(FollowEvent::Exit(child.wait()));
    });
    thread::spawn(move || {
        let mut stdin = std::io::stdin().lock();
        let mut buf = [0u8; 256];
        loop {
            match stdin.read(&mut buf) {
                Ok(0) => {
                    let _ = tx.send(FollowEvent::ParentGone);
                    break;
                }
                Ok(_) => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(_) => {
                    let _ = tx.send(FollowEvent::ParentGone);
                    break;
                }
            }
        }
    });
    let first = rx.recv();
    if !matches!(first, Ok(FollowEvent::ParentGone)) {
        return match first {
            Ok(FollowEvent::Exit(Ok(status))) => status.code().unwrap_or(1),
            _ => 1,
        };
    }
    // The daemon closed the pipe: kill the child; its waiter reaps it and reports back.
    if let Some(pid) = rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(i32::MAX)) {
        let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
    }
    let _ = rx.recv();
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(pieces: &[&[u8]]) -> Vec<u8> {
        pieces
            .iter()
            .flat_map(|piece| piece.iter().copied())
            .collect()
    }

    #[test]
    fn lines_split_on_newlines_and_cross_chunk_boundaries_whole() {
        // A short line, then one long enough to cross a chunk boundary (and still allowed).
        let mut sample: Vec<u8> = vec![b'x'; 999]
            .into_iter()
            .chain(b"\n".iter().copied())
            .cycle()
            .take(65_000)
            .collect();
        let crossing = vec![b'q'; 700];
        sample.extend_from_slice(&crossing);
        sample.extend_from_slice(b"\nlast line without newline");
        let mut reader = LineReader::new(&sample[..]);
        for _ in 0..65 {
            assert!(matches!(reader.read_line(), Ok(Piece::Line(line)) if line.len() == 999));
        }
        assert_eq!(reader.read_line().unwrap(), Piece::Line(&crossing));
        assert!(matches!(reader.read_line(), Ok(Piece::Eof)));
        // The unfinished last line is dropped, but its bytes were still consumed: the offset
        // must match the file so a later truncation is noticed.
        assert_eq!(reader.consumed(), sample.len() as u64);
    }

    #[test]
    fn an_overlong_line_is_dropped_whole_and_reading_goes_on() {
        let sample = text(&[b"first\nse", &vec![b'x'; MAX_LINE], b"x\nvalid\n"]);
        let mut reader = LineReader::new(&sample[..]);
        assert!(matches!(reader.read_line(), Ok(Piece::Line(b"first"))));
        assert!(matches!(reader.read_line(), Ok(Piece::Line(b"valid"))));
        assert!(matches!(reader.read_line(), Ok(Piece::Eof)));
        // Exactly the limit (without its newline) is still a line.
        let at_limit = text(&[&vec![b'y'; MAX_LINE], b"\n"]);
        let mut reader = LineReader::new(&at_limit[..]);
        assert!(matches!(reader.read_line(), Ok(Piece::Line(line)) if line.len() == MAX_LINE));
    }

    #[test]
    fn a_hit_carries_the_event_time_the_source_gave_it() {
        use crate::config::CustomRule;
        use std::sync::mpsc::sync_channel;

        let (tx, rx) = sync_channel(4);
        let matcher = Matcher::custom(&[CustomRule {
            pattern: "(?P<ip>[0-9.]+)".into(),
            weight: 1,
        }])
        .unwrap();
        let mut ctx = Ctx {
            jail: "test".into(),
            source: "test".into(),
            rules: Arc::new(RwLock::new(Arc::new(matcher))),
            tx,
            stop: Arc::new(AtomicBool::new(false)),
            stats: Arc::default(),
        };
        // The journal's entry time wins over the moment the line is read.
        ctx.scan_one_at(b"192.0.2.1", Some(1_700_000_000_123));
        assert!(matches!(rx.recv().unwrap(), Msg::Hit { at, .. } if at == 1_700_000_000_123));
        // Without one, a line the preset cannot time still counts as read now.
        let before = now_ms();
        ctx.scan_one(b"192.0.2.2");
        let at = match rx.recv().unwrap() {
            Msg::Hit { at, .. } => at,
            _ => panic!("the line did not produce a hit"),
        };
        assert!(at >= before && at <= now_ms());
    }

    #[test]
    fn an_ssh_file_line_with_an_iso_timestamp_keeps_its_event_time() {
        use std::sync::mpsc::sync_channel;

        let (tx, rx) = sync_channel(1);
        let mut ctx = Ctx {
            jail: "sshd".into(),
            source: "file".into(),
            rules: Arc::new(RwLock::new(Arc::new(Matcher::sshd(false, false)))),
            tx,
            stop: Arc::new(AtomicBool::new(false)),
            stats: Arc::default(),
        };
        ctx.scan_one(
            b"2026-12-05T01:44:42.123456+00:00 host sshd-auth[9]: \
              Failed password for root from 192.0.2.9 port 5555 ssh2",
        );
        match rx.recv().unwrap() {
            Msg::Hit { at, .. } => {
                assert_eq!(
                    at,
                    1_796_428_800_000 + 3_600_000 + 44 * 60_000 + 42_000 + 123
                )
            }
            _ => panic!("the line did not produce a hit"),
        }
    }

    #[test]
    fn journal_messages_keep_text_and_byte_arrays() {
        let text: JournalEntry =
            serde_json::from_slice(br#"{"__CURSOR":"c1","MESSAGE":"hello"}"#).unwrap();
        assert_eq!(text.cursor.as_deref(), Some("c1"));
        assert!(matches!(text.message, Some(JournalMessage::Text(t)) if t == "hello"));
        let bytes: JournalEntry =
            serde_json::from_slice(br#"{"__CURSOR":"c2","MESSAGE":[70,97,105,108]}"#).unwrap();
        assert!(
            matches!(bytes.message, Some(JournalMessage::Bytes(b)) if b == b"Fail"),
            "a byte-array MESSAGE must not be dropped"
        );
        let timed: JournalEntry = serde_json::from_slice(
            br#"{"__CURSOR":"c3","__REALTIME_TIMESTAMP":"1704067200123456","MESSAGE":"x"}"#,
        )
        .unwrap();
        assert_eq!(timed.timestamp.as_deref(), Some("1704067200123456"));
    }

    #[test]
    fn an_overlong_line_across_chunks_counts_every_byte() {
        let long = vec![b'z'; 1024 * 1024];
        let sample = text(&[b"first\n", &long, b"\nvalid\n"]);
        let mut reader = LineReader::new(&sample[..]);
        assert!(matches!(reader.read_line(), Ok(Piece::Line(b"first"))));
        assert!(matches!(reader.read_line(), Ok(Piece::Line(b"valid"))));
        assert!(
            reader.consumed() == sample.len() as u64,
            "consumed {} != file length {}",
            reader.consumed(),
            sample.len()
        );
    }

    #[test]
    fn a_full_queue_does_not_hold_a_stopping_source() {
        use crate::config::CustomRule;
        use std::sync::mpsc::{channel, sync_channel};

        let (tx, rx) = sync_channel(1);
        tx.send(Msg::Note {
            source: "full".into(),
            text: String::new(),
        })
        .unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let matcher = Matcher::custom(&[CustomRule {
            pattern: "(?P<ip>[0-9.]+)".into(),
            weight: 1,
        }])
        .unwrap();
        let mut ctx = Ctx {
            jail: "test".into(),
            source: "test".into(),
            rules: Arc::new(RwLock::new(Arc::new(matcher))),
            tx,
            stop: Arc::clone(&stop),
            stats: Arc::default(),
        };
        stop.store(true, Ordering::Relaxed);
        let (done, finished) = channel();
        let worker = thread::spawn(move || {
            ctx.scan_one(b"192.0.2.1");
            let _ = done.send(());
        });
        assert!(
            finished.recv_timeout(Duration::from_secs(2)).is_ok(),
            "scan_one ignored the stop flag while the queue was full"
        );
        worker.join().unwrap();
        drop(rx);
    }

    #[test]
    fn source_stats_count_lines_hits_and_malformed() {
        use crate::config::{Address, WebOpts};
        use std::sync::mpsc::sync_channel;

        let (tx, _rx) = sync_channel(4);
        let matcher = Matcher::nginx_access(WebOpts {
            address: Address::RemoteIp,
            status_weight: crate::config::StatusWeights::default_web(),
            path_weight: WebOpts::DEFAULT_PATHS
                .iter()
                .map(|(p, w)| ((*p).to_string(), *w))
                .collect(),
            ua_weight: Vec::new(),
            ignore_paths: Vec::new(),
            methods: Vec::new(),
            hosts: Vec::new(),
        });
        let stats: Arc<SourceStats> = Arc::default();
        let mut ctx = Ctx {
            jail: "web".into(),
            source: "file:/var/log/nginx/access.log".into(),
            rules: Arc::new(RwLock::new(Arc::new(matcher))),
            tx,
            stop: Arc::new(AtomicBool::new(false)),
            stats: stats.clone(),
        };
        ctx.scan_one(
            b"203.0.113.5 - - [05/Dec/2026:01:02:03 +0000] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\"",
        );
        ctx.scan_one(
            b"203.0.113.5 - - [05/Dec/2026:01:02:04 +0000] \"GET /admin HTTP/1.1\" 401 1 \"-\" \"-\"",
        );
        ctx.scan_one(b"{\"json\":\"format_drift\"}");
        assert_eq!(stats.snapshot(), (3, 1, 1));
    }
}
