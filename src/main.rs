#![forbid(unsafe_code)]
//! rustsentinel: brute-force protection for a single Linux host, backed by nftables.
//!
//! One process is the only writer of nftables and of `state.json`: the daemon while it runs,
//! otherwise an offline CLI holding the same lock. This file holds the CLI and the daemon's
//! single-threaded engine; log events, control requests and timer ticks all queue up for it.

mod config;
mod control;
mod firewall;
mod ingest;
mod matcher;
mod state;
mod tracker;

use std::collections::BTreeMap;
use std::fmt::{Display, Write as _};
use std::fs::File;
use std::io::{ErrorKind, Read};
use std::net::IpAddr;
use std::os::unix::net::UnixStream;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::sync::mpsc::{sync_channel, Receiver, RecvTimeoutError, SyncSender};
use std::sync::Arc;
use std::time::{Duration, Instant};

use serde::Serialize;

use config::{Config, Mode, Scope, MANUAL_JAIL};
use control::Request;
use firewall::{
    by_name, converge_script, differences, element_script_for, Believed, Expiry, Firewall, FwError,
    Kernel, TableView, FAMILY, TABLE,
};
use ingest::SourceHandle;
use matcher::{Key, Scan};
use state::{format_duration, format_iso, now_ms, parse_duration, Ban, Ms, State};
use tracker::Tracker;

/// Automatic bans raised within this window after the previous commit leave together.
const MICRO_BATCH: Duration = Duration::from_millis(50);
const QUEUE: usize = 4096;

const USAGE: &str = "\
rustsentinel <run|check|test|status|ban|unban|reload> [options]

options, before or after the subcommand:
  -c, --config FILE     configuration file (default /etc/rustsentinel/config.toml)
      --state-dir DIR   state directory holding state.json and the writer lock
                        (default /var/lib/rustsentinel)
      --socket PATH     control socket of the running daemon
                        (default /run/rustsentinel/control.sock)
      --nft PATH        nftables binary (default /usr/sbin/nft)
  -h, --help            print this help
      --version         print the version

commands:
  run                        run the daemon in the foreground
  check                      validate the configuration and print what it means
  test --jail NAME FILE      dry-run a log sample through a jail (no root, no nftables);
                             FILE - reads stdin
  status [--json]            show active bans and state/kernel differences
  ban IP DURATION|permanent  ban an address by hand (all ports), e.g. 30m, 1h, 7d
  unban IP [--jail NAME]     lift a ban; without --jail every source of it
  reload                     validate and reload the configuration of the running daemon
";

#[derive(Debug, PartialEq)]
enum Cmd {
    Run,
    Check,
    Test { jail: String, file: PathBuf },
    Status { json: bool },
    Ban { ip: String, duration: String },
    Unban { ip: String, jail: Option<String> },
    Reload,
}

#[derive(Debug)]
struct Opts {
    config: PathBuf,
    state_dir: PathBuf,
    socket: PathBuf,
    nft: PathBuf,
    cmd: Cmd,
}

impl Opts {
    fn state_path(&self) -> PathBuf {
        self.state_dir.join(state::STATE_FILE)
    }
}

fn parse_args(args: &[String]) -> Result<Opts, String> {
    let (mut config, mut state_dir, mut socket, mut nft, mut jail) = (None, None, None, None, None);
    let mut json = false;
    let mut pos: Vec<String> = Vec::new();
    let mut it = args.iter();
    while let Some(arg) = it.next() {
        if arg == "--json" {
            json = true;
            continue;
        }
        if matches!(
            arg.as_str(),
            "-c" | "--config" | "--state-dir" | "--socket" | "--nft" | "--jail"
        ) {
            let value = it
                .next()
                .filter(|v| !v.is_empty())
                .ok_or(format!("{arg} needs a value"))?
                .clone();
            match arg.as_str() {
                "-c" | "--config" => config = Some(PathBuf::from(&value)),
                "--state-dir" => state_dir = Some(PathBuf::from(&value)),
                "--socket" => socket = Some(PathBuf::from(&value)),
                "--nft" => nft = Some(PathBuf::from(&value)),
                _ => jail = Some(value),
            }
            continue;
        }
        match arg.as_str() {
            s if s.starts_with('-') && s != "-" => return Err(format!("unknown option {s}")),
            s => pos.push(s.to_string()),
        }
    }
    let usage = |what: &str| format!("{what}\n\n{USAGE}");
    if json && !matches!(pos.first().map(String::as_str), Some("status")) {
        return Err(usage("--json only applies to status"));
    }
    let cmd = match pos.as_slice() {
        [c, rest @ ..] => match (c.as_str(), rest.len()) {
            ("run", 0) => Cmd::Run,
            ("check", 0) => Cmd::Check,
            ("status", 0) => Cmd::Status { json },
            ("reload", 0) => Cmd::Reload,
            ("test", 1) => Cmd::Test {
                jail: jail
                    .clone()
                    .ok_or_else(|| usage("test needs --jail NAME"))?,
                file: PathBuf::from(&rest[0]),
            },
            ("ban", 2) => Cmd::Ban {
                ip: rest[0].clone(),
                duration: rest[1].clone(),
            },
            ("unban", 1) => Cmd::Unban {
                ip: rest[0].clone(),
                jail: jail.clone(),
            },
            _ => {
                return Err(usage(&format!(
                    "unknown command or wrong arguments: {}",
                    pos.join(" ")
                )))
            }
        },
        _ => return Err(usage("missing command")),
    };
    Ok(Opts {
        config: config.unwrap_or_else(|| PathBuf::from(config::DEFAULT_CONFIG)),
        state_dir: state_dir.unwrap_or_else(|| PathBuf::from(config::DEFAULT_STATE_DIR)),
        socket: socket.unwrap_or_else(|| PathBuf::from(config::DEFAULT_SOCKET)),
        nft: nft.unwrap_or_else(|| PathBuf::from(config::DEFAULT_NFT)),
        cmd,
    })
}

/// What reaches the engine, strictly in arrival order.
enum Msg {
    Hit {
        jail: Arc<str>,
        ip: IpAddr,
        weight: u32,
        /// When the log line was written, not when it was read.
        at: Ms,
    },
    Note {
        source: Arc<str>,
        text: String,
    },
    Malformed {
        source: Arc<str>,
        total: u64,
    },
    Ctrl(Request, UnixStream),
    Signal(i32),
}

/// Everything the single writer owns. The daemon runs it on its main thread; the offline
/// CLI builds one around the same state and firewall code.
struct Engine {
    cfg: Config,
    config_path: PathBuf,
    state_path: PathBuf,
    fw: Firewall,
    state: State,
    tracker: Tracker,
    /// Set when `state.json` could not be read: nothing is written until it is restored.
    degraded: Option<String>,
    /// Per set name, what the kernel is believed to hold since its last read-back or commit.
    believed: Option<Believed>,
    sources: Vec<SourceHandle>,
    tx: Option<SyncSender<Msg>>,
    /// Whether `state.json` holds everything that is in memory.
    persisted: bool,
    /// Set when the last write of `state.json` failed; cleared once a save succeeds.
    persist_error: Option<String>,
    flush_due: Option<Instant>,
    expiry_due: Option<Instant>,
    last_commit: Option<Instant>,
    reconcile_soon: bool,
}

/// One structured line on stderr, which is the audit log.
macro_rules! audit {
    ($level:expr, $event:expr $(, $name:literal = $value:expr)* $(,)?) => {{
        let mut line = format!(
            "{} rustsentinel[{}] {} event={}",
            state::format_iso(now_ms()),
            std::process::id(),
            $level,
            $event
        );
        $( line.push_str(&format!(" {}={}", $name, field($value))); )*
        eprintln!("{line}");
    }};
}

/// A value as a log field: quoted when it holds spaces, quotes or backslashes.
fn field(value: impl Display) -> String {
    let text = value.to_string();
    match text.is_empty()
        || text
            .chars()
            .any(|c| c.is_whitespace() || matches!(c, '"' | '\\'))
    {
        true => format!("\"{}\"", text.replace('\\', "\\\\").replace('"', "\\\"")),
        false => text,
    }
}

fn load_config(path: &Path) -> Result<Config, String> {
    let text = std::fs::read_to_string(path)
        .map_err(|e| format!("cannot read the configuration {}: {e}", path.display()))?;
    Config::parse(&text)
}

fn fail(text: impl Display) -> ExitCode {
    eprintln!("rustsentinel: {text}");
    ExitCode::FAILURE
}

/// How much of a ban is left, for people.
fn remaining(ban: &Ban, now: Ms) -> String {
    match ban.expires_at {
        None => "permanent".to_string(),
        Some(at) => format!(
            "{} (until {})",
            format_duration(at.saturating_sub(now)),
            format_iso(at)
        ),
    }
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    if args.first().is_some_and(|arg| arg == "__follow") {
        // Internal: `rustsentinel __follow -- CMD...` keeps CMD alive only as long as stdin is open.
        let rest = if args.get(1).is_some_and(|arg| arg == "--") {
            &args[2..]
        } else {
            &args[1..]
        };
        return ExitCode::from(u8::try_from(ingest::follow(rest).clamp(0, 255)).unwrap_or(1));
    }
    if args.iter().any(|a| a == "-h" || a == "--help") {
        print!("{USAGE}");
        return ExitCode::SUCCESS;
    }
    if args.iter().any(|a| a == "--version") {
        println!("rustsentinel {}", env!("CARGO_PKG_VERSION"));
        return ExitCode::SUCCESS;
    }
    let opts = match parse_args(&args) {
        Ok(o) => o,
        Err(e) => {
            eprintln!("rustsentinel: {e}");
            return ExitCode::from(2);
        }
    };
    match opts.cmd {
        Cmd::Run => run(&opts),
        Cmd::Check => check(&opts),
        Cmd::Test { ref jail, ref file } => dry_run(&opts, jail, file),
        Cmd::Status { json } => send(&opts, Request::Status { json }),
        Cmd::Ban {
            ref ip,
            ref duration,
        } => send(
            &opts,
            Request::Ban {
                ip: ip.clone(),
                duration: duration.clone(),
            },
        ),
        Cmd::Unban { ref ip, ref jail } => send(
            &opts,
            Request::Unban {
                ip: ip.clone(),
                jail: jail.clone(),
            },
        ),
        Cmd::Reload => send(&opts, Request::Reload),
    }
}

fn check(opts: &Opts) -> ExitCode {
    let cfg = match load_config(&opts.config) {
        Ok(cfg) => cfg,
        Err(e) => return fail(e),
    };
    print!("{}", config::report(&cfg));
    let unreadable = config::unreadable_logs(&cfg);
    if !unreadable.is_empty() {
        eprintln!("{}", unreadable.join("\n"));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}

/// `rustsentinel test`: the jail's matcher and scoring run over a sample, with the sample's own
/// time stamps. Needs neither root nor nftables.
fn dry_run(opts: &Opts, jail: &str, file: &Path) -> ExitCode {
    let cfg = match load_config(&opts.config) {
        Ok(cfg) => cfg,
        Err(e) => return fail(e),
    };
    let Some(jail) = cfg.jail(jail) else {
        return fail(format!(
            "no jail named {jail:?} in {}",
            opts.config.display()
        ));
    };
    let sample: Box<dyn Read> = if file == Path::new("-") {
        Box::new(std::io::stdin())
    } else {
        match File::open(file) {
            Ok(file) => Box::new(file),
            Err(e) => return fail(format!("cannot read {}: {e}", file.display())),
        }
    };
    let (mut lines, mut hits, mut skipped, mut malformed, mut undated) = (0, 0, 0, 0, 0);
    let (mut addresses, mut skipped_addresses, mut tracker, mut would_ban) = (
        BTreeMap::new(),
        BTreeMap::new(),
        Tracker::default(),
        Vec::new(),
    );
    let mut clock = 0;
    // The live follower's reader: an over-limit line is discarded whole without being
    // buffered, so a sample is scored with the same bytes and the same limit as a log.
    let mut sample = ingest::LineReader::new(sample);
    while let Ok(ingest::Piece::Line(line)) = sample.read_line() {
        if line.is_empty() {
            continue;
        }
        lines += 1;
        let at = jail.matcher.sample_time(line).unwrap_or_else(|| {
            undated += 1;
            clock += state::SECOND;
            clock
        });
        clock = at;
        match jail.matcher.scan(line) {
            Scan::Hit(hit) => {
                hits += 1;
                if cfg.is_ignored(hit.ip) {
                    skipped += 1;
                    if let Some(key) = Key::fold(hit.ip, cfg.ipv6_prefix) {
                        *skipped_addresses.entry(key).or_insert(0) += 1;
                    }
                } else if let Some(key) = Key::fold(hit.ip, cfg.ipv6_prefix) {
                    *addresses.entry(key).or_insert(0) += 1;
                    if let Some(score) = tracker.record(
                        &jail.name,
                        jail.window_ms,
                        jail.threshold,
                        jail.track_capacity,
                        key,
                        hit.weight,
                        at,
                    ) {
                        would_ban.push((key, score, at));
                    }
                }
            }
            Scan::Malformed => malformed += 1,
            Scan::Miss => {}
        }
    }
    let mut out = String::new();
    let _ = writeln!(
        out,
        "jail '{}': preset={} mode={} window={} threshold={} ban_time={}",
        jail.name,
        jail.preset,
        jail.mode.name(),
        format_duration(jail.window_ms),
        jail.threshold,
        format_duration(jail.ban_time_ms)
    );
    let _ = writeln!(
        out,
        "sample: {lines} line(s), {hits} hit(s) from {} address(es), {skipped} skipped by the whitelist, {malformed} without the preset's shape",
        addresses.len()
    );
    if !addresses.is_empty() {
        let _ = writeln!(out, "addresses:");
        for (key, count) in &addresses {
            let _ = writeln!(out, "  {:<40} {count} hit(s)", key.text());
        }
    }
    if !skipped_addresses.is_empty() {
        let _ = writeln!(out, "whitelisted addresses (skipped):");
        for (key, count) in &skipped_addresses {
            let _ = writeln!(out, "  {:<40} {count} hit(s)", key.text());
        }
    }
    let mut banned: Vec<Key> = would_ban.iter().map(|(key, _, _)| *key).collect();
    banned.sort_unstable();
    banned.dedup();
    let _ = writeln!(
        out,
        "would ban {} time(s), {} address(es):",
        would_ban.len(),
        banned.len()
    );
    for (key, score, at) in &would_ban {
        let _ = writeln!(
            out,
            "  {:<40} at {} (score {score})",
            key.text(),
            format_iso(*at)
        );
    }
    if undated > 0 {
        let _ = writeln!(
            out,
            "note: {undated} of {lines} line(s) carry no time stamp this preset reads; each was given one second, so the time-based result for them is not verified."
        );
        if undated == lines {
            let _ = writeln!(out, "note: only matching and address extraction were checked, not when bans would trigger.");
        }
    }
    print!("{out}");
    ExitCode::SUCCESS
}

/// The CLI side of `status`, `ban`, `unban` and `reload`: the daemon answers if it runs,
/// otherwise `ban`, `unban` and `status` work on the state and the kernel directly.
fn send(opts: &Opts, request: Request) -> ExitCode {
    match control::ask(&opts.socket, &request) {
        Ok(Ok(text)) => {
            if !text.is_empty() {
                println!("{text}");
            }
            ExitCode::SUCCESS
        }
        Ok(Err(text)) => fail(text),
        // Nothing listens: the daemon is down, or still starting and holding the lock.
        Err(e) if matches!(e.kind(), ErrorKind::NotFound | ErrorKind::ConnectionRefused) => {
            match offline(opts, request) {
                Ok(text) => {
                    if !text.is_empty() {
                        println!("{text}");
                    }
                    ExitCode::SUCCESS
                }
                Err(text) => fail(text),
            }
        }
        Err(e) => fail(format!(
            "cannot reach the daemon at {}: {e}",
            opts.socket.display()
        )),
    }
}

fn offline(opts: &Opts, request: Request) -> Result<String, String> {
    if matches!(request, Request::Reload) {
        return Err(format!(
            "nothing listens on {}: the daemon is not running",
            opts.socket.display()
        ));
    }
    let cfg = load_config(&opts.config)?;
    if let Request::Status { json } = request {
        // Read-only, so it takes no lock: it can never delay or derail a daemon that is
        // just starting. A damaged state file must not hide the kernel: report the state
        // as degraded and still show what nftables holds.
        let (state, degraded) = match State::load(&opts.state_path()) {
            Ok(state) => (state, None),
            Err(e) => (
                State::default(),
                Some(format!("the state cannot be read: {e}")),
            ),
        };
        let mut engine = Engine::new(
            cfg,
            opts.config.clone(),
            opts.state_path(),
            Firewall::new(opts.nft.clone()),
            state,
            degraded,
            None,
        );
        return Ok(if json {
            engine.status_json(false)
        } else {
            engine.status_text(false)
        });
    }
    // Never write a byte without the lock. A daemon that is shutting down or an order that
    // is finishing holds it for a moment: give them time.
    let _lock = state::lock_writer(&opts.state_dir, Duration::from_secs(5))?;
    let state = State::load(&opts.state_path()).map_err(|e| format!("nothing was written: {e}"))?;
    let mut engine = Engine::new(
        cfg,
        opts.config.clone(),
        opts.state_path(),
        Firewall::new(opts.nft.clone()),
        state,
        None,
        None,
    );
    // The kernel catches up with the state first; the order then goes through the same
    // path the daemon uses.
    let _ = engine.reconcile();
    if engine.believed.is_none() {
        return Err("the kernel could not be read, nothing was written".into());
    }
    match request {
        Request::Ban { ip, duration } => engine.manual_ban(&ip, &duration),
        Request::Unban { ip, jail } => engine.manual_unban(&ip, jail.as_deref()),
        _ => unreachable!("status and reload returned above"),
    }
}

fn run(opts: &Opts) -> ExitCode {
    let cfg = match load_config(&opts.config) {
        Ok(cfg) => cfg,
        Err(e) => return fail(e),
    };
    let unreadable = config::unreadable_logs(&cfg);
    if !unreadable.is_empty() {
        return fail(unreadable.join("\n"));
    }
    if let Err(e) = state::prepare_dir(&opts.state_dir) {
        return fail(format!(
            "cannot use the state directory {}: {e}",
            opts.state_dir.display()
        ));
    }
    // Taken before anything is read or created; released only when the process ends.
    // A daemon that is shutting down or an offline order may hold the lock for a moment:
    // wait for it, then refuse.
    let _lock = match state::lock_writer(&opts.state_dir, Duration::from_secs(2)) {
        Ok(lock) => lock,
        Err(e) => return fail(e),
    };
    let (state, degraded) = match State::load(&opts.state_path()) {
        Ok(state) => (state, None),
        Err(reason) => {
            audit!(
                "error",
                "state_damaged",
                "reason" = &reason,
                "action" = "kernel rules left as they are, writes paused"
            );
            (State::default(), Some(reason))
        }
    };
    let (tx, rx) = sync_channel::<Msg>(QUEUE);
    let mut engine = Engine::new(
        cfg,
        opts.config.clone(),
        opts.state_path(),
        Firewall::new(opts.nft.clone()),
        state,
        degraded,
        Some(tx.clone()),
    );
    // Lift any saved ban now covered by ignore_ips before reconciling the kernel.
    engine.prune_whitelisted_on_startup();
    // Leaving without rules is one thing; running on without being able to manage them is another.
    if engine.degraded.is_none() && engine.reconcile().is_err() {
        audit!(
            "error",
            "startup_refused",
            "reason" = "protection is not ready"
        );
        return ExitCode::FAILURE;
    }
    let server = match control::Server::bind(&opts.socket, tx.clone()) {
        Ok(server) => server,
        Err(e) => return fail(format!("cannot listen on {}: {e}", opts.socket.display())),
    };
    let signals = signal_hook::iterator::Signals::new([
        signal_hook::consts::SIGTERM,
        signal_hook::consts::SIGINT,
        signal_hook::consts::SIGHUP,
    ]);
    if let Ok(mut signals) = signals {
        let tx = tx.clone();
        let _ = std::thread::Builder::new()
            .name("rustsentinel-signals".into())
            .spawn(move || {
                for signal in signals.forever() {
                    if tx.send(Msg::Signal(signal)).is_err() {
                        break;
                    }
                }
            });
    }
    if let Err(e) = engine.start_sources(&tx) {
        engine.stop_sources();
        return fail(e);
    }
    audit!(
        "info",
        "started",
        "version" = env!("CARGO_PKG_VERSION"),
        "jails" = engine.sources.len(),
        "state" = opts.state_dir.display(),
        "config" = opts.config.display()
    );
    engine.serve(rx);
    // Sources first, so nothing hands over events during the last commit.
    engine.stop_sources();
    engine.sweep();
    let _ = engine.commit("shutdown");
    audit!("info", "stopped", "active_bans" = engine.state.len());
    server.stop();
    ExitCode::SUCCESS
}

/// Reads the table, or says why it could not and returns `None`.
fn read_kernel(fw: &Firewall, scopes: &[Scope]) -> Option<Kernel> {
    match fw.list(scopes) {
        Ok(kernel) => Some(kernel),
        Err(e) => {
            audit!(
                "error",
                "kernel_unreadable",
                "error" = e,
                "action" = "nothing was rebuilt; the next reconcile tries again"
            );
            None
        }
    }
}

/// The ban elements of a read-back: every ban set of the scopes, per set name, empty when
/// the kernel has no such set.
fn kernel_elements(view: &TableView, scopes: &[Scope]) -> Believed {
    let mut believed = Believed::new();
    for scope in scopes {
        for name in [scope.set_names().0, scope.set_names().1] {
            believed.insert(
                name.clone(),
                view.sets
                    .get(&name)
                    .map(|seen| seen.elements.clone())
                    .unwrap_or_default(),
            );
        }
    }
    believed
}

/// Whether a scope of `desired` has a set the kernel was never read back for.
fn has_unbuilt(kernel: &Believed, desired: &BTreeMap<&str, BTreeMap<Key, Expiry>>) -> bool {
    desired
        .keys()
        .filter_map(|id| Scope::from_id(id))
        .any(|scope| {
            let (v4, v6) = scope.set_names();
            !kernel.contains_key(&v4) || !kernel.contains_key(&v6)
        })
}

impl Engine {
    #[allow(clippy::too_many_arguments)]
    fn new(
        cfg: Config,
        config_path: PathBuf,
        state_path: PathBuf,
        fw: Firewall,
        state: State,
        degraded: Option<String>,
        tx: Option<SyncSender<Msg>>,
    ) -> Engine {
        let never = Instant::now() + Duration::from_secs(86_400 * 365);
        let expiry_due = state.next_expiry().map(|at| {
            Instant::now() + Duration::from_millis(at.saturating_sub(now_ms()).clamp(1, 86_400_000))
        });
        Engine {
            cfg,
            config_path,
            state_path,
            fw,
            state,
            tracker: Tracker::default(),
            degraded,
            believed: None,
            sources: Vec::new(),
            tx,
            persisted: true,
            persist_error: None,
            flush_due: None,
            expiry_due: expiry_due.or(Some(never)),
            last_commit: None,
            reconcile_soon: false,
        }
    }

    /// Every scope that needs kernel sets: enforced jails, bans still alive, hand-issued bans.
    fn scopes(&self) -> Vec<Scope> {
        let mut scopes = self.cfg.enforced_scopes();
        scopes.extend(
            self.state
                .sets_in_use()
                .into_iter()
                .filter_map(Scope::from_id),
        );
        scopes.sort_by_key(|a| a.set_names());
        scopes.dedup_by(|a, b| a.set_names() == b.set_names());
        scopes
    }

    /// Writes the state file when memory holds changes. The kernel never moves ahead of the
    /// disk: a ban that cannot be saved must not exist anywhere, or a restart would lose it.
    fn persist(&mut self, trigger: &str) -> Result<(), String> {
        if self.persisted {
            return Ok(());
        }
        match self.state.save(&self.state_path) {
            Ok(()) => {
                self.persisted = true;
                self.persist_error = None;
                Ok(())
            }
            Err(e) => {
                self.persist_error = Some(e.to_string());
                self.retry_later();
                audit!(
                    "error",
                    "state_write_failed",
                    "trigger" = trigger,
                    "error" = &e
                );
                Err(format!(
                    "state file not saved ({e}); the kernel was left untouched"
                ))
            }
        }
    }

    /// The scopes a commit must look at: the live ones, plus any set the kernel still holds
    /// elements in. A scope the last unban just emptied is no longer in use, but its kernel
    /// set is, and the commit has to lift those elements.
    fn commit_scopes(&self) -> Vec<Scope> {
        let mut scopes = self.scopes();
        if let Some(believed) = &self.believed {
            scopes.extend(
                believed
                    .keys()
                    .filter_map(|name| Scope::from_set_name(name)),
            );
        }
        scopes.sort_by_key(|a| a.set_names());
        scopes.dedup_by(|a, b| a.set_names() == b.set_names());
        scopes
    }

    /// Moves the kernel to what the state says. The state file goes first: if it cannot be
    /// written the kernel is left alone; if nft then refuses, the difference stays visible
    /// until a reconcile converges it.
    fn commit(&mut self, trigger: &str) -> Result<(), String> {
        let now = now_ms();
        self.writable()?;
        self.persist(trigger)?;
        // A scope whose sets were never read back (a jail that just started to enforce)
        // needs the structure first: the reconcile creates it and converges the elements.
        if self
            .believed
            .as_ref()
            .is_none_or(|believed| has_unbuilt(believed, &self.state.desired()))
        {
            let _ = self.reconcile();
        }
        let desired = self.state.desired();
        let Some(believed) = &self.believed else {
            return Err("the kernel could not be read, nothing was sent to nft".into());
        };
        let scopes = self.commit_scopes();
        let script = element_script_for(believed, &scopes, &desired, now);
        if !script.is_empty() {
            if let Err(e) = self.fw.apply(&script) {
                audit!("error", "nft_failed", "trigger" = trigger, "error" = &e);
                self.state.dirty_kernel = true;
                match self.state.save(&self.state_path) {
                    Ok(()) => {
                        self.persisted = true;
                        self.persist_error = None;
                    }
                    Err(save_err) => {
                        self.persisted = false;
                        self.persist_error = Some(save_err.to_string());
                    }
                }
                // A refusal nft will not take back (permission, syntax, a missing table)
                // needs a repair, not another try.
                self.reconcile_soon = !matches!(e, FwError::Transient(_));
                self.retry_later();
                return Err(format!("state saved, but nft did not apply it ({e}); `rustsentinel status` shows the difference and the next reconcile converges"));
            }
        }
        self.believed = Some(by_name(&scopes, &desired));
        if self.state.dirty_kernel {
            self.state.dirty_kernel = false;
            self.persisted = false;
        }
        Ok(())
    }

    fn retry_later(&mut self) {
        self.flush_due = Some(Instant::now() + Duration::from_millis(500));
    }

    /// Notes a change of the state: the first goes out at once, a burst leaves together.
    fn changed(&mut self) {
        self.persisted = false;
        // A new ban may end before the sweep last scheduled; wake for the nearest end.
        if let Some(at) = self.state.next_expiry() {
            let due = Instant::now() + Duration::from_millis(at.saturating_sub(now_ms()).max(1));
            if self.expiry_due.is_none_or(|scheduled| due < scheduled) {
                self.expiry_due = Some(due);
            }
        }
        if self.flush_due.is_none() {
            self.flush_due = Some(match self.last_commit {
                Some(last) if last.elapsed() < MICRO_BATCH => last + MICRO_BATCH,
                _ => Instant::now(),
            });
        }
    }

    /// Compares the kernel with the state and the configuration, then repairs exactly what
    /// differs: a missing table, set, chain or rule layout, and elements either way. An
    /// unreadable kernel is reported and left alone.
    fn reconcile(&mut self) -> Result<(), String> {
        // Same precondition as commit: the kernel may only hold what the disk holds, or a
        // state write failure would put bans in the kernel that a restart forgets.
        self.writable()?;
        self.persist("reconcile")?;
        let (now, scopes) = (now_ms(), self.scopes());
        let (allow, desired) = (self.cfg.allow_elements(), self.state.desired());
        let Some(kernel) = read_kernel(&self.fw, &scopes) else {
            return Err("the kernel could not be read".into());
        };
        let script = match kernel {
            Kernel::Missing => {
                audit!(
                    "warn",
                    "table_missing",
                    "table" = format!("{FAMILY} {TABLE}"),
                    "action" = "rebuilding table, chain, sets and bans"
                );
                converge_script(
                    &scopes,
                    &TableView::default(),
                    &desired,
                    (&allow.0, &allow.1),
                    now,
                )
            }
            Kernel::Present(view) => {
                self.believed = Some(kernel_elements(&view, &scopes));
                converge_script(&scopes, &view, &desired, (&allow.0, &allow.1), now)
            }
        };
        let repairs = script.lines().count();
        if repairs > 0 {
            if let Err(e) = self.fw.apply(&script) {
                audit!(
                    "error",
                    "reconcile_failed",
                    "repairs" = repairs,
                    "error" = &e,
                    "action" = "nothing else was rebuilt; the next reconcile tries again"
                );
                return Err(e.to_string());
            }
            audit!(
                "info",
                "self_healed",
                "repairs" = repairs,
                "table" = format!("{FAMILY} {TABLE}")
            );
            self.believed = Some(by_name(&scopes, &desired));
        }
        if self.state.dirty_kernel {
            self.state.dirty_kernel = false;
            self.persisted = false;
            let _ = self.commit("reconcile");
        }
        Ok(())
    }

    /// Drops what ran out; the elements that lost their longest source are re-timed.
    fn sweep(&mut self) {
        let now = now_ms();
        let mut changed = self.state.prune_recidivism(
            now,
            self.cfg.recidivism_retention_ms,
            self.cfg.recidivism_capacity,
        );
        for ban in self.state.expire(now) {
            audit!(
                "info",
                "unban",
                "jail" = ban.jail,
                "ip" = ban.ip,
                "by" = "expiry"
            );
            changed = true;
        }
        let wait = Duration::from_millis(
            self.state
                .next_expiry()
                .map_or(86_400_000, |at| at.saturating_sub(now).clamp(1, 86_400_000)),
        );
        self.expiry_due = Some(Instant::now() + wait);
        if changed {
            self.changed();
        }
    }

    fn on_hit(&mut self, jail: &str, ip: IpAddr, weight: u32, at: Ms) {
        let Some(key) = Key::fold(ip, self.cfg.ipv6_prefix) else {
            return;
        };
        if self.cfg.is_ignored(ip) {
            return;
        }
        let Some(jail) = self.cfg.jail(jail).filter(|jail| jail.enabled) else {
            return;
        };
        let name = jail.name.clone();
        // Already banned for this jail: its packets are being dropped meanwhile.
        if self.state.get(&key, &name).is_some() {
            return;
        }
        let Some(score) = self.tracker.record(
            &name,
            jail.window_ms,
            jail.threshold,
            jail.track_capacity,
            key,
            weight,
            at,
        ) else {
            return;
        };
        if jail.mode == Mode::ReportOnly {
            audit!(
                "info",
                "report_only",
                "jail" = name,
                "ip" = key.text(),
                "score" = score,
                "threshold" = jail.threshold
            );
            return;
        }
        if let Some(reason) = &self.degraded {
            audit!(
                "warn",
                "would_ban",
                "jail" = name,
                "ip" = key.text(),
                "reason" = "state damaged, writes paused",
                "detail" = reason
            );
            return;
        }
        let strikes = self.state.recidivist_strikes(&key, &name) + 1;
        let ban_time = jail.ban_time(strikes);
        // The window counted the event's own time, but the ban starts now: a backlog that is
        // read minutes late must not hand out bans that were over before they were written.
        let start = now_ms();
        let until = start.saturating_add(ban_time);
        match self.state.ban(
            key,
            &name,
            &jail.scope.id(),
            Some(until),
            start,
            self.cfg.max_bans,
        ) {
            Ok((ban, evicted)) => {
                audit!(
                    "info",
                    "ban",
                    "jail" = name,
                    "ip" = key.text(),
                    "score" = score,
                    "strikes" = ban.strikes,
                    "duration" = format_duration(ban_time),
                    "until" = format_iso(until)
                );
                if let Some(evicted) = evicted {
                    audit!(
                        "warn",
                        "ban_dropped",
                        "jail" = evicted.jail,
                        "ip" = evicted.ip,
                        "reason" = "active ban capacity reached"
                    );
                }
                self.changed();
            }
            Err(reason) => audit!(
                "warn",
                "ban_refused",
                "jail" = name,
                "ip" = key.text(),
                "reason" = reason
            ),
        }
    }

    fn writable(&self) -> Result<(), String> {
        match &self.degraded {
            Some(reason) => Err(format!("state file is damaged ({reason}); nothing was written. Restore it as the README describes")),
            None => Ok(()),
        }
    }

    fn manual_ban(&mut self, ip_text: &str, duration: &str) -> Result<String, String> {
        let ip: IpAddr = ip_text
            .parse()
            .map_err(|_| format!("{ip_text:?} is not an IP address"))?;
        let expires_at = match duration {
            "permanent" => None,
            text => Some(now_ms().saturating_add(parse_duration(text)?)),
        };
        self.writable()?;
        let key = Key::fold(ip, self.cfg.ipv6_prefix)
            .ok_or_else(|| format!("refusing to ban {ip}: unspecified, loopback, multicast and broadcast addresses are never banned"))?;
        if self.cfg.is_ignored(ip) {
            return Err(format!("{ip} is in ignore_ips"));
        }
        let before = self.state.clone();
        let was_persisted = self.persisted;
        let prev_persist_error = self.persist_error.clone();
        let prev_flush = self.flush_due;
        let (ban, evicted) = self.state.ban(
            key,
            MANUAL_JAIL,
            &Scope::All.id(),
            expires_at,
            now_ms(),
            self.cfg.max_bans,
        )?;
        self.changed();
        let result = self.commit("manual ban");
        if result
            .as_ref()
            .is_err_and(|e| e.starts_with("state file not saved"))
        {
            // The command failed before anything reached the disk: undo it, so a later
            // retry cannot bring back a ban the administrator was told had failed.
            self.state = before;
            self.persisted = was_persisted;
            self.persist_error = prev_persist_error;
            self.flush_due = prev_flush;
        } else {
            audit!(
                "info",
                "ban",
                "jail" = MANUAL_JAIL,
                "ip" = key.text(),
                "strikes" = ban.strikes,
                "until" = expires_at.map(format_iso).unwrap_or_default()
            );
            if let Some(evicted) = evicted {
                audit!(
                    "warn",
                    "ban_dropped",
                    "jail" = evicted.jail,
                    "ip" = evicted.ip,
                    "reason" = "active ban capacity reached"
                );
            }
        }
        result?;
        let until = expires_at
            .map(|at| format!("until {}", format_iso(at)))
            .unwrap_or_else(|| "permanently".into());
        Ok(format!(
            "banned {} scope=all strikes={} {}",
            key.text(),
            ban.strikes,
            until
        ))
    }

    fn manual_unban(&mut self, ip_text: &str, jail: Option<&str>) -> Result<String, String> {
        let key = if ip_text.contains('/') {
            Key::parse(ip_text)
                .ok_or_else(|| format!("{ip_text:?} is not an IP address or IPv6 ban prefix"))?
        } else {
            let ip: IpAddr = ip_text
                .parse()
                .map_err(|_| format!("{ip_text:?} is not an IP address"))?;
            Key::fold(ip, self.cfg.ipv6_prefix).ok_or_else(|| format!("{ip} is never banned"))?
        };
        self.writable()?;
        let before = self.state.clone();
        let was_persisted = self.persisted;
        let prev_persist_error = self.persist_error.clone();
        let prev_flush = self.flush_due;
        let lifted = self.state.unban(&key, jail, now_ms());
        if lifted.is_empty() {
            return Err(format!(
                "{} is not banned{}",
                key.text(),
                jail.map(|jail| format!(" by jail {jail}"))
                    .unwrap_or_default()
            ));
        }
        self.changed();
        let result = self.commit("manual unban");
        if result
            .as_ref()
            .is_err_and(|e| e.starts_with("state file not saved"))
        {
            // Not on disk: undo it, exactly like manual_ban.
            self.state = before;
            self.persisted = was_persisted;
            self.persist_error = prev_persist_error;
            self.flush_due = prev_flush;
        } else {
            for ban in &lifted {
                audit!(
                    "info",
                    "unban",
                    "jail" = &ban.jail,
                    "ip" = &ban.ip,
                    "by" = "manual"
                );
            }
        }
        result?;
        let lifted: Vec<String> = lifted
            .iter()
            .map(|ban| format!("{} ({} was left)", ban.jail, remaining(ban, now_ms())))
            .collect();
        let left: Vec<String> = self
            .state
            .bans()
            .filter(|ban| ban.ip == key.text())
            .map(|ban| ban.jail.clone())
            .collect();
        let still = if left.is_empty() {
            String::new()
        } else {
            format!("; still banned by {}", left.join(", "))
        };
        Ok(format!(
            "unbanned {}: {}{}",
            key.text(),
            lifted.join(", "),
            still
        ))
    }

    /// Validates the new configuration, moves the kernel, then swaps it in: when nft
    /// refuses, the previous configuration stays in effect untouched.
    fn reload(&mut self) -> Result<String, String> {
        let text = std::fs::read_to_string(&self.config_path)
            .map_err(|e| format!("cannot read {}: {e}", self.config_path.display()))?;
        let cfg = Config::parse(&text)?;
        let unreadable = config::unreadable_logs(&cfg);
        if !unreadable.is_empty() {
            return Err(unreadable.join("\n"));
        }
        let tx = self
            .tx
            .clone()
            .ok_or("this rustsentinel does not follow logs")?;
        // The same gate as commit: a pending ban that the disk never took stays out of the
        // kernel, reload or not. A damaged state already pauses every kernel write.
        if self.degraded.is_none() {
            self.persist("reload")?;
        }
        // Start every new source first: a refused source has to leave the old
        // configuration (and its kernel state) exactly as it was.
        let mut started = Vec::new();
        for jail in cfg.jails.iter().filter(|jail| jail.enabled) {
            let kept = self
                .sources
                .iter()
                .any(|handle| handle.jail == jail.name && handle.source == jail.source);
            if kept {
                continue;
            }
            match SourceHandle::start(jail, tx.clone()) {
                Ok(handle) => started.push(handle),
                Err(e) => {
                    for handle in started.drain(..) {
                        handle.stop();
                    }
                    return Err(format!(
                        "jail '{}': cannot follow {}: {e}; the previous configuration stays in effect",
                        jail.name,
                        jail.source.label()
                    ));
                }
            }
        }
        if self.degraded.is_none() {
            let mut candidate = self.state.clone();
            let lifted = candidate.drop_where(|key| cfg.is_ignored_key(*key));
            let mut scopes = cfg.enforced_scopes();
            scopes.extend(
                self.state
                    .sets_in_use()
                    .into_iter()
                    .filter_map(Scope::from_id),
            );
            scopes.sort_by_key(|a| a.set_names());
            scopes.dedup_by(|a, b| a.set_names() == b.set_names());
            let (allow, desired) = (cfg.allow_elements(), candidate.desired());
            let view = match self.fw.list(&scopes) {
                Ok(Kernel::Present(view)) => view,
                Ok(Kernel::Missing) => TableView::default(),
                Err(e) => {
                    for handle in started.drain(..) {
                        handle.stop();
                    }
                    return Err(format!("the kernel could not be read, the previous configuration stays in effect ({e})"));
                }
            };
            if !lifted.is_empty() {
                if let Err(e) = candidate.save(&self.state_path) {
                    for handle in started.drain(..) {
                        handle.stop();
                    }
                    audit!(
                        "error",
                        "state_write_failed",
                        "trigger" = "reload_whitelist",
                        "error" = &e
                    );
                    return Err(format!(
                        "state file not saved ({e}); the previous configuration stays in effect"
                    ));
                }
            }
            if let Err(e) = self.fw.apply(&converge_script(
                &scopes,
                &view,
                &desired,
                (&allow.0, &allow.1),
                now_ms(),
            )) {
                for handle in started.drain(..) {
                    handle.stop();
                }
                if !lifted.is_empty() {
                    if let Err(restore_err) = self.state.save(&self.state_path) {
                        let msg = restore_err.to_string();
                        self.persisted = false;
                        self.persist_error = Some(msg.clone());
                        audit!(
                            "error",
                            "state_write_failed",
                            "trigger" = "reload_whitelist_rollback",
                            "error" = &msg
                        );
                    }
                }
                return Err(format!("nft refused the new configuration, which was not applied; the previous one stays in effect ({e})"));
            }
            self.believed = Some(by_name(&scopes, &desired));
            if !lifted.is_empty() {
                for ban in &lifted {
                    audit!(
                        "info",
                        "unban",
                        "jail" = &ban.jail,
                        "ip" = &ban.ip,
                        "by" = "whitelist"
                    );
                }
                self.state = candidate;
                self.state.dirty_kernel = false;
                self.persisted = true;
                self.persist_error = None;
            }
        }
        let mut kept = Vec::new();
        for handle in self.sources.drain(..) {
            match cfg
                .jail(&handle.jail)
                .filter(|jail| jail.enabled && jail.source == handle.source)
            {
                // Same source: the thread keeps running and picks up the new rules.
                Some(jail) => {
                    *handle
                        .rules
                        .write()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = jail.matcher.clone();
                    kept.push(handle);
                }
                None => handle.stop(),
            }
        }
        kept.extend(started);
        self.sources = kept;
        for old in &self.cfg.jails {
            if cfg.jail(&old.name).is_none() {
                self.tracker.forget(&old.name);
            }
        }
        self.cfg = cfg;
        audit!(
            "info",
            "reload",
            "result" = "ok",
            "followed" = self.sources.len()
        );
        Ok(format!(
            "reloaded: {} jail(s), {} followed",
            self.cfg.jails.len(),
            self.sources.len()
        ))
    }

    fn prune_whitelisted_on_startup(&mut self) {
        if self.degraded.is_some() {
            return;
        }
        let cfg = &self.cfg;
        let lifted = self.state.drop_where(|key| cfg.is_ignored_key(*key));
        if lifted.is_empty() {
            return;
        }
        for ban in &lifted {
            audit!(
                "info",
                "unban",
                "jail" = &ban.jail,
                "ip" = &ban.ip,
                "by" = "whitelist"
            );
        }
        self.changed();
    }

    fn answer(&mut self, request: Request) -> Result<String, String> {
        match request {
            Request::Status { json } => Ok(if json {
                self.status_json(true)
            } else {
                self.status_text(true)
            }),
            Request::Reload => self.reload(),
            Request::Ban { ip, duration } => self.manual_ban(&ip, &duration),
            Request::Unban { ip, jail } => self.manual_unban(&ip, jail.as_deref()),
        }
    }

    fn start_sources(&mut self, tx: &SyncSender<Msg>) -> Result<(), String> {
        for jail in self.cfg.jails.iter().filter(|jail| jail.enabled) {
            match SourceHandle::start(jail, tx.clone()) {
                Ok(handle) => self.sources.push(handle),
                Err(e) => {
                    return Err(format!(
                        "jail '{}': cannot follow {}: {e}",
                        jail.name,
                        jail.source.label()
                    ))
                }
            }
        }
        Ok(())
    }

    fn stop_sources(&mut self) {
        for handle in self.sources.drain(..) {
            handle.stop();
        }
    }

    /// The engine's thread: everything that changes the state or the kernel happens here.
    fn serve(&mut self, rx: Receiver<Msg>) {
        let mut interval = Duration::from_millis(self.cfg.reconcile_interval_ms);
        let mut next_reconcile = Instant::now() + interval;
        loop {
            let now = Instant::now();
            let configured = Duration::from_millis(self.cfg.reconcile_interval_ms);
            if configured != interval {
                // A reload changed the interval; the schedule made with the old one is stale.
                interval = configured;
                next_reconcile = now + interval;
            }
            if self.reconcile_soon || now >= next_reconcile {
                self.reconcile_soon = false;
                if self.degraded.is_none() {
                    let _ = self.reconcile();
                }
                next_reconcile = Instant::now() + interval;
            }
            if self.expiry_due.is_some_and(|due| due <= now) {
                self.sweep();
            }
            if self.flush_due.is_some_and(|due| due <= now) {
                self.flush_due = None;
                self.last_commit = Some(Instant::now());
                if self.degraded.is_none() {
                    let _ = self.commit("flush");
                }
            }
            let deadline = [Some(next_reconcile), self.flush_due, self.expiry_due]
                .into_iter()
                .flatten()
                .min();
            let deadline = deadline.unwrap_or(next_reconcile);
            let message = rx.recv_timeout(deadline.saturating_duration_since(Instant::now()));
            let stop = match message {
                Ok(Msg::Signal(signal)) if signal == signal_hook::consts::SIGHUP => {
                    match self.reload() {
                        Ok(text) => audit!(
                            "info",
                            "reload",
                            "by" = "SIGHUP",
                            "result" = "ok",
                            "detail" = text
                        ),
                        Err(e) => audit!(
                            "error",
                            "reload",
                            "by" = "SIGHUP",
                            "result" = "rejected",
                            "error" = e
                        ),
                    }
                    false
                }
                Ok(Msg::Signal(_)) => true,
                Ok(Msg::Hit {
                    jail,
                    ip,
                    weight,
                    at,
                }) => {
                    self.on_hit(&jail, ip, weight, at);
                    false
                }
                Ok(Msg::Note { source, text }) => {
                    audit!("warn", "source", "source" = source, "what" = text);
                    false
                }
                Ok(Msg::Malformed { source, total }) => {
                    audit!("warn", "format_mismatch", "source" = source, "lines" = total, "hint" = "lines without the preset's shape: is this the log format the preset expects?");
                    false
                }
                Ok(Msg::Ctrl(request, stream)) => {
                    let outcome = self.answer(request);
                    let _ = control::reply(stream, outcome);
                    false
                }
                Err(RecvTimeoutError::Timeout) => false,
                Err(RecvTimeoutError::Disconnected) => true,
            };
            if stop {
                break;
            }
        }
    }

    /// The ban list, then what the kernel holds against it.
    fn status_text(&mut self, running: bool) -> String {
        let (now, scopes) = (now_ms(), self.scopes());
        let mut out = String::new();
        let _ = writeln!(
            out,
            "daemon={}",
            if running {
                format!("running pid={}", std::process::id())
            } else {
                "stopped".to_string()
            }
        );
        let damaged = self.degraded.as_ref().map(|reason| {
            let _ = writeln!(out, "state=degraded: {reason}; kernel rules were left as they are and writes are paused");
        });
        if damaged.is_none() {
            let state = match &self.persist_error {
                Some(reason) if !self.persisted => format!("write_failed ({reason})"),
                _ => "ok".to_string(),
            };
            let _ = writeln!(
                out,
                "state={state} active_bans={} (capacity {}) dirty_kernel={}",
                self.state.len(),
                self.cfg.max_bans,
                self.state.dirty_kernel
            );
            let mut bans: Vec<&Ban> = self.state.bans().collect();
            bans.sort_by(|a, b| (&a.ip, &a.jail).cmp(&(&b.ip, &b.jail)));
            if bans.is_empty() {
                let _ = writeln!(out, "no active bans");
            } else {
                let _ = writeln!(out, "IP | jail | scope | strikes | remaining");
                for ban in bans {
                    let _ = writeln!(
                        out,
                        "{} | {} | {} | strikes={} | {}",
                        ban.ip,
                        ban.jail,
                        Scope::from_id(&ban.set)
                            .map(|scope| scope.label())
                            .unwrap_or_default(),
                        ban.strikes,
                        remaining(ban, now)
                    );
                }
            }
        }
        match self.fw.list(&scopes) {
            Err(e) => {
                let _ = writeln!(
                    out,
                    "kernel=unknown: {e} (reading nftables needs CAP_NET_ADMIN)"
                );
            }
            Ok(Kernel::Missing) => {
                let _ = writeln!(
                    out,
                    "kernel=table {FAMILY} {TABLE} missing; the next reconcile rebuilds it"
                );
            }
            Ok(Kernel::Present(view)) if damaged.is_some() => {
                let banned: usize = view.sets.values().map(|seen| seen.elements.len()).sum();
                let _ = writeln!(out, "kernel=table {FAMILY} {TABLE} present, {banned} banned address(es) in its sets; not compared with the damaged state");
            }
            Ok(Kernel::Present(view)) => {
                let (allow, desired) = (self.cfg.allow_elements(), self.state.desired());
                let script = converge_script(&scopes, &view, &desired, (&allow.0, &allow.1), now);
                let structure = if !script.is_empty() {
                    "needs repair (the next reconcile repairs it)"
                } else {
                    "ok"
                };
                let differences =
                    differences(&kernel_elements(&view, &scopes), &scopes, &desired, now);
                let _ = writeln!(out, "kernel=table {FAMILY} {TABLE} present, structure {structure}, {} difference(s) between state and kernel", differences.len());
                for difference in differences.iter().take(20) {
                    let _ = writeln!(out, "  {difference}");
                }
                if differences.len() > 20 {
                    let _ = writeln!(out, "  … and {} more", differences.len() - 20);
                }
            }
        }
        if running {
            let followed: Vec<String> = self
                .sources
                .iter()
                .map(|handle| {
                    let (lines, hits, malformed) = handle.stats.snapshot();
                    format!(
                        "{} ({}, lines={lines} hits={hits} malformed={malformed})",
                        handle.jail,
                        handle.source.label()
                    )
                })
                .collect();
            let _ = writeln!(
                out,
                "followed sources: {}",
                if followed.is_empty() {
                    "none".to_string()
                } else {
                    followed.join(", ")
                }
            );
        }
        out
    }

    fn status_json(&self, running: bool) -> String {
        #[derive(Serialize)]
        struct StatusBan<'a> {
            ip: &'a str,
            jail: &'a str,
            scope: String,
            strikes: u32,
            created_at: Ms,
            expires_at: Option<Ms>,
        }
        #[derive(Serialize)]
        struct StatusKernel {
            status: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            differences: Option<usize>,
        }
        #[derive(Serialize)]
        struct StatusPayload<'a> {
            schema_version: u8,
            version: &'static str,
            daemon: &'static str,
            pid: Option<u32>,
            state: &'static str,
            #[serde(skip_serializing_if = "Option::is_none")]
            state_error: Option<&'a str>,
            active_bans: usize,
            capacity: usize,
            dirty_kernel: bool,
            jails: BTreeMap<String, usize>,
            bans: Vec<StatusBan<'a>>,
            kernel: StatusKernel,
        }

        let (now, scopes) = (now_ms(), self.scopes());
        let damaged = self.degraded.is_some();
        let (state_label, state_error) = match (&self.degraded, &self.persist_error) {
            (Some(reason), _) => ("degraded", Some(reason.as_str())),
            (None, Some(reason)) if !self.persisted => ("write_failed", Some(reason.as_str())),
            _ => ("ok", None),
        };
        let mut jails: BTreeMap<String, usize> = BTreeMap::new();
        let mut bans: Vec<StatusBan<'_>> = Vec::new();
        if !damaged {
            jails.insert(MANUAL_JAIL.to_string(), 0);
            for jail in &self.cfg.jails {
                if jail.enabled {
                    jails.insert(jail.name.to_string(), 0);
                }
            }
            let mut active: Vec<&Ban> = self.state.bans().collect();
            active.sort_by(|a, b| (&a.ip, &a.jail).cmp(&(&b.ip, &b.jail)));
            for ban in active {
                *jails.entry(ban.jail.clone()).or_insert(0) += 1;
                bans.push(StatusBan {
                    ip: &ban.ip,
                    jail: &ban.jail,
                    scope: Scope::from_id(&ban.set)
                        .map(|scope| scope.label())
                        .unwrap_or_default(),
                    strikes: ban.strikes,
                    created_at: ban.created_at,
                    expires_at: ban.expires_at,
                });
            }
        }
        let kernel = match self.fw.list(&scopes) {
            Err(_) => StatusKernel {
                status: "unknown",
                differences: None,
            },
            Ok(Kernel::Missing) => StatusKernel {
                status: "missing",
                differences: None,
            },
            Ok(Kernel::Present(_)) if damaged => StatusKernel {
                status: "skipped",
                differences: None,
            },
            Ok(Kernel::Present(view)) => {
                let (allow, desired) = (self.cfg.allow_elements(), self.state.desired());
                let script = converge_script(&scopes, &view, &desired, (&allow.0, &allow.1), now);
                let diffs = differences(&kernel_elements(&view, &scopes), &scopes, &desired, now);
                StatusKernel {
                    status: if !script.is_empty() {
                        "needs_repair"
                    } else {
                        "ok"
                    },
                    differences: Some(diffs.len()),
                }
            }
        };
        let payload = StatusPayload {
            schema_version: 1,
            version: env!("CARGO_PKG_VERSION"),
            daemon: if running { "running" } else { "stopped" },
            pid: running.then(std::process::id),
            state: state_label,
            state_error,
            active_bans: if damaged { 0 } else { self.state.len() },
            capacity: self.cfg.max_bans,
            dirty_kernel: self.state.dirty_kernel,
            jails,
            bans,
            kernel,
        };
        serde_json::to_string(&payload).unwrap_or_else(|_| "{}".into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "ignore_ips = [\"192.0.2.0/24\"]\n[jail.sshd]\nenabled = true\npreset = \"sshd\"\nlog = \"/var/log/auth.log\"\nwindow = \"10m\"\nthreshold = 3\nban_time = \"20s\"\nban_time_factor = 2.0\nscope = \"all\"\n";

    fn p(args: &[&str]) -> Result<Opts, String> {
        parse_args(&args.iter().map(|s| s.to_string()).collect::<Vec<_>>())
    }

    #[test]
    fn global_options_go_before_or_after_the_command() {
        let a = p(&["ban", "--socket", "/tmp/s.sock", "10.0.0.1", "5m"]).unwrap();
        let b = p(&["--socket", "/tmp/s.sock", "ban", "10.0.0.1", "5m"]).unwrap();
        assert_eq!(a.socket, PathBuf::from("/tmp/s.sock"));
        assert_eq!(a.cmd, b.cmd);
        assert_eq!(
            a.cmd,
            Cmd::Ban {
                ip: "10.0.0.1".into(),
                duration: "5m".into()
            }
        );
        assert_eq!(
            p(&["unban", "10.0.0.1", "--jail", "sshd"]).unwrap().cmd,
            Cmd::Unban {
                ip: "10.0.0.1".into(),
                jail: Some("sshd".into())
            }
        );
    }

    #[test]
    fn unknown_or_incomplete_commands_are_usage_errors() {
        assert!(p(&["nope"]).is_err());
        assert!(p(&[]).is_err());
        assert!(p(&["test", "/var/log/auth.log"]).is_err());
        assert!(p(&["ban", "10.0.0.1"]).is_err());
        assert!(p(&["status", "--bogus"]).is_err());
        assert!(p(&["--socket"]).is_err());
    }

    #[test]
    fn defaults_point_at_the_installed_layout() {
        let o = p(&["status"]).unwrap();
        assert_eq!(o.config, PathBuf::from("/etc/rustsentinel/config.toml"));
        assert_eq!(o.state_dir, PathBuf::from("/var/lib/rustsentinel"));
        assert_eq!(o.socket, PathBuf::from("/run/rustsentinel/control.sock"));
        assert_eq!(o.nft, PathBuf::from("/usr/sbin/nft"));
    }

    #[test]
    fn log_fields_are_quoted_only_when_needed() {
        assert_eq!(field("10.0.0.1"), "10.0.0.1");
        assert_eq!(field(7), "7");
        assert_eq!(field("a \"b\" \\ c"), "\"a \\\"b\\\" \\\\ c\"");
    }

    fn engine(text: &str) -> Engine {
        Engine::new(
            Config::parse(text).unwrap(),
            PathBuf::new(),
            PathBuf::new(),
            Firewall::new(PathBuf::new()),
            State::default(),
            None,
            None,
        )
    }

    fn hit(engine: &mut Engine, ip: &str, at: Ms) {
        engine.on_hit("sshd", ip.parse().unwrap(), 1, at);
    }

    /// A ban starts when it is raised, not when the log line was written, so the test reads
    /// the time it lasts out of the ban itself rather than off the sample's clock.
    fn ban_lasts(engine: &Engine) -> Ms {
        let ban = engine.state.bans().next().unwrap();
        ban.expires_at.unwrap() - ban.created_at
    }

    #[test]
    fn hits_ban_at_the_threshold_and_a_repeat_offence_lasts_longer() {
        let mut engine = engine(SSHD);
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        let key = Key::parse("203.0.113.5").unwrap();
        let ban = engine.state.get(&key, "sshd").unwrap().clone();
        assert_eq!((ban.strikes, ban.set.as_str()), (1, "all"));
        assert_eq!(ban_lasts(&engine), 20_000);
        // Hits while banned change nothing, and a whitelisted address is never tracked.
        hit(&mut engine, "203.0.113.5", 4_000);
        hit(&mut engine, "192.0.2.9", 4_000);
        assert_eq!(engine.state.len(), 1);
        assert_eq!(ban_lasts(&engine), 20_000);
        // The second offence doubles, the third quadruples.
        engine.state.unban(&key, None, 5_000);
        for at in [6_000, 7_000, 8_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        assert_eq!(ban_lasts(&engine), 40_000);
        engine.state.unban(&key, None, 9_000);
        for at in [10_000, 11_000, 12_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        assert_eq!(ban_lasts(&engine), 80_000);
    }

    #[test]
    fn report_only_jails_and_foreign_hits_never_ban() {
        let mut engine = engine(&format!("{SSHD}mode = \"report_only\"\n"));
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        assert!(engine.state.is_empty());
        engine.on_hit("gone", "203.0.113.5".parse().unwrap(), 1, 4_000);
        engine.on_hit("sshd", "127.0.0.1".parse().unwrap(), 1, 4_000);
        assert!(engine.state.is_empty());
    }

    #[test]
    fn a_damaged_state_pauses_every_write() {
        let mut engine = Engine::new(
            Config::parse(SSHD).unwrap(),
            PathBuf::new(),
            PathBuf::new(),
            Firewall::new(PathBuf::new()),
            State::default(),
            Some("state.json is not valid state".into()),
            None,
        );
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        assert!(engine.state.is_empty());
        assert!(engine
            .manual_ban("203.0.113.5", "5m")
            .unwrap_err()
            .contains("damaged"));
        assert!(engine.commit("flush").is_err());
        // The shutdown path takes the same gate: the kernel keeps its rules.
        assert!(engine.commit("shutdown").is_err());
        assert!(engine.reconcile().is_err());
    }

    #[test]
    fn a_failed_manual_save_restores_the_persistence_flags() {
        let mut engine = engine(SSHD);
        engine.state_path = PathBuf::from("/nonexistent-rustsentinel-test/state.json");
        assert!(engine.manual_ban("203.0.113.5", "5m").is_err());
        assert!(engine.state.is_empty());
        assert!(engine.persisted);
        assert!(engine.flush_due.is_none());
    }

    /// A directory for this test; it removes its own files one by one.
    fn scratch(tag: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!("rustsentinel-test-{tag}-{nonce}"));
        std::fs::create_dir(&dir).unwrap();
        dir
    }

    /// An `nft` that records every script it is given and reports an empty table.
    fn recording_nft(dir: &Path) -> PathBuf {
        use std::os::unix::fs::PermissionsExt;
        let path = dir.join("nft");
        let calls = dir.join("calls.log");
        std::fs::write(
            &path,
            format!(
                "#!/bin/sh\nif [ \"$1\" = \"-f\" ]; then cat >> {}; echo >> {}; exit 0; fi\necho '{{\"nftables\":[]}}'\n",
                calls.display(),
                calls.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
        path
    }

    fn scratch_engine(dir: &Path, state: PathBuf, nft: PathBuf) -> Engine {
        // A readable configuration (a journal unit needs no file) and a queue make a reload
        // run far enough to reach the gate.
        let text = SSHD.replace("log = \"/var/log/auth.log\"", "journal = \"ssh.service\"");
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, &text).unwrap();
        let (tx, _rx) = sync_channel(1);
        Engine::new(
            Config::parse(&text).unwrap(),
            config_path,
            state,
            Firewall::new(nft),
            State::default(),
            None,
            Some(tx),
        )
    }

    fn calls(dir: &Path) -> String {
        std::fs::read_to_string(dir.join("calls.log")).unwrap_or_default()
    }

    #[test]
    fn the_kernel_never_moves_ahead_of_a_state_that_could_not_be_written() {
        let dir = scratch("ahead-of-disk");
        let nft = recording_nft(&dir);
        let mut engine = scratch_engine(&dir, dir.join("missing-dir/state.json"), nft.clone());
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        assert!(!engine.persisted);
        for trigger in ["flush", "reconcile", "reload", "shutdown"] {
            let err = match trigger {
                "reconcile" => engine.reconcile().unwrap_err(),
                "reload" => engine.reload().unwrap_err(),
                _ => engine.commit(trigger).unwrap_err(),
            };
            assert!(err.contains("state file not saved"), "{trigger}: {err}");
            assert_eq!(calls(&dir), "", "{trigger} reached nft");
        }
        let status = engine.status_text(true);
        assert!(status.contains("state=write_failed ("), "{status}");
        assert!(!status.contains("state=ok"), "{status}");
        assert!(
            engine.state.bans().next().is_some(),
            "the ban stays in memory for a retry"
        );
        // Once the directory exists again, saving clears the write_failed status back to ok.
        std::fs::create_dir(dir.join("missing-dir")).unwrap();
        engine.commit("flush").unwrap();
        assert!(engine.status_text(true).contains("state=ok"));
        std::fs::remove_file(dir.join("missing-dir/state.json")).unwrap();
        std::fs::remove_dir(dir.join("missing-dir")).unwrap();
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        std::fs::remove_file(&nft).unwrap();
        std::fs::remove_file(dir.join("calls.log")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_saved_state_reaches_the_kernel() {
        let dir = scratch("saved-state");
        let nft = recording_nft(&dir);
        let mut engine = scratch_engine(&dir, dir.join("state.json"), nft.clone());
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        engine.commit("flush").unwrap();
        let calls = calls(&dir);
        assert!(
            calls.contains("add element inet rustsentinel s4_all { 203.0.113.5 "),
            "{calls}"
        );
        assert!(std::fs::read_to_string(dir.join("state.json"))
            .unwrap()
            .contains("203.0.113.5"));
        std::fs::remove_file(&nft).unwrap();
        std::fs::remove_file(dir.join("state.json")).unwrap();
        std::fs::remove_file(dir.join("config.toml")).unwrap();
        std::fs::remove_file(dir.join("calls.log")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn a_commit_still_looks_at_a_scope_the_state_just_emptied() {
        let mut engine = engine(SSHD);
        let web = Scope::ports(vec![8080]).unwrap();
        let mut believed = Believed::new();
        let (v4, v6) = web.set_names();
        believed.insert(v4, Default::default());
        believed.insert(v6, Default::default());
        lets_believe(&mut engine, believed);
        assert!(engine.commit_scopes().contains(&web));
        assert!(engine.commit_scopes().contains(&Scope::All));
    }

    /// Gives the engine a believed kernel view without running nft.
    fn lets_believe(engine: &mut Engine, believed: Believed) {
        engine.believed = Some(believed);
    }

    #[test]
    fn a_ban_starts_when_it_is_raised_not_when_the_line_was_written() {
        let mut engine = engine(SSHD);
        let before = now_ms();
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        let ban = engine.state.bans().next().unwrap();
        assert!(ban.created_at >= before && ban.created_at <= now_ms());
        assert!(ban.expires_at.unwrap() > ban.created_at);
        assert_eq!(ban.expires_at.unwrap() - ban.created_at, 20_000);
    }

    #[test]
    fn status_json_reports_jails_and_active_bans() {
        assert_eq!(
            p(&["status", "--json"]).unwrap().cmd,
            Cmd::Status { json: true }
        );
        assert!(p(&["reload", "--json"]).is_err());

        let mut engine = engine(SSHD);
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        let raw = engine.status_json(true);
        let parsed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        assert_eq!(parsed["schema_version"], 1);
        assert_eq!(parsed["daemon"], "running");
        assert_eq!(parsed["state"], "ok");
        assert_eq!(parsed["active_bans"], 1);
        assert_eq!(parsed["jails"]["sshd"], 1);
        assert_eq!(parsed["jails"]["manual"], 0);
        assert_eq!(parsed["bans"][0]["ip"], "203.0.113.5");
        assert_eq!(parsed["bans"][0]["jail"], "sshd");
    }

    #[test]
    fn reload_lifts_existing_bans_covered_by_new_ignore_ips() {
        let dir = scratch("reload-whitelist");
        let nft = recording_nft(&dir);
        let log = dir.join("auth.log");
        std::fs::write(&log, "").unwrap();
        let initial = SSHD.replace("/var/log/auth.log", &log.display().to_string());
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, &initial).unwrap();
        let (tx, _rx) = sync_channel(1);
        let mut engine = Engine::new(
            Config::parse(&initial).unwrap(),
            config_path.clone(),
            dir.join("state.json"),
            Firewall::new(nft.clone()),
            State::default(),
            None,
            Some(tx),
        );
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
            hit(&mut engine, "2001:db8::9", at);
            hit(&mut engine, "198.51.100.7", at);
        }
        engine.commit("flush").unwrap();
        assert_eq!(engine.state.len(), 3);

        let updated = initial.replace(
            "ignore_ips = [\"192.0.2.0/24\"]",
            "ignore_ips = [\"192.0.2.0/24\", \"203.0.113.0/24\", \"2001:db8::9\"]",
        );
        std::fs::write(&config_path, updated).unwrap();
        engine.reload().unwrap();
        engine.stop_sources();
        assert_eq!(engine.state.len(), 1);
        assert_eq!(engine.state.bans().next().unwrap().ip, "198.51.100.7");

        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(&nft).unwrap();
        std::fs::remove_file(dir.join("state.json")).unwrap();
        std::fs::remove_file(&config_path).unwrap();
        std::fs::remove_file(dir.join("calls.log")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn manual_unban_accepts_ipv6_prefix_key_and_single_ip() {
        let dir = scratch("unban-v6-prefix");
        let nft = recording_nft(&dir);
        let log = dir.join("auth.log");
        std::fs::write(&log, "").unwrap();
        let cfg_text = SSHD.replace("/var/log/auth.log", &log.display().to_string());
        let mut engine = Engine::new(
            Config::parse(&cfg_text).unwrap(),
            dir.join("config.toml"),
            dir.join("state.json"),
            Firewall::new(nft.clone()),
            State::default(),
            None,
            None,
        );
        // Seed a /56 key (different from default /64) and a regular /64 key.
        let key56 = Key::parse("2001:db8:1200::/56").unwrap();
        engine
            .state
            .ban(key56, "sshd", "all", Some(60_000), 1_000, 100)
            .unwrap();
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "2001:db8:abcd::42", at);
            hit(&mut engine, "203.0.113.9", at);
        }
        engine.commit("flush").unwrap();
        assert_eq!(engine.state.len(), 3);

        // Unban exact /56 prefix key directly (even though cfg.ipv6_prefix is 64).
        let msg = engine.manual_unban("2001:db8:1200::/56", None).unwrap();
        assert!(msg.contains("2001:db8:1200::/56"), "{msg}");
        assert!(engine.state.get(&key56, "sshd").is_none());

        // Unban /64 prefix key as returned by status --json .bans[].ip.
        let msg = engine.manual_unban("2001:db8:abcd::/64", None).unwrap();
        assert!(msg.contains("2001:db8:abcd::/64"), "{msg}");

        // Single IPv4 and unbannable loopback/invalid prefix remain handled accurately.
        engine.manual_unban("203.0.113.9", None).unwrap();
        assert_eq!(engine.state.len(), 0);
        assert!(engine
            .manual_unban("127.0.0.1", None)
            .unwrap_err()
            .contains("never banned"));
        assert!(engine.manual_unban("2001:db8::1/64", None).is_err());

        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(&nft).unwrap();
        std::fs::remove_file(dir.join("state.json")).unwrap();
        std::fs::remove_file(dir.join("calls.log")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn reload_fails_and_preserves_state_when_whitelist_prune_save_or_nft_fails() {
        use std::os::unix::fs::PermissionsExt;

        // 1) State save failure during whitelist pruning returns Err and leaves config & state intact.
        let dir = scratch("reload-prune-save-fail");
        let nft = recording_nft(&dir);
        let log = dir.join("auth.log");
        std::fs::write(&log, "").unwrap();
        let initial = SSHD.replace("/var/log/auth.log", &log.display().to_string());
        let config_path = dir.join("config.toml");
        std::fs::write(&config_path, &initial).unwrap();
        let state_dir = dir.join("state");
        std::fs::create_dir(&state_dir).unwrap();
        let state_path = state_dir.join("state.json");
        let (tx, _rx) = sync_channel(1);
        let mut engine = Engine::new(
            Config::parse(&initial).unwrap(),
            config_path.clone(),
            state_path.clone(),
            Firewall::new(nft.clone()),
            State::default(),
            None,
            Some(tx),
        );
        for at in [1_000, 2_000, 3_000] {
            hit(&mut engine, "203.0.113.5", at);
        }
        engine.commit("flush").unwrap();

        let updated = initial.replace(
            "ignore_ips = [\"192.0.2.0/24\"]",
            "ignore_ips = [\"192.0.2.0/24\", \"203.0.113.5\"]",
        );
        std::fs::write(&config_path, &updated).unwrap();
        // Force candidate.save() to fail (works identically under root and non-root).
        engine.state_path = dir.join("missing-dir/state.json");
        let err = engine.reload().unwrap_err();
        engine.state_path = state_path.clone();
        assert!(err.contains("state file not saved"), "{err}");
        assert_eq!(engine.state.len(), 1);
        assert!(!engine.cfg.is_ignored("203.0.113.5".parse().unwrap()));
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains("203.0.113.5"));

        // 2) nft apply failure during whitelist pruning restores state.json and keeps old config/state.
        let fail_nft = dir.join("fail-nft");
        std::fs::write(
            &fail_nft,
            "#!/bin/sh\nif [ \"$1\" = \"-f\" ]; then echo 'injected nft failure' >&2; exit 1; fi\necho '{\"nftables\":[]}'\n",
        )
        .unwrap();
        std::fs::set_permissions(&fail_nft, std::fs::Permissions::from_mode(0o755)).unwrap();
        engine.fw = Firewall::new(fail_nft.clone());
        let err = engine.reload().unwrap_err();
        assert!(err.contains("nft refused"), "{err}");
        assert_eq!(engine.state.len(), 1);
        assert!(!engine.cfg.is_ignored("203.0.113.5".parse().unwrap()));
        assert!(std::fs::read_to_string(&state_path)
            .unwrap()
            .contains("203.0.113.5"));

        engine.stop_sources();
        std::fs::remove_file(&log).unwrap();
        std::fs::remove_file(&nft).unwrap();
        std::fs::remove_file(&fail_nft).unwrap();
        std::fs::remove_file(&state_path).unwrap();
        std::fs::remove_dir(&state_dir).unwrap();
        std::fs::remove_file(&config_path).unwrap();
        std::fs::remove_file(dir.join("calls.log")).unwrap();
        std::fs::remove_dir(&dir).unwrap();
    }
}
