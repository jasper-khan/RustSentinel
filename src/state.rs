//! Persistent state: time helpers, the atomic `state.json` and the single-writer lock.
//!
//! Every ban is stored per `(address, jail)` with an absolute expiry, so lifting one source of
//! an address never touches its other sources; `State::desired` folds the sources into what
//! the kernel sets must contain.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fs::TryLockError;
use std::fs::{self, File, OpenOptions};
use std::io::{self, ErrorKind, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

use crate::config::Scope;
use crate::matcher::Key;

/// A duration, or a Unix time, in milliseconds.
pub type Ms = u64;

pub const SECOND: Ms = 1000;
pub const MINUTE: Ms = 60 * SECOND;
pub const HOUR: Ms = 60 * MINUTE;
pub const DAY: Ms = 24 * HOUR;
pub const WEEK: Ms = 7 * DAY;

pub fn now_ms() -> Ms {
    let since_epoch = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default();
    u64::try_from(since_epoch.as_millis()).unwrap_or(u64::MAX)
}

/// `<n><s|m|h|d|w>`, one or more terms, for example `30s`, `10m`, `1h30m`.
pub fn parse_duration(text: &str) -> Result<Ms, String> {
    let text = text.trim();
    let help = || {
        format!("invalid duration {text:?}: write it as <n><s|m|h|d|w>, for example 30s, 10m or 1h")
    };
    let (mut total, mut number, mut terms): (Ms, String, u32) = (0, String::new(), 0);
    for ch in text.chars() {
        if ch.is_ascii_digit() {
            number.push(ch);
            continue;
        }
        let unit = match ch {
            's' => SECOND,
            'm' => MINUTE,
            'h' => HOUR,
            'd' => DAY,
            'w' => WEEK,
            _ => return Err(help()),
        };
        let value: Ms = number.parse().map_err(|_| help())?;
        total = value
            .checked_mul(unit)
            .and_then(|term| total.checked_add(term))
            .ok_or_else(|| format!("duration {text:?} is too large"))?;
        number.clear();
        terms += 1;
    }
    if terms == 0 || !number.is_empty() || total == 0 {
        return Err(help());
    }
    Ok(total)
}

/// A duration for nft, which reads `s` and `ms` terms.
pub fn nft_timeout(ms: Ms) -> String {
    let (secs, rest) = (ms / SECOND, ms % SECOND);
    match (secs, rest) {
        (0, rest) => format!("{rest}ms"),
        (secs, 0) => format!("{secs}s"),
        (secs, rest) => format!("{secs}s{rest}ms"),
    }
}

/// A duration for people: `58s`, `9m12s`, `3h04m`, `2d07h`.
pub fn format_duration(ms: Ms) -> String {
    let secs = ms / SECOND;
    if secs < 60 {
        format!("{secs}s")
    } else if secs < 3600 {
        format!("{}m{:02}s", secs / 60, secs % 60)
    } else if secs < 86400 {
        format!("{}h{:02}m", secs / 3600, secs % 3600 / 60)
    } else {
        format!("{}d{:02}h", secs / 86400, secs % 86400 / 3600)
    }
}

/// Unix time as `2026-12-05T00:00:01.123Z`.
pub fn format_iso(ms: Ms) -> String {
    let secs = i64::try_from(ms / SECOND).unwrap_or(i64::MAX);
    let (days, of_day) = (secs.div_euclid(86_400), secs.rem_euclid(86_400));
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}.{:03}Z",
        of_day / 3600,
        of_day % 3600 / 60,
        of_day % 60,
        ms % SECOND
    )
}

/// Days since 1970-01-01 for a proleptic Gregorian date (Howard Hinnant's algorithm).
pub fn days_from_civil(year: i64, month: u32, day: u32) -> Option<i64> {
    if !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return None;
    }
    let year = if month <= 2 { year - 1 } else { year };
    let era = year.div_euclid(400);
    let yoe = year - era * 400;
    let mp = (month as i64 + 9) % 12;
    let doy = (153 * mp + 2) / 5 + day as i64 - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    Some(era * 146_097 + doe - 719_468)
}

pub fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let days = days + 719_468;
    let era = days.div_euclid(146_097);
    let doe = days.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let year = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let month = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if month <= 2 { year + 1 } else { year }, month, day)
}

pub const STATE_FILE: &str = "state.json";
pub const LOCK_FILE: &str = "lock";
const FORMAT: u32 = 1;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Ban {
    /// The address as `Key::text` prints it.
    pub ip: String,
    pub jail: String,
    /// `Scope::id` of the kernel set this ban lives in.
    pub set: String,
    /// `None` bans for good.
    pub expires_at: Option<Ms>,
    pub strikes: u32,
    pub created_at: Ms,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Recidivism {
    pub ip: String,
    pub jail: String,
    pub strikes: u32,
    pub last_seen: Ms,
}

#[derive(Serialize)]
struct Saved<'a> {
    format: u32,
    bans: Vec<&'a Ban>,
    recidivism: Vec<&'a Recidivism>,
    dirty_kernel: bool,
}

#[derive(Deserialize)]
struct Loaded {
    format: u32,
    #[serde(default)]
    bans: Vec<Ban>,
    #[serde(default)]
    recidivism: Vec<Recidivism>,
    #[serde(default)]
    dirty_kernel: bool,
}

type BanId = (Key, String);

/// The authoritative list of bans. One writer at a time: the daemon, or an offline CLI
/// holding the same lock.
#[derive(Clone, Default, Debug)]
pub struct State {
    bans: HashMap<BanId, Ban>,
    /// How often each address has been banned by a jail; feeds the back-off.
    recidivism: HashMap<BanId, Recidivism>,
    /// The kernel was left behind by a failed nft commit; the next reconcile converges.
    pub dirty_kernel: bool,
}

impl State {
    /// Reads `path`; a missing file is an empty state, anything unreadable is an error.
    pub fn load(path: &Path) -> Result<State, String> {
        let text = match fs::read_to_string(path) {
            Ok(text) => text,
            Err(e) if e.kind() == ErrorKind::NotFound => return Ok(State::default()),
            Err(e) => return Err(format!("cannot read {}: {e}", path.display())),
        };
        let name = path.display().to_string();
        let loaded: Loaded =
            serde_json::from_str(&text).map_err(|e| format!("{name} is not valid state: {e}"))?;
        if loaded.format != FORMAT {
            return Err(format!(
                "{name} has state format {} but this rustsentinel reads format {FORMAT}",
                loaded.format
            ));
        }
        let mut state = State {
            dirty_kernel: loaded.dirty_kernel,
            ..State::default()
        };
        for ban in loaded.bans {
            let key = parse_key(&ban.ip, &name)?;
            if Scope::from_id(&ban.set).is_none() || ban.jail.is_empty() {
                return Err(format!("{name} holds an invalid ban entry for {}", ban.ip));
            }
            state.bans.insert((key, ban.jail.clone()), ban);
        }
        for rec in loaded.recidivism {
            let key = parse_key(&rec.ip, &name)?;
            if rec.jail.is_empty() {
                return Err(format!(
                    "{name} holds an invalid recidivism entry for {}",
                    rec.ip
                ));
            }
            state.recidivism.insert((key, rec.jail.clone()), rec);
        }
        Ok(state)
    }

    /// Writes the state atomically: private temp file, fsync, rename, fsync of the directory.
    pub fn save(&self, path: &Path) -> io::Result<()> {
        let dir = path.parent().unwrap_or(Path::new("."));
        let tmp = PathBuf::from(format!("{}.tmp", path.display()));
        let mut bans: Vec<&Ban> = self.bans.values().collect();
        let mut recidivism: Vec<&Recidivism> = self.recidivism.values().collect();
        bans.sort_by(|a, b| (&a.ip, &a.jail).cmp(&(&b.ip, &b.jail)));
        recidivism.sort_by(|a, b| (&a.ip, &a.jail).cmp(&(&b.ip, &b.jail)));
        let text = serde_json::to_string(&Saved {
            format: FORMAT,
            bans,
            recidivism,
            dirty_kernel: self.dirty_kernel,
        })
        .map_err(io::Error::other)?;
        let mut file = create_private(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        adopt_owner(&file, dir)?;
        drop(file);
        fs::rename(&tmp, path)?;
        File::open(dir)?.sync_all()
    }

    pub fn len(&self) -> usize {
        self.bans.len()
    }

    #[cfg(test)]
    pub fn is_empty(&self) -> bool {
        self.bans.is_empty()
    }

    pub fn get(&self, key: &Key, jail: &str) -> Option<&Ban> {
        self.bans.get(&(*key, jail.to_string()))
    }

    pub fn bans(&self) -> impl Iterator<Item = &Ban> {
        self.bans.values()
    }

    pub fn recidivist_strikes(&self, key: &Key, jail: &str) -> u32 {
        self.recidivism
            .get(&(*key, jail.to_string()))
            .map_or(0, |r| r.strikes)
    }

    /// Bans `key` for `jail`. Returns the ban, and the ban that had to make room for it
    /// when the active-ban capacity was full (expired first, then the one closest to its
    /// end; permanent bans are never dropped).
    pub fn ban(
        &mut self,
        key: Key,
        jail: &str,
        set: &str,
        expires_at: Option<Ms>,
        now: Ms,
        capacity: usize,
    ) -> Result<(Ban, Option<Ban>), &'static str> {
        let id = (key, jail.to_string());
        let strikes = self
            .recidivist_strikes(&key, jail)
            .max(self.bans.get(&id).map_or(0, |b| b.strikes))
            + 1;
        let evicted = if !self.bans.contains_key(&id) && self.bans.len() >= capacity {
            match self.eviction_candidate() {
                Some(victim) => self.remove(&victim, now),
                None => return Err("active ban capacity is exhausted by permanent bans"),
            }
        } else {
            None
        };
        let ban = Ban {
            ip: key.text(),
            jail: jail.to_string(),
            set: set.to_string(),
            expires_at,
            strikes,
            created_at: now,
        };
        self.bans.insert(id, ban.clone());
        Ok((ban, evicted))
    }

    /// Lifts every ban of `key`, or only its ban from `jail`. Returns what was lifted.
    pub fn unban(&mut self, key: &Key, jail: Option<&str>, now: Ms) -> Vec<Ban> {
        let ids: Vec<BanId> = self
            .bans
            .keys()
            .filter(|(k, j)| k == key && jail.is_none_or(|jail| jail == j))
            .cloned()
            .collect();
        ids.into_iter()
            .filter_map(|id| self.remove(&id, now))
            .collect()
    }

    /// Drops active bans (and their recidivism entries) whose key matches `pred`.
    pub fn drop_where(&mut self, mut pred: impl FnMut(&Key) -> bool) -> Vec<Ban> {
        let ids: Vec<BanId> = self.bans.keys().filter(|(k, _)| pred(k)).cloned().collect();
        let mut lifted = Vec::with_capacity(ids.len());
        for id in ids {
            if let Some(ban) = self.bans.remove(&id) {
                self.recidivism.remove(&id);
                lifted.push(ban);
            }
        }
        lifted
    }

    /// Drops the bans that ran out. Returns them.
    pub fn expire(&mut self, now: Ms) -> Vec<Ban> {
        let ids: Vec<BanId> = self
            .bans
            .iter()
            .filter(|(_, b)| b.expires_at.is_some_and(|t| t <= now))
            .map(|(id, _)| id.clone())
            .collect();
        ids.into_iter()
            .filter_map(|id| self.remove(&id, now))
            .collect()
    }

    pub fn next_expiry(&self) -> Option<Ms> {
        self.bans.values().filter_map(|b| b.expires_at).min()
    }

    /// Forgets recidivism that was not seen for `retention`, and the oldest beyond
    /// `capacity`. Says whether anything was dropped.
    pub fn prune_recidivism(&mut self, now: Ms, retention: Ms, capacity: usize) -> bool {
        let before = self.recidivism.len();
        self.recidivism
            .retain(|_, r| now.saturating_sub(r.last_seen) < retention);
        while self.recidivism.len() > capacity {
            let oldest = self
                .recidivism
                .iter()
                .min_by_key(|(_, r)| (r.last_seen, &r.ip, &r.jail))
                .map(|(id, _)| id.clone());
            match oldest {
                Some(id) => {
                    self.recidivism.remove(&id);
                }
                None => break,
            }
        }
        self.recidivism.len() != before
    }

    /// What the kernel must contain: per set, each address with the latest expiry among
    /// its sources in that set, or no expiry when any of them is permanent.
    pub fn desired(&self) -> BTreeMap<&str, BTreeMap<Key, Option<Ms>>> {
        let mut desired: BTreeMap<&str, BTreeMap<Key, Option<Ms>>> = BTreeMap::new();
        for ((key, _), ban) in &self.bans {
            desired
                .entry(ban.set.as_str())
                .or_default()
                .entry(*key)
                .and_modify(|expiry| *expiry = latest(*expiry, ban.expires_at))
                .or_insert(ban.expires_at);
        }
        desired
    }

    /// Set ids still needed by a ban, even when its jail is gone from the configuration.
    pub fn sets_in_use(&self) -> BTreeSet<&str> {
        self.bans.values().map(|b| b.set.as_str()).collect()
    }

    /// The timed ban closest to its end, so an already expired one goes first.
    fn eviction_candidate(&self) -> Option<BanId> {
        self.bans
            .iter()
            .filter(|(_, b)| b.expires_at.is_some())
            .min_by_key(|(_, b)| b.expires_at.unwrap_or(Ms::MAX))
            .map(|(id, _)| id.clone())
    }

    fn remove(&mut self, id: &BanId, now: Ms) -> Option<Ban> {
        let ban = self.bans.remove(id)?;
        self.recidivism.insert(
            id.clone(),
            Recidivism {
                ip: ban.ip.clone(),
                jail: ban.jail.clone(),
                strikes: ban.strikes,
                last_seen: now,
            },
        );
        Some(ban)
    }
}

/// `None` stands for permanent, which outranks any expiry.
fn latest(a: Option<Ms>, b: Option<Ms>) -> Option<Ms> {
    match (a, b) {
        (Some(a), Some(b)) => Some(a.max(b)),
        _ => None,
    }
}

fn parse_key(text: &str, file: &str) -> Result<Key, String> {
    Key::parse(text).ok_or_else(|| format!("{file} holds an invalid address {text:?}"))
}

/// Files written by root during offline maintenance must stay readable by the service
/// account, so they adopt the owner of the state directory they land in.
fn adopt_owner(file: &File, dir: &Path) -> io::Result<()> {
    let owner = fs::metadata(dir)
        .map(|m| (m.uid(), m.gid()))
        .unwrap_or((0, 0));
    if rustix::process::getuid().as_raw() != 0 || owner == (0, 0) {
        return Ok(());
    }
    rustix::fs::fchown(
        file,
        Some(rustix::process::Uid::from_raw(owner.0)),
        Some(rustix::process::Gid::from_raw(owner.1)),
    )?;
    Ok(())
}

/// Creates or truncates `path` as a private file, refusing to follow a symlink there.
fn create_private(path: &Path) -> io::Result<File> {
    use rustix::fs::{Mode, OFlags};
    let flags =
        OFlags::WRONLY | OFlags::CREATE | OFlags::TRUNC | OFlags::NOFOLLOW | OFlags::CLOEXEC;
    Ok(File::from(rustix::fs::open(
        path,
        flags,
        Mode::RUSR | Mode::WUSR,
    )?))
}

/// Creates the state directory when missing and keeps it private to its owner.
pub fn prepare_dir(dir: &Path) -> io::Result<()> {
    match fs::create_dir(dir) {
        Ok(()) => fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?,
        Err(e) if e.kind() == ErrorKind::AlreadyExists => {}
        Err(e) => return Err(e),
    }
    let meta = fs::metadata(dir)?;
    let mut perms = meta.permissions();
    if meta.uid() == rustix::process::getuid().as_raw() {
        if perms.mode() & 0o777 != 0o700 {
            perms.set_mode(0o700);
            fs::set_permissions(dir, perms)?;
        }
    } else if perms.mode() & 0o077 != 0 {
        return Err(io::Error::other(format!(
            "{} must be private (0700)",
            dir.display()
        )));
    }
    Ok(())
}

/// The single-writer lock over a state directory, held until dropped.
#[derive(Debug)]
pub struct Lock(#[allow(dead_code)] File);

/// Takes the writer lock, waiting up to `wait` for a process that is shutting down.
pub fn lock_writer(dir: &Path, wait: Duration) -> Result<Lock, String> {
    let path = dir.join(LOCK_FILE);
    let fresh = !path.exists();
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .open(&path)
        .map_err(|e| format!("cannot open lock file {}: {e}", path.display()))?;
    if fresh {
        adopt_owner(&file, dir)
            .map_err(|e| format!("cannot set the owner of {}: {e}", path.display()))?;
    }
    let started = Instant::now();
    loop {
        match file.try_lock() {
            Ok(()) => return Ok(Lock(file)),
            Err(TryLockError::WouldBlock) if started.elapsed() < wait => {
                std::thread::sleep(Duration::from_millis(50))
            }
            Err(TryLockError::WouldBlock) => {
                return Err(format!(
                    "{} is locked by another rustsentinel process (daemon running or starting)",
                    path.display()
                ))
            }
            Err(TryLockError::Error(e)) => {
                return Err(format!("cannot lock {}: {e}", path.display()))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::BufRead as _;

    fn key(ip: &str) -> Key {
        Key::parse(ip).unwrap()
    }

    /// A fresh private directory for this test; the test removes its own files one by one.
    fn scratch(tag: &str) -> PathBuf {
        let nonce = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "rustsentinel-test-{tag}-{}-{nonce}",
            std::process::id()
        ));
        fs::create_dir(&dir).unwrap();
        dir
    }

    #[test]
    fn durations_parse_terms_and_refuse_junk_or_overflow() {
        assert_eq!(parse_duration("30s"), Ok(30_000));
        assert_eq!(parse_duration(" 1h30m "), Ok(5_400_000));
        assert_eq!(parse_duration("2w"), Ok(2 * WEEK));
        for junk in ["", "0s", "10", "m", "1x", "1m30", "18446744073709551615w"] {
            assert!(parse_duration(junk).is_err(), "{junk:?}");
        }
        assert_eq!(nft_timeout(59_500), "59s500ms");
        assert_eq!(nft_timeout(60_000), "60s");
        assert_eq!(nft_timeout(500), "500ms");
    }

    #[test]
    fn calendar_conversions_round_trip() {
        assert_eq!(days_from_civil(1970, 1, 1), Some(0));
        assert_eq!(days_from_civil(2000, 3, 1), Some(11_017));
        assert_eq!(days_from_civil(2026, 12, 5), Some(20_792));
        assert_eq!(format_iso(0), "1970-01-01T00:00:00.000Z");
        assert_eq!(format_iso(1_764_940_000_123), "2025-12-05T13:06:40.123Z");
        assert_eq!(format_iso(1_796_428_800_000), "2026-12-05T00:00:00.000Z");
        assert_eq!(format_duration(58_000), "58s");
        assert_eq!(format_duration(552_000), "9m12s");
    }

    #[test]
    fn sources_in_one_set_merge_to_the_latest_expiry_and_permanent_wins() {
        let mut state = State::default();
        let now = 1_000_000;
        state
            .ban(key("10.0.0.1"), "sshd", "all", Some(now + 60_000), now, 100)
            .unwrap();
        state
            .ban(
                key("10.0.0.1"),
                "manual",
                "all",
                Some(now + 15_000),
                now,
                100,
            )
            .unwrap();
        assert_eq!(state.desired()["all"][&key("10.0.0.1")], Some(now + 60_000));
        assert_eq!(state.unban(&key("10.0.0.1"), Some("sshd"), now).len(), 1);
        assert_eq!(state.desired()["all"][&key("10.0.0.1")], Some(now + 15_000));
        state
            .ban(key("10.0.0.1"), "manual", "all", None, now, 100)
            .unwrap();
        assert_eq!(state.desired()["all"][&key("10.0.0.1")], None);
        state
            .ban(
                key("10.0.0.1"),
                "nginx",
                "tcp:80,443",
                Some(now + 5_000),
                now,
                100,
            )
            .unwrap();
        assert_eq!(state.desired().len(), 2);
        assert_eq!(state.unban(&key("10.0.0.1"), None, now).len(), 2);
        assert!(state.is_empty());
    }

    #[test]
    fn capacity_never_evicts_permanent_bans_and_lets_expired_go_first() {
        let mut state = State::default();
        let now = 5_000;
        state
            .ban(key("10.0.0.1"), "manual", "all", None, now, 2)
            .unwrap();
        state
            .ban(key("10.0.0.2"), "sshd", "all", Some(now + 1_000), now, 2)
            .unwrap();
        let (_, evicted) = state
            .ban(
                key("10.0.0.3"),
                "sshd",
                "all",
                Some(now + 60_000),
                now + 10,
                2,
            )
            .unwrap();
        assert_eq!(evicted.map(|b| b.ip).as_deref(), Some("10.0.0.2"));
        assert!(state.get(&key("10.0.0.1"), "manual").is_some());
        // Still a timed ban to give way for the newcomer.
        state
            .ban(
                key("10.0.0.4"),
                "sshd",
                "all",
                Some(now + 60_000),
                now + 20,
                2,
            )
            .unwrap();
        assert!(state.get(&key("10.0.0.3"), "sshd").is_none());
        // Two permanent bans fill the capacity: nothing can be added any more.
        state
            .ban(key("10.0.0.4"), "manual", "all", None, now + 30, 2)
            .unwrap();
        assert!(state
            .ban(
                key("10.0.0.5"),
                "sshd",
                "all",
                Some(now + 60_000),
                now + 40,
                2
            )
            .is_err());
        state.unban(&key("10.0.0.1"), None, now);
        state
            .ban(
                key("10.0.0.6"),
                "sshd",
                "all",
                Some(now + 60_000),
                now + 50,
                2,
            )
            .unwrap();
        assert_eq!(state.expire(now + 60_100).len(), 1);
        assert_eq!(state.next_expiry(), None);
    }

    #[test]
    fn recidivism_counts_strikes_and_forgets_in_time() {
        let mut state = State::default();
        let now = 10_000;
        assert_eq!(
            state
                .ban(key("10.0.0.9"), "sshd", "all", Some(now + 20_000), now, 100)
                .unwrap()
                .0
                .strikes,
            1
        );
        state.unban(&key("10.0.0.9"), None, now);
        assert_eq!(
            state
                .ban(key("10.0.0.9"), "sshd", "all", Some(now + 40_000), now, 100)
                .unwrap()
                .0
                .strikes,
            2
        );
        assert_eq!(state.recidivist_strikes(&key("10.0.0.9"), "nginx"), 0);
        state.unban(&key("10.0.0.9"), None, now);
        state.prune_recidivism(now + 3_600_000, 3_600_000, 100);
        assert_eq!(state.recidivist_strikes(&key("10.0.0.9"), "sshd"), 0);
    }

    #[test]
    fn state_file_is_private_atomic_and_versioned() {
        let dir = scratch("state");
        let path = dir.join(STATE_FILE);
        let mut state = State::default();
        state
            .ban(
                key("fd00:200:99::/64"),
                "sshd",
                "all",
                Some(99_000),
                1_000,
                10,
            )
            .unwrap();
        state.dirty_kernel = true;
        state.save(&path).unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(fs::read_dir(&dir).unwrap().count(), 1);
        let loaded = State::load(&path).unwrap();
        assert!(loaded.dirty_kernel);
        assert_eq!(loaded.bans().next().unwrap().ip, "fd00:200:99::/64");
        let text = fs::read_to_string(&path).unwrap();
        fs::write(&path, text.replace("\"format\":1", "\"format\":7")).unwrap();
        assert!(State::load(&path).unwrap_err().contains("format 7"));
        fs::write(&path, "{not json").unwrap();
        assert!(State::load(&path).is_err());
        assert!(State::load(&dir.join("missing.json")).unwrap().is_empty());
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&dir).unwrap();
    }

    #[test]
    fn writer_lock_is_exclusive_across_processes() {
        // Re-executes this test binary as the process that holds the lock.
        let Ok(dir) = std::env::var("RUSTSENTINEL_LOCK_CHILD") else {
            let dir = scratch("lock");
            let mut child = std::process::Command::new(std::env::current_exe().unwrap())
                .args([
                    "--exact",
                    "state::tests::writer_lock_is_exclusive_across_processes",
                    "--nocapture",
                ])
                .env("RUSTSENTINEL_LOCK_CHILD", &dir)
                .stdout(std::process::Stdio::piped())
                .spawn()
                .unwrap();
            // The harness prints a heading before the child's own output.
            let mut reader = std::io::BufReader::new(child.stdout.take().unwrap());
            let mut line = String::new();
            while reader.read_line(&mut line).is_ok_and(|read| read > 0) && line.trim() != "locked"
            {
                line.clear();
            }
            assert_eq!(line.trim(), "locked");
            assert!(lock_writer(&dir, Duration::from_millis(300))
                .unwrap_err()
                .contains("locked by another"));
            child.kill().unwrap();
            child.wait().unwrap();
            assert!(lock_writer(&dir, Duration::from_secs(5)).is_ok());
            fs::remove_file(dir.join(LOCK_FILE)).unwrap();
            fs::remove_dir(&dir).unwrap();
            return;
        };
        let _lock = lock_writer(Path::new(&dir), Duration::ZERO).unwrap();
        println!("locked");
        std::thread::sleep(Duration::from_secs(30));
    }

    #[test]
    fn drop_where_removes_matching_bans_and_recidivism() {
        let mut state = State::default();
        let k1 = Key::parse("203.0.113.5").unwrap();
        let k2 = Key::parse("198.51.100.7").unwrap();
        state
            .ban(k1, "sshd", "all", Some(100_000), 1_000, 100)
            .unwrap();
        state
            .ban(k2, "sshd", "all", Some(100_000), 1_000, 100)
            .unwrap();
        let lifted = state.drop_where(|k| *k == k1);
        assert_eq!(lifted.len(), 1);
        assert_eq!(lifted[0].ip, "203.0.113.5");
        assert!(state.get(&k1, "sshd").is_none());
        assert_eq!(state.recidivist_strikes(&k1, "sshd"), 0);
        assert!(state.get(&k2, "sshd").is_some());
    }
}
