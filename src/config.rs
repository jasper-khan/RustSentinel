//! Configuration: the TOML schema and its validation, the presets, and the `check` report.
//!
//! A jail is one log source with one detection rule set. Everything that decides what gets
//! banned must be written out in the configuration: there are no defaults for the window,
//! the threshold, the ban time, the mode or the ports.

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::net::IpAddr;
use std::path::PathBuf;
use std::sync::Arc;

use serde::Deserialize;

use crate::matcher::{normalize_path, Cidr, Key, Matcher, LOOPBACK};
use crate::state::{format_duration, parse_duration, Ms, SECOND, WEEK};
use crate::tracker::backoff;

pub const DEFAULT_CONFIG: &str = "/etc/rustsentinel/config.toml";
pub const DEFAULT_STATE_DIR: &str = "/var/lib/rustsentinel";
pub const DEFAULT_SOCKET: &str = "/run/rustsentinel/control.sock";
pub const DEFAULT_NFT: &str = "/usr/sbin/nft";
/// The jail hand-issued bans belong to; a configuration cannot use the name.
pub const MANUAL_JAIL: &str = "manual";

const MAX_WEIGHT: u32 = 1_000_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    ReportOnly,
    Enforce,
}

impl Mode {
    pub fn name(self) -> &'static str {
        match self {
            Mode::ReportOnly => "report_only",
            Mode::Enforce => "enforce",
        }
    }
}

/// Which field of an access log carries the address to act on.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Address {
    /// The peer of the connection.
    RemoteIp,
    /// What a trusted proxy reported for the client (`client_ip`, or the first
    /// X-Forwarded-For hop). Only trustworthy when untrusted clients cannot set it.
    ClientIp,
}

/// What a ban covers: every protocol and port, or the listed TCP/UDP ports as seen before any DNAT.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Scope {
    All,
    Ports { tcp: Vec<u16>, udp: Vec<u16> },
}

fn validate_port_list(ports: Vec<u16>, field: &str, proto: &str) -> Result<Vec<u16>, String> {
    if ports.is_empty() || ports.len() > 16 {
        return Err(format!("`{field}`: give between 1 and 16 {proto} ports"));
    }
    if ports.contains(&0) {
        return Err(format!("`{field}`: 0 is not a {proto} port"));
    }
    let mut sorted = ports;
    sorted.sort_unstable();
    if sorted.windows(2).any(|pair| pair[0] == pair[1]) {
        return Err(format!("`{field}`: {:?} repeats a port", sorted));
    }
    Ok(sorted)
}

impl Scope {
    pub fn ports(ports: Vec<u16>) -> Result<Scope, String> {
        Ok(Scope::Ports {
            tcp: validate_port_list(ports, "ports", "TCP")?,
            udp: Vec::new(),
        })
    }

    pub fn udp_ports(ports: Vec<u16>) -> Result<Scope, String> {
        Ok(Scope::Ports {
            tcp: Vec::new(),
            udp: validate_port_list(ports, "udp_ports", "UDP")?,
        })
    }

    pub fn tcp_udp(tcp: Vec<u16>, udp: Vec<u16>) -> Result<Scope, String> {
        let tcp = validate_port_list(tcp, "ports", "TCP")?;
        let udp = validate_port_list(udp, "udp_ports", "UDP")?;
        if tcp.len() + udp.len() > 16 {
            return Err("`ports`/`udp_ports`: give at most 16 ports in total".into());
        }
        Ok(Scope::Ports { tcp, udp })
    }

    /// How the scope is written in the state file. Kernel set names derive from it, never
    /// from the jail name, so no configuration text ever reaches nft.
    pub fn id(&self) -> String {
        match self {
            Scope::All => "all".into(),
            Scope::Ports { tcp, udp } => match (tcp.is_empty(), udp.is_empty()) {
                (false, true) => format!("tcp:{}", join(tcp)),
                (true, false) => format!("udp:{}", join(udp)),
                (false, false) => format!("tcp:{};udp:{}", join(tcp), join(udp)),
                (true, true) => unreachable!("a port scope always has at least one port"),
            },
        }
    }

    /// The inverse of `id`, accepting only the canonical spelling.
    pub fn from_id(id: &str) -> Option<Scope> {
        if id == "all" {
            return Some(Scope::All);
        }
        let parse_list = |text: &str| {
            text.split(',')
                .map(|port| port.parse::<u16>().ok())
                .collect::<Option<Vec<u16>>>()
        };
        let scope = if let Some((tcp_part, udp_part)) = id.split_once(';') {
            let tcp = parse_list(tcp_part.strip_prefix("tcp:")?)?;
            let udp = parse_list(udp_part.strip_prefix("udp:")?)?;
            Scope::tcp_udp(tcp, udp).ok()?
        } else if let Some(tcp_part) = id.strip_prefix("tcp:") {
            Scope::ports(parse_list(tcp_part)?).ok()?
        } else {
            let udp_part = id.strip_prefix("udp:")?;
            Scope::udp_ports(parse_list(udp_part)?).ok()?
        };
        (scope.id() == id).then_some(scope)
    }

    /// The `(ipv4, ipv6)` kernel set names for this scope.
    pub fn set_names(&self) -> (String, String) {
        let join_u = |ports: &[u16]| {
            ports
                .iter()
                .map(u16::to_string)
                .collect::<Vec<_>>()
                .join("_")
        };
        let suffix = match self {
            Scope::All => "all".into(),
            Scope::Ports { tcp, udp } => match (tcp.is_empty(), udp.is_empty()) {
                (false, true) => join_u(tcp),
                (true, false) => format!("u{}", join_u(udp)),
                (false, false) => format!("{}_u{}", join_u(tcp), join_u(udp)),
                (true, true) => unreachable!("a port scope always has at least one port"),
            },
        };
        (format!("s4_{suffix}"), format!("s6_{suffix}"))
    }

    /// The inverse of `set_names`, for reading back which scope an old kernel set belonged to.
    pub fn from_set_name(name: &str) -> Option<Scope> {
        let suffix = name
            .strip_prefix("s4_")
            .or_else(|| name.strip_prefix("s6_"))?;
        if suffix == "all" {
            return Some(Scope::All);
        }
        let parse_list = |text: &str| {
            text.split('_')
                .map(|port| port.parse::<u16>().ok())
                .collect::<Option<Vec<u16>>>()
        };
        let scope = if let Some(udp_part) = suffix.strip_prefix('u') {
            Scope::udp_ports(parse_list(udp_part)?).ok()?
        } else if let Some((tcp_part, udp_part)) = suffix.split_once("_u") {
            Scope::tcp_udp(parse_list(tcp_part)?, parse_list(udp_part)?).ok()?
        } else {
            Scope::ports(parse_list(suffix)?).ok()?
        };
        let (_, v6) = scope.set_names();
        (v6 == format!("s6_{suffix}")).then_some(scope)
    }

    pub fn label(&self) -> String {
        self.id()
    }
}

fn join(ports: &[u16]) -> String {
    ports
        .iter()
        .map(u16::to_string)
        .collect::<Vec<_>>()
        .join(",")
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Source {
    File(PathBuf),
    /// A systemd unit, read through its trusted `_SYSTEMD_UNIT` journal field.
    Journal(String),
}

impl Source {
    pub fn label(&self) -> String {
        match self {
            Source::File(path) => format!("file:{}", path.display()),
            Source::Journal(unit) => format!("journal:{unit}"),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CustomRule {
    pub pattern: String,
    pub weight: u32,
}

/// HTTP status weights: exact codes (`401`), classes (`4xx`) and wildcard (`*`).
/// Exact beats class, which beats `*` — one request takes only its most specific status score.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct StatusWeights {
    pub exact: BTreeMap<u16, u32>,
    /// Status class `1..=5` for `"1xx"`..`"5xx"`.
    pub class: BTreeMap<u8, u32>,
    /// Wildcard `"*"` for any valid status code.
    pub any: Option<u32>,
}

impl StatusWeights {
    pub fn default_web() -> StatusWeights {
        StatusWeights {
            exact: WebOpts::DEFAULT_STATUS.into(),
            class: BTreeMap::new(),
            any: None,
        }
    }

    #[cfg(test)]
    pub fn from_exact(entries: &[(u16, u32)]) -> StatusWeights {
        StatusWeights {
            exact: entries.iter().copied().collect(),
            class: BTreeMap::new(),
            any: None,
        }
    }

    pub fn parse(entries: &BTreeMap<String, u32>) -> Result<StatusWeights, String> {
        let mut weights = StatusWeights::default();
        for (raw_key, weight) in entries {
            let key = raw_key.trim().to_ascii_lowercase();
            let weight = checked_weight(*weight, "status_weight")?;
            if key == "*" {
                weights.any = Some(weight);
            } else if let Some(digit) = key
                .strip_suffix("xx")
                .filter(|prefix| prefix.len() == 1)
                .and_then(|prefix| prefix.bytes().next())
                .filter(|b| (b'1'..=b'5').contains(b))
            {
                weights.class.insert(digit - b'0', weight);
            } else if let Some(code) = key
                .parse::<u16>()
                .ok()
                .filter(|status| (100..=599).contains(status))
            {
                weights.exact.insert(code, weight);
            } else {
                return Err(format!(
                    "`status_weight`: {raw_key:?} is not an HTTP status code, 1xx-5xx class or \"*\""
                ));
            }
        }
        Ok(weights)
    }

    pub fn weight_for(&self, status: Option<u16>) -> u32 {
        let Some(code) = status else {
            return 0;
        };
        if let Some(&weight) = self.exact.get(&code) {
            return weight;
        }
        let class = (code / 100) as u8;
        if let Some(&weight) = self.class.get(&class) {
            return weight;
        }
        self.any.unwrap_or(0)
    }

    pub fn is_wildcard(&self) -> bool {
        self.any.is_some()
    }

    pub fn format_entries(&self) -> String {
        let mut parts: Vec<String> = self
            .exact
            .iter()
            .map(|(status, weight)| format!("{status}={weight}"))
            .collect();
        parts.extend(
            self.class
                .iter()
                .map(|(class, weight)| format!("{class}xx={weight}")),
        );
        if let Some(weight) = self.any {
            parts.push(format!("*={weight}"));
        }
        parts.join(" ")
    }
}

/// JSON field paths for `preset = "json_access"` (dot-separated for nested objects).
/// Defaults match a standard Nginx `escape=json` access log.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct JsonFields {
    pub remote_ip: String,
    pub client_ip: String,
    pub status: String,
    pub uri: String,
    pub method: String,
    pub host: String,
    pub ua: String,
    pub time: String,
}

impl Default for JsonFields {
    fn default() -> Self {
        JsonFields {
            remote_ip: "remote_addr".into(),
            client_ip: "http_x_forwarded_for".into(),
            status: "status".into(),
            uri: "request_uri".into(),
            method: "request_method".into(),
            host: "host".into(),
            ua: "http_user_agent".into(),
            time: "time_iso8601".into(),
        }
    }
}

/// Options shared by the access-log presets (`nginx_access`, `caddy`, `json_access`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct WebOpts {
    pub address: Address,
    /// Weight per HTTP status, status class (`4xx`) or wildcard (`*`).
    pub status_weight: StatusWeights,
    /// Weight per string found anywhere in the (decoded, normalized, lower-cased) URI path.
    pub path_weight: Vec<(String, u32)>,
    /// Weight per case-insensitive User-Agent substring; `""` matches a missing or `"-"` UA.
    pub ua_weight: Vec<(String, u32)>,
    /// Normalized path prefixes (`/assets/`, `/favicon.ico`) or extension suffixes (`.js`, `.css`)
    /// whose status score is skipped when neither `path_weight` nor `ua_weight` fired.
    pub ignore_paths: Vec<String>,
    /// When not empty, only these uppercase HTTP methods belong to the jail.
    pub methods: Vec<String>,
    /// When not empty, only these Host values belong to the jail.
    pub hosts: Vec<String>,
}

impl WebOpts {
    /// 401 and 403 count once each; 429 (rate-limited) counts twice; ordinary 404 is off unless listed.
    pub const DEFAULT_STATUS: [(u16, u32); 3] = [(401, 1), (403, 1), (429, 2)];
    /// High-signal probes that no public site exposes; leading `/` on `/.svn`, `/.hg`, `/.aws`
    /// keeps legitimate asset names like `sdk.aws.js` from matching.
    pub const DEFAULT_PATHS: [(&str, u32); 7] = [
        ("../", 20),
        (".ds_store", 20),
        (".env", 20),
        (".git", 20),
        ("/.aws", 20),
        ("/.hg", 20),
        ("/.svn", 20),
    ];
    /// Pure vulnerability/directory/port scanners: zero-overlap with browsers, curl or webhooks.
    pub const DEFAULT_UAS: [(&str, u32); 16] = [
        ("acunetix", 20),
        ("dirbuster", 20),
        ("feroxbuster", 20),
        ("ffuf", 20),
        ("gobuster", 20),
        ("masscan", 20),
        ("nessus", 20),
        ("nikto", 20),
        ("nmap", 20),
        ("nuclei", 20),
        ("openvas", 20),
        ("sqlmap", 20),
        ("w3af", 20),
        ("wfuzz", 20),
        ("wpscan", 20),
        ("zgrab", 20),
    ];

    pub fn is_ignored_path(&self, path: &[u8]) -> bool {
        self.ignore_paths.iter().any(|rule| {
            let rule = rule.as_bytes();
            if rule.starts_with(b".") {
                path.ends_with(rule)
            } else if rule.ends_with(b"/") {
                path.starts_with(rule)
            } else {
                path == rule
                    || (path.len() > rule.len()
                        && path.starts_with(rule)
                        && path[rule.len()] == b'/')
            }
        })
    }

    /// The weight of a request: malicious paths and scanner UAs always score (even on an ignored
    /// static suffix); status weight applies unless the request is clean and hits `ignore_paths`.
    pub fn weight(
        &self,
        method: Option<&str>,
        status: Option<u16>,
        uri: &[u8],
        ua: Option<&str>,
    ) -> Option<u32> {
        if !self.methods.is_empty()
            && !method.is_some_and(|m| {
                self.methods
                    .iter()
                    .any(|allowed| allowed.eq_ignore_ascii_case(m))
            })
        {
            return None;
        }
        let path = normalize_path(uri);
        let path_score = self
            .path_weight
            .iter()
            .filter(|(needle, _)| {
                path.windows(needle.len())
                    .any(|window| window == needle.as_bytes())
            })
            .fold(0u32, |sum, (_, weight)| sum.saturating_add(*weight));
        let ua_score = if self.ua_weight.is_empty() {
            0
        } else {
            let trimmed = ua.map(str::trim).unwrap_or("");
            if trimmed.is_empty() || trimmed == "-" {
                self.ua_weight
                    .iter()
                    .find(|(needle, _)| needle.is_empty())
                    .map_or(0, |(_, weight)| *weight)
            } else {
                let lower = trimmed.to_ascii_lowercase();
                self.ua_weight
                    .iter()
                    .filter(|(needle, _)| !needle.is_empty() && lower.contains(needle.as_str()))
                    .fold(0u32, |sum, (_, weight)| sum.saturating_add(*weight))
            }
        };
        let status_score = if path_score == 0 && ua_score == 0 && self.is_ignored_path(&path) {
            0
        } else {
            self.status_weight.weight_for(status)
        };
        let total = status_score
            .saturating_add(path_score)
            .saturating_add(ua_score);
        (total > 0).then_some(total)
    }
}

#[derive(Clone, Debug)]
pub struct Jail {
    pub name: Arc<str>,
    pub enabled: bool,
    pub preset: &'static str,
    pub source: Source,
    pub mode: Mode,
    pub scope: Scope,
    pub window_ms: Ms,
    pub threshold: u32,
    pub ban_time_ms: Ms,
    pub ban_time_factor: f64,
    pub ban_time_max_ms: Ms,
    /// How many addresses the jail keeps scores for.
    pub track_capacity: usize,
    pub web: Option<WebOpts>,
    pub rules: Option<Vec<CustomRule>>,
    pub matcher: Arc<Matcher>,
}

impl Jail {
    /// Ban duration for the n-th time this jail bans the same address.
    pub fn ban_time(&self, strikes: u32) -> Ms {
        backoff(
            self.ban_time_ms,
            self.ban_time_factor,
            self.ban_time_max_ms,
            strikes,
        )
    }
}

#[derive(Clone, Debug)]
pub struct Config {
    pub reconcile_interval_ms: Ms,
    /// Networks that are never banned, in the configuration and in the kernel.
    pub ignore_ips: Vec<Cidr>,
    /// Ceiling on bans active at once.
    pub max_bans: usize,
    /// How long a past ban keeps counting towards the back-off.
    pub recidivism_retention_ms: Ms,
    pub recidivism_capacity: usize,
    /// An IPv6 address bans as its /`ipv6_prefix`.
    pub ipv6_prefix: u8,
    /// Sorted by name.
    pub jails: Vec<Jail>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RawConfig {
    reconcile_interval_secs: Option<u64>,
    ignore_ips: Option<Vec<String>>,
    max_bans: Option<usize>,
    recidivism_retention: Option<String>,
    recidivism_capacity: Option<usize>,
    ipv6_prefix: Option<u8>,
    /// `[jail.<name>]` tables; TOML itself rejects a name given twice.
    jail: Option<BTreeMap<String, RawJail>>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RawJail {
    enabled: Option<bool>,
    preset: String,
    log: Option<String>,
    journal: Option<String>,
    mode: Option<String>,
    scope: Option<String>,
    ports: Option<Vec<u16>>,
    udp_ports: Option<Vec<u16>>,
    window: Option<String>,
    threshold: Option<u32>,
    ban_time: Option<String>,
    ban_time_factor: Option<f64>,
    ban_time_max: Option<String>,
    track_capacity: Option<usize>,
    /// Count the pre-authentication lines that have no `Failed <method>` line of their own
    /// (`Invalid user`, `Connection closed ... [preauth]`, maximum attempts).
    sshd_scan: Option<bool>,
    address: Option<Address>,
    status_weight: Option<BTreeMap<String, u32>>,
    path_weight: Option<BTreeMap<String, u32>>,
    ua_weight: Option<BTreeMap<String, u32>>,
    ignore_paths: Option<Vec<String>>,
    methods: Option<Vec<String>>,
    hosts: Option<Vec<String>>,
    fields: Option<RawJsonFields>,
    rules: Option<Vec<RawRule>>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RawJsonFields {
    remote_ip: Option<String>,
    client_ip: Option<String>,
    status: Option<String>,
    uri: Option<String>,
    method: Option<String>,
    host: Option<String>,
    ua: Option<String>,
    time: Option<String>,
}

#[derive(Deserialize, Debug)]
#[serde(deny_unknown_fields)]
struct RawRule {
    pattern: String,
    weight: Option<u32>,
}

impl Config {
    /// Every problem is reported, each with the jail and field it comes from.
    pub fn parse(text: &str) -> Result<Config, String> {
        let root: toml::Table =
            toml::from_str(text).map_err(|e| format!("config is not valid TOML: {e}"))?;
        let raw = RawConfig::deserialize(root)
            .map_err(|e| format!("config: {}", e.to_string().trim_end()))?;
        let mut errors = Vec::new();

        let reconcile_interval_secs = raw.reconcile_interval_secs.unwrap_or(60);
        if !(1..=86_400).contains(&reconcile_interval_secs) {
            errors.push(format!(
                "`reconcile_interval_secs`: {reconcile_interval_secs} is not between 1 and 86400"
            ));
        }
        let max_bans = raw.max_bans.unwrap_or(10_000);
        if !(16..=1_000_000).contains(&max_bans) {
            errors.push(format!(
                "`max_bans`: {max_bans} is not between 16 and 1000000"
            ));
        }
        let recidivism_capacity = raw.recidivism_capacity.unwrap_or(10_000);
        if !(16..=1_000_000).contains(&recidivism_capacity) {
            errors.push(format!(
                "`recidivism_capacity`: {recidivism_capacity} is not between 16 and 1000000"
            ));
        }
        let ipv6_prefix = raw.ipv6_prefix.unwrap_or(64);
        if !(64..=128).contains(&ipv6_prefix) {
            errors.push(format!(
                "`ipv6_prefix`: {ipv6_prefix} is not between 64 and 128"
            ));
        }
        let recidivism_retention_ms = match raw.recidivism_retention.as_deref() {
            None => WEEK,
            Some(text) => match parse_duration(text) {
                Ok(ms) => ms,
                Err(e) => {
                    errors.push(format!("`recidivism_retention`: {e}"));
                    WEEK
                }
            },
        };

        let mut ignore_ips = Vec::new();
        for text in raw.ignore_ips.unwrap_or_default() {
            match Cidr::parse(text.trim()) {
                Some(cidr) => ignore_ips.push(cidr),
                None => errors.push(format!(
                    "`ignore_ips`: {text:?} is not an address or a network (a network has zero host bits, like 10.0.0.0/8)"
                )),
            }
        }
        if ignore_ips.len() > 4096 {
            errors.push("`ignore_ips`: more than 4096 entries".into());
        }
        ignore_ips.sort_unstable_by_key(|cidr| (cidr.addr, cidr.len));
        ignore_ips.dedup();
        // nftables refuses nested intervals in one set, and an entry inside another adds nothing.
        let covered: Vec<Cidr> = ignore_ips
            .iter()
            .copied()
            .filter(|a| {
                ignore_ips
                    .iter()
                    .any(|b| b.len < a.len && b.contains(a.addr))
            })
            .collect();
        ignore_ips.retain(|cidr| !covered.contains(cidr));

        let mut jails = Vec::new();
        for (name, raw) in raw.jail.unwrap_or_default() {
            match Jail::build(&name, &raw) {
                Ok(jail) => jails.push(jail),
                Err(e) => errors.push(format!("jail '{name}': {e}")),
            }
        }

        if !errors.is_empty() {
            return Err(errors.join("\n"));
        }
        Ok(Config {
            reconcile_interval_ms: reconcile_interval_secs.saturating_mul(SECOND),
            ignore_ips,
            max_bans,
            recidivism_retention_ms,
            recidivism_capacity,
            ipv6_prefix,
            jails,
        })
    }

    pub fn jail(&self, name: &str) -> Option<&Jail> {
        self.jails.iter().find(|jail| &*jail.name == name)
    }

    pub fn is_ignored(&self, ip: IpAddr) -> bool {
        self.ignore_ips.iter().any(|net| net.contains(ip))
    }

    pub fn is_ignored_key(&self, key: Key) -> bool {
        self.ignore_ips.iter().any(|net| net.overlaps_key(key))
    }

    /// Scopes whose jail enforces bans, plus the one hand-issued bans always need.
    pub fn enforced_scopes(&self) -> Vec<Scope> {
        let mut scopes: Vec<Scope> = self
            .jails
            .iter()
            .filter(|jail| jail.enabled && jail.mode == Mode::Enforce)
            .map(|jail| jail.scope.clone())
            .collect();
        scopes.push(Scope::All);
        scopes.sort_by_key(|a| a.set_names());
        scopes.dedup_by(|a, b| a.set_names() == b.set_names());
        scopes
    }

    /// The whitelist as nft elements: the machine itself plus `ignore_ips`.
    pub fn allow_elements(&self) -> (Vec<String>, Vec<String>) {
        let mut v4: Vec<String> = vec![LOOPBACK[0].into()];
        let mut v6: Vec<String> = vec![LOOPBACK[1].into()];
        for cidr in &self.ignore_ips {
            // The loopback entries are always there; a repeat of them adds nothing.
            if cidr.addr.is_loopback() {
                continue;
            }
            match cidr.addr {
                IpAddr::V4(_) => v4.push(cidr.text()),
                IpAddr::V6(_) => v6.push(cidr.text()),
            }
        }
        (v4, v6)
    }
}

impl Jail {
    fn build(name: &str, raw: &RawJail) -> Result<Jail, String> {
        if name.is_empty() || name.len() > 32 || name == MANUAL_JAIL || !valid_jail_name(name) {
            return Err(format!(
                "name {name:?} is invalid: use 1-32 of a-z 0-9 - _ starting with a letter or digit; \"{MANUAL_JAIL}\" is reserved"
            ));
        }
        let source = match (&raw.log, &raw.journal) {
            (Some(path), None) if !path.trim().is_empty() => {
                Source::File(PathBuf::from(path.trim()))
            }
            (None, Some(unit)) if valid_unit(unit) => Source::Journal(unit.clone()),
            (None, Some(unit)) => {
                return Err(format!("`journal`: {unit:?} is not a systemd unit name"))
            }
            _ => return Err("give exactly one of `log = \"FILE\"` or `journal = \"UNIT\"`".into()),
        };
        let preset = match raw.preset.as_str() {
            "sshd" => "sshd",
            "nginx_access" => "nginx_access",
            "nginx_limit_req" => "nginx_limit_req",
            "caddy" => "caddy",
            "json_access" => "json_access",
            "custom" => "custom",
            other => return Err(format!("`preset`: unknown value {other:?}, expected sshd, nginx_access, nginx_limit_req, caddy, json_access or custom")),
        };
        for (field, present) in [
            ("address", raw.address.is_some()),
            ("status_weight", raw.status_weight.is_some()),
            ("path_weight", raw.path_weight.is_some()),
            ("ua_weight", raw.ua_weight.is_some()),
            ("ignore_paths", raw.ignore_paths.is_some()),
            ("methods", raw.methods.is_some()),
            ("hosts", raw.hosts.is_some()),
            ("fields", raw.fields.is_some()),
            ("rules", raw.rules.is_some()),
            ("sshd_scan", raw.sshd_scan.is_some()),
        ] {
            let applies = matches!(
                (preset, field),
                ("sshd", "sshd_scan")
                    | (
                        "nginx_access",
                        "address"
                            | "status_weight"
                            | "path_weight"
                            | "ua_weight"
                            | "ignore_paths"
                            | "methods"
                    )
                    | (
                        "caddy",
                        "address"
                            | "status_weight"
                            | "path_weight"
                            | "ua_weight"
                            | "ignore_paths"
                            | "methods"
                            | "hosts"
                    )
                    | (
                        "json_access",
                        "address"
                            | "status_weight"
                            | "path_weight"
                            | "ua_weight"
                            | "ignore_paths"
                            | "methods"
                            | "hosts"
                            | "fields"
                    )
                    | ("custom", "rules")
            );
            if present && !applies {
                return Err(format!("`{field}` does not apply to preset {preset:?}"));
            }
        }
        let (mut web, mut rules) = (None, None);
        let matcher = match preset {
            "sshd" => Matcher::sshd(
                matches!(source, Source::Journal(_)),
                raw.sshd_scan.unwrap_or(false),
            ),
            "nginx_limit_req" => Matcher::nginx_limit_req(),
            "nginx_access" | "caddy" | "json_access" => {
                let opts = web_opts(raw)?;
                let matcher = match preset {
                    "caddy" => Matcher::caddy(opts.clone()),
                    "json_access" => {
                        Matcher::json_access(opts.clone(), json_fields(raw.fields.as_ref())?)
                    }
                    _ => Matcher::nginx_access(opts.clone()),
                };
                web = Some(opts);
                matcher
            }
            _ => {
                let compiled = custom_rules(raw)?;
                let matcher = Matcher::custom(&compiled)?;
                rules = Some(compiled);
                matcher
            }
        };
        // Web presets only report until the administrator confirmed what the logged address is.
        let mode = match raw.mode.as_deref() {
            Some("report_only") => Mode::ReportOnly,
            Some("enforce") => Mode::Enforce,
            None if preset == "sshd" => Mode::Enforce,
            None => Mode::ReportOnly,
            Some(other) => {
                return Err(format!(
                    "`mode`: unknown value {other:?}, expected \"report_only\" or \"enforce\""
                ))
            }
        };
        let scope = match (
            raw.scope.as_deref(),
            raw.ports.as_ref(),
            raw.udp_ports.as_ref(),
        ) {
            (Some("all"), None, None) => Scope::All,
            (None, Some(tcp), None) => Scope::ports(tcp.clone())?,
            (None, None, Some(udp)) => Scope::udp_ports(udp.clone())?,
            (None, Some(tcp), Some(udp)) => Scope::tcp_udp(tcp.clone(), udp.clone())?,
            (Some(other), None, None) => {
                return Err(format!(
                    "`scope`: unknown value {other:?}, expected \"all\""
                ))
            }
            _ => return Err("give exactly one of `scope = \"all\"` or `ports`/`udp_ports`".into()),
        };
        let window_ms = duration(raw.window.as_deref(), "window")?;
        let ban_time_ms = duration(raw.ban_time.as_deref(), "ban_time")?;
        let threshold = raw.threshold.ok_or("missing field `threshold`")?;
        if threshold == 0 || threshold > MAX_WEIGHT {
            return Err(format!(
                "`threshold`: {threshold} is not between 1 and {MAX_WEIGHT}"
            ));
        }
        let ban_time_factor = raw.ban_time_factor.unwrap_or(2.0);
        if !ban_time_factor.is_finite() || !(1.0..=1000.0).contains(&ban_time_factor) {
            return Err(format!(
                "`ban_time_factor`: {ban_time_factor} is not between 1.0 and 1000.0"
            ));
        }
        let ban_time_max_ms = match raw.ban_time_max.as_deref() {
            None => WEEK,
            Some(text) => duration(Some(text), "ban_time_max")?,
        };
        if ban_time_max_ms < ban_time_ms {
            return Err("`ban_time_max` is shorter than `ban_time`".into());
        }
        let track_capacity = raw.track_capacity.unwrap_or(10_000);
        if !(16..=1_000_000).contains(&track_capacity) {
            return Err(format!(
                "`track_capacity`: {track_capacity} is not between 16 and 1000000"
            ));
        }
        Ok(Jail {
            name: Arc::from(name),
            enabled: raw.enabled.unwrap_or(false),
            preset,
            source,
            mode,
            scope,
            window_ms,
            threshold,
            ban_time_ms,
            ban_time_factor,
            ban_time_max_ms,
            track_capacity,
            web,
            rules,
            matcher: Arc::new(matcher),
        })
    }
}

fn valid_jail_name(name: &str) -> bool {
    name.bytes().enumerate().all(|(i, b)| {
        b.is_ascii_lowercase() || b.is_ascii_digit() || (i > 0 && matches!(b, b'-' | b'_'))
    })
}

/// Passed as one argv element to journalctl after `_SYSTEMD_UNIT=`, so it cannot become an option.
fn valid_unit(unit: &str) -> bool {
    !unit.is_empty()
        && unit.len() <= 200
        && unit
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.@:-\\".contains(&b))
}

fn duration(value: Option<&str>, field: &str) -> Result<Ms, String> {
    parse_duration(value.ok_or_else(|| format!("missing field `{field}`"))?)
        .map_err(|e| format!("`{field}`: {e}"))
}

fn web_opts(raw: &RawJail) -> Result<WebOpts, String> {
    let status_weight = match &raw.status_weight {
        None => StatusWeights::default_web(),
        Some(entries) => StatusWeights::parse(entries)?,
    };
    let mut path_map: BTreeMap<String, u32> = WebOpts::DEFAULT_PATHS
        .iter()
        .map(|(path, weight)| ((*path).to_string(), *weight))
        .collect();
    if let Some(entries) = &raw.path_weight {
        for (raw_path, weight) in entries {
            let path = raw_path.trim().to_ascii_lowercase();
            if path.is_empty() || path.len() > 64 || path.chars().any(char::is_whitespace) {
                return Err(format!(
                    "`path_weight`: {path:?} is not a path fragment of 1-64 characters"
                ));
            }
            if *weight == 0 {
                path_map.remove(&path);
            } else {
                path_map.insert(path, checked_weight(*weight, "path_weight")?);
            }
        }
    }
    let mut ua_map: BTreeMap<String, u32> = WebOpts::DEFAULT_UAS
        .iter()
        .map(|(ua, weight)| ((*ua).to_string(), *weight))
        .collect();
    if let Some(entries) = &raw.ua_weight {
        for (raw_ua, weight) in entries {
            let ua = raw_ua.trim().to_ascii_lowercase();
            if ua == "-" {
                return Err(
                    "`ua_weight`: use \"\" (not \"-\") to score missing User-Agent values".into(),
                );
            }
            if ua.len() > 64 || ua.chars().any(char::is_control) {
                return Err(format!(
                    "`ua_weight`: {raw_ua:?} is not a User-Agent fragment of up to 64 characters"
                ));
            }
            if *weight == 0 {
                ua_map.remove(&ua);
            } else {
                ua_map.insert(ua, checked_weight(*weight, "ua_weight")?);
            }
        }
    }
    let mut ignore_paths = raw
        .ignore_paths
        .as_ref()
        .map(|entries| {
            entries
                .iter()
                .map(|raw_path| {
                    let path = raw_path.trim().to_ascii_lowercase();
                    let valid = !path.is_empty()
                        && path.len() <= 64
                        && !path.chars().any(char::is_whitespace)
                        && (path.starts_with('/') || (path.starts_with('.') && path.len() >= 2));
                    if valid {
                        Ok(path)
                    } else {
                        Err(format!(
                            "`ignore_paths`: {raw_path:?} must be a `/prefix` or `.ext` of 1-64 characters"
                        ))
                    }
                })
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?
        .unwrap_or_default();
    ignore_paths.sort_unstable();
    ignore_paths.dedup();
    let mut methods = raw
        .methods
        .as_ref()
        .map(|entries| {
            entries
                .iter()
                .map(|raw_method| {
                    let method = raw_method.trim().to_ascii_uppercase();
                    if method.is_empty()
                        || method.len() > 16
                        || !method.bytes().all(|b| b.is_ascii_uppercase())
                    {
                        Err(format!(
                            "`methods`: {raw_method:?} is not an HTTP method name"
                        ))
                    } else {
                        Ok(method)
                    }
                })
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?
        .unwrap_or_default();
    methods.sort_unstable();
    methods.dedup();
    let hosts = raw
        .hosts
        .as_ref()
        .map(|hosts| {
            hosts
                .iter()
                .map(|host| {
                    let host = host.trim().to_ascii_lowercase();
                    match host.is_empty() || host.chars().any(char::is_whitespace) {
                        true => Err(format!("`hosts`: {host:?} is not a host name")),
                        false => Ok(host),
                    }
                })
                .collect::<Result<Vec<_>, String>>()
        })
        .transpose()?
        .unwrap_or_default();
    Ok(WebOpts {
        address: raw.address.unwrap_or(Address::RemoteIp),
        status_weight,
        path_weight: path_map.into_iter().collect(),
        ua_weight: ua_map.into_iter().collect(),
        ignore_paths,
        methods,
        hosts,
    })
}

fn json_fields(raw: Option<&RawJsonFields>) -> Result<JsonFields, String> {
    let mut fields = JsonFields::default();
    let Some(raw) = raw else {
        return Ok(fields);
    };
    let check = |name: &str, value: &Option<String>, target: &mut String| -> Result<(), String> {
        let Some(value) = value else {
            return Ok(());
        };
        let value = value.trim();
        let valid = !value.is_empty()
            && value.len() <= 128
            && !value.chars().any(|c| c.is_whitespace() || c.is_control())
            && !value.starts_with('.')
            && !value.ends_with('.')
            && !value.contains("..");
        if !valid {
            return Err(format!(
                "`fields.{name}`: {value:?} is not a valid JSON field path"
            ));
        }
        *target = value.to_string();
        Ok(())
    };
    check("remote_ip", &raw.remote_ip, &mut fields.remote_ip)?;
    check("client_ip", &raw.client_ip, &mut fields.client_ip)?;
    check("status", &raw.status, &mut fields.status)?;
    check("uri", &raw.uri, &mut fields.uri)?;
    check("method", &raw.method, &mut fields.method)?;
    check("host", &raw.host, &mut fields.host)?;
    check("ua", &raw.ua, &mut fields.ua)?;
    check("time", &raw.time, &mut fields.time)?;
    Ok(fields)
}

fn custom_rules(raw: &RawJail) -> Result<Vec<CustomRule>, String> {
    let rules = raw
        .rules
        .as_ref()
        .filter(|rules| !rules.is_empty())
        .ok_or("`rules`: give at least one rule")?;
    rules
        .iter()
        .map(|rule| {
            if rule.pattern.trim().is_empty() || rule.pattern.len() > 8192 {
                return Err("`rules`: a pattern needs 1-8192 bytes".into());
            }
            let regex = regex::Regex::new(&rule.pattern)
                .map_err(|e| format!("`rules`: {:?} is not a valid regex: {e}", rule.pattern))?;
            if !regex.capture_names().any(|name| name == Some("ip")) {
                return Err(format!(
                    "`rules`: {:?} needs a named capture (?P<ip>...) around the address",
                    rule.pattern
                ));
            }
            Ok(CustomRule {
                pattern: rule.pattern.clone(),
                weight: checked_weight(rule.weight.unwrap_or(1), "rules")?,
            })
        })
        .collect()
}

fn checked_weight(weight: u32, field: &str) -> Result<u32, String> {
    if weight == 0 || weight > MAX_WEIGHT {
        return Err(format!(
            "`{field}`: {weight} is not between 1 and {MAX_WEIGHT}"
        ));
    }
    Ok(weight)
}

/// What `rustsentinel check` prints: every jail's effective settings, then the notices a reverse
/// proxy or a CDN in front of the server makes necessary.
pub fn report(cfg: &Config) -> String {
    let mut out = String::new();
    let enabled = cfg.jails.iter().filter(|jail| jail.enabled).count();
    let _ = writeln!(
        out,
        "config ok: {} jail(s), {enabled} enabled; reconcile every {}; whitelist: {}",
        cfg.jails.len(),
        format_duration(cfg.reconcile_interval_ms),
        cfg.ignore_ips
            .iter()
            .map(|cidr| cidr.text())
            .chain(LOOPBACK.iter().map(|text| text.to_string()))
            .collect::<Vec<_>>()
            .join(" ")
    );
    for jail in &cfg.jails {
        let backoff = (jail.ban_time_factor != 1.0).then(|| {
            format!(
                " x{} up to {}",
                jail.ban_time_factor,
                format_duration(jail.ban_time_max_ms)
            )
        });
        let _ = writeln!(
            out,
            "jail {}: {} preset={} source={} mode={} ports={} window={} threshold={} ban_time={}{} track_capacity={}",
            jail.name,
            if jail.enabled { "enabled" } else { "disabled" },
            jail.preset,
            jail.source.label(),
            jail.mode.name(),
            jail.scope.label(),
            format_duration(jail.window_ms),
            jail.threshold,
            format_duration(jail.ban_time_ms),
            backoff.unwrap_or_default(),
            jail.track_capacity
        );
        if let Some(web) = &jail.web {
            let _ = writeln!(
                out,
                "  address={} weights: status [{}] path [{}] ua [{}]{}{}{}",
                match web.address {
                    Address::RemoteIp => "remote_ip",
                    Address::ClientIp => "client_ip",
                },
                web.status_weight.format_entries(),
                web.path_weight
                    .iter()
                    .map(|(path, weight)| format!("{path}={weight}"))
                    .collect::<Vec<_>>()
                    .join(" "),
                web.ua_weight
                    .iter()
                    .map(|(ua, weight)| {
                        if ua.is_empty() {
                            format!("<empty>={weight}")
                        } else {
                            format!("{ua}={weight}")
                        }
                    })
                    .collect::<Vec<_>>()
                    .join(" "),
                if web.ignore_paths.is_empty() {
                    String::new()
                } else {
                    format!(" ignore_paths [{}]", web.ignore_paths.join(" "))
                },
                if web.methods.is_empty() {
                    String::new()
                } else {
                    format!(" methods [{}]", web.methods.join(" "))
                },
                if web.hosts.is_empty() {
                    String::new()
                } else {
                    format!(" hosts [{}]", web.hosts.join(" "))
                }
            );
            if web.status_weight.is_wildcard() && web.ignore_paths.is_empty() {
                let _ = writeln!(
                    out,
                    "  notice: status_weight uses wildcard \"*\" without ignore_paths: browsers loading many static assets at once may trip this jail. Consider ignore_paths and test in report_only first."
                );
            }
        }
        for rule in jail.rules.iter().flatten() {
            let _ = writeln!(out, "  rule weight={} {}", rule.weight, rule.pattern);
        }
        if jail.web.is_some() && jail.mode == Mode::Enforce {
            let _ = writeln!(
                out,
                "  notice: this jail bans. Keep it only if the address in the log is the client itself: behind a reverse proxy, a load balancer or a CDN the peer is that proxy, and a ban would lock out every client behind it."
            );
        }
        if jail
            .web
            .as_ref()
            .is_some_and(|web| web.address == Address::ClientIp)
        {
            let _ = writeln!(
                out,
                "  notice: addresses come from client_ip. That field is only what the log says: the proxy in front must overwrite what clients send (Caddy: trusted_proxies; nginx: real_ip), or a client picks who gets banned. A ban only drops packets when this host sees that address on inbound packets: a proxy or CDN on another machine means the client's packets arrive from the proxy and the ban drops nothing."
            );
        }
        if jail.enabled && jail.mode == Mode::ReportOnly {
            let _ = writeln!(
                out,
                "  notice: report_only: matches are logged, nothing is banned."
            );
        }
    }
    out
}

/// Enabled jails whose log file cannot be read as a regular file right now.
pub fn unreadable_logs(cfg: &Config) -> Vec<String> {
    cfg.jails
        .iter()
        .filter(|jail| jail.enabled)
        .filter_map(|jail| match &jail.source {
            Source::File(path) => crate::ingest::open_log(path)
                .err()
                .map(|e| format!("jail '{}': cannot read {}: {e}", jail.name, path.display())),
            Source::Journal(_) => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    const SSHD: &str = "[jail.sshd]\nenabled = true\npreset = \"sshd\"\njournal = \"ssh.service\"\nwindow = \"10m\"\nthreshold = 5\nban_time = \"10m\"\nscope = \"all\"\n";

    fn jail(text: &str, name: &str) -> Result<Jail, String> {
        let cfg = Config::parse(text).map_err(|e| format!("config error: {e}"))?;
        cfg.jail(name)
            .cloned()
            .ok_or_else(|| format!("jail {name} missing"))
    }

    #[test]
    fn scope_ids_are_canonical_and_set_names_come_from_ports_only() {
        let all = Scope::All;
        assert_eq!(all.id(), "all");
        assert_eq!(all.set_names(), ("s4_all".into(), "s6_all".into()));
        assert_eq!(Scope::from_set_name("s4_all"), Some(Scope::All));
        let tcp = Scope::ports(vec![443, 80]).unwrap();
        assert_eq!(tcp.id(), "tcp:80,443");
        assert_eq!(tcp.set_names(), ("s4_80_443".into(), "s6_80_443".into()));
        assert_eq!(Scope::from_id("tcp:80,443"), Some(tcp.clone()));
        assert_eq!(Scope::from_set_name("s4_80_443"), Some(tcp));
        assert_eq!(Scope::from_id("tcp:443,80"), None);
        let udp = Scope::udp_ports(vec![443]).unwrap();
        assert_eq!(udp.id(), "udp:443");
        assert_eq!(udp.set_names(), ("s4_u443".into(), "s6_u443".into()));
        assert_eq!(Scope::from_id("udp:443"), Some(udp.clone()));
        assert_eq!(Scope::from_set_name("s6_u443"), Some(udp));
        let both = Scope::tcp_udp(vec![443, 80], vec![8443, 443]).unwrap();
        assert_eq!(both.id(), "tcp:80,443;udp:443,8443");
        assert_eq!(
            both.set_names(),
            ("s4_80_443_u443_8443".into(), "s6_80_443_u443_8443".into())
        );
        assert_eq!(
            Scope::from_id("tcp:80,443;udp:443,8443"),
            Some(both.clone())
        );
        assert_eq!(Scope::from_set_name("s4_80_443_u443_8443"), Some(both));
        for bad in [
            "",
            "all ",
            "tcp:",
            "tcp:0",
            "tcp:80,80",
            "tcp:65536",
            "udp:",
            "udp:0",
            "udp:443;tcp:80",
            "sctp:53",
        ] {
            assert_eq!(Scope::from_id(bad), None, "{bad:?}");
        }
        assert!(Scope::ports(vec![]).is_err());
        assert!(Scope::ports(vec![0]).is_err());
        assert!(Scope::udp_ports(vec![0]).is_err());
        assert!(Scope::ports((1..=17).collect()).is_err());
        assert!(Scope::tcp_udp((1..=10).collect(), (1..=7).collect()).is_err());
    }

    #[test]
    fn the_sshd_preset_needs_every_decision_written_out() {
        let jail = jail(SSHD, "sshd").unwrap();
        assert_eq!(jail.mode, Mode::Enforce);
        assert!(jail.enabled);
        assert_eq!(jail.ban_time(1), 600_000);
        assert_eq!(jail.ban_time(3), 2_400_000);
        assert_eq!(jail.ban_time(2), 1_200_000);
        assert_eq!(jail.ban_time(11), WEEK);
        assert!(Config::parse(&SSHD.replace("threshold = 5", ""))
            .unwrap_err()
            .contains("jail 'sshd': missing field `threshold`"));
        // `broken` lands inside an otherwise valid jail, replacing the line with its key.
        let with = |broken: &str| {
            let key = broken.split('=').next().unwrap_or_default().trim();
            let kept: Vec<&str> = SSHD
                .lines()
                .filter(|line| !line.starts_with(&format!("{key} =")))
                .collect();
            format!("{}\n{broken}\n", kept.join("\n"))
        };
        for (broken, expected) in [
            ("threshold = 0", "`threshold`: 0 is not between"),
            ("mode = \"strict\"", "`mode`: unknown value \"strict\""),
            ("ports = [80]", "exactly one of `scope"),
            ("window = \"10\"", "`window`: invalid duration"),
            (
                "ban_time = \"1h\"\nban_time_max = \"10m\"",
                "`ban_time_max` is shorter",
            ),
            ("rules = []", "`rules` does not apply to preset \"sshd\""),
            ("retries = 3", "unknown field `retries`"),
        ] {
            let err = Config::parse(&with(broken)).unwrap_err();
            assert!(err.contains(expected), "{broken:?} -> {err}");
        }
        // A repeated port only shows once `ports` is the one scope given.
        let repeated =
            Config::parse(&SSHD.replace("scope = \"all\"", "ports = [80, 80]")).unwrap_err();
        assert!(repeated.contains("repeats a port"), "{repeated}");
        assert!(Config::parse("[jail.manual]\npreset = \"sshd\"\n")
            .unwrap_err()
            .contains("is reserved"));
        assert!(Config::parse("[jail.Bad]\npreset = \"sshd\"\n")
            .unwrap_err()
            .contains("name \"Bad\" is invalid"));
        assert!(Config::parse(
            "[jail.a]\nlog = \"/x\"\njournal = \"a.service\"\npreset = \"sshd\"\n"
        )
        .unwrap_err()
        .contains("exactly one of `log"));
        assert!(
            Config::parse("[jail.a]\nlog = \"/x\"\npreset = \"fail2ban\"\n")
                .unwrap_err()
                .contains("`preset`: unknown value")
        );
    }

    #[test]
    fn sshd_scan_is_opt_in_and_belongs_to_sshd_only() {
        assert!(Config::parse(&format!("{SSHD}sshd_scan = true\n")).is_ok());
        let custom = "[jail.x]\nenabled = true\npreset = \"custom\"\nlog = \"/tmp/x.log\"\nports = [8080]\nwindow = \"1m\"\nthreshold = 3\nban_time = \"10m\"\nsshd_scan = true\n\n[[jail.x.rules]]\npattern = '(?P<ip>[0-9.]+) x'\n";
        let error = Config::parse(custom).unwrap_err();
        assert!(error.contains("`sshd_scan` does not apply"), "{error}");
    }

    #[test]
    fn a_jail_name_cannot_be_given_twice() {
        let text = format!(
            "{SSHD}{}",
            SSHD.replace("journal = \"ssh.service\"", "log = \"/var/log/auth.log\"")
        );
        assert!(Config::parse(&text).unwrap_err().contains("duplicate key"));
    }

    #[test]
    fn web_presets_report_by_default_and_reject_bad_weights() {
        let web = "[jail.web]\npreset = \"nginx_access\"\nlog = \"/var/log/nginx/access.log\"\nwindow = \"1m\"\nthreshold = 20\nban_time = \"10m\"\nports = [80, 443]\n";
        assert_eq!(jail(web, "web").unwrap().mode, Mode::ReportOnly);
        assert_eq!(
            jail(&format!("{web}mode = \"enforce\"\n"), "web")
                .unwrap()
                .mode,
            Mode::Enforce
        );
        assert!(
            Config::parse(&format!("{web}status_weight = {{ \"404\" = 0 }}\n"))
                .unwrap_err()
                .contains("`status_weight`: 0 is not between")
        );
        assert!(
            Config::parse(&format!("{web}status_weight = {{ \"nope\" = 1 }}\n"))
                .unwrap_err()
                .contains("is not an HTTP status")
        );
        assert!(
            Config::parse(&format!("{web}path_weight = {{ \"\" = 1 }}\n"))
                .unwrap_err()
                .contains("is not a path fragment")
        );
        assert!(Config::parse(&format!("{web}address = \"forwarded\"\n"))
            .unwrap_err()
            .contains("unknown variant"));
        assert!(Config::parse(&format!("{web}hosts = [\"a\"]\n"))
            .unwrap_err()
            .contains("`hosts` does not apply"));
        let caddy = web.replace("nginx_access", "caddy").replace(
            "ports = [80, 443]",
            "ports = [80, 443]\nudp_ports = [443]\nhosts = [\"Example.COM\"]\naddress = \"client_ip\"\n",
        );
        let caddy = jail(&caddy, "web").unwrap();
        assert_eq!(
            caddy.scope,
            Scope::tcp_udp(vec![80, 443], vec![443]).unwrap()
        );
        let opts = caddy.web.unwrap();
        assert_eq!(opts.hosts, ["example.com"]);
        assert_eq!(opts.status_weight.weight_for(Some(429)), 2);
        assert!(opts.path_weight.iter().any(|(p, _)| p == ".env"));
        assert_eq!(opts.ua_weight.len(), 16);

        // path_weight and ua_weight merge with defaults and allow `= 0` to disable defaults.
        let merged = format!(
            "{web}status_weight = {{ \"*\" = 1, \"4xx\" = 2, \"404\" = 4 }}\npath_weight = {{ \".env\" = 0, \"wp-login.php\" = 15 }}\nua_weight = {{ \"nmap\" = 0, \"\" = 5, \"custom-bot\" = 10 }}\nignore_paths = [\"/Assets/\", \".JS\", \"/favicon.ico\"]\nmethods = [\"post\", \"GET\"]\n"
        );
        let opts = jail(&merged, "web").unwrap().web.unwrap();
        assert_eq!(opts.status_weight.weight_for(Some(200)), 1);
        assert_eq!(opts.status_weight.weight_for(Some(403)), 2);
        assert_eq!(opts.status_weight.weight_for(Some(404)), 4);
        assert!(!opts.path_weight.iter().any(|(p, _)| p == ".env"));
        assert!(opts.path_weight.iter().any(|(p, _)| p == ".git"));
        assert!(opts
            .path_weight
            .iter()
            .any(|(p, w)| p == "wp-login.php" && *w == 15));
        assert!(!opts.ua_weight.iter().any(|(u, _)| u == "nmap"));
        assert!(opts.ua_weight.iter().any(|(u, _)| u == "sqlmap"));
        assert!(opts.ua_weight.iter().any(|(u, w)| u.is_empty() && *w == 5));
        assert!(opts
            .ua_weight
            .iter()
            .any(|(u, w)| u == "custom-bot" && *w == 10));
        assert_eq!(opts.ignore_paths, [".js", "/assets/", "/favicon.ico"]);
        assert_eq!(opts.methods, ["GET", "POST"]);

        assert!(
            Config::parse(&format!("{web}ua_weight = {{ \"-\" = 1 }}\n"))
                .unwrap_err()
                .contains("use \"\"")
        );
        assert!(
            Config::parse(&format!("{web}ignore_paths = [\"assets\"]\n"))
                .unwrap_err()
                .contains("`ignore_paths`")
        );
        assert!(Config::parse(&format!("{web}methods = [\"GET 1\"]\n"))
            .unwrap_err()
            .contains("`methods`"));
        assert!(
            Config::parse(&format!("{web}fields = {{ remote_ip = \"ip\" }}\n"))
                .unwrap_err()
                .contains("`fields` does not apply")
        );
        let json_cfg = "[jail.j]\npreset = \"json_access\"\nlog = \"/var/log/nginx/access.json\"\nwindow = \"1m\"\nthreshold = 10\nban_time = \"10m\"\nports = [80, 443]\nudp_ports = [443]\nhosts = [\"api.example.com\"]\n[jail.j.fields]\nremote_ip = \"ClientHost\"\nstatus = \"DownstreamStatus\"\n";
        let j = jail(json_cfg, "j").unwrap();
        assert_eq!(j.preset, "json_access");
        assert_eq!(j.mode, Mode::ReportOnly);
        assert_eq!(j.web.unwrap().hosts, ["api.example.com"]);
    }

    #[test]
    fn custom_rules_need_an_ip_capture() {
        let custom = |rules: &str| {
            format!("[jail.c]\nenabled = true\npreset = \"custom\"\nlog = \"/var/log/app.log\"\nwindow = \"1m\"\nthreshold = 3\nban_time = \"10m\"\nports = [8080]\n{rules}\n")
        };
        let ok = jail(
            &custom("[[jail.c.rules]]\npattern = '(?P<ip>[0-9.]+) failed'\nweight = 2\n"),
            "c",
        )
        .unwrap();
        assert_eq!(ok.rules.unwrap()[0].weight, 2);
        assert!(
            Config::parse(&custom("[[jail.c.rules]]\npattern = 'no capture'\n"))
                .unwrap_err()
                .contains("needs a named capture")
        );
        assert!(Config::parse(&custom("[[jail.c.rules]]\npattern = '('\n"))
            .unwrap_err()
            .contains("is not a valid regex"));
        assert!(Config::parse(&custom(""))
            .unwrap_err()
            .contains("give at least one rule"));
        assert!(Config::parse(&custom(
            "[[jail.c.rules]]\npattern = '(?P<ip>x)'\nweight = 0\n"
        ))
        .unwrap_err()
        .contains("`rules`: 0 is not between"));
    }

    #[test]
    fn whitelist_keeps_loopback_and_drops_networks_inside_others() {
        let list = format!("ignore_ips = [\"10.1.2.0/24\", \"10.0.0.0/8\", \"10.0.0.0/8\", \"fd00::/8\", \"192.168.1.1\", \"::1\"]\n{SSHD}");
        let cfg = Config::parse(&list).unwrap();
        assert_eq!(
            cfg.allow_elements(),
            (
                ["127.0.0.0/8", "10.0.0.0/8", "192.168.1.1"]
                    .map(String::from)
                    .to_vec(),
                ["::1/128", "fd00::/8"].map(String::from).to_vec()
            )
        );
        assert!(cfg.is_ignored("10.9.9.9".parse().unwrap()));
        assert!(!cfg.is_ignored("11.0.0.1".parse().unwrap()));
        assert!(cfg.is_ignored("fd00:200:99::5".parse().unwrap()));
        for bad in ["10.1.2.3/8", "nope", "1.2.3.4/33"] {
            assert!(
                Config::parse(&format!("ignore_ips = [\"{bad}\"]\n{SSHD}"))
                    .unwrap_err()
                    .contains("`ignore_ips`"),
                "{bad}"
            );
        }
        assert!(
            !jail(&SSHD.replace("enabled = true\n", ""), "sshd")
                .unwrap()
                .enabled
        );
    }
}
