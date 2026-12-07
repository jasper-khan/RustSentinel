//! Turns log lines into weighted hits: the presets' regexes and Caddy's JSON, the address
//! rules (what may be banned, IPv6 prefix folding) and the sample times `rustsentinel test` needs.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::str::FromStr;
use std::sync::LazyLock;

use regex::bytes::{Regex, RegexBuilder};
use serde::Deserialize;
use serde_json::Value;

use crate::config::{Address, CustomRule, JsonFields, WebOpts};
use crate::state::{civil_from_days, days_from_civil, now_ms, Ms, DAY, SECOND};

/// A bannable identity: one IPv4 address, or the IPv6 prefix an address lives in.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum Key {
    V4(Ipv4Addr),
    V6 { net: Ipv6Addr, len: u8 },
}

impl Key {
    pub fn text(self) -> String {
        match self {
            Self::V4(addr) => addr.to_string(),
            Self::V6 { net, len } => format!("{net}/{len}"),
        }
    }

    /// `a.b.c.d`, `x::/64`: the inverse of `text`.
    pub fn parse(text: &str) -> Option<Key> {
        let (addr, len) = match text.split_once('/') {
            None => (text, None),
            Some((addr, len)) => (addr, Some(len.parse::<u8>().ok()?)),
        };
        match (IpAddr::from_str(addr).ok()?, len) {
            (IpAddr::V4(addr), None) => Some(Key::V4(addr)),
            (IpAddr::V6(addr), Some(len)) if len > 0 && mask(addr, len) == addr => {
                Some(Key::V6 { net: addr, len })
            }
            _ => None,
        }
    }

    /// The identity an address bans as, or `None` when it must never be banned: unspecified,
    /// loopback, multicast and broadcast addresses.
    pub fn fold(ip: IpAddr, v6_prefix: u8) -> Option<Key> {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            IpAddr::V4(_) => ip,
        };
        let forbidden = match ip {
            IpAddr::V4(a) => {
                a.is_unspecified() || a.is_loopback() || a.is_multicast() || a.is_broadcast()
            }
            IpAddr::V6(a) => a.is_unspecified() || a.is_loopback() || a.is_multicast(),
        };
        (!forbidden).then(|| match ip {
            IpAddr::V4(addr) => Key::V4(addr),
            IpAddr::V6(addr) => Key::V6 {
                net: mask(addr, v6_prefix),
                len: v6_prefix,
            },
        })
    }
}

fn mask(addr: Ipv6Addr, len: u8) -> Ipv6Addr {
    let mut octets = addr.octets();
    for (i, byte) in octets.iter_mut().enumerate() {
        let keep = usize::from(len).saturating_sub(i * 8).min(8);
        *byte &= if keep == 0 { 0 } else { 0xff_u8 << (8 - keep) };
    }
    Ipv6Addr::from(octets)
}

fn mask4(len: u8) -> u32 {
    if len == 0 {
        0
    } else {
        u32::MAX << (32 - u32::from(len))
    }
}

/// An address or a network of the whitelist.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Cidr {
    pub addr: IpAddr,
    pub len: u8,
}

impl Cidr {
    /// `a.b.c.d`, `x::`, `a.b.c.d/n` or `x::/n`; a network must have zero host bits.
    pub fn parse(text: &str) -> Option<Cidr> {
        let (addr, len) = match text.split_once('/') {
            None => (IpAddr::from_str(text).ok()?, None),
            Some((addr, len)) => (IpAddr::from_str(addr).ok()?, Some(len.parse::<u8>().ok()?)),
        };
        let cidr = Cidr {
            addr,
            len: len.unwrap_or(Cidr::width(addr)),
        };
        (cidr.len <= Cidr::width(addr) && cidr.network() == addr).then_some(cidr)
    }

    fn width(addr: IpAddr) -> u8 {
        match addr {
            IpAddr::V4(_) => 32,
            IpAddr::V6(_) => 128,
        }
    }

    fn network(self) -> IpAddr {
        match self.addr {
            IpAddr::V4(addr) => IpAddr::V4(Ipv4Addr::from(u32::from(addr) & mask4(self.len))),
            IpAddr::V6(addr) => IpAddr::V6(mask(addr, self.len)),
        }
    }

    pub fn text(self) -> String {
        match self.len < Cidr::width(self.addr) {
            true => format!("{}/{}", self.addr, self.len),
            false => self.addr.to_string(),
        }
    }

    pub fn contains(self, ip: IpAddr) -> bool {
        match (self.addr, ip) {
            (IpAddr::V4(_), IpAddr::V4(_)) | (IpAddr::V6(_), IpAddr::V6(_)) => {
                self.network()
                    == Cidr {
                        addr: ip,
                        len: self.len,
                    }
                    .network()
            }
            _ => false,
        }
    }

    /// Whether this whitelist entry covers `key` (or overlaps its folded IPv6 prefix).
    pub fn overlaps_key(self, key: Key) -> bool {
        match key {
            Key::V4(addr) => self.contains(IpAddr::V4(addr)),
            Key::V6 { net, len } => match self.addr {
                IpAddr::V6(cidr_addr) => {
                    let min_len = self.len.min(len);
                    mask(cidr_addr, min_len) == mask(net, min_len)
                }
                IpAddr::V4(_) => false,
            },
        }
    }
}

/// Strips the query, percent-decodes up to 3 rounds, lower-cases ASCII, turns `\` into `/`
/// and collapses repeated slashes, so `/%252eenv`, `///.GIT/HEAD` and `/..%5cetc` match plain text.
pub fn normalize_path(uri: &[u8]) -> Vec<u8> {
    let raw = uri
        .iter()
        .position(|&b| b == b'?')
        .map_or(uri, |i| &uri[..i]);
    let decoded: Vec<u8>;
    let bytes = if raw.contains(&b'%') {
        let mut cur = raw.to_vec();
        for _ in 0..3 {
            let mut next = Vec::with_capacity(cur.len());
            let mut changed = false;
            let mut i = 0;
            while i < cur.len() {
                let hex = cur
                    .get(i + 1..i + 3)
                    .and_then(|pair| std::str::from_utf8(pair).ok())
                    .and_then(|pair| u8::from_str_radix(pair, 16).ok());
                if cur[i] == b'%' && hex.is_some() {
                    next.push(hex.unwrap_or_default());
                    i += 3;
                    changed = true;
                } else {
                    next.push(cur[i]);
                    i += 1;
                }
            }
            cur = next;
            if !changed {
                break;
            }
        }
        decoded = cur;
        decoded.as_slice()
    } else {
        raw
    };
    let mut out = Vec::with_capacity(bytes.len());
    for &byte in bytes {
        let b = if byte == b'\\' {
            b'/'
        } else {
            byte.to_ascii_lowercase()
        };
        if b == b'/' && out.last() == Some(&b'/') {
            continue;
        }
        out.push(b);
    }
    out
}

/// The whitelist entries nobody can remove: traffic from the machine itself.
pub const LOOPBACK: [&str; 2] = ["127.0.0.0/8", "::1/128"];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit {
    pub ip: IpAddr,
    pub weight: u32,
}

/// `Malformed` means the line should have carried an address but does not have the preset's
/// shape, which points at a log format rustsentinel was not configured for.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Scan {
    Hit(Hit),
    Miss,
    Malformed,
}

/// What OpenSSH appends after the failure's `ssh2` (auth.c, `format_method_key`): the key
/// type and fingerprint, a certificate also `ID <id> (serial <n>) CA <type> <fp>`, and the
/// `, signature count = <n>` authenticator record. Only these shapes count. Free-text method
/// info (GSSAPI display name, hostbased's `client user`/`client host`) is left unmatched
/// rather than letting it forge a trailing `from <ip> port <n> ssh2`. The user part is
/// greedy and the tail is anchored, so the address is the line's last real suffix.
///
/// shortcut: free-text method info (GSSAPI, hostbased `client user`/`client host`) and
/// certificates with a quoted ID are not scored, extend this pattern when those hosts need to count.
const SSHD_FAILURE_TAIL: &str = concat!(
    r#"ssh2(?:: [A-Za-z0-9][A-Za-z0-9@._+-]* [A-Za-z0-9+/=:._-]+"#,
    r#"(?: ID [^ \t]+ \(serial [0-9]+\) CA [A-Za-z0-9][A-Za-z0-9@._+-]* [A-Za-z0-9+/=:._-]+)?"#,
    r#"(?:, signature count = [0-9]+)?)?[ \t]*$"#,
);

/// A syslog file: time, host, then sshd's own tag, which OpenSSH 9.8+ gives to the split
/// processes `sshd-session` and `sshd-auth`. The tag has to start the message: another
/// daemon merely quoting sshd must not count.
static SSHD: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r#"(?-u)^(?:(?:[A-Z][a-z]{{2}} +[0-9]{{1,2}} [0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}|[0-9]{{4}}-[0-9]{{2}}-[0-9]{{2}}T[0-9]{{2}}:[0-9]{{2}}:[0-9]{{2}}[^ ]*) [^ ]+ )?sshd(?:-session|-auth)?\[[0-9]+\]: Failed [^ ]+ for (?:invalid user )?.* from (?P<ip>[0-9A-Fa-f.:]+) port [0-9]+ {SSHD_FAILURE_TAIL}"#,
    ))
});
static SSHD_JOURNAL: LazyLock<Regex> = LazyLock::new(|| {
    rx(&format!(
        r#"(?-u)^Failed [^ ]+ for (?:invalid user )?.* from (?P<ip>[0-9A-Fa-f.:]+) port [0-9]+ {SSHD_FAILURE_TAIL}"#,
    ))
});
/// The pre-authentication lines `sshd_scan` counts. A file line must start with sshd's own
/// syslog tag; a journal `MESSAGE` is the bare message. Both are anchored: another daemon
/// quoting sshd text in the middle of its own line must never ban an address.
const SSHD_SCAN_MESSAGES: [&str; 3] = [
    r"(?:error: )?maximum authentication attempts exceeded for .+? from (?P<ip>[0-9A-Fa-f.:]+) port [0-9]+(?: ssh2)?(?: \[preauth\])?[ \t]*$",
    r"Connection closed by (?:authenticating|invalid) user .+? (?P<ip>[0-9A-Fa-f.:]+) port [0-9]+(?: \[preauth\])?[ \t]*$",
    r"Invalid user .+? from (?P<ip>[0-9A-Fa-f.:]+) port [0-9]+(?: ssh2)?(?: \[preauth\])?[ \t]*$",
];
fn sshd_scan(journal: bool) -> Vec<Regex> {
    let tag = if journal {
        r"(?-u)^"
    } else {
        r"(?-u)^(?:(?:[A-Z][a-z]{2} +[0-9]{1,2} [0-9]{2}:[0-9]{2}:[0-9]{2}|[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}[^ ]*) [^ ]+ )?sshd(?:-session|-auth)?\[[0-9]+\]: "
    };
    SSHD_SCAN_MESSAGES
        .iter()
        .map(|body| rx(&format!("{tag}{body}")))
        .collect()
}
static LIMIT_REQ: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?-u)limiting requests,.*? client: (?P<ip>[0-9A-Fa-f.:]+), "));
// combined (+ an optional trailing "$http_x_forwarded_for"), supporting both nginx (`\x22`)
// and Apache (`\"`, `\\`) escaping inside quoted fields and `$remote_user`.
static ACCESS: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r#"(?-u)^(?P<ip>\S+) \S+ (?:[^"\\]|\\.)*\[[^\]]*\] "(?P<req>(?:[^"\\]|\\.)*)" (?P<status>[0-9]{3}) \S+ "(?:[^"\\]|\\.)*" "(?P<ua>(?:[^"\\]|\\.)*)"(?: "(?P<xff>(?:[^"\\]|\\.)*)")?[ \t]*$"#,
    )
});
static ACCESS_TIME: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r#"(?-u)^\S+ \S+ (?:[^"\\]|\\.)*\[([0-9]{2})/([A-Za-z]{3})/([0-9]{4}):([0-9]{2}):([0-9]{2}):([0-9]{2}) ([+-])([0-9]{2})([0-9]{2})\] ""#,
    )
});
static ERROR_TIME: LazyLock<Regex> = LazyLock::new(|| {
    rx(r"(?-u)^([0-9]{4})/([0-9]{2})/([0-9]{2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) ")
});
/// ISO 8601 with an optional fraction and zone, as some sshd file transports write it.
static ISO_TIME: LazyLock<Regex> = LazyLock::new(|| {
    rx(
        r"(?-u)^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]+))?(?:Z|([+-])([0-9]{2}):?([0-9]{2}))?(?:[ \t]|$)",
    )
});
static SYSLOG_TIME: LazyLock<Regex> =
    LazyLock::new(|| rx(r"(?-u)^([A-Z][a-z]{2}) +([0-9]{1,2}) ([0-9]{2}):([0-9]{2}):([0-9]{2}) "));

const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];
const MAX_REGEX_BYTES: usize = 1 << 20;

/// `(?-u)` patterns work on bytes, so a username or URI with invalid UTF-8 cannot dodge them.
fn rx(pattern: &str) -> Regex {
    RegexBuilder::new(pattern)
        .size_limit(MAX_REGEX_BYTES)
        .build()
        .expect("built-in pattern")
}

#[derive(Debug)]
enum Kind {
    Sshd {
        regex: &'static Regex,
        scan: Vec<Regex>,
    },
    NginxAccess(WebOpts),
    NginxLimitReq,
    Caddy(WebOpts),
    JsonAccess(WebOpts, JsonFields),
    Custom(Vec<(Regex, u32)>),
}

#[derive(Debug)]
pub struct Matcher {
    kind: Kind,
}

impl Matcher {
    /// `journal`: lines are journal MESSAGEs; otherwise they carry a `sshd[pid]:` prefix.
    pub fn sshd(journal: bool, scan: bool) -> Matcher {
        Matcher {
            kind: Kind::Sshd {
                regex: if journal { &SSHD_JOURNAL } else { &SSHD },
                scan: if scan { sshd_scan(journal) } else { Vec::new() },
            },
        }
    }

    pub fn nginx_access(web: WebOpts) -> Matcher {
        Matcher {
            kind: Kind::NginxAccess(web),
        }
    }

    pub fn nginx_limit_req() -> Matcher {
        Matcher {
            kind: Kind::NginxLimitReq,
        }
    }

    pub fn caddy(web: WebOpts) -> Matcher {
        Matcher {
            kind: Kind::Caddy(web),
        }
    }

    pub fn json_access(web: WebOpts, fields: JsonFields) -> Matcher {
        Matcher {
            kind: Kind::JsonAccess(web, fields),
        }
    }

    pub fn custom(rules: &[CustomRule]) -> Result<Matcher, String> {
        let compiled = rules
            .iter()
            .map(|rule| {
                RegexBuilder::new(&rule.pattern)
                    .size_limit(MAX_REGEX_BYTES)
                    .build()
                    .map(|regex| (regex, rule.weight))
                    .map_err(|e| format!("`rules`: {:?} is not a valid regex: {e}", rule.pattern))
            })
            .collect::<Result<Vec<_>, String>>()?;
        Ok(Matcher {
            kind: Kind::Custom(compiled),
        })
    }

    pub fn scan(&self, line: &[u8]) -> Scan {
        match &self.kind {
            Kind::Sshd { regex, scan } => sshd(regex, scan, line),
            Kind::NginxAccess(web) => access(web, line),
            Kind::NginxLimitReq => LIMIT_REQ
                .captures(line)
                .and_then(|caps| captured_ip(&caps, "ip"))
                .map_or(Scan::Miss, |ip| Scan::Hit(Hit { ip, weight: 1 })),
            Kind::Caddy(web) => caddy(web, line),
            Kind::JsonAccess(web, fields) => json_access(web, fields, line),
            Kind::Custom(rules) => rules
                .iter()
                .find_map(|(regex, weight)| {
                    regex
                        .captures(line)
                        .and_then(|caps| captured_ip(&caps, "ip"))
                        .map(|ip| Hit {
                            ip,
                            weight: *weight,
                        })
                })
                .map_or(Scan::Miss, Scan::Hit),
        }
    }

    /// When a sample line was written, as far as the preset's log format tells.
    pub fn sample_time(&self, line: &[u8]) -> Option<Ms> {
        match &self.kind {
            Kind::Sshd { .. } => journal_time(line)
                .or_else(|| iso_time(line))
                .or_else(|| syslog_time(line)),
            Kind::NginxAccess(_) => access_time(line),
            Kind::NginxLimitReq => error_time(line),
            Kind::Caddy(_) => caddy_time(line),
            Kind::JsonAccess(_, fields) => json_time(fields, line),
            Kind::Custom(_) => journal_time(line)
                .or_else(|| caddy_time(line))
                .or_else(|| access_time(line))
                .or_else(|| error_time(line))
                .or_else(|| syslog_time(line)),
        }
    }
}

fn captured_ip(caps: &regex::bytes::Captures<'_>, name: &str) -> Option<IpAddr> {
    caps.name(name)
        .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
        .and_then(|text| IpAddr::from_str(text.trim()).ok())
}

fn sshd(regex: &Regex, scan: &[Regex], line: &[u8]) -> Scan {
    let hit = |regex: &Regex| {
        regex
            .captures(line)
            .and_then(|caps| captured_ip(&caps, "ip"))
            .map(|ip| Scan::Hit(Hit { ip, weight: 1 }))
    };
    if let Some(hit) = hit(regex) {
        return hit;
    }
    scan.iter().find_map(hit).unwrap_or(Scan::Miss)
}

fn access(web: &WebOpts, line: &[u8]) -> Scan {
    let caps = match ACCESS.captures(line) {
        Some(caps) => caps,
        // Every line of an access log is an access record; anything else is the wrong format.
        None => return Scan::Malformed,
    };
    let field = |name: &str| {
        caps.name(name)
            .and_then(|m| std::str::from_utf8(m.as_bytes()).ok())
    };
    let req = caps
        .name("req")
        .map(|m| String::from_utf8_lossy(m.as_bytes()))
        .unwrap_or_default();
    let mut request = req.split(' ');
    let (method, uri, protocol) = (request.next(), request.next(), request.next());
    if !uri.is_some_and(|uri| uri.starts_with('/'))
        || !protocol.is_some_and(|p| p.starts_with("HTTP/"))
        || method.is_none()
    {
        return Scan::Malformed;
    }
    // client_ip: the first hop of X-Forwarded-For, which only a trusted proxy may have written.
    let source = match web.address {
        Address::RemoteIp => field("ip"),
        Address::ClientIp => {
            field("xff").map(|list| list.split(',').next().unwrap_or_default().trim())
        }
    };
    let Some(ip) = source.and_then(|text| IpAddr::from_str(text).ok()) else {
        return Scan::Malformed;
    };
    let ua = caps
        .name("ua")
        .map(|m| String::from_utf8_lossy(m.as_bytes()));
    match web.weight(
        method,
        field("status").and_then(|s| s.parse().ok()),
        uri.unwrap_or_default().as_bytes(),
        ua.as_deref(),
    ) {
        Some(weight) => Scan::Hit(Hit { ip, weight }),
        None => Scan::Miss,
    }
}

/// Parses a JSON log line tolerating raw non-UTF-8 bytes: nginx `escape=json` passes bytes
/// `>= 0x80` verbatim, so strict UTF-8 decoding would let a client dodge scoring with `0xFF`.
/// Only non-ASCII bytes are replaced with U+FFFD, so JSON delimiters are never altered.
fn parse_json<T: serde::de::DeserializeOwned>(line: &[u8]) -> Result<T, serde_json::Error> {
    let text = String::from_utf8_lossy(line);
    serde_json::from_str(&text)
}

/// The few Caddy JSON fields a jail reads. Serde skips every other field (timing,
/// TLS details, other headers) without building a document tree for them.
#[derive(Deserialize)]
struct CaddyLine {
    status: Option<u64>,
    request: CaddyRequest,
}

#[derive(Deserialize)]
struct CaddyHeaders {
    #[serde(rename = "User-Agent", alias = "user-agent")]
    user_agent: Option<Vec<String>>,
}

#[derive(Deserialize)]
struct CaddyRequest {
    remote_ip: Option<String>,
    client_ip: Option<String>,
    method: Option<String>,
    uri: Option<String>,
    host: Option<String>,
    headers: Option<CaddyHeaders>,
}

#[derive(Deserialize)]
struct CaddyTime {
    ts: Option<f64>,
}

#[derive(Deserialize)]
struct JournalTime {
    #[serde(rename = "__REALTIME_TIMESTAMP")]
    timestamp: Option<String>,
}

fn caddy(web: &WebOpts, line: &[u8]) -> Scan {
    let entry: CaddyLine = match parse_json(line) {
        Ok(entry) => entry,
        Err(_) => return Scan::Malformed,
    };
    let request = entry.request;
    if !web.hosts.is_empty() {
        match request.host.as_deref() {
            Some(host)
                if web
                    .hosts
                    .iter()
                    .any(|allowed| allowed.as_str() == host.to_ascii_lowercase()) => {}
            // Another site on the same server: not this jail's business, but well formed.
            _ => return Scan::Miss,
        }
    }
    let source = match web.address {
        Address::RemoteIp => request.remote_ip.as_deref(),
        Address::ClientIp => request.client_ip.as_deref(),
    };
    let Some(ip) = source.and_then(|text| IpAddr::from_str(text).ok()) else {
        return Scan::Malformed;
    };
    let status = entry.status.and_then(|s| u16::try_from(s).ok());
    let ua = request
        .headers
        .as_ref()
        .and_then(|headers| headers.user_agent.as_deref())
        .and_then(|values| values.first())
        .map(String::as_str);
    match request
        .uri
        .as_deref()
        .and_then(|uri| web.weight(request.method.as_deref(), status, uri.as_bytes(), ua))
    {
        Some(weight) => Scan::Hit(Hit { ip, weight }),
        None => Scan::Miss,
    }
}

fn json_lookup<'a>(root: &'a Value, path: &str) -> Option<&'a Value> {
    root.get(path).or_else(|| {
        path.split('.')
            .try_fold(root, |cur, segment| cur.get(segment))
    })
}

fn json_access(web: &WebOpts, fields: &JsonFields, line: &[u8]) -> Scan {
    let root = match parse_json::<Value>(line) {
        Ok(val) if val.is_object() => val,
        _ => return Scan::Malformed,
    };
    if !web.hosts.is_empty() {
        match json_lookup(&root, &fields.host).and_then(Value::as_str) {
            Some(host)
                if web
                    .hosts
                    .iter()
                    .any(|allowed| allowed.as_str() == host.to_ascii_lowercase()) => {}
            _ => return Scan::Miss,
        }
    }
    let source = match web.address {
        Address::RemoteIp => json_lookup(&root, &fields.remote_ip).and_then(Value::as_str),
        Address::ClientIp => json_lookup(&root, &fields.client_ip)
            .and_then(Value::as_str)
            .map(|list| list.split(',').next().unwrap_or_default().trim()),
    };
    let Some(ip) = source.and_then(|text| IpAddr::from_str(text.trim()).ok()) else {
        return Scan::Malformed;
    };
    let Some(uri) = json_lookup(&root, &fields.uri).and_then(Value::as_str) else {
        return Scan::Malformed;
    };
    let status = json_lookup(&root, &fields.status).and_then(|val| match val {
        Value::Number(n) => n.as_u64().and_then(|s| u16::try_from(s).ok()),
        Value::String(s) => s.trim().parse::<u16>().ok(),
        _ => None,
    });
    let method = json_lookup(&root, &fields.method).and_then(Value::as_str);
    let ua = json_lookup(&root, &fields.ua).and_then(|val| match val {
        Value::String(s) => Some(s.as_str()),
        Value::Array(items) => items.first().and_then(Value::as_str),
        _ => None,
    });
    match web.weight(method, status, uri.as_bytes(), ua) {
        Some(weight) => Scan::Hit(Hit { ip, weight }),
        None => Scan::Miss,
    }
}

fn json_time(fields: &JsonFields, line: &[u8]) -> Option<Ms> {
    let root: Value = parse_json(line).ok()?;
    let val = json_lookup(&root, &fields.time)?;
    let from_epoch = |seconds: f64| {
        if !seconds.is_finite() || seconds < 0.0 {
            return None;
        }
        Some(if seconds >= 1e12 {
            seconds as Ms
        } else {
            (seconds * 1000.0) as Ms
        })
    };
    match val {
        Value::Number(n) => from_epoch(n.as_f64()?),
        Value::String(s) => iso_time(s.as_bytes()).or_else(|| from_epoch(s.trim().parse().ok()?)),
        _ => None,
    }
}

fn journal_time(line: &[u8]) -> Option<Ms> {
    let entry: JournalTime = parse_json(line).ok()?;
    Some(entry.timestamp?.parse::<u64>().ok()? / 1000)
}

fn caddy_time(line: &[u8]) -> Option<Ms> {
    let entry: CaddyTime = parse_json(line).ok()?;
    let seconds = entry.ts?;
    (seconds.is_finite() && seconds >= 0.0).then_some((seconds * 1000.0) as Ms)
}

fn number(caps: &regex::bytes::Captures<'_>, group: usize) -> Option<u64> {
    std::str::from_utf8(caps.get(group)?.as_bytes())
        .ok()?
        .parse()
        .ok()
}

/// `group` holds a signed `HHMM` offset; returns it in seconds east of UTC.
fn offset(
    caps: &regex::bytes::Captures<'_>,
    sign: usize,
    hour: usize,
    minute: usize,
) -> Option<i64> {
    let east = i64::try_from(number(caps, hour)? * 3600 + number(caps, minute)? * 60).ok()?;
    Some(if caps.get(sign)?.as_bytes().first() == Some(&b'+') {
        east
    } else {
        -east
    })
}

fn stamp(
    year: i64,
    month: u32,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
    offset: i64,
) -> Option<Ms> {
    let days = days_from_civil(year, month, u32::try_from(day).ok()?)?;
    let of_day = i64::try_from(hour * 3600 + minute * 60 + second).ok()?;
    u64::try_from(
        days.checked_mul(86_400)?
            .checked_add(of_day)?
            .checked_sub(offset)?,
    )
    .ok()
    .map(|s| s * SECOND)
}

fn access_time(line: &[u8]) -> Option<Ms> {
    let caps = ACCESS_TIME.captures(line)?;
    let month = MONTHS
        .iter()
        .position(|m| caps.get(2).is_some_and(|g| g.as_bytes() == m.as_bytes()))?;
    stamp(
        i64::try_from(number(&caps, 3)?).ok()?,
        month as u32 + 1,
        number(&caps, 1)?,
        number(&caps, 4)?,
        number(&caps, 5)?,
        number(&caps, 6)?,
        offset(&caps, 7, 8, 9)?,
    )
}

fn error_time(line: &[u8]) -> Option<Ms> {
    let caps = ERROR_TIME.captures(line)?;
    stamp(
        i64::try_from(number(&caps, 1)?).ok()?,
        u32::try_from(number(&caps, 2)?).ok()?,
        number(&caps, 3)?,
        number(&caps, 4)?,
        number(&caps, 5)?,
        number(&caps, 6)?,
        0,
    )
}

/// `YYYY-MM-DDTHH:MM:SS[.fraction][Z|±HH:MM]`, the date form some SSH transports write.
fn iso_time(line: &[u8]) -> Option<Ms> {
    let caps = ISO_TIME.captures(line)?;
    let zone = match caps.get(8) {
        Some(_) => offset(&caps, 8, 9, 10)?,
        // `Z` or no zone at all: UTC.
        None => 0,
    };
    let base = stamp(
        i64::try_from(number(&caps, 1)?).ok()?,
        u32::try_from(number(&caps, 2)?).ok()?,
        number(&caps, 3)?,
        number(&caps, 4)?,
        number(&caps, 5)?,
        number(&caps, 6)?,
        zone,
    )?;
    // Keep milliseconds: the window compares exact times, and dropping the fraction can move
    // a hit across the window edge (12:00:00.900 and 12:01:00.100 are 59.2s apart).
    Some(base + fraction_ms(&caps))
}

/// The fraction of a second, in milliseconds; more than three digits are truncated.
fn fraction_ms(caps: &regex::bytes::Captures<'_>) -> Ms {
    let Some(digits) = caps.get(7) else {
        return 0;
    };
    std::str::from_utf8(digits.as_bytes())
        .ok()
        .and_then(|text| {
            let kept = &text[..text.len().min(3)];
            let mut padded = kept.to_string();
            while padded.len() < 3 {
                padded.push('0');
            }
            padded.parse::<Ms>().ok()
        })
        .unwrap_or(0)
}

/// Syslog files carry no year: take the one that does not put the line in the future.
fn syslog_time(line: &[u8]) -> Option<Ms> {
    let caps = SYSLOG_TIME.captures(line)?;
    let month = MONTHS
        .iter()
        .position(|m| caps.get(1).is_some_and(|g| g.as_bytes() == m.as_bytes()))?;
    let (day, hour, minute, second) = (
        number(&caps, 2)?,
        number(&caps, 3)?,
        number(&caps, 4)?,
        number(&caps, 5)?,
    );
    let (year, _, _) = civil_from_days(i64::try_from(now_ms() / DAY).unwrap_or(0));
    let at = stamp(year, month as u32 + 1, day, hour, minute, second, 0)?;
    Some(if at > now_ms().saturating_add(DAY) {
        stamp(year - 1, month as u32 + 1, day, hour, minute, second, 0)?
    } else {
        at
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::state::HOUR;

    fn ip(text: &str) -> Option<IpAddr> {
        IpAddr::from_str(text).ok()
    }

    fn hit(scan: Scan) -> Option<(IpAddr, u32)> {
        match scan {
            Scan::Hit(Hit { ip, weight }) => Some((ip, weight)),
            _ => None,
        }
    }

    fn web(address: Address, status: &[(u16, u32)], paths: &[(&str, u32)]) -> WebOpts {
        WebOpts {
            address,
            status_weight: crate::config::StatusWeights::from_exact(status),
            path_weight: paths.iter().map(|(p, w)| (p.to_string(), *w)).collect(),
            ua_weight: Vec::new(),
            ignore_paths: Vec::new(),
            methods: Vec::new(),
            hosts: Vec::new(),
        }
    }

    #[test]
    fn sshd_failures_take_the_address_from_the_suffix_sshd_writes() {
        let journal = Matcher::sshd(true, false);
        assert_eq!(
            hit(journal.scan(b"Failed password for root from 203.0.113.5 port 5555 ssh2")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(journal
                .scan(b"Failed publickey for invalid user admin from 2001:db8::1 port 4000 ssh2")),
            Some((ip("2001:db8::1").unwrap(), 1))
        );
        assert_eq!(
            hit(journal
                .scan(b"Failed none for invalid user x from ::ffff:198.51.100.7 port 1 ssh2")),
            Some((ip("::ffff:198.51.100.7").unwrap(), 1))
        );
        assert_eq!(
            journal.scan(b"Accepted password for root from 203.0.113.5 port 5555 ssh2"),
            Scan::Miss
        );
        assert_eq!(
            journal.scan(b"Invalid user admin from 203.0.113.5 port 5555"),
            Scan::Miss
        );
        // The username is attacker text: a forged "from <ip> port <n> ssh2" inside it never wins.
        assert_eq!(
            hit(journal.scan(b"Failed password for invalid user x from 6.6.6.6 port 1 ssh2 from 203.0.113.5 port 5555 ssh2")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        // OpenSSH names the key that failed after `ssh2`: the RSA fingerprint line is the
        // one a publickey-only host writes, and it must count like any other failure.
        for line in [
            "Failed publickey for root from 203.0.113.5 port 5555 ssh2: RSA SHA256:h7iyTLgacqkNUPJ2q64taoEVbGTCHUq1SMAbfzogiTQ",
            "Failed publickey for invalid user admin from 203.0.113.5 port 5555 ssh2: ED25519 SHA256:abc",
            "Failed publickey for root from 203.0.113.5 port 5555 ssh2: RSA-CERT SHA256:abc ID bob (serial 1) CA RSA SHA256:def",
            // The key's own record can be followed by the authenticator's signature count.
            "Failed publickey for root from 203.0.113.5 port 5555 ssh2: RSA SHA256:abc, signature count = 3",
        ] {
            let line = line.as_bytes();
            assert_eq!(
                hit(journal.scan(line)),
                Some((ip("203.0.113.5").unwrap(), 1)),
                "{}",
                String::from_utf8_lossy(line)
            );
            let file_line =
                format!("Dec 05 01:44:42 host sshd-session[1]: {}", String::from_utf8_lossy(line));
            assert_eq!(
                hit(Matcher::sshd(false, false).scan(file_line.as_bytes())),
                Some((ip("203.0.113.5").unwrap(), 1)),
                "{file_line}"
            );
        }
        // A forged tail does not change which address the real suffix names.
        assert_eq!(
            hit(journal.scan(b"Failed publickey for x from 6.6.6.6 port 1 ssh2: RSA SHA256:t from 203.0.113.5 port 5555 ssh2")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            journal.scan(b"Failed password for root from 203.0.113.5 port 5555 ssh2 trailing"),
            Scan::Miss
        );
        // Free-text hostbased method info cannot forge a trailing `from <ip>` either.
        assert_eq!(
            journal.scan(
                br#"Failed hostbased for root from 203.0.113.5 port 5555 ssh2: RSA SHA256:abc, client user "x from 198.51.100.9 port 1 ssh2: RSA SHA256:k, client user "y", client host "h""#
            ),
            Scan::Miss
        );
        // The opt-in pre-authentication lines: a host without password auth still counts.
        let scan = Matcher::sshd(true, true);
        assert_eq!(
            hit(scan.scan(b"Invalid user admin from 203.0.113.5 port 5555")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(scan.scan(
                b"Connection closed by authenticating user root 203.0.113.5 port 5555 [preauth]"
            )),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(scan
                .scan(b"Connection closed by invalid user admin 203.0.113.5 port 5555 [preauth]")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(scan.scan(b"error: maximum authentication attempts exceeded for invalid user x from 203.0.113.5 port 5555 ssh2 [preauth]")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            scan.scan(b"Accepted password for root from 203.0.113.5 port 5555 ssh2"),
            Scan::Miss
        );
        let file = Matcher::sshd(false, true);
        assert_eq!(
            hit(file.scan(b"Dec 05 01:44:42 host sshd-session[1]: Invalid user admin from 203.0.113.5 port 5555")),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        // The scan lines are anchored too: another daemon quoting sshd text never counts.
        assert_eq!(
            file.scan(b"Dec 05 01:44:42 host sudo: alice : TTY=pts/0 ; COMMAND=/bin/echo Invalid user x from 6.6.6.6 port 1"),
            Scan::Miss
        );
        assert_eq!(
            file.scan(
                b"Dec 05 01:44:42 host evil[123]: sshd[1]: Invalid user x from 6.6.6.6 port 1"
            ),
            Scan::Miss
        );
        assert_eq!(
            Matcher::sshd(true, true).scan(b"pam: Invalid user x from 6.6.6.6 port 1"),
            Scan::Miss
        );
        let file = Matcher::sshd(false, false);
        assert_eq!(hit(file.scan(b"Jan  5 10:00:00 host sshd[123]: Failed password for root from 203.0.113.5 port 5555 ssh2")), Some((ip("203.0.113.5").unwrap(), 1)));
        assert_eq!(file.scan(b"Jan  5 10:00:00 host sudo: alice : Failed password for root from 203.0.113.5 port 5555 ssh2"), Scan::Miss);
        assert_eq!(file.scan(b"Jan  5 10:00:00 host sshd[123]: Failed password for \xff\xfe from 203.0.113.5 port 5555 ssh2"), Scan::Hit(Hit { ip: ip("203.0.113.5").unwrap(), weight: 1 }));
        // A syslog file as journald or rsyslog writes it, with the split OpenSSH process names.
        assert_eq!(hit(file.scan(b"Dec 05 01:44:42 instabox-freevps sshd-session[28279]: Failed password for invalid user nosuch from 10.200.99.2 port 56816 ssh2")), Some((ip("10.200.99.2").unwrap(), 1)));
        assert_eq!(hit(file.scan(b"2026-12-05T01:44:42.123456+00:00 instabox-freevps sshd-auth[99]: Failed password for root from 203.0.113.5 port 5555 ssh2")), Some((ip("203.0.113.5").unwrap(), 1)));
        // Another daemon quoting sshd in its message is not sshd.
        assert_eq!(file.scan(b"Dec 05 01:44:42 host evil[123]: sshd[1]: Failed password for root from 6.6.6.6 port 1 ssh2"), Scan::Miss);
    }

    #[test]
    fn addresses_fold_to_ban_keys_and_some_are_never_banned() {
        assert_eq!(
            Key::fold(ip("203.0.113.5").unwrap(), 64).unwrap().text(),
            "203.0.113.5"
        );
        assert_eq!(
            Key::fold(ip("fd00:200:99::2").unwrap(), 64).unwrap().text(),
            "fd00:200:99::/64"
        );
        assert_eq!(
            Key::fold(ip("fd00:200:99::beef").unwrap(), 56)
                .unwrap()
                .text(),
            "fd00:200:99::/56"
        );
        assert_eq!(
            Key::fold(ip("2001:db8:1:2:3:4:5:6").unwrap(), 128)
                .unwrap()
                .text(),
            "2001:db8:1:2:3:4:5:6/128"
        );
        // A prefix that ends inside a byte: the kept bits of that byte survive the mask.
        assert_eq!(
            Key::fold(ip("2001:db8:0:0:8000::1").unwrap(), 65)
                .unwrap()
                .text(),
            "2001:db8:0:0:8000::/65"
        );
        assert_eq!(
            Key::fold(ip("2001:db8:0:0:7fff::1").unwrap(), 65)
                .unwrap()
                .text(),
            "2001:db8::/65"
        );
        // Two addresses of one /64 land in different /65s: they must not merge.
        assert_ne!(
            Key::fold(ip("2001:db8:0:0:8000::1").unwrap(), 65),
            Key::fold(ip("2001:db8:0:0:7fff::1").unwrap(), 65)
        );
        assert_eq!(
            Key::fold(ip("2001:db8::1").unwrap(), 100).unwrap().text(),
            "2001:db8::/100"
        );
        for never in [
            "0.0.0.0",
            "127.0.0.1",
            "127.8.8.8",
            "224.0.0.1",
            "239.1.2.3",
            "255.255.255.255",
            "::",
            "::1",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:0.0.0.0",
        ] {
            assert!(Key::fold(ip(never).unwrap(), 64).is_none(), "{never}");
        }
        assert_eq!(
            Key::parse("fd00:200:99::/64").unwrap().text(),
            "fd00:200:99::/64"
        );
        assert_eq!(Key::parse("fd00:200:99::1/64"), None);
        assert_eq!(Key::parse("10.0.0.1/24"), None);
    }

    #[test]
    fn whitelist_networks_match_by_prefix() {
        let net = Cidr::parse("192.168.0.0/16").unwrap();
        assert!(net.contains(ip("192.168.1.1").unwrap()));
        assert!(!net.contains(ip("192.169.0.1").unwrap()));
        assert!(!net.contains(ip("::1").unwrap()));
        assert_eq!(net.text(), "192.168.0.0/16");
        assert_eq!(
            Cidr::parse("2001:db8::/48").unwrap().text(),
            "2001:db8::/48"
        );
        assert_eq!(Cidr::parse("10.1.2.3").unwrap().text(), "10.1.2.3");
        for bad in [
            "10.1.2.3/8",
            "10.0.0.0/33",
            "::1/129",
            "nope",
            "10.0.0.0/",
            "fd00::/64 ",
        ] {
            assert!(Cidr::parse(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn nginx_access_scores_status_and_paths_and_takes_the_address_by_position() {
        let m = Matcher::nginx_access(web(
            Address::RemoteIp,
            &[(401, 1), (403, 1)],
            &[(".env", 20), (".git", 20)],
        ));
        let line = |ip: &str, req: &str, status: u16, tail: &str| {
            format!("{ip} - - [05/Dec/2026:00:00:01 +0000] \"{req}\" {status} 123 \"-\" \"{tail}\"")
                .into_bytes()
        };
        assert_eq!(
            hit(m.scan(&line(
                "203.0.113.5",
                "GET /index.html HTTP/1.1",
                200,
                "Mozilla/5.0"
            ))),
            None
        );
        assert_eq!(
            m.scan(&line(
                "203.0.113.5",
                "GET /index.html HTTP/1.1",
                200,
                "Mozilla/5.0"
            )),
            Scan::Miss
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", "GET /admin HTTP/1.1", 401, "-"))),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", "GET /wp-login.php HTTP/1.1", 200, "-"))),
            None
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", "GET /.git/config HTTP/1.1", 404, "-"))),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", "GET /a/%2EeNV?x=1 HTTP/1.1", 200, "-"))),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", "GET /.git/config HTTP/1.1", 403, "-"))),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
        assert_eq!(
            m.scan(&line("203.0.113.5", "GET /environment HTTP/1.1", 200, "-")),
            Scan::Miss
        );
        // Text the client controls (user, URI, referer, user agent) never poses as the address
        // or as the request: nginx escapes `"` inside those fields, so the first raw quote
        // always opens the real request line.
        let forged_user = b"203.0.113.5 - u [x] \\x22GET /.env HTTP/1.1\\x22 401 1 \\x22-\\x22 \\x22-\\x22 [05/Dec/2026:00:00:01 +0000] \"GET /index.html HTTP/1.1\" 200 5 \"-\" \"Mozilla\"";
        assert_eq!(m.scan(forged_user), Scan::Miss);
        assert_eq!(
            m.scan(&line(
                "203.0.113.5",
                "GET /x HTTP/1.1",
                200,
                "Mozilla \\x22 GET /.env HTTP/1.1\\x22 401"
            )),
            Scan::Miss
        );
        assert_eq!(m.scan(b"this is not an access log line"), Scan::Malformed);
        assert_eq!(
            m.scan(&line("not-an-ip", "GET / HTTP/1.1", 401, "-")),
            Scan::Malformed
        );
        // Apache combined escapes `"` and `\` as `\"` and `\\` inside quoted fields and %u.
        let apache_quoted = br#"203.0.113.5 - - [05/Dec/2026:00:00:01 +0000] "GET /.env HTTP/1.1" 401 123 "http://x/\"y" "Mozilla/\"5.0""#;
        assert_eq!(
            hit(m.scan(apache_quoted)),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
        let apache_backslash = br#"203.0.113.5 - - [05/Dec/2026:00:00:01 +0000] "GET /admin HTTP/1.1" 401 123 "http://x/\\" "Mozilla/5.0""#;
        assert_eq!(
            hit(m.scan(apache_backslash)),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        // Apache-escaped quotes inside %u cannot forge a request or timestamp either.
        let apache_forged_user = br#"203.0.113.5 - u [01/Jan/2020:00:00:00 +0000] \"GET /.env HTTP/1.1\" 401 1 \"-\" \"-\" [05/Dec/2026:01:02:03 +0530] "GET /index.html HTTP/1.1" 200 5 "-" "Mozilla""#;
        assert_eq!(m.scan(apache_forged_user), Scan::Miss);
        assert_eq!(
            m.sample_time(apache_forged_user),
            Some(1_796_428_800_000 - (4 * HOUR + 27 * 60_000 + 57_000))
        );
        // Raw invalid UTF-8 bytes in URI or UA cannot turn a hit into Malformed.
        let bad_utf8_access =
            b"203.0.113.5 - - [05/Dec/2026:00:00:01 +0000] \"GET /.env?\xff HTTP/1.1\" 401 12 \"-\" \"x\xff\"";
        assert_eq!(
            hit(m.scan(bad_utf8_access)),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
    }

    #[test]
    fn nginx_access_can_take_the_address_from_x_forwarded_for() {
        let m = Matcher::nginx_access(web(Address::ClientIp, &[(401, 1)], &[]));
        let line = b"10.0.0.9 - - [05/Dec/2026:00:00:01 +0000] \"GET / HTTP/1.1\" 401 1 \"-\" \"-\" \"198.51.100.7, 10.0.0.1\"";
        assert_eq!(hit(m.scan(line)), Some((ip("198.51.100.7").unwrap(), 1)));
        let without =
            b"10.0.0.9 - - [05/Dec/2026:00:00:01 +0000] \"GET / HTTP/1.1\" 401 1 \"-\" \"-\"";
        assert_eq!(m.scan(without), Scan::Malformed);
    }

    #[test]
    fn nginx_limit_req_reads_the_client_field() {
        let m = Matcher::nginx_limit_req();
        let line = b"2026/12/05 00:00:01 [error] 123#123: *456 limiting requests, excess: 5.320 by zone \"auth\", client: 203.0.113.5, server: example.com, request: \"GET /login?client: 6.6.6.6, HTTP/1.1\", host: \"example.com\"";
        assert_eq!(hit(m.scan(line)), Some((ip("203.0.113.5").unwrap(), 1)));
        assert_eq!(
            m.scan(b"2026/12/05 00:00:01 [error] 123#123: *456 open() failed, client: 203.0.113.5"),
            Scan::Miss
        );
    }

    #[test]
    fn caddy_reads_fixed_json_fields() {
        let mut opts = web(Address::RemoteIp, &[(401, 1)], &[(".env", 20)]);
        let line = |remote: &str, client: Option<&str>, uri: &str, status: u16, host: &str| {
            format!(
                "{{\"level\":\"info\",\"ts\":1764883200.5,\"msg\":\"handled request\",\"request\":{{\"remote_ip\":\"{remote}\",{}\"proto\":\"HTTP/1.1\",\"method\":\"GET\",\"host\":\"{host}\",\"uri\":\"{uri}\",\"headers\":{{\"User-Agent\":[\"x from 6.6.6.6\"]}}}},\"status\":{status},\"resp_headers\":{{}}}}",
                client.map_or(String::new(), |c| format!("\"client_ip\":\"{c}\","))
            )
            .into_bytes()
        };
        let m = Matcher::caddy(opts.clone());
        assert_eq!(
            hit(m.scan(&line(
                "203.0.113.5",
                Some("6.6.6.6"),
                "/.env",
                200,
                "example.com"
            ))),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        assert_eq!(
            m.scan(&line(
                "203.0.113.5",
                None,
                "/wp-login.php",
                200,
                "example.com"
            )),
            Scan::Miss
        );
        assert_eq!(
            m.scan(b"{\"msg\":\"not an access record\"}"),
            Scan::Malformed
        );
        opts.address = Address::ClientIp;
        let m = Matcher::caddy(opts.clone());
        assert_eq!(
            hit(m.scan(&line(
                "203.0.113.5",
                Some("198.51.100.7"),
                "/",
                401,
                "example.com"
            ))),
            Some((ip("198.51.100.7").unwrap(), 1))
        );
        assert_eq!(
            m.scan(&line("203.0.113.5", None, "/", 401, "example.com")),
            Scan::Malformed
        );
        opts.address = Address::RemoteIp;
        opts.hosts = vec!["shop.example.com".to_string()];
        opts.ua_weight = vec![("nikto".into(), 20)];
        let m = Matcher::caddy(opts.clone());
        assert_eq!(
            m.scan(&line(
                "203.0.113.5",
                None,
                "/.env",
                200,
                "other.example.com"
            )),
            Scan::Miss
        );
        assert_eq!(
            hit(m.scan(&line("203.0.113.5", None, "/.env", 200, "Shop.Example.com"))),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        let scanner = br#"{"ts":1764883200.5,"request":{"remote_ip":"203.0.113.5","method":"POST","host":"shop.example.com","uri":"/","headers":{"User-Agent":["Nikto/2.5"]}},"status":200}"#;
        assert_eq!(hit(m.scan(scanner)), Some((ip("203.0.113.5").unwrap(), 20)));
        opts.methods = vec!["GET".into()];
        assert_eq!(Matcher::caddy(opts).scan(scanner), Scan::Miss);
    }

    #[test]
    fn web_scoring_normalizes_paths_scores_ua_respects_ignore_paths_and_methods() {
        let mut opts = WebOpts {
            address: Address::RemoteIp,
            status_weight: crate::config::StatusWeights {
                exact: [(404, 3)].into(),
                class: [(4, 2)].into(),
                any: Some(1),
            },
            path_weight: WebOpts::DEFAULT_PATHS
                .iter()
                .map(|(p, w)| ((*p).to_string(), *w))
                .collect(),
            ua_weight: vec![("sqlmap".into(), 20), ("".into(), 5)],
            ignore_paths: vec![".js".into(), "/assets/".into(), "/favicon.ico".into()],
            methods: Vec::new(),
            hosts: Vec::new(),
        };
        let m = Matcher::nginx_access(opts.clone());
        let line = |method: &str, uri: &str, status: u16, ua: &str| {
            format!(
                "203.0.113.5 - - [05/Dec/2026:00:00:01 +0000] \"{method} {uri} HTTP/1.1\" {status} 12 \"-\" \"{ua}\""
            )
            .into_bytes()
        };
        // Multi-round decoding, backslash normalization and repeated slash collapsing.
        assert_eq!(
            hit(m.scan(&line("GET", "/%252eenv", 404, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 23))
        );
        assert_eq!(
            hit(m.scan(&line("GET", "///..%5cetc/passwd", 404, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 23))
        );
        assert_eq!(
            hit(m.scan(&line("GET", "///.AWS/credentials", 403, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 22))
        );
        // Legitimate asset containing `.aws` in filename does not trigger `/.aws`.
        assert_eq!(
            m.scan(&line("GET", "/assets/sdk.aws.js", 200, "Mozilla/5.0")),
            Scan::Miss
        );
        // Ignored static paths skip status weight (`*` = 1), even when 404 on favicon.
        assert_eq!(
            m.scan(&line("GET", "/favicon.ico", 404, "Mozilla/5.0")),
            Scan::Miss
        );
        assert_eq!(
            m.scan(&line("GET", "/bundle.js", 200, "Mozilla/5.0")),
            Scan::Miss
        );
        // But `/favicon.ico.php` is NOT ignored by `/favicon.ico`.
        assert_eq!(
            hit(m.scan(&line("GET", "/favicon.ico.php", 404, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 3))
        );
        // Malicious path or scanner UA is never bypassed by an ignored static suffix/prefix.
        assert_eq!(
            hit(m.scan(&line("GET", "/.env/app.js", 404, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 23))
        );
        assert_eq!(
            hit(m.scan(&line("GET", "/assets/app.js", 200, "sqlmap/1.8"))),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
        // Missing / `-` UA scores when `""` is configured.
        assert_eq!(
            hit(m.scan(&line("GET", "/page", 200, "-"))),
            Some((ip("203.0.113.5").unwrap(), 6))
        );
        // Status precedence: exact (404=3) > class (4xx=2) > wildcard (*=1).
        assert_eq!(
            hit(m.scan(&line("GET", "/page", 200, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 1))
        );
        assert_eq!(
            hit(m.scan(&line("GET", "/page", 401, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 2))
        );
        assert_eq!(
            hit(m.scan(&line("GET", "/page", 404, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 3))
        );
        // Method filtering ignores non-listed methods.
        opts.methods = vec!["POST".into()];
        let post_only = Matcher::nginx_access(opts);
        assert_eq!(
            post_only.scan(&line("GET", "/.env", 404, "sqlmap/1.8")),
            Scan::Miss
        );
        assert_eq!(
            hit(post_only.scan(&line("POST", "/login", 401, "Mozilla/5.0"))),
            Some((ip("203.0.113.5").unwrap(), 2))
        );
    }

    #[test]
    fn json_access_reads_nginx_defaults_custom_fields_hosts_and_times() {
        const T0: Ms = 1_796_428_800_000;
        let opts = WebOpts {
            address: Address::RemoteIp,
            status_weight: crate::config::StatusWeights::default_web(),
            path_weight: vec![(".env".into(), 20)],
            ua_weight: vec![("nuclei".into(), 20)],
            ignore_paths: vec![".css".into()],
            methods: Vec::new(),
            hosts: vec!["app.example.com".into()],
        };
        let nginx_json = Matcher::json_access(opts.clone(), JsonFields::default());
        let ok = br#"{"time_iso8601":"2026-12-05T00:00:01.250+00:00","remote_addr":"203.0.113.5","http_x_forwarded_for":"198.51.100.7, 10.0.0.1","host":"App.Example.com","request_method":"GET","request_uri":"/api","status":429,"http_user_agent":"Mozilla/5.0"}"#;
        assert_eq!(
            hit(nginx_json.scan(ok)),
            Some((ip("203.0.113.5").unwrap(), 2))
        );
        assert_eq!(nginx_json.sample_time(ok), Some(T0 + 1_250));
        // Status as string works too, and scanner UA hits even on 200.
        let str_status = br#"{"time_iso8601":"1796428802.500","remote_addr":"203.0.113.5","host":"app.example.com","request_method":"GET","request_uri":"/style.css","status":"200","http_user_agent":"Nuclei - Open-source project"}"#;
        assert_eq!(
            hit(nginx_json.scan(str_status)),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        assert_eq!(nginx_json.sample_time(str_status), Some(T0 + 2_500));
        // Other host is ignored (Miss, not Malformed).
        let other_host = br#"{"remote_addr":"203.0.113.5","host":"other.example.com","request_uri":"/.env","status":404}"#;
        assert_eq!(nginx_json.scan(other_host), Scan::Miss);
        // Malformed non-JSON or missing IP/URI.
        assert_eq!(nginx_json.scan(b"not json"), Scan::Malformed);
        assert_eq!(
            nginx_json.scan(br#"{"remote_addr":"203.0.113.5","host":"app.example.com"}"#),
            Scan::Malformed
        );
        // Custom field mapping (Traefik / nested path) + client_ip from XFF.
        let mut custom_opts = opts;
        custom_opts.address = Address::ClientIp;
        custom_opts.hosts.clear();
        let fields = JsonFields {
            client_ip: "req.xff".into(),
            status: "DownstreamStatus".into(),
            uri: "req.path".into(),
            ua: "headers.User-Agent".into(),
            ..JsonFields::default()
        };
        let custom = Matcher::json_access(custom_opts, fields);
        let nested = br#"{"req":{"xff":"198.51.100.9, 10.0.0.1","path":"/login"},"DownstreamStatus":401,"headers":{"User-Agent":["curl/8"]}}"#;
        assert_eq!(
            hit(custom.scan(nested)),
            Some((ip("198.51.100.9").unwrap(), 1))
        );
        // Raw invalid UTF-8 (which nginx escape=json emits verbatim for bytes >= 0x80)
        // must not turn a hit into Malformed or break timestamp parsing.
        let bad_utf8_json = b"{\"time_iso8601\":\"2026-12-05T00:00:01+00:00\",\"remote_addr\":\"203.0.113.5\",\"host\":\"app.example.com\",\"request_method\":\"GET\",\"request_uri\":\"/.env\",\"status\":401,\"http_user_agent\":\"bad\xffua\"}";
        assert_eq!(
            hit(nginx_json.scan(bad_utf8_json)),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
        assert_eq!(nginx_json.sample_time(bad_utf8_json), Some(T0 + 1_000));
        let bad_utf8_ua = b"{\"time_iso8601\":\"2026-12-05T00:00:02+00:00\",\"remote_addr\":\"203.0.113.5\",\"host\":\"app.example.com\",\"request_method\":\"GET\",\"request_uri\":\"/ok\",\"status\":200,\"http_user_agent\":\"\xffnuclei/3\"}";
        assert_eq!(
            hit(nginx_json.scan(bad_utf8_ua)),
            Some((ip("203.0.113.5").unwrap(), 20))
        );
        let bad_utf8_caddy = b"{\"ts\":1796428801.5,\"status\":401,\"request\":{\"remote_ip\":\"203.0.113.5\",\"method\":\"GET\",\"host\":\"app.example.com\",\"uri\":\"/.env\",\"headers\":{\"User-Agent\":[\"x\xff\"]}}}";
        let caddy_m = Matcher::caddy(WebOpts {
            address: Address::RemoteIp,
            status_weight: crate::config::StatusWeights::default_web(),
            path_weight: vec![(".env".into(), 20)],
            ua_weight: Vec::new(),
            ignore_paths: Vec::new(),
            methods: Vec::new(),
            hosts: vec!["app.example.com".into()],
        });
        assert_eq!(
            hit(caddy_m.scan(bad_utf8_caddy)),
            Some((ip("203.0.113.5").unwrap(), 21))
        );
        assert_eq!(caddy_m.sample_time(bad_utf8_caddy), Some(T0 + 1_500));
    }

    #[test]
    fn custom_rules_need_a_named_ip_capture() {
        let rule = |pattern: &str, weight| CustomRule {
            pattern: pattern.to_string(),
            weight,
        };
        let m = Matcher::custom(&[
            rule(r"(?-u)login fail for (?P<ip>[0-9.]+) from", 3),
            rule(r"(?-u)^second (?P<ip>[0-9.]+)$", 5),
        ])
        .unwrap();
        assert_eq!(
            hit(m.scan(b"x login fail for 198.51.100.7 from y")),
            Some((ip("198.51.100.7").unwrap(), 3))
        );
        assert_eq!(
            hit(m.scan(b"second 198.51.100.8")),
            Some((ip("198.51.100.8").unwrap(), 5))
        );
        assert_eq!(m.scan(b"login fail for nope from"), Scan::Miss);
        assert!(Matcher::custom(&[rule("(", 1)]).is_err());
    }

    #[test]
    fn sample_times_follow_each_log_format() {
        const T0: Ms = 1_796_428_800_000; // 2026-12-05T00:00:00Z
        let sshd = Matcher::sshd(true, false);
        let journal = br#"{"__CURSOR":"s=1","__REALTIME_TIMESTAMP":"1796428801123456","MESSAGE":"Failed password for root from 203.0.113.5 port 1 ssh2"}"#;
        assert_eq!(sshd.sample_time(journal), Some(T0 + 1_123));
        // A syslog file has no year: the line lands in the current one, not in 1970.
        assert!(sshd
            .sample_time(b"Dec  5 01:00:02 host sshd[1]: x")
            .is_some_and(|at| at > 1_700_000_000_000));
        // ISO 8601 file timestamps, with a fraction and a zone, keep their event interval.
        let early = sshd
            .sample_time(b"2026-12-05T01:44:42.123456+00:00 host sshd-auth[9]: x")
            .unwrap();
        assert_eq!(early, T0 + HOUR + 44 * 60_000 + 42_000 + 123);
        let zoned = sshd
            .sample_time(b"2026-12-05T01:44:42+0530 host sshd[1]: x")
            .unwrap();
        assert_eq!(early - 123 - zoned, 5 * HOUR + 30 * 60_000);
        let later = sshd
            .sample_time(b"2026-12-05T01:59:42+00:00 host sshd[1]: x")
            .unwrap();
        assert_eq!(later - (early - 123), 15 * 60_000);
        // 00:00.900 and 01:00.100 are 59.6s apart, not a whole minute.
        let point_nine = sshd
            .sample_time(b"2026-12-05T00:00:00.900 host sshd[1]: x")
            .unwrap();
        let one_point_one = sshd
            .sample_time(b"2026-12-05T00:01:00.100 host sshd[1]: x")
            .unwrap();
        assert_eq!(one_point_one - point_nine, 59_200);
        let access = Matcher::nginx_access(web(Address::RemoteIp, &[], &[]));
        assert_eq!(
            access.sample_time(
                b"1.2.3.4 - - [05/Dec/2026:01:02:03 +0530] \"GET / HTTP/1.1\" 200 1 \"-\" \"-\""
            ),
            Some(T0 - (4 * HOUR + 27 * 60_000 + 57_000))
        );
        // A fake CLF timestamp in User-Agent or $remote_user cannot override the real time field.
        assert_eq!(
            access.sample_time(
                b"203.0.113.5 - - [2026-12-06T16:00:00+08:00] \"GET /login HTTP/1.1\" 401 1 \"-\" \"[01/Jan/2020:00:00:00 +0000]\""
            ),
            None
        );
        assert_eq!(
            access.sample_time(
                b"203.0.113.5 - [01/Jan/2020:00:00:00 +0000] [05/Dec/2026:01:02:03 +0530] \"GET / HTTP/1.1\" 401 1 \"-\" \"-\""
            ),
            Some(T0 - (4 * HOUR + 27 * 60_000 + 57_000))
        );
        let limit = Matcher::nginx_limit_req();
        assert_eq!(
            limit.sample_time(b"2026/12/05 01:02:03 [error] x"),
            Some(T0 + HOUR + 2 * 60_000 + 3_000)
        );
        assert_eq!(
            Matcher::caddy(web(Address::RemoteIp, &[], &[])).sample_time(b"{\"ts\":1796428800.5}"),
            Some(T0 + 500)
        );
        assert_eq!(access.sample_time(b"garbage"), None);
    }

    #[test]
    fn cidr_overlaps_key_handles_ipv4_and_ipv6_prefixes() {
        let v4_net = Cidr::parse("203.0.113.0/24").unwrap();
        assert!(v4_net.overlaps_key(Key::parse("203.0.113.9").unwrap()));
        assert!(!v4_net.overlaps_key(Key::parse("198.51.100.9").unwrap()));
        assert!(!v4_net.overlaps_key(Key::parse("2001:db8::/64").unwrap()));

        let v6_host = Cidr::parse("2001:db8::42").unwrap();
        let v6_super = Cidr::parse("2001:db8::/32").unwrap();
        let v6_other = Cidr::parse("2001:db9::1").unwrap();
        let key64 = Key::parse("2001:db8::/64").unwrap();
        assert!(v6_host.overlaps_key(key64));
        assert!(v6_super.overlaps_key(key64));
        assert!(!v6_other.overlaps_key(key64));
        assert!(!v6_host.overlaps_key(Key::parse("203.0.113.9").unwrap()));
    }
}
