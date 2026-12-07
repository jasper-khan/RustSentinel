//! The nftables side: one owned table `inet rustsentinel`, its sets and chain, the atomic batches
//! that move the kernel towards the desired state, and the read-back used to reconcile.
//!
//! Everything sent to nft is generated here from typed values: set names come from `Scope`,
//! addresses and timeouts from `Key` and `Ms`. No configuration text is ever spliced in.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt;
use std::io::{ErrorKind, Write};
use std::path::PathBuf;
use std::process::{Command, Stdio};
use std::sync::mpsc;
use std::thread;
use std::time::Duration;

use serde_json::Value;

use crate::config::Scope;
use crate::matcher::{Cidr, Key};
use crate::state::{nft_timeout, now_ms, Ms};

pub const FAMILY: &str = "inet";
pub const TABLE: &str = "rustsentinel";
pub const CHAIN: &str = "prerouting";
const ALLOW_V4: &str = "allow_v4";
const ALLOW_V6: &str = "allow_v6";
/// Ahead of DNAT (`dstnat` is -100), so `ports` are the ports the outside world connects to.
const PRIORITY: i64 = -110;
/// nft reports remaining time in whole seconds: a smaller difference is not worth a commit.
const SLACK_MS: Ms = 3_000;
const NFT_TIMEOUT: Duration = Duration::from_secs(20);

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum FwError {
    /// The kernel refused for a moment (busy transaction, a signal): worth a quick retry.
    Transient(String),
    /// Permission, syntax, a missing binary: only an administrator can fix it.
    Permanent(String),
}

impl fmt::Display for FwError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            FwError::Transient(why) => write!(f, "nft failed, worth a retry: {why}"),
            FwError::Permanent(why) => write!(f, "nft failed: {why}"),
        }
    }
}

/// When an element runs out; `None` never does.
pub type Expiry = Option<Ms>;

#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct SetView {
    /// Type and flags are what the generator declares.
    pub spec_ok: bool,
    pub elements: HashMap<Key, Expiry>,
}

/// The table as a read-back saw it. The default is what a missing table looks like.
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct TableView {
    pub sets: HashMap<String, SetView>,
    /// Whitelist elements per allow set, as nft prints them.
    pub allow: HashMap<String, BTreeSet<String>>,
    /// `None`: the chain is missing; `Some(false)`: it lacks our base hook.
    pub chain: Option<bool>,
    /// The chain holds exactly our rules, in order.
    pub rules_ok: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Kernel {
    Missing,
    Present(TableView),
}

/// The chain's policy, which decides what happens to packets no rule matched.
const POLICY: &str = "accept";

/// `(type, flags)` as declared to nft; `None` for a set that is not ours.
pub fn set_spec(name: &str) -> Option<(&'static str, &'static [&'static str])> {
    match name {
        "allow_v4" => Some(("ipv4_addr", &["interval"])),
        "allow_v6" => Some(("ipv6_addr", &["interval"])),
        n if n.starts_with("s4_") => Some(("ipv4_addr", &["timeout"])),
        n if n.starts_with("s6_") => Some(("ipv6_addr", &["interval", "timeout"])),
        _ => None,
    }
}

/// Every set the scopes need, allow sets first.
pub fn set_names(scopes: &[Scope]) -> Vec<String> {
    let mut names = vec![ALLOW_V4.to_string(), ALLOW_V6.to_string()];
    for scope in scopes {
        let (v4, v6) = scope.set_names();
        names.extend([v4, v6]);
    }
    names
}

fn declare_set(name: &str) -> String {
    let (kind, flags) = set_spec(name).expect("a name from set_names");
    format!(
        "add set {FAMILY} {TABLE} {name} {{ type {kind}; flags {}; }}",
        flags.join(", ")
    )
}

fn declare_chain() -> String {
    format!("add chain {FAMILY} {TABLE} {CHAIN} {{ type filter hook prerouting priority {PRIORITY}; policy {POLICY}; }}")
}

/// The chain's rules, in order: the machine itself and the whitelist return before any drop.
pub fn rules(scopes: &[Scope]) -> Vec<String> {
    let head = format!("add rule {FAMILY} {TABLE} {CHAIN}");
    let mut rules = vec![
        format!("{head} iifname \"lo\" return"),
        format!("{head} ip saddr @{ALLOW_V4} return"),
        format!("{head} ip6 saddr @{ALLOW_V6} return"),
    ];
    for scope in scopes {
        let (v4, v6) = scope.set_names();
        match scope {
            Scope::All => {
                rules.push(format!("{head} ip saddr @{v4} counter drop"));
                rules.push(format!("{head} ip6 saddr @{v6} counter drop"));
            }
            Scope::Ports { tcp, udp } => {
                for (proto, ports) in [("tcp", tcp.as_slice()), ("udp", udp.as_slice())] {
                    if ports.is_empty() {
                        continue;
                    }
                    let list = ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", ");
                    rules.push(format!(
                        "{head} {proto} dport {{ {list} }} ip saddr @{v4} counter drop"
                    ));
                    rules.push(format!(
                        "{head} {proto} dport {{ {list} }} ip6 saddr @{v6} counter drop"
                    ));
                }
            }
        }
    }
    rules
}

/// What one `match` of a generated rule must read back as: where it looks (`meta` key or
/// `payload` protocol and field), how it compares, and what it compares against.
type RuleMatch = (String, String, String, String, String);

/// A rule as its matches in order, and how it ends. Everything that decides whether a
/// packet matches or not has to be in here: a changed protocol, field, operator or default
/// policy is a changed firewall, even when the ports and the set name still look right.
type RuleSignature = (Vec<RuleMatch>, String);

fn rule_signatures(scopes: &[Scope]) -> Vec<RuleSignature> {
    let eq = |where_: &str, name: &str, field: &str, right: &str| {
        (
            where_.to_string(),
            name.to_string(),
            field.to_string(),
            "==".to_string(),
            right.to_string(),
        )
    };
    let mut signatures = vec![
        (vec![eq("meta", "iifname", "", "lo")], "return".to_string()),
        (
            vec![eq("payload", "ip", "saddr", "@allow_v4")],
            "return".to_string(),
        ),
        (
            vec![eq("payload", "ip6", "saddr", "@allow_v6")],
            "return".to_string(),
        ),
    ];
    for scope in scopes {
        let (v4, v6) = scope.set_names();
        match scope {
            Scope::All => {
                signatures.push((
                    vec![eq("payload", "ip", "saddr", &format!("@{v4}"))],
                    "drop".to_string(),
                ));
                signatures.push((
                    vec![eq("payload", "ip6", "saddr", &format!("@{v6}"))],
                    "drop".to_string(),
                ));
            }
            Scope::Ports { tcp, udp } => {
                for (proto, ports) in [("tcp", tcp.as_slice()), ("udp", udp.as_slice())] {
                    if ports.is_empty() {
                        continue;
                    }
                    let list = ports
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(",");
                    signatures.push((
                        vec![
                            eq("payload", proto, "dport", &list),
                            eq("payload", "ip", "saddr", &format!("@{v4}")),
                        ],
                        "drop".to_string(),
                    ));
                    signatures.push((
                        vec![
                            eq("payload", proto, "dport", &list),
                            eq("payload", "ip6", "saddr", &format!("@{v6}")),
                        ],
                        "drop".to_string(),
                    ));
                }
            }
        }
    }
    signatures
}

/// The ports a `dport` match compares against. nft prints a single port as a number,
/// several as `{"set": [80, 443]}`; both spell the same rule. Every element has to be a
/// port: a range (`{"range": [8080, 8090]}`) matches more than the configuration names.
fn dport_value(value: &Value) -> Option<Vec<u64>> {
    let items = match value {
        Value::Array(items) => items,
        Value::Object(map) => map.get("set")?.as_array()?,
        single => return single.as_u64().map(|port| vec![port]),
    };
    let mut ports: Vec<u64> = items.iter().map(Value::as_u64).collect::<Option<_>>()?;
    ports.sort_unstable();
    Some(ports)
}

fn rule_match(expr: &Value) -> Option<RuleMatch> {
    let matched = &expr["match"];
    let left = &matched["left"];
    let (where_, name, field) = match left.get("meta") {
        Some(meta) => (
            "meta".to_string(),
            meta["key"].as_str()?.to_string(),
            String::new(),
        ),
        None => (
            "payload".to_string(),
            left["payload"]["protocol"].as_str()?.to_string(),
            left["payload"]["field"].as_str()?.to_string(),
        ),
    };
    let right = match &matched["right"] {
        Value::String(text) => text.clone(),
        value => {
            let ports = dport_value(value)?;
            ports
                .iter()
                .map(u64::to_string)
                .collect::<Vec<_>>()
                .join(",")
        }
    };
    Some((
        where_,
        name,
        field,
        matched["op"].as_str()?.to_string(),
        right,
    ))
}

fn rule_signature(rule: &Value) -> Option<RuleSignature> {
    let mut matches = Vec::new();
    let mut verdict = None;
    for expr in rule["expr"].as_array()? {
        let (key, _) = expr.as_object()?.iter().next()?;
        match key.as_str() {
            "match" => matches.push(rule_match(expr)?),
            // The only non-matching expression this code writes.
            "counter" => {}
            "return" | "drop" => verdict = Some(key.clone()),
            // Anything else (`limit`, `log`, `queue`, ...) changes what the rule does.
            _ => return None,
        }
    }
    Some((matches, verdict?))
}

/// `addr` or `addr timeout 59s500ms`. Adding an element that exists renews it, and removes
/// its timeout when the ban became permanent.
pub fn element(key: Key, expires_at: Expiry, now: Ms) -> String {
    match expires_at {
        None => key.text(),
        Some(at) => format!(
            "{} timeout {}",
            key.text(),
            nft_timeout(at.saturating_sub(now).max(1))
        ),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Op {
    Add,
    /// The kernel has it, but timed while it is permanent now or with another end time.
    Renew,
    /// The kernel still has it although the state dropped it.
    Delete,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ElementOp {
    pub key: Key,
    pub op: Op,
    pub expiry: Expiry,
}

impl ElementOp {
    pub fn describe(&self) -> String {
        match self.op {
            Op::Add => format!(
                "{} is banned in the state but missing from the kernel",
                self.key.text()
            ),
            Op::Renew => format!(
                "{} ends at a different time in the kernel than in the state",
                self.key.text()
            ),
            Op::Delete => format!(
                "{} is still in the kernel but no longer banned in the state",
                self.key.text()
            ),
        }
    }
}

/// What has to change in one set for the kernel to match the state, both ways.
pub fn diff(
    kernel: &HashMap<Key, Expiry>,
    desired: &HashMap<Key, Expiry>,
    now: Ms,
) -> Vec<ElementOp> {
    let mut ops: Vec<ElementOp> = desired
        .iter()
        .filter(|(key, expiry)| kernel.get(*key).is_none_or(|have| !agrees(*have, **expiry)))
        .map(|(key, expiry)| ElementOp {
            key: *key,
            op: if kernel.contains_key(key) {
                Op::Renew
            } else {
                Op::Add
            },
            expiry: *expiry,
        })
        .collect();
    // What is about to run out is left to the kernel: deleting an element that vanished in
    // the meantime would fail the whole batch.
    ops.extend(
        kernel
            .iter()
            .filter(|(key, expiry)| {
                !desired.contains_key(*key) && expiry.is_none_or(|at| at > now + SLACK_MS)
            })
            .map(|(key, _)| ElementOp {
                key: *key,
                op: Op::Delete,
                expiry: None,
            }),
    );
    ops.sort_by_key(|op| (op.key, op.op));
    ops
}

/// The kernel agrees with the state when permanent matches permanent and the end times are
/// within the seconds nft truncates.
fn agrees(have: Expiry, want: Expiry) -> bool {
    match (have, want) {
        (None, None) => true,
        (Some(have), Some(want)) => have.abs_diff(want) <= SLACK_MS,
        _ => false,
    }
}

/// The element commands for the ops of `diff` in one set.
pub fn element_script(set: &str, ops: &[ElementOp], now: Ms) -> String {
    ops.iter()
        .map(|op| match op.op {
            Op::Add | Op::Renew => format!(
                "add element {FAMILY} {TABLE} {set} {{ {} }}",
                element(op.key, op.expiry, now)
            ),
            // What is about to run out is left to the kernel: deleting an element that
            // vanished in the meantime would fail the whole batch.
            Op::Delete => format!(
                "delete element {FAMILY} {TABLE} {set} {{ {} }}",
                op.key.text()
            ),
        })
        .collect::<Vec<_>>()
        .join("\n")
}

/// What each kernel set is believed to hold: per set name, address and end time.
pub type Believed = HashMap<String, HashMap<Key, Expiry>>;

/// The wanted bans laid out as the kernel holds them: every ban set of `scopes`, with the
/// addresses of its family (none yet for a set nothing was ever banned in).
pub fn by_name(scopes: &[Scope], wanted: &BTreeMap<&str, BTreeMap<Key, Expiry>>) -> Believed {
    let mut split: Believed = Believed::new();
    for scope in scopes {
        let (v4, v6) = scope.set_names();
        for (set, is_v6) in [(v4, false), (v6, true)] {
            let entries = wanted
                .get(scope.id().as_str())
                .into_iter()
                .flatten()
                .filter(|(key, _)| matches!(key, Key::V6 { .. }) == is_v6)
                .map(|(key, expiry)| (*key, *expiry));
            split.entry(set).or_default().extend(entries);
        }
    }
    split
}

/// Per scope: its id, and what has to change in its ipv4 and its ipv6 set for the kernel to
/// match `wanted`. Every scope is looked at, so a scope left without bans still loses the
/// elements it had. A scope id never reaches nft: only the set names derived from it do.
fn ops_for(
    kernel: &Believed,
    scopes: &[Scope],
    wanted: &BTreeMap<&str, BTreeMap<Key, Expiry>>,
    now: Ms,
) -> Vec<(String, String, Vec<ElementOp>)> {
    let mut ops = Vec::new();
    for scope in scopes {
        let (v4, v6) = scope.set_names();
        for (set, is_v6) in [(v4, false), (v6, true)] {
            let wanted: HashMap<Key, Expiry> = wanted
                .get(scope.id().as_str())
                .into_iter()
                .flatten()
                .filter(|(key, _)| matches!(key, Key::V6 { .. }) == is_v6)
                .map(|(key, expiry)| (*key, *expiry))
                .collect();
            let changes = diff(kernel.get(&set).unwrap_or(&HashMap::new()), &wanted, now);
            ops.push((scope.id(), set, changes));
        }
    }
    ops
}

/// The element commands for every scope, against what each set is believed to hold.
pub fn element_script_for(
    kernel: &Believed,
    scopes: &[Scope],
    wanted: &BTreeMap<&str, BTreeMap<Key, Expiry>>,
    now: Ms,
) -> String {
    let mut script = String::new();
    for (_, set, ops) in ops_for(kernel, scopes, wanted, now) {
        let lines = element_script(&set, &ops, now);
        if !lines.is_empty() {
            script.push_str(&lines);
            script.push('\n');
        }
    }
    script
}

/// `what differs (scope)`, for `status`.
pub fn differences(
    kernel: &Believed,
    scopes: &[Scope],
    wanted: &BTreeMap<&str, BTreeMap<Key, Expiry>>,
    now: Ms,
) -> Vec<String> {
    let mut lines = Vec::new();
    for (id, _, ops) in ops_for(kernel, scopes, wanted, now) {
        lines.extend(ops.iter().map(|op| format!("{} ({id})", op.describe())));
    }
    lines
}

/// Whitelist elements in the one spelling nft and the configuration share.
fn canonical<'a>(texts: impl IntoIterator<Item = &'a String>) -> BTreeSet<String> {
    texts
        .into_iter()
        .map(|text| Cidr::parse(text).map_or_else(|| text.clone(), |cidr| cidr.text()))
        .collect()
}

/// One atomic `nft -f -` batch that makes the table hold the `allow` whitelists and, per
/// set, the bans of `desired`, given what a read-back just saw. Empty when nothing has to
/// change: a missing object is added, a wrong one replaced, nothing else is touched.
pub fn converge_script(
    scopes: &[Scope],
    view: &TableView,
    desired: &BTreeMap<&str, BTreeMap<Key, Expiry>>,
    allow: (&[String], &[String]),
    now: Ms,
) -> String {
    let mut script = String::new();
    // Only a table the read-back did not see has to be created.
    if view.chain.is_none() {
        script.push_str(&format!("add table {FAMILY} {TABLE}\n"));
    }
    let names = set_names(scopes);
    let unused: Vec<&String> = view
        .sets
        .keys()
        .filter(|name| set_spec(name).is_some() && !names.contains(name))
        .collect();
    let set_changes = names
        .iter()
        .any(|name| view.sets.get(name).is_some_and(|seen| !seen.spec_ok))
        || !unused.is_empty();
    // A rule that still references a set keeps the kernel from deleting it: remove the
    // references first, then the sets, then put the rules back.
    let flush =
        view.chain.is_some() && (!view.rules_ok || view.chain == Some(false) || set_changes);
    if flush {
        script.push_str(&format!("flush chain {FAMILY} {TABLE} {CHAIN}\n"));
    }
    if view.chain == Some(false) {
        script.push_str(&format!("delete chain {FAMILY} {TABLE} {CHAIN}\n"));
    }
    for name in &names {
        match view.sets.get(name) {
            Some(seen) if seen.spec_ok => {}
            Some(_) => {
                script.push_str(&format!("delete set {FAMILY} {TABLE} {name}\n"));
                script.push_str(&declare_set(name));
                script.push('\n');
            }
            None => {
                script.push_str(&declare_set(name));
                script.push('\n');
            }
        }
    }
    // A set no scope uses any more goes away together with its leftover elements.
    for name in unused {
        script.push_str(&format!("delete set {FAMILY} {TABLE} {name}\n"));
    }
    match view.chain {
        Some(true) => {}
        Some(false) => {
            script.push_str(&declare_chain());
            script.push('\n');
        }
        None => {
            script.push_str(&declare_chain());
            script.push('\n');
        }
    }
    if flush || view.chain.is_none() {
        for rule in rules(scopes) {
            script.push_str(&rule);
            script.push('\n');
        }
    }
    for (name, wanted) in [(ALLOW_V4, allow.0), (ALLOW_V6, allow.1)] {
        let wanted = canonical(wanted);
        let have = view.allow.get(name).map(canonical).unwrap_or_default();
        if have == wanted {
            continue;
        }
        script.push_str(&format!("flush set {FAMILY} {TABLE} {name}\n"));
        if !wanted.is_empty() {
            script.push_str(&format!(
                "add element {FAMILY} {TABLE} {name} {{ {} }}\n",
                wanted
                    .iter()
                    .map(String::as_str)
                    .collect::<Vec<_>>()
                    .join(", ")
            ));
        }
    }
    // A set (re)created above starts empty, and its read-back is not looked at.
    let kernel: Believed = view
        .sets
        .iter()
        .filter(|(name, seen)| names.contains(name) && seen.spec_ok)
        .map(|(name, seen)| (name.clone(), seen.elements.clone()))
        .collect();
    script.push_str(&element_script_for(&kernel, scopes, desired, now));
    script
}

/// Reads `nft -j list table inet rustsentinel` output. `now` anchors the remaining seconds nft
/// reports to an absolute time.
pub fn parse_table(json: &[u8], scopes: &[Scope], now: Ms) -> Result<TableView, FwError> {
    let value: Value = serde_json::from_slice(json)
        .map_err(|e| FwError::Permanent(format!("nft -j list table printed invalid JSON: {e}")))?;
    let items = value["nftables"]
        .as_array()
        .ok_or_else(|| FwError::Permanent("nft -j list table printed no table list".into()))?;
    let unreadable = |what: &str| {
        FwError::Permanent(format!(
            "nft -j list table printed an element rustsentinel cannot read ({what})"
        ))
    };
    let mut view = TableView::default();
    let mut signatures = Vec::new();
    for item in items {
        if let Some(set) = item.get("set") {
            let name = set["name"].as_str().unwrap_or_default();
            if set_spec(name).is_none() {
                continue;
            }
            let flags: Vec<&str> = set["flags"]
                .as_array()
                .map(|flags| flags.iter().filter_map(Value::as_str).collect())
                .unwrap_or_default();
            let spec_ok = set_spec(name).is_some_and(|(kind, want)| {
                set["type"] == kind
                    && want.iter().all(|flag| flags.contains(flag))
                    && flags.iter().all(|flag| want.contains(flag))
            });
            let mut seen = SetView {
                spec_ok,
                ..SetView::default()
            };
            for element in set["elem"].as_array().into_iter().flatten() {
                let text = element_text(element).ok_or_else(|| unreadable("address"))?;
                if name == ALLOW_V4 || name == ALLOW_V6 {
                    view.allow.entry(name.to_string()).or_default().insert(text);
                    continue;
                }
                // nft nests timed elements differently across versions.
                let key = Key::parse(&text).ok_or_else(|| unreadable("address"))?;
                let inner = element.get("elem").unwrap_or(element);
                let seconds = inner
                    .get("expires")
                    .or_else(|| element.get("expires"))
                    .map(|value| value.as_u64().ok_or_else(|| unreadable("time")))
                    .transpose()?;
                let timed = inner
                    .get("timeout")
                    .or_else(|| element.get("timeout"))
                    .is_some();
                let expiry = match (timed, seconds) {
                    (false, None) => None,
                    (true, Some(seconds)) => Some(now.saturating_add(seconds.saturating_mul(1000))),
                    _ => return Err(unreadable("time")),
                };
                seen.elements.insert(key, expiry);
            }
            view.sets.insert(name.to_string(), seen);
        }
        if let Some(chain) = item.get("chain").filter(|chain| chain["name"] == CHAIN) {
            view.chain = Some(
                chain["type"] == "filter"
                    && chain["hook"] == "prerouting"
                    && chain["prio"] == PRIORITY
                    && chain["policy"] == POLICY,
            );
        }
        if let Some(rule) = item.get("rule").filter(|rule| rule["chain"] == CHAIN) {
            signatures.push(rule_signature(rule));
        }
    }
    view.rules_ok = view.chain == Some(true)
        && signatures.into_iter().collect::<Option<Vec<_>>>() == Some(rule_signatures(scopes));
    Ok(view)
}

/// The address (or `addr/len`) of one element as nft prints it, whatever its JSON shape.
fn element_text(item: &Value) -> Option<String> {
    match item {
        Value::String(text) => Some(text.clone()),
        Value::Object(_) => {
            let inner = item.get("elem").unwrap_or(item);
            match inner.get("val").unwrap_or(inner) {
                Value::String(text) => Some(text.clone()),
                other if other["prefix"].is_object() => Some(format!(
                    "{}/{}",
                    other["prefix"]["addr"].as_str()?,
                    other["prefix"]["len"].as_u64()?
                )),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Why nft failed, from its exit code and stderr.
fn classify(code: Option<i32>, stderr: &str) -> FwError {
    let mut lines = stderr.lines().filter(|line| line.contains("Error"));
    let first = lines.next().map_or_else(String::new, |line| {
        line.trim_start_matches("/dev/stdin:").trim().to_string()
    });
    let reason = match (first.is_empty(), lines.next_back()) {
        (true, _) => format!(
            "exit status {}",
            code.map_or("signal".to_string(), |code| code.to_string())
        ),
        (false, None) => first,
        (false, Some(last)) => format!("{first} ({last})"),
    };
    if code.is_none() || stderr.contains("Resource temporarily unavailable") {
        FwError::Transient(reason)
    } else {
        FwError::Permanent(reason)
    }
}

/// Talks to nft on behalf of the one process that holds the writer lock.
#[derive(Debug, Clone)]
pub struct Firewall {
    nft: PathBuf,
}

impl Firewall {
    pub fn new(nft: PathBuf) -> Self {
        Firewall { nft }
    }

    fn run(&self, args: &[&str], stdin: Option<&str>) -> Result<Vec<u8>, FwError> {
        let mut command = Command::new(&self.nft);
        command
            .args(args)
            // A predictable environment; nft finds modprobe through PATH.
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(if stdin.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        let mut child = command.spawn().map_err(|e| match e.kind() {
            ErrorKind::NotFound => FwError::Permanent(format!("{} not found", self.nft.display())),
            _ => FwError::Permanent(format!("cannot run {}: {e}", self.nft.display())),
        })?;
        if let Some(script) = stdin {
            // A refusal to read the script shows up in the exit status; nothing to do here.
            if let Some(mut pipe) = child.stdin.take() {
                let _ = pipe.write_all(script.as_bytes());
            }
        }
        // A wedged netlink call must not freeze the single writer for good.
        let pid = child.id();
        let (done, waited) = mpsc::channel();
        thread::spawn(move || {
            let _ = done.send(child.wait_with_output());
        });
        let output = match waited.recv_timeout(NFT_TIMEOUT) {
            Ok(Ok(output)) => output,
            Ok(Err(e)) => {
                return Err(FwError::Transient(format!(
                    "nft could not be waited for: {e}"
                )))
            }
            Err(_) => {
                if let Some(pid) =
                    rustix::process::Pid::from_raw(i32::try_from(pid).unwrap_or(i32::MAX))
                {
                    let _ = rustix::process::kill_process(pid, rustix::process::Signal::KILL);
                }
                return Err(FwError::Transient(format!(
                    "nft {} did not finish within {}s and was killed",
                    args.join(" "),
                    NFT_TIMEOUT.as_secs()
                )));
            }
        };
        if output.status.success() {
            return Ok(output.stdout);
        }
        Err(classify(
            output.status.code(),
            &String::from_utf8_lossy(&output.stderr),
        ))
    }

    /// The table as the kernel holds it right now.
    pub fn list(&self, scopes: &[Scope]) -> Result<Kernel, FwError> {
        // Query our table directly instead of `list tables`: nftables 1.0.x caches
        // every unrelated table's sets on `list tables`, stalling behind large blocklists.
        let now = now_ms();
        match self.run(&["-j", "list", "table", FAMILY, TABLE], None) {
            Ok(stdout) => parse_table(&stdout, scopes, now).map(Kernel::Present),
            Err(FwError::Permanent(msg)) if msg.contains("No such file or directory") => {
                Ok(Kernel::Missing)
            }
            Err(err) => Err(err),
        }
    }

    /// Applies one script; nft takes it whole or not at all.
    pub fn apply(&self, script: &str) -> Result<(), FwError> {
        // A busy nftables transaction (EBUSY) clears within moments: a few quick retries,
        // then it is a failure like any other.
        for attempt in 0..3 {
            match self.run(&["-f", "-"], Some(script)) {
                Ok(_) => return Ok(()),
                Err(FwError::Transient(_)) if attempt < 2 => {
                    thread::sleep(Duration::from_millis(20 * (attempt + 1)))
                }
                Err(error) => return Err(error),
            }
        }
        unreachable!("the last attempt returns")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NOW: Ms = 100_000_000;

    fn key(text: &str) -> Key {
        Key::parse(text).unwrap()
    }

    fn map(pairs: &[(&str, Expiry)]) -> HashMap<Key, Expiry> {
        pairs
            .iter()
            .map(|(text, expiry)| (key(text), *expiry))
            .collect()
    }

    #[test]
    fn rules_return_for_the_host_and_the_whitelist_before_any_drop() {
        let scopes = [Scope::All, Scope::ports(vec![443, 80]).unwrap()];
        assert_eq!(
            rules(&scopes),
            [
                "add rule inet rustsentinel prerouting iifname \"lo\" return",
                "add rule inet rustsentinel prerouting ip saddr @allow_v4 return",
                "add rule inet rustsentinel prerouting ip6 saddr @allow_v6 return",
                "add rule inet rustsentinel prerouting ip saddr @s4_all counter drop",
                "add rule inet rustsentinel prerouting ip6 saddr @s6_all counter drop",
                "add rule inet rustsentinel prerouting tcp dport { 80, 443 } ip saddr @s4_80_443 counter drop",
                "add rule inet rustsentinel prerouting tcp dport { 80, 443 } ip6 saddr @s6_80_443 counter drop",
            ]
        );
        for name in set_names(&scopes) {
            assert!(set_spec(&name).is_some());
        }
        assert_eq!(set_spec("jail; drop"), None);
        assert_eq!(element(key("10.0.0.1"), None, NOW), "10.0.0.1");
        assert_eq!(
            element(key("fd00:200:99::/64"), Some(NOW + 59_500), NOW),
            "fd00:200:99::/64 timeout 59s500ms"
        );
        assert_eq!(
            element(key("10.0.0.1"), Some(NOW - 5), NOW),
            "10.0.0.1 timeout 1ms"
        );
    }

    fn diff(kernel: &HashMap<Key, Expiry>, desired: &HashMap<Key, Expiry>) -> Vec<ElementOp> {
        super::diff(kernel, desired, NOW)
    }

    #[test]
    fn diff_goes_both_ways_and_tolerates_truncated_seconds() {
        let kernel = map(&[
            ("10.0.0.1", Some(NOW + 60_000)),
            ("10.0.0.2", Some(NOW + 60_000)),
            ("10.0.0.3", Some(NOW + 15_000)),
            ("10.0.0.5", None),
            ("10.0.0.6", Some(NOW + 30_000)),
        ]);
        let desired = map(&[
            ("10.0.0.1", Some(NOW + 61_500)),
            ("10.0.0.3", Some(NOW + 15_000)),
            ("10.0.0.4", None),
            ("10.0.0.5", Some(NOW + 90_000)),
            ("10.0.0.7", Some(NOW + 30_000)),
        ]);
        let ops = diff(&kernel, &desired);
        assert_eq!(
            ops.iter()
                .map(|op| (op.key.text(), op.op))
                .collect::<Vec<_>>(),
            [
                ("10.0.0.2".to_string(), Op::Delete),
                ("10.0.0.4".to_string(), Op::Add),
                ("10.0.0.5".to_string(), Op::Renew),
                ("10.0.0.6".to_string(), Op::Delete),
                ("10.0.0.7".to_string(), Op::Add)
            ]
        );
        assert_eq!(
            element_script("s4_all", &ops, NOW),
            "delete element inet rustsentinel s4_all { 10.0.0.2 }\nadd element inet rustsentinel s4_all { 10.0.0.4 }\nadd element inet rustsentinel s4_all { 10.0.0.5 timeout 90s }\ndelete element inet rustsentinel s4_all { 10.0.0.6 }\nadd element inet rustsentinel s4_all { 10.0.0.7 timeout 30s }"
        );
        assert_eq!(
            ElementOp {
                key: key("10.0.0.2"),
                op: Op::Delete,
                expiry: None
            }
            .describe(),
            "10.0.0.2 is still in the kernel but no longer banned in the state"
        );
        // A few seconds of truncation are no reason to touch the kernel.
        assert_eq!(
            diff(
                &map(&[("10.0.0.1", Some(NOW + 60_000))]),
                &map(&[("10.0.0.1", Some(NOW + 62_000))])
            ),
            []
        );
        assert_eq!(
            diff(&map(&[("10.0.0.1", None)]), &map(&[("10.0.0.1", None)])),
            []
        );
        assert_eq!(
            diff(
                &map(&[("10.0.0.1", None)]),
                &map(&[("10.0.0.1", Some(NOW + 60_000))])
            ),
            [ElementOp {
                key: key("10.0.0.1"),
                op: Op::Renew,
                expiry: Some(NOW + 60_000)
            }]
        );
        // A stale element about to run out is left to the kernel instead of being deleted.
        let stale = map(&[
            ("10.0.0.1", Some(NOW + 1_000)),
            ("10.0.0.2", Some(NOW + 60_000)),
            ("10.0.0.3", None),
        ]);
        assert_eq!(
            super::diff(&stale, &HashMap::new(), NOW)
                .iter()
                .map(|op| op.key.text())
                .collect::<Vec<_>>(),
            ["10.0.0.2", "10.0.0.3"]
        );
    }

    /// Output of `nft -j list table inet rustsentinel` from nftables 1.1.3.
    const LISTED: &str = r#"{"nftables":[{"metainfo":{"version":"1.1.3","json_schema_version":1}},{"table":{"family":"inet","name":"rustsentinel","handle":2}},{"chain":{"family":"inet","table":"rustsentinel","name":"prerouting","handle":1,"type":"filter","hook":"prerouting","prio":-110,"policy":"accept"}},{"set":{"family":"inet","name":"allow_v4","table":"rustsentinel","type":"ipv4_addr","handle":2,"flags":["interval"],"elem":["10.1.2.3",{"prefix":{"addr":"127.0.0.0","len":8}}]}},{"set":{"family":"inet","name":"allow_v6","table":"rustsentinel","type":"ipv6_addr","handle":3,"flags":["interval"],"elem":["::1"]}},{"set":{"family":"inet","name":"s4_all","table":"rustsentinel","type":"ipv4_addr","handle":4,"flags":["timeout"],"elem":[{"elem":{"val":"10.200.99.9","timeout":90,"expires":89}},"10.200.99.50"]}},{"set":{"family":"inet","name":"s6_all","table":"rustsentinel","type":"ipv6_addr","handle":5,"flags":["interval","timeout"],"elem":[{"elem":{"val":{"prefix":{"addr":"fd00:200:99::","len":64}},"timeout":20,"expires":19}},{"prefix":{"addr":"2001:db8::","len":64}}]}},{"set":{"family":"inet","name":"s4_8080","table":"rustsentinel","type":"ipv4_addr","handle":6,"flags":["timeout"]}},{"set":{"family":"inet","name":"s6_8080","table":"rustsentinel","type":"ipv6_addr","handle":7,"flags":["interval","timeout"]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":7,"expr":[{"match":{"op":"==","left":{"meta":{"key":"iifname"}},"right":"lo"}},{"return":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":8,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@allow_v4"}},{"return":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":9,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@allow_v6"}},{"return":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":10,"expr":[{"counter":{"packets":5,"bytes":300}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_all"}},{"drop":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":11,"expr":[{"counter":{"packets":0,"bytes":0}},{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@s6_all"}},{"drop":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":12,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"counter":{"packets":0,"bytes":0}},{"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_8080"}},{"drop":null}]}},{"rule":{"family":"inet","table":"rustsentinel","chain":"prerouting","handle":13,"expr":[{"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":8080}},{"counter":{"packets":0,"bytes":0}},{"match":{"op":"==","left":{"payload":{"protocol":"ip6","field":"saddr"}},"right":"@s6_8080"}},{"drop":null}]}}]}"#;

    /// What the state wants, keyed by scope id: both address families of the `all` scope.
    fn desired() -> BTreeMap<&'static str, BTreeMap<Key, Expiry>> {
        BTreeMap::from([(
            "all",
            map(&[
                ("10.200.99.9", Some(NOW + 89_000)),
                ("10.200.99.50", None),
                ("fd00:200:99::/64", Some(NOW + 19_000)),
                ("2001:db8::/64", None),
            ])
            .into_iter()
            .collect(),
        )])
    }

    fn listed(scopes: &[Scope]) -> TableView {
        parse_table(LISTED.as_bytes(), scopes, NOW).unwrap()
    }

    #[test]
    fn read_back_recognises_our_structure_and_elements() {
        let scopes = [Scope::All, Scope::ports(vec![8080]).unwrap()];
        let view = listed(&scopes);
        assert_eq!(view.chain, Some(true));
        assert!(view.rules_ok);
        let allow_v4: BTreeSet<String> = ["10.1.2.3".to_string(), "127.0.0.0/8".to_string()]
            .into_iter()
            .collect();
        assert_eq!(view.allow["allow_v4"], allow_v4);
        assert_eq!(view.sets["s4_all"].elements[&key("10.200.99.50")], None);
        assert_eq!(
            view.sets["s4_all"].elements[&key("10.200.99.9")],
            Some(NOW + 89_000)
        );
        assert_eq!(view.sets["s6_all"].elements[&key("2001:db8::/64")], None);
        assert_eq!(
            view.sets["s6_all"].elements[&key("fd00:200:99::/64")],
            Some(NOW + 19_000)
        );
        // In sync (a /128 whitelist entry reads back as the bare address): nothing to send.
        let allow = (
            vec!["127.0.0.0/8".to_string(), "10.1.2.3".to_string()],
            vec!["::1/128".to_string()],
        );
        assert_eq!(
            converge_script(&scopes, &view, &desired(), (&allow.0, &allow.1), NOW),
            ""
        );
        // Rules of another layout are noticed, not assumed.
        assert!(!listed(&[Scope::All]).rules_ok);
        // The chain's default policy decides what happens to packets no rule matched.
        let dropped = LISTED.replace("\"policy\":\"accept\"", "\"policy\":\"drop\"");
        assert_eq!(
            parse_table(dropped.as_bytes(), &scopes, NOW).unwrap().chain,
            Some(false)
        );
        // A changed operator or protocol is a changed rule, not ours.
        let flipped = LISTED.replace(
            r#""op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_all""#,
            r#""op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_all""#,
        );
        assert!(
            !parse_table(flipped.as_bytes(), &scopes, NOW)
                .unwrap()
                .rules_ok
        );
        let udp = LISTED.replace(
            r#""protocol":"tcp","field":"dport""#,
            r#""protocol":"udp","field":"dport""#,
        );
        assert!(!parse_table(udp.as_bytes(), &scopes, NOW).unwrap().rules_ok);
        // An expression this code never writes (a rate limit) changes what the rule does.
        let limited = LISTED.replace(
            r#"{"drop":null}"#,
            r#"{"limit":{"rate":1,"per":"second"}},{"drop":null}"#,
        );
        assert!(
            !parse_table(limited.as_bytes(), &scopes, NOW)
                .unwrap()
                .rules_ok
        );
        // A port range next to the expected port matches more traffic than the configuration
        // names, even though the port the rule was generated for is still in the set.
        let ranged = LISTED.replace(
            r#""field":"dport"}},"right":8080"#,
            r#""field":"dport"}},"right":{"set":[8080,{"range":[8081,8090]}]}"#,
        );
        assert!(
            !parse_table(ranged.as_bytes(), &scopes, NOW)
                .unwrap()
                .rules_ok
        );
    }

    #[test]
    fn tcp_and_udp_port_scopes_share_sets_and_verify_both_protocols() {
        let scope = Scope::tcp_udp(vec![80, 443], vec![443]).unwrap();
        let generated = rules(std::slice::from_ref(&scope));
        assert!(generated
            .contains(&"add rule inet rustsentinel prerouting tcp dport { 80, 443 } ip saddr @s4_80_443_u443 counter drop".to_string()));
        assert!(generated
            .contains(&"add rule inet rustsentinel prerouting tcp dport { 80, 443 } ip6 saddr @s6_80_443_u443 counter drop".to_string()));
        assert!(generated
            .contains(&"add rule inet rustsentinel prerouting udp dport { 443 } ip saddr @s4_80_443_u443 counter drop".to_string()));
        assert!(generated
            .contains(&"add rule inet rustsentinel prerouting udp dport { 443 } ip6 saddr @s6_80_443_u443 counter drop".to_string()));
        let sigs = rule_signatures(std::slice::from_ref(&scope));
        let udp_rule: Value = serde_json::from_str(
            r#"{"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"udp","field":"dport"}},"right":443}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_80_443_u443"}},
                {"counter":null},
                {"drop":null}
            ]}"#,
        )
        .unwrap();
        assert!(sigs.contains(&rule_signature(&udp_rule).unwrap()));
        // A pure UDP scope creates only UDP rules and uses the `u` set prefix.
        let udp_only = Scope::udp_ports(vec![443]).unwrap();
        let udp_rules = rules(&[udp_only]);
        assert!(udp_rules.iter().all(|r| !r.contains("tcp dport")));
        assert!(udp_rules
            .contains(&"add rule inet rustsentinel prerouting udp dport { 443 } ip saddr @s4_u443 counter drop".to_string()));
    }

    #[test]
    fn a_multi_port_dport_rule_reads_the_anonymous_set() {
        let rule: Value = serde_json::from_str(
            r#"{"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[443,80]}}},
                {"match":{"op":"==","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_80_443"}},
                {"counter":null},
                {"drop":null}
            ]}"#,
        )
        .unwrap();
        assert_eq!(
            rule_signature(&rule),
            Some((
                vec![
                    (
                        "payload".into(),
                        "tcp".into(),
                        "dport".into(),
                        "==".into(),
                        "80,443".into()
                    ),
                    (
                        "payload".into(),
                        "ip".into(),
                        "saddr".into(),
                        "==".into(),
                        "@s4_80_443".into()
                    ),
                ],
                "drop".into()
            ))
        );
        let single: Value = serde_json::from_str(
            r#"{"expr":[{"match":{"left":{"payload":{"field":"dport"}},"right":8080}},{"drop":null}]}"#,
        )
        .unwrap();
        assert_eq!(
            rule_signature(&single),
            None,
            "a match without protocol or meta cannot be compared, so the rule is never ours"
        );
        // A range in the set matches more ports than the configuration names: never ours.
        let ranged: Value = serde_json::from_str(
            r#"{"expr":[
                {"match":{"op":"==","left":{"payload":{"protocol":"tcp","field":"dport"}},"right":{"set":[80,{"range":[8080,8090]}]}}},
                {"drop":null}
            ]}"#,
        )
        .unwrap();
        assert_eq!(rule_signature(&ranged), None);
        // A different operator or protocol is a different rule, not the same one.
        let with_ne = serde_json::from_str(
            r#"{"expr":[{"match":{"op":"!=","left":{"payload":{"protocol":"ip","field":"saddr"}},"right":"@s4_all"}},{"drop":null}]}"#,
        )
        .unwrap();
        assert_eq!(
            rule_signature(&with_ne),
            Some((
                vec![(
                    "payload".into(),
                    "ip".into(),
                    "saddr".into(),
                    "!=".into(),
                    "@s4_all".into()
                )],
                "drop".into()
            ))
        );
    }

    #[test]
    fn converge_replaces_what_is_wrong_and_leaves_the_rest() {
        let scopes = [Scope::All, Scope::ports(vec![8080]).unwrap()];
        let allow = (
            vec!["127.0.0.0/8".to_string(), "10.1.2.3".to_string()],
            vec!["::1/128".to_string()],
        );
        let mut damaged = listed(&scopes);
        damaged.rules_ok = false;
        damaged.chain = Some(false);
        damaged.sets.insert(
            "s4_8080".into(),
            SetView {
                spec_ok: false,
                ..SetView::default()
            },
        );
        damaged.sets.insert("s4_80_443".into(), SetView::default());
        let script = converge_script(&scopes, &damaged, &desired(), (&allow.0, &allow.1), NOW);
        let flush = script
            .find("flush chain inet rustsentinel prerouting\n")
            .expect("the chain is flushed first");
        let del_chain = script
            .find("delete chain inet rustsentinel prerouting\n")
            .expect("the wrong chain is replaced");
        let del_set = script
            .find("delete set inet rustsentinel s4_8080\n")
            .expect("the wrong set is replaced");
        assert!(flush < del_chain && flush < del_set, "{script}");
        assert!(script
            .contains("add set inet rustsentinel s4_8080 { type ipv4_addr; flags timeout; }\n"));
        assert!(script.contains("delete set inet rustsentinel s4_80_443\n"));
        assert!(script.contains("add chain inet rustsentinel prerouting { type filter hook prerouting priority -110; policy accept; }\n"));
        assert!(!script.contains("add element inet rustsentinel s4_all"));
        assert!(!script.contains("flush set inet rustsentinel allow_v"));
    }

    #[test]
    fn a_removed_or_replaced_set_never_keeps_its_rules_referencing_it() {
        let allow = (vec!["127.0.0.0/8".to_string()], vec!["::1/128".to_string()]);
        // A set no scope uses any more.
        let scopes = [Scope::All];
        let mut view = listed(&scopes);
        view.rules_ok = false;
        view.sets.insert("s4_8080".into(), SetView::default());
        let script = converge_script(&scopes, &view, &desired(), (&allow.0, &allow.1), NOW);
        let flush = script.find("flush chain").expect("flush first");
        let delete = script
            .find("delete set inet rustsentinel s4_8080\n")
            .expect("the unused set is removed");
        assert!(flush < delete, "{script}");
        // A set the scopes still use, but with the wrong spec.
        let scopes = [Scope::All, Scope::ports(vec![8080]).unwrap()];
        let mut view = listed(&scopes);
        view.rules_ok = true;
        view.sets.insert(
            "s4_8080".into(),
            SetView {
                spec_ok: false,
                ..SetView::default()
            },
        );
        let script = converge_script(&scopes, &view, &desired(), (&allow.0, &allow.1), NOW);
        let flush = script.find("flush chain").expect("flush first");
        let delete = script
            .find("delete set inet rustsentinel s4_8080\n")
            .expect("the wrong set is replaced");
        assert!(flush < delete, "{script}");
    }

    #[test]
    fn a_port_scope_reaches_nft_only_as_its_derived_set_names() {
        let scopes = [Scope::All, Scope::ports(vec![80, 443]).unwrap()];
        let wanted = BTreeMap::from([
            ("all", map(&[("10.200.99.50", None)]).into_iter().collect()),
            (
                "tcp:80,443",
                map(&[
                    ("198.51.100.7", Some(NOW + 30_000)),
                    ("2001:db8:9::/64", None),
                ])
                .into_iter()
                .collect(),
            ),
        ]);
        let allow = (vec!["127.0.0.0/8".to_string()], vec!["::1/128".to_string()]);
        let script = converge_script(
            &scopes,
            &listed(&scopes),
            &wanted,
            (&allow.0, &allow.1),
            NOW,
        );
        assert!(
            script.contains("add element inet rustsentinel s4_80_443 { 198.51.100.7 timeout 30s }")
        );
        assert!(script.contains("add element inet rustsentinel s6_80_443 { 2001:db8:9::/64 }"));
        assert!(script.contains("delete element inet rustsentinel s4_all { 10.200.99.9 }"));
        assert!(script.contains("delete element inet rustsentinel s6_all { fd00:200:99::/64 }"));
        // The scope id itself is never a set name, and an id that is no scope is ignored.
        assert!(!script.contains(" rustsentinel all ") && !script.contains("tcp:"));
        let (kernel, mut wanted) = (by_name(&scopes, &wanted), wanted.clone());
        let _unknown = wanted.insert("jail; drop", BTreeMap::new());
        assert!(differences(&kernel, &scopes, &wanted, NOW).is_empty());
    }

    #[test]
    fn a_scope_left_without_bans_loses_its_kernel_elements() {
        let scopes = [Scope::All];
        let kernel: Believed = HashMap::from([(
            "s4_all".to_string(),
            map(&[("10.0.0.1", Some(NOW + 60_000))]),
        )]);
        let wanted = BTreeMap::from([(
            "all",
            map(&[("10.0.0.1", Some(NOW + 60_000))])
                .into_iter()
                .collect(),
        )]);
        assert_eq!(element_script_for(&kernel, &scopes, &wanted, NOW), "");
        // The last ban of a scope was lifted: its element has to go, although nothing is wanted.
        assert_eq!(
            element_script_for(&kernel, &scopes, &BTreeMap::new(), NOW),
            "delete element inet rustsentinel s4_all { 10.0.0.1 }\n"
        );
        assert_eq!(
            differences(&kernel, &scopes, &BTreeMap::new(), NOW),
            ["10.0.0.1 is still in the kernel but no longer banned in the state (all)"]
        );
        // What a commit believes afterwards: every set still known, none filled.
        let believed = by_name(&scopes, &BTreeMap::new());
        let mut sets: Vec<&String> = believed.keys().collect();
        sets.sort();
        assert_eq!(sets, ["s4_all", "s6_all"]);
    }

    #[test]
    fn a_missing_table_is_rebuilt_with_its_bans_in_one_batch() {
        let scopes = [Scope::All];
        let script = converge_script(
            &scopes,
            &TableView::default(),
            &desired(),
            (&["127.0.0.0/8".to_string()], &["::1/128".to_string()]),
            NOW,
        );
        let lines: Vec<&str> = script.lines().collect();
        assert_eq!(lines.len(), 19);
        assert_eq!(lines[0], "add table inet rustsentinel");
        assert!(lines[1]
            .starts_with("add set inet rustsentinel allow_v4 { type ipv4_addr; flags interval; }"));
        assert!(lines.contains(&"add chain inet rustsentinel prerouting { type filter hook prerouting priority -110; policy accept; }"));
        assert!(lines.contains(&"add element inet rustsentinel allow_v4 { 127.0.0.0/8 }"));
        assert!(lines.contains(&"add element inet rustsentinel allow_v6 { ::1 }"));
        assert!(lines.contains(&"add element inet rustsentinel s4_all { 10.200.99.9 timeout 89s }"));
        assert!(lines.contains(&"add element inet rustsentinel s4_all { 10.200.99.50 }"));
        assert!(lines
            .contains(&"add element inet rustsentinel s6_all { fd00:200:99::/64 timeout 19s }"));
        assert!(lines.contains(&"add element inet rustsentinel s6_all { 2001:db8::/64 }"));
    }

    #[test]
    fn a_changed_whitelist_replaces_the_old_one_in_the_batch() {
        let scopes = [Scope::All, Scope::ports(vec![8080]).unwrap()];
        let mut view = listed(&scopes);
        view.rules_ok = true;
        let script = converge_script(
            &scopes,
            &view,
            &desired(),
            (&["127.0.0.0/8".to_string(), "10.0.0.0/8".to_string()], &[]),
            NOW,
        );
        assert_eq!(script, "flush set inet rustsentinel allow_v4\nadd element inet rustsentinel allow_v4 { 10.0.0.0/8, 127.0.0.0/8 }\nflush set inet rustsentinel allow_v6\n");
    }

    #[test]
    fn read_back_names_what_it_cannot_parse() {
        let no_time = LISTED.replace(r#""timeout":90,"expires":89}"#, r#""timeout":90}"#);
        assert!(parse_table(no_time.as_bytes(), &[Scope::All], NOW)
            .unwrap_err()
            .to_string()
            .contains("cannot read (time)"));
        let no_address = LISTED.replace(r#""val":"10.200.99.9""#, r#""val":"not-an-address""#);
        assert!(parse_table(no_address.as_bytes(), &[Scope::All], NOW)
            .unwrap_err()
            .to_string()
            .contains("cannot read (address)"));
        assert!(parse_table(b"{}".as_slice(), &[Scope::All], NOW).is_err());
    }

    #[test]
    fn nft_failures_split_into_retry_and_fix_it() {
        assert_eq!(
            classify(Some(1), ""),
            FwError::Permanent("exit status 1".into())
        );
        let denied = "/dev/stdin:1:1-9: Error: Could not process rule: Operation not permitted\nError: Could not process rule: Operation not permitted\n";
        assert_eq!(classify(Some(1), denied), FwError::Permanent("1:1-9: Error: Could not process rule: Operation not permitted (Error: Could not process rule: Operation not permitted)".into()));
        assert!(matches!(classify(None, "killed"), FwError::Transient(_)));
        assert!(matches!(
            classify(
                Some(1),
                "Error: Could not process rule: Resource temporarily unavailable"
            ),
            FwError::Transient(_)
        ));
    }

    #[test]
    fn list_queries_owned_table_directly_and_classifies_missing_vs_errors() {
        use std::os::unix::fs::PermissionsExt;

        let dir = std::env::temp_dir().join(format!("rustsentinel-fw-list-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let write_stub = |name: &str, body: &str| {
            let path = dir.join(name);
            std::fs::write(&path, body).unwrap();
            let mut perms = std::fs::metadata(&path).unwrap().permissions();
            perms.set_mode(0o755);
            std::fs::set_permissions(&path, perms).unwrap();
            path
        };

        let listed_path = dir.join("listed.json");
        std::fs::write(&listed_path, LISTED).unwrap();
        let present_stub = write_stub(
            "nft-present",
            &format!(
                "#!/bin/sh\n[ \"$*\" = \"-j list table inet rustsentinel\" ] || exit 99\ncat \"{}\"\n",
                listed_path.display()
            ),
        );
        let missing_stub = write_stub(
            "nft-missing",
            "#!/bin/sh\n[ \"$*\" = \"-j list table inet rustsentinel\" ] || exit 99\necho 'Error: No such file or directory' >&2\nexit 1\n",
        );
        let denied_stub = write_stub(
            "nft-denied",
            "#!/bin/sh\n[ \"$*\" = \"-j list table inet rustsentinel\" ] || exit 99\necho 'Error: Could not process rule: Operation not permitted' >&2\nexit 1\n",
        );

        let scopes = [Scope::All, Scope::ports(vec![8080]).unwrap()];
        assert!(matches!(
            Firewall::new(present_stub).list(&scopes).unwrap(),
            Kernel::Present(_)
        ));
        assert!(matches!(
            Firewall::new(missing_stub).list(&scopes).unwrap(),
            Kernel::Missing
        ));
        assert!(matches!(
            Firewall::new(denied_stub).list(&scopes),
            Err(FwError::Permanent(_))
        ));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
