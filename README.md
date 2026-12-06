# RustSentinel

Brute-force protection for one Linux host: a single Rust binary that watches log files
and the systemd journal, and bans offending addresses in nftables. It enforces at layer 3
(prerouting, before DNAT), so a ban on a published port stops the packets before they are
forwarded or translated.

- one process is the only writer: the daemon, or a CLI command that takes the same lock
  while the daemon is stopped;
- the state file is written (fsync, atomic rename) before nft is changed, so a crash never
  leaves an acknowledged ban only in memory;
- every few seconds the daemon compares the kernel with the state and repairs exactly what
  differs: a deleted table, a deleted chain, a missing set, an element either way. It does
  not rebuild on unrelated errors;
- reloads are validated first: a broken configuration, an unreadable source or an nft
  refusal leaves the previous configuration running;
- a ban is scoped to all ports or to the entry ports you list (the ports as they arrive,
  before DNAT); IPv6 bans fold to a /64 by default;
- bans back off exponentially per address and jail, and recidivism survives restarts.

The state file is authoritative. The kernel is repaired to match it, never the other way
round, so a hand-deleted table cannot resurrect an expired ban.

## Requirements

- Linux with nftables 1.x (the `nft` binary), systemd and journald.
- A user with `CAP_NET_ADMIN` for the daemon; the flags and sets are created in the host
  network namespace (or in whatever namespace the service is bound to).
- Read access to the log sources. Journal sources need membership in `systemd-journal`
  (or equivalent read access). File sources must be regular files; FIFOs are refused.
- For building: a stable Rust toolchain and `cargo` (the crate is edition 2021, no unsafe).

## Build and verify

```sh
cargo fmt --check
cargo build --locked --release
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
stat -c%s target/release/rustsentinel     # about 2.7 MiB, stripped
```

The repository's `tests/` scripts are the acceptance suite. They build three network
namespaces (`ns_atk`, `ns_sut`, `ns_dst`) and run real clients, sshd, nginx and Caddy; the
host's main namespace is never touched. `tests/check_env.sh` probes the nftables semantics
the daemon relies on. Run them as root from the repository root:

```sh
sudo tests/check_env.sh
sudo tests/stage1_ssh_e2e.sh
sudo tests/stage2_web_dnat_e2e.sh
sudo tests/stage3_ops_e2e.sh
sudo tests/stage4_bench_chaos.sh
```

`stage5_service_e2e.sh` installs the systemd unit on the test machine and binds it to
`ns_sut` with a drop-in; it leaves the service running for the release drill.

## Install

On a Debian/Ubuntu x86_64 host, one command verifies the release, installs or upgrades the
binary and unit, keeps an existing `/etc/rustsentinel/config.toml` and `/var/lib/rustsentinel`, and
starts the service:

```sh
curl -fsSL https://raw.githubusercontent.com/jasper-khan/RustSentinel/main/scripts/install.sh | sudo bash
```

Review `/etc/rustsentinel/config.toml` after the first run: the shipped example enables the
`sshd` jail in enforce mode.

The manual steps below install the same files from a release tarball, for when every file
should be inspected first.

A release tarball contains the binary, the unit, the example configuration and the docs:

```
rustsentinel-<version>-x86_64-unknown-linux-musl/
  rustsentinel
  rustsentinel.service
  example.toml
  README.md
  CHANGELOG.md
```

Verify it first (the release binary is statically linked with musl and has no glibc dependency):

```sh
sha256sum -c SHA256SUMS
tar xzf rustsentinel-<version>-x86_64-unknown-linux-musl.tar.gz
cd rustsentinel-<version>-x86_64-unknown-linux-musl
./rustsentinel --version
```

Then create the service account and install the files:

```sh
useradd --system --no-create-home --shell /usr/sbin/nologin rustsentinel
install -D -m 0755 rustsentinel /usr/local/sbin/rustsentinel
install -D -m 0644 rustsentinel.service /etc/systemd/system/rustsentinel.service
install -d -m 0755 /etc/rustsentinel
install -m 0644 example.toml /etc/rustsentinel/config.toml
```

From a source checkout the same steps use `target/release/rustsentinel`, `deploy/rustsentinel.service`
and `configs/example.toml`.

The unit lets systemd create and own the writable paths: `/var/lib/rustsentinel` (state,
`0700`) and `/run/rustsentinel` (control socket, `0750`). It runs as `rustsentinel` with only
`CAP_NET_ADMIN`, `NoNewPrivileges=yes`, no address family except `AF_NETLINK` and
`AF_UNIX`, and a read-only filesystem except those two directories.

Edit `/etc/rustsentinel/config.toml`, then validate it before starting:

```sh
rustsentinel check -c /etc/rustsentinel/config.toml
```

`check` prints every jail with its source, mode, ports, window and threshold, and fails if an
enabled file source cannot be read. Only enable jails for logs that exist on this host.

Start and inspect:

```sh
systemctl daemon-reload
systemctl enable --now rustsentinel
systemctl status rustsentinel
journalctl -u rustsentinel -f
rustsentinel status
```

The daemon writes one audit line per event to stderr (which systemd sends to the journal):

```
2026-12-05T03:00:00.123Z rustsentinel[1234] info event=ban jail=sshd ip=203.0.113.9 score=5 strikes=1 duration=10m00s until=2026-12-05T03:10:00.123Z
```

The control socket lives at `/run/rustsentinel/control.sock`; the CLI finds it by default. Only
members of the service group (and root) can use it.

## Configuration

The full schema and one sample line per preset are in
[`configs/example.toml`](configs/example.toml). A jail is one log source with one rule set.
Everything that decides a ban must be explicit: there are no defaults for `window`,
`threshold`, `ban_time`, `mode` or the scope.

Top level:

| key | default | meaning |
| --- | --- | --- |
| `reconcile_interval_secs` | `60` | how often the kernel is compared with the state |
| `ignore_ips` | `[]` | addresses/networks that are never banned; installed as the kernel `allow_v4`/`allow_v6` sets |
| `max_bans` | `10000` | active bans at once; the ban closest to its end makes room, permanent bans never do |
| `recidivism_retention` | `7d` | how long a past ban keeps counting towards the back-off |
| `recidivism_capacity` | `10000` | remembered past offenders |
| `ipv6_prefix` | `64` | an IPv6 address bans as its /`N` |

Loopback is always allowed and cannot be removed. An address with unspecified, loopback,
multicast or broadcast semantics is refused even through `rustsentinel ban`.

Each `[jail.<name>]`:

| key | required | meaning |
| --- | --- | --- |
| `preset` | yes | `sshd`, `nginx_access`, `nginx_limit_req`, `caddy`, `json_access` or `custom` |
| `log` or `journal` | one | a regular file, or a systemd unit name |
| `window`, `threshold`, `ban_time` | yes | sliding window, weighted score to ban, first ban duration |
| `mode` | web: `report_only` | `report_only` logs matches only; `enforce` bans. `sshd` defaults to `enforce` |
| `scope` or `ports`/`udp_ports` | one | `scope = "all"`, or TCP `ports` and/or UDP `udp_ports` (e.g. `udp_ports = [443]` for HTTP/3) |
| `ban_time_factor`, `ban_time_max` | no | exponential back-off, default `2.0` / `7d` |
| `track_capacity` | no | addresses scored per jail, default 10000 |
| `address` | web only, `remote_ip` | `remote_ip` or `client_ip` (see below) |
| `status_weight` | web only | exact codes (`401`, `429`), classes (`4xx`, `5xx`), or `*` (exact > class > `*`); replaces defaults |
| `path_weight`, `ua_weight` | web only | normalized path and case-insensitive User-Agent fragments; merges with defaults (`= 0` disables) |
| `ignore_paths`, `methods` | web only | static `/prefix` or `.ext` paths skipped for status scoring; optional HTTP method filter |
| `hosts` | `caddy`, `json_access` | only these `Host` values belong to the jail |
| `[jail.<name>.fields]` | `json_access` | optional JSON field path overrides (`remote_ip`, `client_ip`, `status`, `uri`, `method`, `host`, `ua`, `time`) |
| `[[jail.<name>.rules]]` | custom | `pattern` with a required `(?P<ip>...)`, and `weight` |

The presets read:

- `sshd`: `sshd`, `sshd-session` and `sshd-auth` lines of `Failed ... from ADDR` (journald
  or a syslog-format file). With a journal source the trusted `_SYSTEMD_UNIT` field matches
  the unit name exactly (`ssh.service` on Debian, `sshd.service` on RHEL); on socket-activated
  systems where sessions run as `ssh@....service`, follow `/var/log/auth.log` instead. On
  hosts with password auth disabled, `sshd_scan = true` additionally counts `Invalid user ...`,
  `Connection closed by ... [preauth]` and `maximum authentication attempts exceeded ...`; it
  can add one hit per connection.
- `nginx_access`: standard Nginx `combined` logs (plus an optional trailing
  `"$http_x_forwarded_for"`). By default `401=1`, `403=1`, `429=2`; high-signal paths
  (`.env`, `.git`, `/.svn`, `/.hg`, `/.aws`, `.ds_store`, `../`) and 16 pure scanner UAs
  (`sqlmap`, `nikto`, `nuclei`, `masscan`, `zgrab`, `gobuster`, `dirbuster`, `ffuf`,
  `feroxbuster`, `wfuzz`, `acunetix`, `wpscan`, `nessus`, `openvas`, `w3af`, `nmap`) score
  20; ordinary 404 scores nothing. Paths are query-stripped, percent-decoded up to 3 rounds,
  lowercased, and normalized (`\` → `/`, `//` → `/`).
- `nginx_limit_req`: `limiting requests ... client: ADDR` lines from the error log.
- `caddy`: JSON access records; `request.remote_ip` by default, `request.client_ip` when
  Caddy is behind a trusted proxy that sets it. Shares the same `WebOpts` scoring as above.
- `json_access`: generic JSON access log sharing `WebOpts` and `hosts`. Defaults match an
  Nginx `escape=json` format (`remote_addr`, `http_x_forwarded_for`, `status`, `request_uri`,
  `request_method`, `host`, `http_user_agent`, `time_iso8601`), and `[jail.<name>.fields]`
  overrides any key (including dot-separated paths) for Traefik or custom gateways.
- `custom`: named byte regexes over the line.

`rustsentinel test -c FILE --jail NAME SAMPLE` replays a sample through the same matcher and
scorer: it needs no root and never touches nft. If a line has no timestamp the preset can
read, the output says the time-based result is unverified and spaces those lines one second
apart. Use it to check a new log format or a weight change before enabling a jail.

### Addresses, proxies and CDNs

A ban is by address. For web logs the address the log names is the important part:

- `remote_ip` is the peer of the connection. On a directly exposed server that is the
  client. Behind a reverse proxy, a load balancer, a NAT or a CDN it is the middlebox:
  banning it bans every client behind it. This is why web jails default to `report_only`.
- `client_ip` is what the proxy wrote (`client_ip`, or the first `X-Forwarded-For` hop).
  It is only trustworthy when the proxy overwrites the header (`proxy_set_header
  X-Forwarded-For $remote_addr`; Caddy `trusted_proxies`), and when untrusted clients
  cannot reach the origin directly. Otherwise a client chooses which address gets banned.
  A ban by `client_ip` only drops packets when this host sees that address on its inbound
  packets: when the proxy or CDN runs on another machine, the client's packets arrive from
  the proxy, so the ban drops nothing. Enforce on the host that receives the client's
  packets, or use the proxy's own limits.
- At the origin of a CDN the logged peer is usually the CDN edge; no origin log names the
  real client. Keep `report_only` there, or use the CDN's own rate limits.

Caddy 2.6 (Debian 13) has no `trusted_proxies` option and does not write
`request.client_ip`; use `remote_ip` there, or upgrade Caddy.

### Entry ports and DNAT

`ports` are matched in `prerouting` at priority `-110`, before the NAT chain at `-100`.
List the port clients connect to, not the container's port after translation:

```toml
[jail.web]
ports = [8080]          # clients reach 10.0.0.1:8080, DNAT sends it to 10.0.0.2:80
```

A ban on `ports = [8080]` drops only TCP to 8080; add `udp_ports = [443]` when HTTP/3 (QUIC)
is enabled so both TCP and UDP share the same IP set. SSH on 2222 and another web port on 8081
stay reachable; a `scope = "all"` ban drops every protocol and port for that address.

### Rotation

Both rename+create (`mv access.log access.log.1`) and copytruncate (`truncate -s 0`) are
followed. With copytruncate, every line written between the copy and the truncate is lost;
prefer rename+create. No line longer than 32 KiB is scored: a 1 MiB line is skipped whole,
even if its beginning or end looks like a valid record.

## Operations

```sh
rustsentinel status                 # active bans, scope, strikes, remaining; state vs kernel differences
rustsentinel ban 203.0.113.9 1h     # manual ban; `permanent` instead of a duration
rustsentinel unban 203.0.113.9      # every source of that address
rustsentinel unban 203.0.113.9 --jail sshd
rustsentinel reload                 # synchronous, validated; non-zero on error
kill -HUP "$(systemctl show -p MainPID --value rustsentinel)"   # the same, audited
rustsentinel test -c CFG --jail NAME SAMPLE
rustsentinel check -c CFG
```

The daemon holds the writer lock. If it is stopped, `ban`/`unban` take the lock, update the
state and the kernel, and exit; a daemon started while such a command runs waits and then
finds both sides in agreement. `status` never takes the lock and never delays a start.

`reload` parses and checks the new file, opens every new source, updates the kernel allow
list and rule layout, and only then swaps the configuration. On any failure the old
configuration keeps running; the command exits non-zero with the reason. Active bans are
kept. Removed jails stop their readers; added jails start them; a source that stays keeps
its thread and gets the new matcher.

## Examples

SSH with the defaults that matter (a minimal starting point):

```toml
[jail.sshd]
enabled = true
preset = "sshd"
journal = "ssh.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 5
ban_time = "10m"
ban_time_factor = 2.0
ban_time_max = "7d"
```

Nginx access log, report first, then enforce the public port:

```toml
[jail.nginx]
enabled = true
preset = "nginx_access"
log = "/var/log/nginx/access.log"
mode = "report_only"        # switch to "enforce" after checking the address field
ports = [80, 443]
window = "1m"
threshold = 10
ban_time = "10m"
# address = "client_ip"     # only behind a trusted proxy that overwrites X-Forwarded-For
```

Nginx rate-limit rejections:

```toml
[jail.nginx_flood]
enabled = true
preset = "nginx_limit_req"
log = "/var/log/nginx/error.log"
mode = "enforce"
ports = [80, 443]
window = "1m"
threshold = 30
ban_time = "10m"
```

Caddy JSON access log (covering both TCP and HTTP/3 UDP 443):

```toml
[jail.caddy]
enabled = true
preset = "caddy"
log = "/var/log/caddy/access.log"
mode = "enforce"
ports = [80, 443]
udp_ports = [443]
window = "1m"
threshold = 10
ban_time = "10m"
# hosts = ["example.com"]
# ignore_paths = ["/assets/", ".css", ".js", ".png", ".svg", ".woff2", "/favicon.ico"]
```

Nginx JSON access log (`escape=json`) with host filtering and static-asset-safe CC throttling:

```toml
[jail.nginx_json]
enabled = true
preset = "json_access"
log = "/var/log/nginx/access.json"
mode = "report_only"
ports = [80, 443]
udp_ports = [443]
window = "10s"
threshold = 120
ban_time = "10m"
hosts = ["example.com"]
status_weight = { "*" = 1, "404" = 3 }
ignore_paths = ["/assets/", "/static/", ".css", ".js", ".png", ".svg", ".woff2", "/favicon.ico"]
```

Behind a CDN keep it reporting only: the origin sees the CDN edge, not the client.

```toml
[jail.cdn_edge]
enabled = true
preset = "nginx_access"
log = "/var/log/nginx/access.log"
address = "client_ip"
mode = "report_only"
ports = [443]
window = "1m"
threshold = 20
ban_time = "1h"
```

A custom rule. The named `(?P<ip>...)` capture is required; each rule has a weight:

```toml
[jail.app_auth]
enabled = true
preset = "custom"
log = "/var/log/myapp/auth.log"
mode = "enforce"
ports = [8443]
window = "5m"
threshold = 5
ban_time = "30m"

[[jail.app_auth.rules]]
pattern = '(?P<ip>[0-9A-Fa-f:.]+) login failed'
weight = 1
```

IPv6 is handled by the same jails; an address bans as its /64 by default:

```toml
ipv6_prefix = 64
ignore_ips = ["fd00::/8"]
```

Manual operations while the daemon runs or while it is stopped:

```sh
rustsentinel ban 198.51.100.7 1h
rustsentinel ban 198.51.100.7 permanent
rustsentinel status
rustsentinel unban 198.51.100.7
```

## Upgrade and rollback

The package ships only the binary, the unit, the example configuration and the docs. An
upgrade therefore never touches `/etc/rustsentinel/config.toml` or `/var/lib/rustsentinel`:

```sh
systemctl stop rustsentinel
cp /etc/rustsentinel/config.toml /var/lib/rustsentinel/config.toml.bak
cp /var/lib/rustsentinel/state.json /var/lib/rustsentinel/state.json.bak
tar xzf rustsentinel-<new-version>-x86_64-unknown-linux-musl.tar.gz
install -m 0755 rustsentinel-<new-version>-x86_64-unknown-linux-musl/rustsentinel /usr/local/sbin/rustsentinel
install -m 0644 rustsentinel-<new-version>-x86_64-unknown-linux-musl/rustsentinel.service /etc/systemd/system/rustsentinel.service
systemctl daemon-reload
rustsentinel check -c /etc/rustsentinel/config.toml
systemctl start rustsentinel
```

Bans are restored from the state: a timed ban keeps its original end and a permanent ban
stays permanent. Upgrades from `1.0.x` are forward-compatible for all existing configs and
`state.json` files (`format = 1`).

Rollback to `1.0.x` is only direct if neither `udp_ports` nor any post-`1.0.2` config keys
(`json_access`, `ua_weight`, `ignore_paths`, `methods`, `fields`) are in use. Once a jail
records a `udp:` or `tcp:...;udp:...` ban in `state.json`, a `1.0.x` binary cannot parse
that scope and will start in `state=degraded` (writes paused). Before downgrading to `1.0.x`:

```sh
systemctl stop rustsentinel
# Either restore the pre-upgrade backups taken above:
cp /var/lib/rustsentinel/config.toml.bak /etc/rustsentinel/config.toml
cp /var/lib/rustsentinel/state.json.bak /var/lib/rustsentinel/state.json
# Or remove new config keys, lift any udp_ports bans before stopping, and verify:
#   rustsentinel check -c /etc/rustsentinel/config.toml
# Then reinstall the previous tarball, start the service, and confirm `state=ok` in:
#   rustsentinel status
```

If any version reports the state as incompatible, stop, restore the backups and reinstall the
previous package; the state file format is listed in its `format` field and a mismatched file
is refused rather than rewritten.

## Troubleshooting

**The daemon starts but no journal bans.** Run `rustsentinel status` and check the per-source
`lines=… hits=… malformed=…` counters (and `state=write_failed` if the disk is full). `lines=0`
points to an unread or mismatched unit: check `journalctl -u sshd -n 1` as the service user,
confirm `SupplementaryGroups=systemd-journal` (the shipped unit sets it), and on
socket-activated SSH (`ssh@....service`) switch to `log = "/var/log/auth.log"`. Rising
`malformed` means the log format does not match the preset. The audit log also records
`event=source` / `event=format_mismatch` / `event=state_write_failed` problems; a journal
source that keeps dying is retried with a 1s→30s back-off.

**`rustsentinel status` says the socket cannot be reached.** The daemon is down or still
starting, or the caller is neither root nor in the service group. The socket is
`/run/rustsentinel/control.sock`, mode `0660`. Check `systemctl status rustsentinel` and
`journalctl -u rustsentinel`.

**Web jail only reports.** That is the default. `mode = "enforce"` is a deliberate
decision about what the address field means; see the proxy section above.

**nft failures.** `status` lists the elements the state wants but the kernel lacks (or the
reverse), and the audit log has `event=nft_failed`/`event=reconcile_failed` with nft's own
error. A permission error is reported, not papered over with a rebuild. The next reconcile
(or the 500 ms retry) converges once nft works.

**The state file is damaged.** The daemon refuses to write (`state=degraded` in `status`);
the kernel is left alone. Stop the service, keep a copy of the damaged file for inspection,
and restore a backup, or start from an empty state:

```sh
systemctl stop rustsentinel
mv /var/lib/rustsentinel/state.json /var/lib/rustsentinel/state.json.damaged
systemctl start rustsentinel
```

With an empty state the kernel table is treated as leftovers and removed; re-create the
bans you still need (permanent manual bans are not stored anywhere else). The state is
replaced atomically, so a killed process leaves either the old or the new file, never a
half-written one.

**Uninstall / stop for good.**

```sh
systemctl disable --now rustsentinel
nft delete table inet rustsentinel      # stop drops; the state file stays for reference
rm /etc/systemd/system/rustsentinel.service /usr/local/sbin/rustsentinel
# keep or delete /etc/rustsentinel and /var/lib/rustsentinel yourself
```

Stopping the service leaves the table and its bans in the kernel. Delete the table to lift
them; the state file (including permanent bans) remains for a later start.

## Security notes

- The daemon runs as an unprivileged user with `CAP_NET_ADMIN` only; it cannot read files
  the user cannot, cannot open network connections, and cannot execute writable memory.
- Configuration text never reaches nft: jail names are validated and kernel set names are
  derived from the scope (`s4_8080`, `s6_all`, ...), so a jail name cannot inject rules.
- Log lines are treated as bytes; a URI or user agent cannot substitute an address field,
  and no regex backtracks catastrophically.
- Whitelisted networks (`ignore_ips`, loopback) are enforced in user space and with kernel
  `return` rules before any drop rule, so a forced set element cannot block them.
