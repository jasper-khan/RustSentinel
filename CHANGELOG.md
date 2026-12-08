# Changelog

All notable changes to RustSentinel. The format follows Keep a Changelog; the project uses
semantic versioning once the 1.0 line starts.

## 1.1.3 - 2026-12-08

Systemd boot ordering fix; no configuration change is required.

- Removed `Wants=network-pre.target` and `Before=network-pre.target` from
  `deploy/rustsentinel.service` and ordered it `After=local-fs.target network-pre.target`.
  Because `rustsentinel.service` uses default dependencies (`After=sysinit.target basic.target`),
  declaring `Before=network-pre.target` created a systemd ordering cycle on `cloud-init` hosts
  that caused systemd to drop `rustsentinel.service`, `sockets.target`, or `cloud-init.service`
  at boot.

## 1.1.2 - 2026-12-07

Performance fix for `status` and kernel reconcile on hosts with large unrelated nftables
sets; no configuration change is required.

- `Firewall::list()` now queries `nft -j list table inet rustsentinel` directly instead of
  running `nft -j list tables` first (treating `No such file or directory` as a missing
  table). On nftables 1.0.x hosts with large third-party blocklist sets, this avoids
  dumping unrelated sets on every status check and reconcile.

## 1.1.1 - 2026-12-07

Control-plane JSON status, IPv6 prefix unbanning, transactional whitelist pruning on reload,
and arm64 musl packaging support; no configuration change is required.

- Added `status --json` over the control socket for structured daemon, jail, source, and
  active-ban reporting.
- `unban` now accepts IPv6 `/prefix` keys (such as `2001:db8::/64`) directly in addition to
  single IP addresses.
- Raised `ignore_ips` capacity from 256 to 4096 and added CIDR-vs-key overlap matching so
  bans covered by `ignore_ips` are pruned on startup and transactionally inside `reload()`
  (restoring `state.json` and leaving kernel sets untouched if state persistence or `nft`
  fails).
- Extended `scripts/install.sh` and `scripts/package.sh` to support both
  `x86_64-unknown-linux-musl` and `aarch64-unknown-linux-musl` static musl builds.
- Added `tests/brutal_stress.sh` with pass/fail assertions covering ban-cap eviction,
  UDP/TCP filtering, `copytruncate` rotation, kernel self-healing, and disk-full recovery.

## 1.1.0 - 2026-12-06

Lightweight web protection upgrade: UDP/HTTP3 port bans, scanner/CC scoring, generic JSON
access logs, and parser hardening. Existing `1.0.x` configs and `state.json` files upgrade
in place; rolling back to `1.0.x` after enabling `udp_ports` or new config keys requires
restoring pre-upgrade config and state backups (see README).

- Port scopes now accept `udp_ports` alongside or instead of TCP `ports` (e.g.
  `ports = [80, 443]` + `udp_ports = [443]` for HTTP/3 QUIC), sharing one IPv4/IPv6 nft
  set per scope and verifying both `tcp dport` and `udp dport` rule signatures on reconcile.
- Web presets (`nginx_access`, `caddy`, `json_access`) share expanded scoring:
  - `status_weight` accepts exact codes (`401`, `429`), classes (`1xx`–`5xx`) and wildcard
    (`*`) with precedence exact > class > `*`; defaults now include `429 = 2`.
  - `path_weight` expands zero-overlap default probes (`.env`, `.git`, `/.svn`, `/.hg`,
    `/.aws`, `.ds_store`, `../`) and `ua_weight` adds 16 built-in scanner UAs (`sqlmap`,
    `nikto`, `nuclei`, `masscan`, `zgrab`, `gobuster`, `dirbuster`, `ffuf`, `feroxbuster`,
    `wfuzz`, `acunetix`, `wpscan`, `nessus`, `openvas`, `w3af`, `nmap`), both merging with
    user overrides (`= 0` disables a default entry; `""` in `ua_weight` scores missing/`-` UAs).
  - `ignore_paths` (`/prefix` or `.ext`) skips status scoring for normal static assets
    without letting malicious paths or scanner UAs bypass scoring; `methods` filters by HTTP
    method; `normalize_path` decodes `%XX` up to 3 rounds and normalizes `\` and `//`.
- Added `preset = "json_access"` with Nginx `escape=json` defaults, `hosts` filtering, and
  optional `[jail.<name>.fields]` (including dot-separated paths) for custom JSON gateways.
- Hardened JSON and combined access-log parsers against raw invalid UTF-8 bytes (such as
  `0xFF` emitted verbatim by nginx `escape=json`) and backslash-escaped quotes (`\"`/`\\`).

## 1.0.2 - 2026-12-06

Static musl release, status visibility and parser hardening; no configuration change is required.

- Release binaries now target `x86_64-unknown-linux-musl` (statically linked), so upgrades no
  longer depend on the build host's glibc version.
- `status` reports `state=write_failed (<reason>)` when saving `state.json` fails at runtime
  instead of `state=ok`, and prints per-source `lines`, `hits` and `malformed` counters on
  `followed sources` so a wrong unit name or log format drift shows up immediately.
- `nginx_access` timestamp extraction is anchored before the request quote so attacker-controlled
  `User-Agent` or `$remote_user` text cannot forge the live scoring window.
- SSH failure matching drops free-text `hostbased` `client user`/`client host` suffixes to
  prevent trailing IP spoofing when `HostbasedAuthentication` is enabled.
- `configs/example.toml` and `README.md` clarify that socket-activated SSH (`ssh@....service`)
  should follow `/var/log/auth.log` instead of `journal = "ssh@.service"`.

## 1.0.1 - 2026-12-06

Audit fixes; no configuration change is required.

- A damaged `state.json` no longer lets shutdown, reconcile or reload push the in-memory
  state into the kernel: every kernel write first proves the state file was saved.
- IPv6 prefixes that are not byte-aligned (`/65`..`/127`) fold to the right network, so two
  addresses of one `/64` stay distinct instead of merging.
- SSH failures whose line ends in OpenSSH's key suffix (`ssh2: RSA SHA256:...`, certificates,
  `signature count`, `client user/host`) are scored in both file and journal sources.
- ISO 8601 file timestamps (fraction and zone included) keep the event time in the live
  daemon and in `test`, so a drained backlog is scored like a replay.
- `status` treats a changed chain policy, a changed rule protocol/field/operator, a rate
  limit, and a port range in a `dport` set as a structure to repair.
- Lifting the last ban of a removed jail's port scope now deletes the kernel element even
  with the daemon stopped.
- A client that reads slowly or stops reading can no longer hold the engine: the whole reply
  has a deadline, and a reply cut short is reported as an error instead of a partial success.
- The `client_ip` notice and README state that the enforcing host must see the client's
  address on inbound packets.

## 1.0.0 - 2026-12-05

First stable release.

- One nftables table (`inet rustsentinel`) with a `prerouting` chain at priority `-110`, before
  DNAT; per-scope IPv4/IPv6 sets (`s4_*`, `s6_*`), kernel allow sets, and one drop rule per
  scope.
- SSH, nginx access, nginx `limit_req`, Caddy JSON and custom byte-regex presets; web jails
  default to `report_only`, the address can come from the peer or from a trusted
  `X-Forwarded-For`/`client_ip` field.
- Per-jail sliding windows with weights, bounded tracking, IPv6 `/64` folding,
  exponential back-off, permanent bans, recidivism across restarts.
- One writer at a time (daemon, or an offline CLI holding the same lock); the state file is
  written first (0600, fsync, atomic rename) and the kernel is converged to it.
- Background reconcile repairs a missing table, chain, set, rule layout or element in
  either direction, without rebuilding on unrelated errors.
- Validated hot reload through the control socket and `SIGHUP`: a broken config, an
  unreadable source or an nft refusal leaves the previous configuration running.
- File sources follow rename+create and copytruncate, skip oversized lines, refuse FIFOs;
  journal sources follow `journalctl` with a cursor, bounded restart back-off and no replay.
- `run`, `check`, `test`, `status`, `ban`, `unban`, `reload`, `--version`.
- systemd unit running as a dedicated non-root account with only `CAP_NET_ADMIN` and
  `AF_NETLINK`/`AF_UNIX`.
- Acceptance suite: SSH end to end, real nginx/Caddy and DNAT port bans, reload/rotation/
  cursor operations, a 400,000-line backlog benchmark, 100-round latency, a 500-address
  storm, crash and partial-write recovery.
- The product, binary, unit, configuration/state paths, control socket, service account
  and nftables table are all named RustSentinel/`rustsentinel`.

## 0.1.0 - 2026-12-05

Initial candidate used for the upgrade and rollback drills. Same feature set as 1.0.0; the
version string is the only difference.
