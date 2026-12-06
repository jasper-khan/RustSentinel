# Changelog

All notable changes to RustSentinel. The format follows Keep a Changelog; the project uses
semantic versioning once the 1.0 line starts.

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
