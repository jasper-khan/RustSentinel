# Changelog

All notable changes to RustSentinel. The format follows Keep a Changelog; the project uses
semantic versioning once the 1.0 line starts.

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
