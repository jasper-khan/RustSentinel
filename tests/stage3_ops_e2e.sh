#!/usr/bin/env bash
# Stage 3: operations. Validated hot reload (socket and SIGHUP), precise self-healing of a
# deleted table, both log rotation modes, oversized and special-file inputs, and the
# journal cursor that makes a killed journalctl resume without counting old failures twice.
#
# usage: sudo tests/stage3_ops_e2e.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
[ -x "$BIN" ] || { echo "stage3: $BIN is not executable (cargo build --release first)" >&2; exit 2; }
ip netns list | awk '{print $1}' | grep -qx "$SUT" || "$H" up
stage_init stage3

A=$ATK4 B=10.200.99.9 C=10.200.99.12 D=10.200.99.13 E=10.200.99.14 F=10.200.99.15 G=10.200.99.16
LONG=10.200.99.20
between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
status_has() { rb status | grep -Eq "^$1 \| $2 \| $3 \| strikes=$4 \| "; }
status_lacks() { ! rb status | grep -q "^$1 |"; }
status_says() { rb status | grep -q -- "$1"; }
blocked() { ! ssh_try "$@"; }
count_log() { grep -c -- "$1" "$DAEMON_LOG" 2>/dev/null || true; }
fd_count() { ls "/proc/$1/fd" | wc -l; }

trap 'rb_stop; sshd_stop' EXIT
sshd_prepare
sshd_start || { fail "the test sshd did not start in ns_sut"; stage_done stage3; exit 1; }
for ip in "$B" "$C" "$D" "$E" "$F" "$G" "$LONG"; do atk_addr "$ip"; done
: >"$WORK/auth.log"
: >"$WORK/app.log"
mkfifo "$WORK/fifo.log"
REFUSES="$WORK/nft-refuses"
cat >"$WORK/nft" <<SH
#!/bin/sh
if [ "\$1" = "-f" ] && [ -e "$REFUSES" ]; then
    echo "Error: Could not process rule: Operation not permitted" >&2
    exit 1
fi
exec /usr/sbin/nft "\$@"
SH
chmod 755 "$WORK/nft"
NFT="$WORK/nft"

# One real sshd failure line, timestamped now, appended to the file source.
file_fail() {
    local n=$1 ip=$2 i
    for ((i = 0; i < n; i++)); do
        printf '%s host sshd-session[1]: Failed password for invalid user x from %s port %d ssh2\n' \
            "$(date -u '+%b %e %H:%M:%S')" "$ip" "$i" >>"$WORK/auth.log"
    done
}
elem_present() { local v; v=$(elem_left "$1" "$2"); [ -n "$v" ] && [ "$v" != absent ]; }
wait_elem() {
    local set=$1 ip=$2 limit=${3:-3}
    wait_for "elem_present $set $ip" "$limit"
}

write_base() {
    cat >"$WORK/base.toml" <<EOF
reconcile_interval_secs = 2

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0

[jail.file]
enabled = true
preset = "sshd"
log = "$WORK/auth.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
}
write_allow() {
    cat >"$WORK/base.toml" <<EOF
reconcile_interval_secs = 2
ignore_ips = ["$A"]

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0

[jail.file]
enabled = true
preset = "sshd"
log = "$WORK/auth.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
}
write_app() {
    cat >"$WORK/base.toml" <<EOF
reconcile_interval_secs = 2

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0

[jail.app]
enabled = true
preset = "custom"
log = "$WORK/app.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[[jail.app.rules]]
pattern = '(?P<ip>[0-9.]+) login failed'
weight = 1
EOF
}
write_app_allow() {
    cat >"$WORK/base.toml" <<EOF
reconcile_interval_secs = 2
ignore_ips = ["10.200.99.3"]

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0

[jail.app]
enabled = true
preset = "custom"
log = "$WORK/app.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[[jail.app.rules]]
pattern = '(?P<ip>[0-9.]+) login failed'
weight = 1
EOF
}
write_fifo() {
    write_base
    cat >>"$WORK/base.toml" <<EOF

[jail.fifo]
enabled = true
preset = "sshd"
log = "$WORK/fifo.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
EOF
}
write_journal() {
    cat >"$WORK/journal.toml" <<EOF
reconcile_interval_secs = 2

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
}

echo "== 1. an invalid reload changes nothing =="
write_base
CFG="$WORK/base.toml"
rb_start || { fail "the daemon did not start"; stage_done stage3; exit 1; }
PID=$(rb_pid)
pass "the daemon runs as pid $PID"
file_fail 3 "$A"
wait_elem s4_all "$A" 3 || fail "the file source did not ban $A"
check "before the reloads the old configuration protects" blocked "nosuch@$SUT4"
FD_BASE=$(fd_count "$PID")

printf 'this is not TOML\n' >"$CFG"
if rb reload >"$WORK/reload.out" 2>&1; then
    fail "a syntax error was reported as a successful reload"
else
    pass "a syntax error makes reload exit non-zero"
fi
check "the reload error names the syntax problem" grep -q "not valid TOML" "$WORK/reload.out"
check "the process id did not change" test "$(rb_pid)" = "$PID"
check "the old ban is still active after the refused reload" blocked "nosuch@$SUT4"

cat >"$CFG" <<'EOF'
[jail.bad]
enabled = true
preset = "custom"
log = "/tmp/bad.log"
scope = "all"
window = "1m"
threshold = 3
ban_time = "10m"

[[jail.bad.rules]]
pattern = "no address capture"
EOF
if rb reload >"$WORK/reload.out" 2>&1; then
    fail "a rule error was reported as a successful reload"
else
    pass "a rule error makes reload exit non-zero"
fi
check "the rule error names the missing capture" grep -q "needs a named capture" "$WORK/reload.out"
check "the process survived the second refusal" test "$(rb_pid)" = "$PID"

write_fifo
if rb reload >"$WORK/reload.out" 2>&1; then
    fail "a FIFO source was accepted by reload"
else
    pass "a FIFO log source makes reload exit non-zero"
fi
check "the refusal says the source is not a regular file" grep -q "is not a regular file" "$WORK/reload.out"
check "the process survived the FIFO refusal and still runs" test "$(rb_pid)" = "$PID"
check "the existing sources kept working through the refusals" blocked "nosuch@$SUT4"
check "the file descriptor count did not grow across refused reloads" between $((FD_BASE - 2)) "$(fd_count "$PID")" $((FD_BASE + 2))

echo "== 1b. multi-port scopes: no false repair, and a removed scope reloads =="
: >"$WORK/web.log"
SELF=$(count_log "event=self_healed")
write_base
cat >>"$CFG" <<EOF

[jail.web]
enabled = true
preset = "nginx_access"
log = "$WORK/web.log"
mode = "enforce"
ports = [8080, 8081]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
rb reload >/dev/null 2>&1 || fail "the multi-port reload was refused"
check "the two-port rule is recognised as structure ok" status_says "structure ok"
check "the multi-port set exists in the kernel" nft_sut list set inet rustsentinel s4_8080_8081
sleep 2.5
check "two reconcile cycles did not rebuild the multi-port rules" test "$(count_log "event=self_healed")" = "$SELF"
write_base
cat >>"$CFG" <<EOF

[jail.web]
enabled = true
preset = "nginx_access"
log = "$WORK/web.log"
mode = "enforce"
ports = [8081]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
if rb reload >"$WORK/reload.out" 2>&1; then
    pass "a reload that removes one entry port succeeds"
else
    fail "a reload that removes one entry port failed"; cat "$WORK/reload.out"
fi
check "the old multi-port set is gone" test -z "$(nft_sut list set inet rustsentinel s4_8080_8081 2>/dev/null)"
check "the remaining port set exists" nft_sut list set inet rustsentinel s4_8081
check "the new rule layout is structure ok" status_says "structure ok"
sleep 2.5
check "the scope change did not leave a rebuild loop" test "$(count_log "event=self_healed")" = "$SELF"
write_base
rb reload >/dev/null 2>&1 || fail "the reload that removes the web jail failed"
check "the remaining port set is gone" test -z "$(nft_sut list set inet rustsentinel s4_8081 2>/dev/null)"
check "the daemon still has a clean structure" status_says "structure ok"

echo "== 2. a valid reload updates the kernel allow list and keeps bans =="
write_allow
# First the nft failure path: the file is valid, but nft refuses the new allow set.
touch "$REFUSES"
if rb reload >"$WORK/reload.out" 2>&1; then
    fail "a reload reported success although nft refused it"
else
    pass "a reload whose nft update is refused exits non-zero"
fi
check "the error says nft refused the new configuration" grep -q "nft refused the new configuration" "$WORK/reload.out"
check "the old configuration kept the allow set without $A" test "$(elem_left allow_v4 "$A")" = absent
check "the old ban is still enforced after the refused nft update" blocked "nosuch@$SUT4"
check "the process survived the refused nft update" test "$(rb_pid)" = "$PID"
rm "$REFUSES"
rb reload >"$WORK/reload.out" 2>&1 || fail "the allow-list reload was refused"
check "the reload reports success" grep -q "reloaded: 2 jail(s), 2 followed" "$WORK/reload.out"
check "the kernel allow set now holds $A" test "$(elem_left allow_v4 "$A")" = permanent
check "$A is reachable at once although its ban is still in the state" ssh_try "nosuch@$SUT4"
check "the ban itself is preserved" status_has "$A" file all 1
check "the process did not change" test "$(rb_pid)" = "$PID"
sleep 0.5
check "no file descriptor leaked through the reload" between $((FD_BASE - 2)) "$(fd_count "$PID")" $((FD_BASE + 2))

echo "== 3. a valid reload swaps sources: old stopped, new followed, bans kept =="
write_app
rb reload >/dev/null 2>&1 || fail "the source-swap reload was refused"
file_fail 3 "$D"
sleep 1
check "the removed file source no longer bans $D" status_lacks "$D"
printf '%s %s login failed for user admin\n' "$(date -u '+%Y/%m/%d %H:%M:%S')" "$E" >>"$WORK/app.log"
printf '%s %s login failed for user admin\n' "$(date -u '+%Y/%m/%d %H:%M:%S')" "$E" >>"$WORK/app.log"
if wait_elem s4_all "$E" 3; then pass "the new custom source bans $E"; else fail "the new source did not ban"; fi
check "the audit names the new jail" grep -q "event=ban jail=app ip=$E" "$DAEMON_LOG"
check "$A is blocked again now that the allow entry is gone" blocked "nosuch@$SUT4"
check "the old ban of $A is still listed" status_has "$A" file all 1
check "only one journal follower remains" test "$(pgrep -P "$PID" -f __follow | wc -l)" = 1
sleep 0.5
check "no journalctl or descriptor leaked through the source swap" between $((FD_BASE - 2)) "$(fd_count "$PID")" $((FD_BASE + 2))

echo "== 4. SIGHUP reloads too, and a rejected one keeps the old configuration =="
write_app_allow
kill -HUP "$PID"
if wait_for 'grep -q "event=reload by=SIGHUP result=ok" "$DAEMON_LOG"' 5; then
    pass "SIGHUP applied the new configuration and audited it"
else
    fail "SIGHUP did not reload"
fi
check "the SIGHUP allow set holds 10.200.99.3" test "$(elem_left allow_v4 10.200.99.3)" = permanent
REJECTED=$(count_log "event=reload by=SIGHUP result=rejected")
printf 'broken = [\n' >"$CFG"
kill -HUP "$PID"
if wait_for "test \"\$(grep -c 'event=reload by=SIGHUP result=rejected' \"\$DAEMON_LOG\")\" -gt $REJECTED" 5; then
    pass "a rejected SIGHUP is reported in the audit log"
else
    fail "the rejected SIGHUP was not audited"
fi
check "the daemon is alive after the rejected SIGHUP" test "$(rb_pid)" = "$PID"
write_base
rb reload >/dev/null 2>&1 || fail "restoring the base configuration failed"
file_fail 3 "$D"
if wait_elem s4_all "$D" 2; then pass "base's file source follows again"; else fail "the restored file source does not follow"; fi
rb unban "$D" >/dev/null
printf '%s %s login failed for user admin\n' "$(date -u '+%Y/%m/%d %H:%M:%S')" "$F" >>"$WORK/app.log"
printf '%s %s login failed for user admin\n' "$(date -u '+%Y/%m/%d %H:%M:%S')" "$F" >>"$WORK/app.log"
sleep 0.5
check "the app source stopped with its jail" status_lacks "$F"

echo "== 5. self-heal A: a deleted table is rebuilt without new events, expired bans stay dead =="
rb ban "$A" 60s >/dev/null || fail "the 60s ban failed"
rb ban "$B" 3s >/dev/null || fail "the 3s ban failed"
wait_elem s4_all "$A" 3 || fail "$A is not in the kernel"
wait_elem s4_all "$B" 3 || fail "$B is not in the kernel"
sleep 4
check "the 3s ban expired while the 60s one lives" status_lacks "$B"
MISSING=$(count_log "event=table_missing")
nft_sut delete table inet rustsentinel
if wait_for table_present 5; then pass "the background reconcile rebuilt the table without a new event"; else fail "the table was not rebuilt"; fi
check "the rebuild logged the missing table" test "$(count_log "event=table_missing")" -gt "$MISSING"
check "$A is back in the kernel set" test "$(elem_left s4_all "$A")" -gt 0
check "the expired $B did not come back to the kernel" test "$(elem_left s4_all "$B")" = absent
check "the expired $B did not come back to the state" status_lacks "$B"
check "$A is blocked again by the rebuilt table" blocked "nosuch@$SUT4"
rb unban "$A" >/dev/null

echo "== 6. self-heal B: a permission error is reported, never papered over with a rebuild =="
touch "$REFUSES"
MISSING=$(count_log "event=table_missing")
SELF=$(count_log "event=self_healed")
file_fail 3 "$G"
if wait_for 'grep -q "event=nft_failed" "$DAEMON_LOG"' 3 && grep -q "Operation not permitted" "$DAEMON_LOG"; then
    pass "the failed nft update is audited with its error"
else
    fail "the refused nft update was not clearly reported"
fi
sleep 2.5
check "the reconcile reports its own failure" grep -q "event=reconcile_failed" "$DAEMON_LOG"
check "the error says operation not permitted" bash -c 'grep "event=reconcile_failed" "$1" | grep -q "Operation not permitted"' _ "$DAEMON_LOG"
check "no blind table rebuild was attempted" test "$(count_log "event=table_missing")" = "$MISSING"
check "no self-healed line covered the failure" test "$(count_log "event=self_healed")" = "$SELF"
check "the daemon is still alive" test -n "$(rb_pid)"
check "the table is still there, untouched" table_present
rm "$REFUSES"
if wait_elem s4_all "$G" 6; then pass "once nft works the pending ban converges"; else fail "the pending ban did not converge"; fi
check "state and kernel agree again" status_says "0 difference(s) between state and kernel"
rb unban "$G" >/dev/null

echo "== 7. both rotation modes keep the follower alive =="
FD_BEFORE=$(fd_count "$PID")
for i in 1 2 3 4 5; do
    T0=$(now_ms)
    file_fail 3 "$D"
    if wait_elem s4_all "$D" 2; then
        ELAPSED=$(( $(now_ms) - T0 ))
        check "rename+create rotation $i: the new attack banned in ${ELAPSED}ms" between 0 "$ELAPSED" 999
    else
        fail "rename+create rotation $i: no ban"
    fi
    rb unban "$D" >/dev/null 2>&1
    mv "$WORK/auth.log" "$WORK/auth.log.$i"
    : >"$WORK/auth.log"
    sleep 0.2
done
sleep 0.5
FD_AFTER=$(fd_count "$PID")
check "descriptors stayed stable through five rename+create rotations" between $((FD_BEFORE - 2)) "$FD_AFTER" $((FD_BEFORE + 2))
for i in 1 2 3 4 5; do
    T0=$(now_ms)
    file_fail 3 "$D"
    if wait_elem s4_all "$D" 2; then
        ELAPSED=$(( $(now_ms) - T0 ))
        check "copytruncate rotation $i: the new attack banned in ${ELAPSED}ms" between 0 "$ELAPSED" 999
    else
        fail "copytruncate rotation $i: no ban"
    fi
    rb unban "$D" >/dev/null 2>&1
    truncate -s 0 "$WORK/auth.log"
    sleep 0.2
done
sleep 0.5
check "descriptors stayed stable through five copytruncate rotations" between $((FD_BEFORE - 2)) "$(fd_count "$PID")" $((FD_BEFORE + 2))
echo "note: copytruncate loses every line written between the copy and the truncate; rename+create has no such window."

echo "== 8. a 1 MiB line is skipped whole, and the next real event still works =="
{
    printf '%s host sshd-session[1]: Failed password for invalid user x from %s port 1 ssh2 ' \
        "$(date -u '+%b %e %H:%M:%S')" "$LONG"
    head -c 1048576 /dev/zero | tr '\0' 'A'
    printf ' from %s port 2 ssh2\n' "$LONG"
} >>"$WORK/auth.log"
sleep 0.5
check "the oversized line did not ban its beginning or its end" status_lacks "$LONG"
check "the oversized line left no kernel element" test "$(elem_left s4_all "$LONG")" = absent
T0=$(now_ms)
file_fail 3 "$D"
if wait_elem s4_all "$D" 2; then
    check "a real event after the oversized line still bans under 1s" between 0 "$(( $(now_ms) - T0 ))" 999
else
    fail "the follower did not recover after the oversized line"
fi
rb unban "$D" >/dev/null

echo "== 8b. an offline sample drops an over-limit line exactly like the follower =="
python3 - "$WORK/line-sample.log" <<'PY'
import sys
with open(sys.argv[1], "w") as f:
    for length, ip in ((32768, "192.0.2.31"), (32769, "192.0.2.32"), (64, "192.0.2.33")):
        body = f"2026-12-05T00:00:00Z {ip} sample"
        f.write(body + " " * (length - len(body)) + "\n")
PY
cat >"$WORK/sample.toml" <<EOF
[jail.sample]
enabled = true
preset = "custom"
log = "$WORK/auth.log"
mode = "report_only"
scope = "all"
window = "5m"
threshold = 1
ban_time = "1m"

[[jail.sample.rules]]
pattern = "(?P<ip>[0-9.]+) sample"
EOF
if "$BIN" test -c "$WORK/sample.toml" --jail sample "$WORK/line-sample.log" >"$WORK/offline-sample.out" 2>&1; then
    pass "the offline test read the sample"
else
    fail "the offline test failed"; cat "$WORK/offline-sample.out"
fi
check "the offline test counts the two lines inside the limit" grep -q "sample: 2 line(s), 2 hit(s)" "$WORK/offline-sample.out"
check "the offline test scores the 32,768-byte boundary line" grep -q "192.0.2.31" "$WORK/offline-sample.out"
check "the offline test discards the 32,769-byte line" bash -c '! grep -q "192.0.2.32" "$1"' _ "$WORK/offline-sample.out"
check "the offline test scores the line after the over-limit one" grep -q "192.0.2.33" "$WORK/offline-sample.out"

echo "== 9. a FIFO source is refused without blocking startup or reload =="
write_fifo
if rb check -c "$WORK/base.toml" >"$WORK/check.out" 2>&1; then
    fail "check accepted a FIFO source"
else
    pass "check refuses a FIFO source"
fi
check "check says the path is not a regular file" grep -q "is not a regular file" "$WORK/check.out"
if timeout 8 ip netns exec "$SUT" "$BIN" run -c "$WORK/base.toml" --state-dir "$WORK/state2" --socket "$WORK/sock2" --nft "$NFT" >"$WORK/fifo-start.out" 2>&1; then
    fail "a daemon started on a FIFO source"
elif [ $? -eq 124 ]; then
    fail "a daemon on a FIFO source hung instead of exiting"
else
    pass "a daemon with a FIFO source exits non-zero instead of hanging"
fi
check "the start refusal names the FIFO" grep -q "is not a regular file" "$WORK/fifo-start.out"
check "the running daemon was not disturbed" test "$(rb_pid)" = "$PID"
write_base
file_fail 3 "$D"
wait_elem s4_all "$D" 2 || fail "the surviving daemon stopped following after the FIFO attempt"
rb unban "$D" >/dev/null

echo "== 10. journal cursor: a killed journalctl resumes without scoring old failures again =="
write_journal
rb_stop
CFG="$WORK/journal.toml"
rb_start || { fail "the daemon did not start on the journal source"; stage_done stage3; exit 1; }
PID=$(rb_pid)
ssh_try "nosuch@$SUT4" "$C" || fail "the first ssh attempt did not reach sshd"
ssh_try "nosuch@$SUT4" "$C" || fail "the second ssh attempt did not reach sshd"
sleep 1
check "two failures are below the threshold, nothing was banned" status_lacks "$C"
FOLLOW=$(pgrep -P "$PID" -f '__follow' | head -1)
[ -n "$FOLLOW" ] || fail "no __follow process under the daemon"
JCTL=$(pgrep -P "${FOLLOW:-0}" -f journalctl | head -1)
[ -n "$JCTL" ] || fail "no journalctl under __follow"
if [ -n "$JCTL" ]; then kill -9 "$JCTL"; fi
RESUMED=
for _ in $(seq 1 50); do
    for pid in $(pgrep -P "$PID" -f '__follow'); do
        if tr '\0' ' ' <"/proc/$pid/cmdline" 2>/dev/null | grep -q -- "--after-cursor="; then
            RESUMED=$pid
            break 2
        fi
    done
    sleep 0.1
done
[ -n "$RESUMED" ] && pass "journalctl was restarted with --after-cursor" || fail "the journal follower did not resume with a cursor"
check "the restart is audited" grep -q "stopped (" "$DAEMON_LOG"
sleep 0.5
check "the two already-scored failures were not replayed" status_lacks "$C"
T0=$(now_ms)
ssh_try "nosuch@$SUT4" "$C" || fail "the third ssh attempt did not reach sshd"
if wait_elem s4_all "$C" 2; then
    check "the third failure bans under 1s after the resume" between 0 "$(( $(now_ms) - T0 ))" 999
else
    fail "the third failure did not ban"
fi
check "the ban is exactly one strike" status_has "$C" sshd all 1
rb_stop
sleep 0.3
check "no __follow process outlives the daemon" test -z "$(pgrep -f 'rustsentinel [_]_follow' || true)"
check "no journalctl outlives the daemon" test -z "$(pgrep -f 'journalctl -f -n 0 -o [j]son' || true)"

echo "== 10b. a reload applies a changed reconcile interval =="
sed 's/^reconcile_interval_secs = 2$/reconcile_interval_secs = 30/' "$WORK/base.toml" >"$WORK/interval.toml"
CFG="$WORK/interval.toml"
rb_start || { fail "the daemon did not start on the 30s interval"; stage_done stage3; exit 1; }
PID=$(rb_pid)
FOREIGN=198.18.201.7
T0=$(now_ms)
# The daemon reloads the file it was started with, so rewrite that same file.
sed 's/^reconcile_interval_secs = 30$/reconcile_interval_secs = 2/' "$WORK/interval.toml" >"$WORK/interval.new"
mv "$WORK/interval.new" "$WORK/interval.toml"
rb reload >"$WORK/reload.out" 2>&1 || fail "the interval reload was refused"
nft_sut add element inet rustsentinel s4_all { $FOREIGN }
check "the injected element is in the kernel after the reload" test "$(elem_left s4_all "$FOREIGN")" != absent
if wait_for "test \"\$(elem_left s4_all $FOREIGN)\" = absent" 8; then
    ELAPSED=$(( $(now_ms) - T0 ))
    pass "the reload applied the new 2s interval (difference cleared in ${ELAPSED}ms)"
    check "the new interval took effect well before the old 30s one" between 0 "$ELAPSED" 7999
else
    fail "the daemon kept the old 30s reconcile interval after reload"
fi
check "the daemon still has a clean structure after the interval reload" status_says "structure ok"

echo "== 11. offline status keeps the kernel view when the state file is damaged =="
rb_stop
cp "$STATE_DIR/state.json" "$WORK/state-good.json"
printf '{ this is not json\n' >"$STATE_DIR/state.json"
if STATUS_OUT=$(rb status 2>&1); then
    pass "offline status exits 0 with a damaged state file"
else
    fail "offline status failed on a damaged state file"
fi
check "the damaged state is reported as degraded" grep -q "state=degraded" <<<"$STATUS_OUT"
check "the kernel view is still shown" grep -q "kernel=table inet rustsentinel present" <<<"$STATUS_OUT"

echo "== 12. a damaged state never lifts a ban: not at shutdown, not at reload =="
CFG="$WORK/base.toml"
write_base
cp "$WORK/state-good.json" "$STATE_DIR/state.json"
rb_start || { fail "the daemon did not start for the damaged-state test"; stage_done stage3; exit 1; }
PID=$(rb_pid)
rb ban "$B" permanent >/dev/null || fail "the permanent ban failed"
wait_elem s4_all "$B" 3 || fail "the permanent ban is not in the kernel"
rb_stop
# The state as the daemon saved it, ban included: this is what a restart has to find again.
cp "$STATE_DIR/state.json" "$WORK/state-banned.json"
printf '{ this is not json\n' >"$STATE_DIR/state.json"
MARK=$(count_log "event=state_damaged")
rb_start || { fail "the daemon did not start on a damaged state"; stage_done stage3; exit 1; }
DAMAGED_PID=$(rb_pid)
if wait_for "test \"\$(grep -c 'event=state_damaged' \$DAEMON_LOG)\" -gt $MARK" 5; then
    pass "the damaged state is reported at startup"
else
    fail "the damaged state was not reported"
fi
check "the daemon with a damaged state says writes are paused" grep -q "writes paused" "$DAEMON_LOG"
check "a manual ban is refused while the state is damaged" bash -c '! ip netns exec "$1" "$2" ban "$3" 5m -c "$4" --state-dir "$5" --socket "$6" --nft "$7" >/dev/null 2>&1' _ "$SUT" "$BIN" "$C" "$CFG" "$STATE_DIR" "$SOCK" "$NFT"
sleep 2.5
check "two reconcile cycles left the kernel ban alone" test "$(elem_left s4_all "$B")" = permanent
kill "$DAMAGED_PID" 2>/dev/null
wait_for '! kill -0 "$DAMAGED_PID" 2>/dev/null' 5 || kill -9 "$DAMAGED_PID"
check "the shutdown of a damaged daemon left the kernel ban alone" test "$(elem_left s4_all "$B")" = permanent
cp "$WORK/state-banned.json" "$STATE_DIR/state.json"
rb_start || { fail "the daemon did not start after the damaged-state test"; stage_done stage3; exit 1; }
PID=$(rb_pid)
check "the restored state still holds the ban" bash -c 'grep -Eq "^$1 \| manual \| all \|" <<<"$2"' _ "$B" "$(rb status)"
rb unban "$B" >/dev/null

echo "== 13. lifting the last ban of a removed jail's scope reaches the kernel without a daemon =="
# An automatic ban in the port scope, raised through the extra jail's own source.
write_base
cat >>"$CFG" <<EOF

[jail.extra]
enabled = true
preset = "sshd"
log = "$WORK/auth.log"
mode = "enforce"
ports = [8082]
window = "1m"
threshold = 3
ban_time = "600s"
ban_time_factor = 1.0
EOF
rb reload >/dev/null 2>&1 || fail "the extra-port reload was refused"
file_fail 3 "$E"
wait_for 'test "$(elem_left s4_8082 '"$E"')" != absent' 5 || fail "the port-scope ban did not reach the kernel"
# Drop the jail while its ban lives; the ban keeps the set alive (sets_in_use).
write_base
rb reload >/dev/null 2>&1 || fail "the reload that removes the extra jail failed"
wait_for 'test "$(elem_left s4_8082 '"$E"')" != absent' 3 || fail "the ban was lost with the jail"
rb_stop
PID=
# Offline: no reconcile runs any more. Lifting the port source must delete the element now;
# the bug left it in the kernel until the ban expired or the daemon started again.
rb unban "$E" --jail extra >/dev/null || fail "the offline unban of the port source failed"
check "the port-scope element is gone right after the offline unban" test "$(elem_left s4_8082 "$E")" = absent
check "the jail's set itself is left for the next start to clean up" test -n "$(nft_sut list set inet rustsentinel s4_8082 2>/dev/null)"
check "the other source of the address is still banned" status_has "$E" file all 1
rb unban "$E" >/dev/null
rb_start || { fail "the daemon did not start after the offline unban"; stage_done stage3; exit 1; }
PID=$(rb_pid)
check "the next start has nothing to repair after the offline unban" status_says "0 difference(s) between state and kernel"

echo "== 14. a changed chain default policy is a structure to repair =="
CFG="$WORK/base.toml"
write_base
rb reload >/dev/null 2>&1 || fail "the base reload failed"
sleep 0.5
# Recreate the chain with a drop policy but the same rules: only the policy differs.
nft_sut delete chain inet rustsentinel prerouting
nft_sut add chain inet rustsentinel prerouting "{ type filter hook prerouting priority -110; policy drop; }"
nft_sut add rule inet rustsentinel prerouting iifname "lo" return
nft_sut add rule inet rustsentinel prerouting ip saddr @allow_v4 return
nft_sut add rule inet rustsentinel prerouting ip6 saddr @allow_v6 return
nft_sut add rule inet rustsentinel prerouting ip saddr @s4_all counter drop
nft_sut add rule inet rustsentinel prerouting ip6 saddr @s6_all counter drop
if POLICY_STATUS=$(rb status); then
    check "a changed default policy is not reported as structure ok" bash -c '! grep -q "structure ok" <<<"$1"' _ "$POLICY_STATUS"
else
    fail "status failed while the default policy was changed"
fi
if wait_for 'rb status | grep -q "structure ok"' 8; then
    pass "the reconcile repaired the changed default policy"
else
    fail "the changed default policy was never repaired"
fi
check "state and kernel agree again after the policy repair" status_says "0 difference(s) between state and kernel"

echo "== 15. an expression the generator never writes is a structure to repair =="
write_base
rb reload >/dev/null 2>&1 || fail "the base reload failed"
sleep 0.5
# Same rules, one carrying a rate limit: the rule's effect changed, its match alone did not.
nft_sut delete chain inet rustsentinel prerouting
nft_sut add chain inet rustsentinel prerouting "{ type filter hook prerouting priority -110; policy accept; }"
nft_sut add rule inet rustsentinel prerouting iifname "lo" return
nft_sut add rule inet rustsentinel prerouting ip saddr @allow_v4 return
nft_sut add rule inet rustsentinel prerouting ip6 saddr @allow_v6 return
nft_sut add rule inet rustsentinel prerouting ip saddr @s4_all limit rate 1/second counter drop
nft_sut add rule inet rustsentinel prerouting ip6 saddr @s6_all counter drop
if LIMIT_STATUS=$(rb status); then
    check "a rate limit the generator never writes is not structure ok" bash -c '! grep -q "structure ok" <<<"$1"' _ "$LIMIT_STATUS"
else
    fail "status failed while the rate-limited rule was installed"
fi
if wait_for 'rb status | grep -q "structure ok"' 8; then
    pass "the reconcile replaced the rate-limited rule"
else
    fail "the rate-limited rule was never repaired"
fi
check "state and kernel agree after the rate-limit repair" status_says "0 difference(s) between state and kernel"

echo "== 15b. a port range next to the configured port is a structure to repair =="
write_base
cat >>"$CFG" <<EOF

[jail.extra]
enabled = true
preset = "sshd"
log = "$WORK/auth.log"
mode = "enforce"
ports = [8080]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
rb reload >/dev/null 2>&1 || fail "the port-jail reload failed"
wait_for 'nft_sut list chain inet rustsentinel prerouting | grep -q "tcp dport 8080 ip saddr @s4_8080"' 5 ||
    fail "the daemon did not generate the port rule"
# Baseline: unchanged generated rules are structure ok, so a later difference can only come
# from the byte this section changes.
if BASE_STATUS=$(rb status); then
    if grep -q "structure ok" <<<"$BASE_STATUS"; then
        pass "the generated port rule is structure ok before the range is widened"
    else
        fail "the generated port rule was not structure ok before the change"; cat <<<"$BASE_STATUS"
    fi
else
    fail "status failed on the unchanged generated table"
fi
# Widen only that rule, in place: same position and order as the daemon generated, so the
# range is the only difference the read-back can see.
HANDLE=$(nft_sut -a list chain inet rustsentinel prerouting |
    awk '/tcp dport 8080 ip saddr @s4_8080/ { print $NF; exit }')
[ -n "$HANDLE" ] || fail "the port rule's handle was not readable"
nft_sut replace rule inet rustsentinel prerouting handle "$HANDLE" \
    tcp dport "{ 8080, 8081-8090 }" ip saddr @s4_8080 counter drop ||
    fail "the widened port rule was not installed"
if nft_sut -a list chain inet rustsentinel prerouting | grep -q "8080-8090"; then
    pass "the v4 port rule really now matches a wider range"
else
    fail "the widened rule was not in the kernel, so the check below would prove nothing"
fi
if RANGE_STATUS=$(rb status); then
    if grep -q "structure ok" <<<"$RANGE_STATUS"; then
        fail "a widened port range was reported as structure ok"
    else
        pass "a port range wider than the configuration is not structure ok"
    fi
else
    fail "status failed while the port range was installed"
fi
if wait_for 'rb status | grep -q "structure ok"' 8; then
    pass "the reconcile replaced the widened port rule"
else
    fail "the widened port rule was never repaired"
fi
# Read the chain in this shell: a failed read must fail the assertions below, not pass them.
if ! nft_sut -a list chain inet rustsentinel prerouting >"$WORK/chain-15b.txt"; then
    fail "the repaired chain could not be read back from the kernel"
else
    if grep -q "tcp dport 8080 ip saddr @s4_8080 counter" "$WORK/chain-15b.txt"; then
        pass "the target rule is back and matches only the configured port"
    else
        fail "the target rule was not restored"
    fi
    if grep -qE "8081-8090|8080-8090" "$WORK/chain-15b.txt"; then
        fail "the widened range is still in the chain"
    else
        pass "the widened range is gone from the chain"
    fi
    if test "$(grep -c "tcp dport" "$WORK/chain-15b.txt")" = 2; then
        pass "the chain holds exactly the two generated port rules again"
    else
        fail "the chain's port rules are not the generated layout"
    fi
fi
check "state and kernel agree after the port-range repair" status_says "0 difference(s) between state and kernel"

echo "== 16. a slow status reader cannot hold the engine past the reply deadline =="
rb_stop
PID=
# A status reply far larger than the socket buffers, read 1 KiB per 20 ms: without a
# whole-reply deadline the engine would stay in write_all for tens of seconds.
python3 - "$STATE_DIR/state.json" <<'PY'
import json, sys, time
now = int(time.time() * 1000)
bans = [
    {"ip": f"10.100.{(i // 256) % 256}.{i % 256}", "jail": "manual", "set": "all",
     "expires_at": now + 3_600_000, "strikes": 1, "created_at": now}
    for i in range(1, 30001)
]
json.dump({"format": 1, "bans": bans, "recidivism": [], "dirty_kernel": False},
          open(sys.argv[1], "w"))
PY
cat >"$WORK/slow_read.py" <<'PY'
import socket, sys, time
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.connect(sys.argv[1])
s.sendall(b"status\n")
s.shutdown(socket.SHUT_WR)
try:
    while s.recv(1024):
        time.sleep(0.02)
except OSError:
    pass
PY
write_base
sed '1i max_bans = 40000' "$WORK/base.toml" >"$WORK/many.toml"
CFG="$WORK/many.toml"
rb_start 30 || { fail "the daemon did not start over 30000 bans"; stage_done stage3; exit 1; }
PID=$(rb_pid)
wait_for 'test "$(nft_sut -j list set inet rustsentinel s4_all | jq "[.nftables[] | .set? // empty | .elem // [] | length] | add")" = 30000' 30 ||
    fail "the 30000 bans did not reach the kernel"
ip netns exec "$SUT" python3 "$WORK/slow_read.py" "$SOCK" &
SLOW=$!
sleep 0.3
T0=$(now_ms)
rb ban 10.200.99.90 1m >/dev/null || fail "the ban raised behind the slow reader failed"
ELAPSED=$(( $(now_ms) - T0 ))
check "a slow status reader releases the engine within the reply deadline (${ELAPSED}ms)" between 3000 "$ELAPSED" 9000
kill "$SLOW" 2>/dev/null
pkill -f "$WORK/slow_read.py" 2>/dev/null || true
wait "$SLOW" 2>/dev/null
check "the ban raised behind the slow reader is in the kernel" test "$(elem_left s4_all 10.200.99.90)" != absent
# A daemon reply cut before its trailer must make the CLI exit non-zero, not print a
# partial status as success; the same reply with its trailer still prints normally.
cat >"$WORK/fake_daemon.py" <<'PY'
import os, socket, sys, threading, time
path, mode = sys.argv[1], sys.argv[2]
body = b"OK daemon=fake\nstate=ok\n"
payload = body if mode == "partial" else body + b"\x1fEND\x1f %d\n" % len(body)
try:
    os.unlink(path)
except FileNotFoundError:
    pass
srv = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
srv.bind(path)
srv.listen(1)
def serve():
    conn, _ = srv.accept()
    conn.recv(4096)
    conn.sendall(payload)
    conn.close()
threading.Thread(target=serve, daemon=True).start()
# Stay up until killed: reading stdin can hit EOF at once under the test runner, which
# would leave a socket file nobody listens on and send the CLI down its offline path.
while True:
    time.sleep(1)
PY
FAKE_SOCK="$WORK/fake.sock"
python3 "$WORK/fake_daemon.py" "$FAKE_SOCK" partial &
FAKE=$!
sleep 0.5
if ip netns exec "$SUT" "$BIN" status -c "$CFG" --state-dir "$STATE_DIR" --socket "$FAKE_SOCK" --nft "$NFT" >"$WORK/partial.out" 2>&1; then
    fail "a status reply cut before its trailer was accepted as complete"
else
    pass "a status reply cut before its trailer makes the CLI fail"
fi
check "the cut reply did not pass for a finished status" bash -c '! grep -q "daemon=fake" "$1"' _ "$WORK/partial.out"
check "the CLI really talked to the fake daemon, not its offline fallback" bash -c '! grep -q "daemon=stopped" "$1"' _ "$WORK/partial.out"
kill "$FAKE" 2>/dev/null; wait "$FAKE" 2>/dev/null
python3 "$WORK/fake_daemon.py" "$FAKE_SOCK" whole &
FAKE=$!
sleep 0.4
if ip netns exec "$SUT" "$BIN" status -c "$CFG" --state-dir "$STATE_DIR" --socket "$FAKE_SOCK" --nft "$NFT" >"$WORK/whole.out" 2>&1; then
    pass "a complete reply with its trailer still prints and exits 0"
else
    fail "a complete reply was refused"
fi
check "the complete reply was printed in full" grep -q "state=ok" "$WORK/whole.out"
kill "$FAKE" 2>/dev/null; wait "$FAKE" 2>/dev/null
CFG="$WORK/base.toml"

echo "== teardown =="
rb_stop
sshd_stop
nft_sut list tables | grep -q 'table inet rustsentinel' && nft_sut delete table inet rustsentinel
"$H" check-main || fail "main namespace changed"
stage_done stage3
