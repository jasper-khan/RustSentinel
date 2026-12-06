#!/usr/bin/env bash
# Stage 1: SSH end to end. A real sshd in ns_sut, real ssh clients in ns_atk and rustsentinel in
# between: a ban raised by real authentication failures, hand-issued bans and unbans, the
# single writer's lock, restarts and table rebuilds, refused nft calls, IPv6 and the cold start.
#
# usage: sudo tests/stage1_ssh_e2e.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
[ -x "$BIN" ] || { echo "stage1: $BIN is not executable (cargo build --release first)" >&2; exit 2; }
ip netns list | awk '{print $1}' | grep -qx "$SUT" || "$H" up
stage_init stage1
trap 'rb_stop; echo_stop; [ -n "${BRIDGE_PID:-}" ] && kill "$BRIDGE_PID" 2>/dev/null; sshd_stop' EXIT

A=$ATK4 B=10.200.99.3 C=10.200.99.4 D=10.200.99.5 F=10.200.99.6
X=10.200.99.11 Y=10.200.99.12 Z=10.200.99.13 KEPT=10.200.99.14 WHITE=10.200.99.10
between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
status_has() { rb status | grep -Eq "^$1 \| $2 \| $3 \| strikes=$4 \| "; }
status_lacks() { ! rb status | grep -q "^$1 |"; }
status_says() { rb status | grep -q -- "$1"; }
blocked() { ! ssh_try "$@"; }

# nft for the tests: refuses every change while the flag file exists. Reads keep working,
# so `status` can still show the difference between the state and the kernel.
cat >"$WORK/nft" <<SH
#!/bin/sh
if [ "\$1" = "-f" ] && [ -e "$WORK/nft-refuses" ]; then
    echo "Error: Could not process rule: Operation not permitted" >&2
    exit 1
fi
exec /usr/sbin/nft "\$@"
SH
cat >"$WORK/nft-slow" <<SH
#!/bin/sh
[ "\$1" = "-f" ] && sleep 4
exec "$WORK/nft" "\$@"
SH
chmod 755 "$WORK/nft" "$WORK/nft-slow"
NFT="$WORK/nft"
REFUSES="$WORK/nft-refuses"

write_cfg() {   # write_cfg FILE BAN_TIME SOURCE
    cat >"$1" <<EOF
reconcile_interval_secs = 2
ignore_ips = ["$WHITE"]

[jail.sshd]
enabled = true
preset = "sshd"
$3
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "$2"
EOF
}
write_cfg "$WORK/journal.toml" 60s "journal = \"$SSHD_UNIT.service\""
CFG="$WORK/journal.toml"

echo "== setup =="
sshd_prepare
sshd_start || { fail "the test sshd did not start in ns_sut"; stage_done stage1; exit 1; }
pass "a real sshd listens in ns_sut on port $SUT_SSH_PORT as unit $SSHD_UNIT (its own per-source penalties are off)"
for ip in "$B" "$C" "$D" "$F" "$X" "$Y" "$Z" "$KEPT" "$WHITE"; do
    atk_addr "$ip"
done
pass "attacker addresses ${B} .. ${KEPT} and the whitelisted $WHITE exist in ns_atk"

echo "== 6b. EOF cold start: old failures never ban =="
fail_ssh 2 "nosuch@$SUT4" && pass "two refusals from $A before the daemon runs (below the threshold)" || fail "sshd did not answer"
fail_ssh 5 "nosuch@$SUT4" "$X" && pass "five refusals from $X before the daemon runs" || fail "sshd did not answer"
rb_start || { fail "the daemon did not start"; stage_done stage1; exit 1; }
pass "rustsentinel runs in ns_sut with the journal of $SSHD_UNIT as its source"
sleep 2.5
check "nothing was banned from lines written before the start" status_says "no active bans"

echo "== 1. real failures raise a kernel ban =="
fail_ssh 3 "nosuch@$SUT4" && pass "three real password refusals from $A" || fail "sshd did not answer three attempts"
if wait_for 'test "$(elem_left s4_all '"$A"')" != absent' 3; then pass "the ban is in the kernel set moments after the third failure"; else fail "no ban appeared in the kernel"; fi
if blocked "nosuch@$SUT4"; then pass "the 4th connection times out: packets are dropped before sshd sees them"; else fail "the 4th connection reached sshd"; fi
check "the drop rule counted the dropped packets" test "$(drop_packets s4_all)" -gt 0
check "status attributes the ban: $A | sshd | all | strikes=1 | <remaining>s" status_has "$A" sshd all 1
check "the audit log holds the ban" grep -q "event=ban jail=sshd ip=$A score=3 strikes=1" "$DAEMON_LOG"

echo "== 2. an established connection is cut at once =="
echo_start
: >"$WORK/probe.log"
ip netns exec "$ATK" python3 "$WORK/echo_probe.py" "$SUT4" "$SUT_ECHO_PORT" "$B" "$WORK/ping2.now" >"$WORK/probe.log" 2>&1 &
PROBE=$!
if wait_for 'grep -q "^ping1 -> ping1" "$WORK/probe.log"' 5; then pass "before the ban the long connection answers (ping1 -> ping1)"; else fail "the echo connection did not answer ping1"; fi
fail_ssh 3 "nosuch@$SUT4" "$B" || fail "sshd did not answer three attempts from $B"
wait_for 'test "$(elem_left s4_all '"$B"')" != absent' 3 || fail "$B was not banned"
touch "$WORK/ping2.now"
wait_for 'grep -q "^ping2" "$WORK/probe.log"' 8
check "after the ban the same open socket gets no answer (ping2 times out)" grep -q "^ping2 -> no reply" "$WORK/probe.log"
sleep 0.5
check "the echo server never received ping2" bash -c '! grep -q ping2 "$1"' _ "$WORK/echo.log"
wait "$PROBE" 2>/dev/null

echo "== 3. a lifted ban stays lifted =="
rb ban "$A" 5m >/dev/null && pass "a 5 minute manual ban is put on top of the sshd ban" || fail "manual ban failed"
check "the kernel element now ends in about 5 minutes" between 290 "$(elem_left s4_all "$A")" 301
rb unban "$A" >/dev/null && pass "unban lifts every source of $A at once" || fail "unban failed"
check "status no longer lists $A" status_lacks "$A"
check "$A is reachable again" ssh_try "nosuch@$SUT4"
rb ban "$KEPT" 5m >/dev/null || fail "ban of the kept address failed"
KEPT_UNTIL=$(ban_until "$KEPT" manual)
nft_sut delete table inet rustsentinel
table_present && fail "the table was not deleted" || pass "the whole table inet rustsentinel is deleted in ns_sut"
if wait_for table_present 8; then pass "the background rebuild recreated the table without any new log line"; else fail "the table was not rebuilt"; fi
check "the lifted address did not come back with the rebuild" test "$(elem_left s4_all "$A")" = absent
check "the other ban is back in the rebuilt table" between 290 "$(elem_left s4_all "$KEPT")" 301
check "$A is still reachable after the rebuild" ssh_try "nosuch@$SUT4"
rb_stop
rb_start || { fail "restart failed"; stage_done stage1; exit 1; }
check "after a restart the lifted address is still not banned" test "$(elem_left s4_all "$A")" = absent
check "after a restart the lifted address is reachable" ssh_try "nosuch@$SUT4"
KEPT_AFTER=$(ban_until "$KEPT" manual)
check "the kept ban survived the rebuild and the restart with its end time" bash -c '(($1 - $2 <= 2000)) && (($1 >= $2))' _ "$KEPT_AFTER" "$KEPT_UNTIL"
check "state and kernel agree after the restart" status_says "0 difference(s) between state and kernel"

echo "== 3b. one writer at a time =="
ip netns exec "$SUT" "$BIN" run -c "$CFG" --state-dir "$STATE_DIR" --socket "$WORK/second.sock" --nft "$NFT" >"$WORK/second.log" 2>&1
check "a second daemon on the same state directory refuses to start" grep -q "locked by another rustsentinel process" "$WORK/second.log"
runuser -u user -- "$BIN" status --socket "$SOCK" --state-dir "$STATE_DIR" --nft "$NFT" >"$WORK/unprivileged.log" 2>&1
check "a user without rights on the socket is refused and told why" bash -c 'grep -q "cannot reach the daemon" "$1" && grep -q "Permission denied" "$1"' _ "$WORK/unprivileged.log"
rb_stop
rb ban "$Y" 2m >/dev/null && check "offline while the daemon is stopped: the ban reaches the kernel" between 110 "$(elem_left s4_all "$Y")" 121 || fail "offline ban failed"
rb unban "$Y" >/dev/null && check "offline unban removes it again" test "$(elem_left s4_all "$Y")" = absent || fail "offline unban failed"
NFT="$WORK/nft-slow" rb ban "$Z" 2m >"$WORK/slow.out" 2>&1 &
SLOW=$!
sleep 1.5
rb_start 3 && fail "a daemon started although offline maintenance held the lock" || pass "a daemon starting during offline maintenance is refused"
wait "$SLOW"
NFT="$WORK/nft"
check "the offline order that held the lock completed" between 100 "$(elem_left s4_all "$Z")" 121
check "the refused start says the lock is taken" bash -c 'tail -n 3 "$1" | grep -q "locked by another rustsentinel process"' _ "$DAEMON_LOG"
rb_start || { fail "restart after offline maintenance failed"; stage_done stage1; exit 1; }
check "after offline maintenance a restart finds kernel and state in agreement" status_says "0 difference(s) between state and kernel"
rb unban "$Z" >/dev/null

echo "== 4. two sources in one set, and convergence after nft refuses =="
fail_ssh 3 "nosuch@$SUT4" "$C" || fail "sshd did not answer three attempts from $C"
wait_for 'test "$(elem_left s4_all '"$C"')" != absent' 3 || fail "$C was not banned"
rb ban "$C" 15s >/dev/null || fail "manual ban of $C failed"
check "with both sources the kernel element keeps the longer end (about 60s)" between 50 "$(elem_left s4_all "$C")" 61
rb unban "$C" --jail sshd >/dev/null && pass "the sshd source alone is lifted" || fail "unban --jail failed"
check "the kernel element falls back to the manual 15s instead of clearing" between 1 "$(elem_left s4_all "$C")" 16
if blocked "nosuch@$SUT4" "$C"; then pass "$C stays blocked while the manual source lives"; else fail "$C was reachable although still banned manually"; fi
rb unban "$C" >/dev/null && check "lifting the manual source makes $C reachable" ssh_try "nosuch@$SUT4" "$C" || fail "final unban failed"

touch "$REFUSES"
rb ban "$A" permanent >"$WORK/order.out" 2>&1
check "ban reports failure when nft refuses" test "$?" -ne 0
check "the report names nft" grep -q "nft did not apply" "$WORK/order.out"
check "status shows the ban that the kernel lacks" status_says "$A is banned in the state but missing from the kernel"
rm "$REFUSES"
if wait_for 'test "$(elem_left s4_all '"$A"')" = permanent' 8; then pass "once nft works again the reconcile adds the missing ban"; else fail "the missing ban was not added"; fi
if blocked "nosuch@$SUT4"; then pass "$A is blocked by the converged permanent ban"; else fail "$A was reachable"; fi
touch "$REFUSES"
rb unban "$A" >"$WORK/order.out" 2>&1
check "unban reports failure when nft refuses" test "$?" -ne 0
check "status shows the element the kernel still holds" status_says "$A is still in the kernel but no longer banned in the state"
rm "$REFUSES"
if wait_for 'test "$(elem_left s4_all '"$A"')" = absent' 8; then pass "once nft works again the reconcile deletes the leftover element"; else fail "the leftover element stayed"; fi
check "$A is reachable after both sides converged" ssh_try "nosuch@$SUT4"
rb status >"$WORK/status-4.txt" 2>&1
if grep -q "0 difference(s) between state and kernel" "$WORK/status-4.txt"; then
    pass "nothing differs any more"
else
    fail "nothing differs any more"; cat "$WORK/status-4.txt"
fi

echo "== 5. restart recovery and the back-off =="
rb_stop
write_cfg "$WORK/journal-20s.toml" 20s "journal = \"$SSHD_UNIT.service\""
CFG="$WORK/journal-20s.toml"
rb_start || { fail "restart with a 20s ban time failed"; stage_done stage1; exit 1; }
fail_ssh 3 "nosuch@$SUT4" "$D" || fail "sshd did not answer three attempts from $D"
wait_for 'test "$(elem_left s4_all '"$D"')" != absent' 3 || fail "$D was not banned"
check "the first offence is banned for 20s" between 15 "$(elem_left s4_all "$D")" 21
FIRST_UNTIL=$(ban_until "$D" sshd)
rb_stop
nft_sut delete table inet rustsentinel
rb_start || { fail "restart after the table loss failed"; stage_done stage1; exit 1; }
SECOND_UNTIL=$(ban_until "$D" sshd)
check "the ban's end time survived stop, table loss and restart" bash -c '(($1 - $2 <= 2000)) && (($1 >= $2))' _ "$SECOND_UNTIL" "$FIRST_UNTIL"
check "the ban is in the rebuilt kernel set" test "$(elem_left s4_all "$D")" -gt 0
sleep $(( $(elem_left s4_all "$D") + 1 ))
check "after 20s the first ban is over" ssh_try "nosuch@$SUT4" "$D"
fail_ssh 3 "nosuch@$SUT4" "$D" || fail "sshd did not answer three attempts from $D"
if wait_for 'test "$(elem_left s4_all '"$D"')" != absent' 8; then
    pass "$D was banned again"
else
    fail "$D was not banned again"
    echo "diag: elem_left=$(elem_left s4_all "$D")"
    nft_sut list set inet rustsentinel s4_all
    rb status | sed -n '1,6p'
    tail -n 6 "$DAEMON_LOG"
fi
check "the second offence is banned for 40s (x2)" between 34 "$(elem_left s4_all "$D")" 41
check "status counts the second strike" status_has "$D" sshd all 2
rb unban "$D" >/dev/null

echo "== 6. IPv6 /64 and the kernel whitelist =="
fail_ssh 3 "nosuch@$SUT6" "$ATK6" || fail "sshd did not answer three attempts over IPv6"
if wait_for 'test "$(elem_left s6_all fd00:200:99::/64)" != absent' 3; then pass "the address is banned as its whole /64: fd00:200:99::/64"; else fail "no /64 element appeared"; fi
if blocked "nosuch@$SUT6" "$ATK6B"; then pass "$ATK6B, another address of the same /64, is blocked too"; else fail "the neighbouring address was not blocked"; fi
fail_ssh 5 "nosuch@$SUT4" "$WHITE" && pass "five refusals from the whitelisted $WHITE reached sshd" || fail "sshd did not answer"
check "the whitelist keeps $WHITE out of the ban list (user space)" status_lacks "$WHITE"
nft_sut add element inet rustsentinel s4_all "{ $WHITE }"
if ssh_try "nosuch@$SUT4" "$WHITE"; then pass "a forced element cannot block a whitelisted address: the allow rule returns first (kernel)"; else fail "the whitelisted address was blocked"; fi
rb unban "$ATK6" >/dev/null && check "the /64 is reachable again from $ATK6B" ssh_try "nosuch@$SUT6" "$ATK6B" || fail "unban of the /64 failed"

echo "== 7. the same preset on a syslog file =="
journalctl -f -n 0 -o short "_SYSTEMD_UNIT=$SSHD_UNIT.service" >>"$WORK/auth.log" 2>/dev/null &
BRIDGE_PID=$!
printf '%s\n' \
    "Dec  5 01:00:00 sut sshd-session[1]: Failed password for invalid user old from $F port 1 ssh2" \
    "Dec  5 01:00:01 sut sshd-session[1]: Failed password for invalid user old from $F port 2 ssh2" \
    "Dec  5 01:00:02 sut sshd-session[1]: Failed password for invalid user old from $F port 3 ssh2" \
    "Dec  5 01:00:03 sut sshd-session[1]: Failed password for invalid user old from $F port 4 ssh2" >>"$WORK/auth.log"
rb_stop
write_cfg "$WORK/file.toml" 60s "log = \"$WORK/auth.log\""
CFG="$WORK/file.toml"
rb_start || { fail "restart with the file source failed"; stage_done stage1; exit 1; }
sleep 2.5
check "old lines of the file do not ban at startup" status_lacks "$F"
fail_ssh 3 "nosuch@$SUT4" "$F" || fail "sshd did not answer three attempts from $F"
if wait_for 'test "$(elem_left s4_all '"$F"')" != absent' 6; then pass "failures reach rustsentinel through the syslog-format file and ban $F"; else fail "$F was not banned from the file source"; fi
check "the file line that was counted has the sshd-session tag" grep -q "sshd-session\[[0-9]*\]: Failed password for invalid user nosuch from $F " "$WORK/auth.log"
SAMPLE="$WORK/sample.log"
# Only the lines of the live attack: the four hand-written ones above belong to the cold start.
grep "Failed password for invalid user nosuch from $F " "$WORK/auth.log" >"$SAMPLE"
runuser -u user -- "$BIN" test -c "$CFG" --jail sshd "$SAMPLE" >"$WORK/test.out" 2>&1
check "rustsentinel test needs no root and reports the ban the daemon raised" bash -c 'grep -q "would ban 1 time(s), 1 address(es)" "$1" && grep -q "hit(s) from 1 address" "$1" && grep -q "  *$2 " "$1"' _ "$WORK/test.out" "$F"
check "the time stamps of the sample were read" bash -c '! grep -q "carry no time stamp" "$1"' _ "$WORK/test.out"

echo "== 8. ISO 8601 file timestamps keep the event interval online and offline =="
rb_stop
write_cfg "$WORK/iso.toml" 60s "log = \"$WORK/iso.log\""
sed -i 's/^window = "10m"$/window = "1m"/; s/^threshold = 3$/threshold = 2/' "$WORK/iso.toml"
CFG="$WORK/iso.toml"
: >"$WORK/iso.log"
rb_start || { fail "restart with the ISO file source failed"; stage_done stage1; exit 1; }
ISO_IP=10.200.99.31
sleep 0.5
printf '%s\n' \
    "2026-12-05T01:00:00.000000+00:00 sut sshd-session[1]: Failed password for invalid user iso from $ISO_IP port 1 ssh2" \
    "2026-12-05T01:15:00.000000+00:00 sut sshd-session[1]: Failed password for invalid user iso from $ISO_IP port 2 ssh2" >"$WORK/iso.log"
sleep 2.5
check "two ISO failures 15 minutes apart do not ban" status_lacks "$ISO_IP"
runuser -u user -- "$BIN" test -c "$CFG" --jail sshd "$WORK/iso.log" >"$WORK/iso-test.out" 2>&1
check "the offline replay reads the ISO timestamps" bash -c 'grep -q "would ban 0 time(s)" "$1" && ! grep -q "carry no time stamp" "$1"' _ "$WORK/iso-test.out"
# 59.2s apart is inside the one-minute window even though the seconds differ by 60.
ISO_FRAC=10.200.99.32
: >"$WORK/iso.log"
sleep 0.5
printf '%s\n' \
    "2026-12-05T01:00:00.900000+00:00 sut sshd-session[1]: Failed password for invalid user iso from $ISO_FRAC port 1 ssh2" \
    "2026-12-05T01:01:00.100000+00:00 sut sshd-session[1]: Failed password for invalid user iso from $ISO_FRAC port 2 ssh2" >"$WORK/iso.log"
if wait_for 'test "$(elem_left s4_all '"$ISO_FRAC"')" != absent' 6; then
    pass "two ISO failures 59.2s apart ban inside the one-minute window"
else
    fail "the fraction of the ISO timestamp was dropped, so the pair missed the window"
fi
runuser -u user -- "$BIN" test -c "$CFG" --jail sshd "$WORK/iso.log" >"$WORK/iso-frac.out" 2>&1
check "the offline replay keeps the ISO fraction and bans too" bash -c 'grep -q "would ban 1 time(s)" "$1"' _ "$WORK/iso-frac.out"

echo "== teardown =="
rb_stop
echo_stop
kill "$BRIDGE_PID" 2>/dev/null
BRIDGE_PID=
sshd_stop
nft_sut list tables | grep -q 'table inet rustsentinel' && nft_sut delete table inet rustsentinel
sleep 0.3
pgrep -af "$BIN __follow|journalctl -f -n 0" | grep -v pgrep && fail "a follower or journalctl outlived the daemon" || pass "no follower process or journalctl outlives the daemon"
"$H" check-main || fail "main namespace changed"
stage_done stage1
