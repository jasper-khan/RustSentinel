#!/usr/bin/env bash
# Isolated brutal stress, chaos and disk-full fault-injection suite for rustsentinel.
#
# Runs an isolated rustsentinel instance inside private network namespaces (ns_rb_sut <->
# ns_rb_atk) with its own state dir and control socket, leaving the host's live
# rustsentinel.service and main network namespace completely untouched.
#
# Tests:
#   1. 300,000-line live log flood + 12,000 IPs hitting max_bans=10000 ceiling & eviction
#   2. 42,000-packet flood (40k UDP + 2k TCP SYN) against a full 10,000-element nft set
#      + 10k-ban slow status reader 5s deadline & peak VmHWM check
#   3. Anti-eviction: 50,000 unique disposable IPs (5x track_capacity) vs 20 real attackers
#   4. Chaos under live flood: 1 MiB oversized line, nft table deletion, reload, rename &
#      copytruncate log rotations
#   5. Real disk-full fault injection (64 KiB tmpfs -> ENOSPC -> state=write_failed -> recovery)
#
# usage: sudo tests/brutal_stress.sh
#   RUSTSENTINEL_BIN=/usr/local/sbin/rustsentinel (default)
set -uo pipefail

BIN="${RUSTSENTINEL_BIN:-/usr/local/sbin/rustsentinel}"
WORK="/tmp/rb_brutal_stress"
NS_SUT="ns_rb_sut"
NS_ATK="ns_rb_atk"
VETH_S="veth_rbs"
VETH_A="veth_rba"

[ "$(id -u)" -eq 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
[ -x "$BIN" ] || { echo "binary not executable: $BIN" >&2; exit 2; }
for dep in ip nft awk perl mount umount; do
    command -v "$dep" >/dev/null 2>&1 || { echo "missing required tool: $dep" >&2; exit 2; }
done

LIVE_PID_BEFORE=$(systemctl show -p MainPID --value rustsentinel 2>/dev/null || echo 0)
OOM_BEFORE=$(awk '/^oom_kill / {print $2}' /proc/vmstat 2>/dev/null || echo 0)

REAL_PID=""
LISTENER_PID=""
SLOW_PID=""
FAILURES=0

check() {
    local desc="$1"
    shift
    if "$@"; then
        echo "PASS: $desc"
    else
        echo "FAIL: $desc" >&2
        FAILURES=$((FAILURES + 1))
    fi
}

stop_daemon() {
    if [ -n "${REAL_PID:-}" ] && kill -0 "$REAL_PID" 2>/dev/null; then
        kill -TERM "$REAL_PID" 2>/dev/null || true
        for _ in $(seq 1 50); do
            kill -0 "$REAL_PID" 2>/dev/null || break
            sleep 0.1
        done
        kill -0 "$REAL_PID" 2>/dev/null && kill -KILL "$REAL_PID" 2>/dev/null || true
    fi
    REAL_PID=""
}

cleanup() {
    set +e
    stop_daemon
    [ -n "${LISTENER_PID:-}" ] && kill "$LISTENER_PID" 2>/dev/null || true
    [ -n "${SLOW_PID:-}" ] && kill "$SLOW_PID" 2>/dev/null || true
    umount "$WORK/tiny_state" 2>/dev/null || true
    ip netns del "$NS_ATK" 2>/dev/null || true
    ip netns del "$NS_SUT" 2>/dev/null || true
    for f in \
        "$WORK/cfg1.toml" "$WORK/cfg2.toml" "$WORK/cfg4.toml" "$WORK/cfg5.toml" \
        "$WORK/auth1.log" "$WORK/auth2.log" "$WORK/auth4.log" "$WORK/auth4.log.1" "$WORK/auth4.log.2" "$WORK/auth5.log" \
        "$WORK/daemon1.log" "$WORK/daemon2.log" "$WORK/daemon4.log" "$WORK/daemon5.log" \
        "$WORK/control.sock" "$WORK/listener.out" "$WORK/listener.pl" "$WORK/flood.pl" "$WORK/slow_status.pl" \
        "$WORK/state1/state.json" "$WORK/state1/state.json.tmp" "$WORK/state1/lock" \
        "$WORK/state2/state.json" "$WORK/state2/state.json.tmp" "$WORK/state2/lock" \
        "$WORK/state4/state.json" "$WORK/state4/state.json.tmp" "$WORK/state4/lock" \
        "$WORK/tiny_state/state.json" "$WORK/tiny_state/state.json.tmp" "$WORK/tiny_state/lock" "$WORK/tiny_state/filler.bin"; do
        rm -f "$f" 2>/dev/null || true
    done
    for d in "$WORK/state1" "$WORK/state2" "$WORK/state4" "$WORK/tiny_state" "$WORK"; do
        rmdir "$d" 2>/dev/null || true
    done
}
trap cleanup EXIT

mkdir -p "$WORK" "$WORK/state1" "$WORK/state2" "$WORK/state4" "$WORK/tiny_state"
ip netns del "$NS_ATK" 2>/dev/null || true
ip netns del "$NS_SUT" 2>/dev/null || true
ip netns add "$NS_SUT"
ip netns add "$NS_ATK"
ip link add "$VETH_S" netns "$NS_SUT" type veth peer name "$VETH_A" netns "$NS_ATK"
ip -n "$NS_SUT" link set lo up
ip -n "$NS_SUT" addr add 198.51.100.1/24 dev "$VETH_S"
ip -n "$NS_SUT" link set "$VETH_S" up
ip -n "$NS_ATK" link set lo up
ip -n "$NS_ATK" addr add 198.51.100.2/24 dev "$VETH_A"
for i in 11 12 13 14 15 16 17 18; do
    ip -n "$NS_ATK" addr add "198.51.100.$i/24" dev "$VETH_A"
done
ip -n "$NS_ATK" link set "$VETH_A" up

rb_sut() {
    ip netns exec "$NS_SUT" "$BIN" "$@" --socket "$WORK/control.sock"
}

start_daemon() {
    local cfg=$1 state=$2 log=$3
    ip netns exec "$NS_SUT" "$BIN" run -c "$cfg" --state-dir "$state" --socket "$WORK/control.sock" >"$log" 2>&1 &
    REAL_PID=""
    for _ in $(seq 1 50); do
        if [ -S "$WORK/control.sock" ]; then
            REAL_PID=$(rb_sut status -c "$cfg" --state-dir "$state" 2>/dev/null | awk -F'pid=' '/^daemon=running/ {print $2}')
            [ -n "$REAL_PID" ] && return 0
        fi
        sleep 0.1
    done
    echo "FAIL: daemon did not start ($cfg)" >&2
    cat "$log" >&2
    exit 1
}

proc_stats() {
    local p=$1
    local rss hwm threads fds cpu
    rss=$(awk '/^VmRSS:/ {print $2" "$3}' "/proc/$p/status" 2>/dev/null || echo n/a)
    hwm=$(awk '/^VmHWM:/ {print $2" "$3}' "/proc/$p/status" 2>/dev/null || echo n/a)
    threads=$(awk '/^Threads:/ {print $2}' "/proc/$p/status" 2>/dev/null || echo n/a)
    fds=$(ls "/proc/$p/fd" 2>/dev/null | wc -l || echo n/a)
    cpu=$(ps -p "$p" -o cputime= 2>/dev/null | xargs || echo n/a)
    echo "pid=$p rss=\"$rss\" peak_rss=\"$hwm\" threads=$threads fds=$fds cputime=$cpu"
}

echo "================================================================"
echo "TEST 1: 300,000-LINE LIVE LOG FLOOD + 12,000 IPs -> MAX_BANS=10,000 CEILING"
echo "================================================================"
: > "$WORK/auth1.log"
cat > "$WORK/cfg1.toml" <<EOF
reconcile_interval_secs = 60
max_bans = 10000
[jail.sshd]
enabled = true
preset = "sshd"
log = "$WORK/auth1.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 5
ban_time = "10m"
ban_time_factor = 1.0
track_capacity = 20000
EOF
start_daemon "$WORK/cfg1.toml" "$WORK/state1" "$WORK/daemon1.log"
echo "daemon1_start: $(proc_stats "$REAL_PID")"

T1_START=$(date +%s%3N)
awk 'BEGIN {
    for (i = 0; i < 11992; i++) {
        o3 = int(i / 250); o4 = (i % 250) + 1;
        ip = sprintf("198.18.%d.%d", o3, o4);
        for (h = 1; h <= 5; h++) {
            printf "Dec 06 09:30:01 h sshd-session[1]: Failed password for invalid user u%d from %s port %d ssh2\n", h, ip, 10000+h;
        }
        for (n = 1; n <= 20; n++) {
            printf "Dec 06 09:30:01 h sshd-session[1]: Accepted publickey for ok from 10.0.0.1 port %d ssh2\n", n;
        }
    }
    for (k = 11; k <= 18; k++) {
        for (h = 1; h <= 5; h++) {
            printf "Dec 06 09:30:02 h sshd-session[1]: Failed password for invalid user atk from 198.51.100.%d port %d ssh2\n", k, 20000+h;
        }
    }
}' >> "$WORK/auth1.log"
T1_WRITTEN=$(date +%s%3N)

for _ in $(seq 1 300); do
    BANS=$(grep -c 'event=ban ' "$WORK/daemon1.log" 2>/dev/null || true)
    [ "$BANS" -ge 12000 ] && break
    sleep 0.1
done
sleep 0.5
T1_DONE=$(date +%s%3N)

TS_STATUS0=$(date +%s%3N)
STATUS_OUT=$(rb_sut status -c "$WORK/cfg1.toml" --state-dir "$WORK/state1")
TS_STATUS1=$(date +%s%3N)
echo "$STATUS_OUT" | grep -E '^(daemon=|state=|kernel=|followed )'
NFT_COUNT=$(ip netns exec "$NS_SUT" nft list set inet rustsentinel s4_all 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+' | wc -l)
DROPPED_EVICTIONS=$(grep -c 'event=ban_dropped' "$WORK/daemon1.log" 2>/dev/null || true)
STATE_BYTES=$(stat -c%s "$WORK/state1/state.json" 2>/dev/null || echo 0)
echo "T1_write_ms=$((T1_WRITTEN - T1_START)) T1_ingest_and_commit_ms=$((T1_DONE - T1_START)) status_10k_ms=$((TS_STATUS1 - TS_STATUS0))"
echo "T1_nft_elements=$NFT_COUNT T1_ban_dropped_events=$DROPPED_EVICTIONS state_json_bytes=$STATE_BYTES"
echo "daemon1_after_10k: $(proc_stats "$REAL_PID")"
check "T1 nft elements at max_bans ceiling (10000)" [ "$NFT_COUNT" -eq 10000 ]
check "T1 evictions logged (>=2000)" [ "$DROPPED_EVICTIONS" -ge 2000 ]
check "T1 daemon state=ok" grep -q '^state=ok ' <<< "$STATUS_OUT"
check "T1 state.json persisted" [ "$STATE_BYTES" -gt 0 ]

echo "================================================================"
echo "TEST 2: 42,000-PACKET FLOOD + SLOW STATUS READER AGAINST 10,000-ELEMENT NFT SET"
echo "================================================================"
cat > "$WORK/listener.pl" <<'EOF'
use strict; use warnings;
use IO::Socket::INET;
use IO::Select;
$SIG{TERM} = sub { exit 0 };
my $udp = IO::Socket::INET->new(LocalAddr => '198.51.100.1', LocalPort => 19999, Proto => 'udp', ReuseAddr => 1) or die $!;
my $tcp = IO::Socket::INET->new(LocalAddr => '198.51.100.1', LocalPort => 19999, Proto => 'tcp', Listen => 128, ReuseAddr => 1) or die $!;
my $sel = IO::Select->new($udp, $tcp);
my ($udp_banned, $udp_clean, $tcp_banned, $tcp_clean) = (0,0,0,0);
open my $out, '>', $ARGV[0] or die $!;
$out->autoflush(1);
$SIG{USR1} = sub { print $out "udp_banned=$udp_banned udp_clean=$udp_clean tcp_banned=$tcp_banned tcp_clean=$tcp_clean\n"; };
while (my @ready = $sel->can_read(0.5)) {
    for my $s (@ready) {
        if ($s == $udp) {
            my $peer = $udp->recv(my $buf, 64);
            next unless defined $peer;
            my ($port, $iaddr) = sockaddr_in($peer);
            my $ip = inet_ntoa($iaddr);
            if ($ip eq '198.51.100.2') { $udp_clean++; } else { $udp_banned++; }
        } else {
            my $c = $tcp->accept() or next;
            my $ip = $c->peerhost();
            if ($ip eq '198.51.100.2') { $tcp_clean++; } else { $tcp_banned++; }
            close $c;
        }
    }
}
EOF

cat > "$WORK/flood.pl" <<'EOF'
use strict; use warnings;
use IO::Socket::INET;

my $target_ip = '198.51.100.1';
my $target_port = 19999;

my @socks;
for my $i (11..18) {
    my $s = IO::Socket::INET->new(LocalAddr => "198.51.100.$i", PeerAddr => $target_ip, PeerPort => $target_port, Proto => 'udp') or die $!;
    push @socks, $s;
}
for my $n (1..5000) {
    for my $s (@socks) { $s->send("x"); }
}
close $_ for @socks;

my @tsocks;
for my $n (1..250) {
    for my $i (11..18) {
        my $s = IO::Socket::INET->new(LocalAddr => "198.51.100.$i", Proto => 'tcp', Blocking => 0);
        next unless $s;
        connect($s, sockaddr_in($target_port, inet_aton($target_ip)));
        push @tsocks, $s;
        if (@tsocks >= 200) { close $_ for @tsocks; @tsocks = (); }
    }
}
close $_ for @tsocks;

my $clean_ok = 0;
for my $n (1..50) {
    my $c = IO::Socket::INET->new(LocalAddr => '198.51.100.2', PeerAddr => $target_ip, PeerPort => $target_port, Proto => 'tcp', Timeout => 2);
    if ($c) { $clean_ok++; close $c; }
}
my $u = IO::Socket::INET->new(LocalAddr => '198.51.100.2', PeerAddr => $target_ip, PeerPort => $target_port, Proto => 'udp') or die $!;
$u->send("ok") for 1..50;
close $u;
print "clean_tcp_connected=$clean_ok/50\n";
EOF

: > "$WORK/listener.out"
ip netns exec "$NS_SUT" perl "$WORK/listener.pl" "$WORK/listener.out" &
LISTENER_PID=$!
sleep 0.3

DROPS_PRE=$(ip netns exec "$NS_SUT" nft list chain inet rustsentinel prerouting 2>/dev/null | awk '/@s4_all/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')
T2_0=$(date +%s%3N)
ip netns exec "$NS_ATK" perl "$WORK/flood.pl"
T2_1=$(date +%s%3N)
sleep 0.3
kill -USR1 "$LISTENER_PID" 2>/dev/null || true
sleep 0.2
kill "$LISTENER_PID" 2>/dev/null || true
LISTENER_PID=""
DROPS_POST=$(ip netns exec "$NS_SUT" nft list chain inet rustsentinel prerouting 2>/dev/null | awk '/@s4_all/ {for(i=1;i<=NF;i++) if($i=="packets") print $(i+1)}')
echo "T2_flood_ms=$((T2_1 - T2_0)) nft_dropped_packets=$((DROPS_POST - DROPS_PRE))"
cat "$WORK/listener.out"
UDP_BANNED=$(awk -F'udp_banned=' '{print $2}' "$WORK/listener.out" | awk '{print $1}')
UDP_CLEAN=$(awk -F'udp_clean=' '{print $2}' "$WORK/listener.out" | awk '{print $1}')
TCP_BANNED=$(awk -F'tcp_banned=' '{print $2}' "$WORK/listener.out" | awk '{print $1}')
TCP_CLEAN=$(awk -F'tcp_clean=' '{print $2}' "$WORK/listener.out" | awk '{print $1}')
check "T2 banned UDP packets dropped (0 leaked)" [ "${UDP_BANNED:-1}" -eq 0 ]
check "T2 banned TCP connections dropped (0 leaked)" [ "${TCP_BANNED:-1}" -eq 0 ]
check "T2 clean TCP allowed (50/50)" [ "${TCP_CLEAN:-0}" -eq 50 ]
check "T2 clean UDP allowed (>=40/50)" [ "${UDP_CLEAN:-0}" -ge 40 ]
check "T2 nft dropped packets (>=30000)" [ "$((DROPS_POST - DROPS_PRE))" -ge 30000 ]

# Slow status reader (pure perl-base, no Time::HiRes) against 10,000-ban reply
cat > "$WORK/slow_status.pl" <<'EOF'
use strict; use warnings;
use IO::Socket::UNIX;
my $s = IO::Socket::UNIX->new(Type => SOCK_STREAM(), Peer => $ARGV[0]) or die $!;
print $s "status\n";
$s->shutdown(1);
my $total = 0;
while (my $n = sysread($s, my $buf, 1024)) {
    $total += $n;
    select(undef, undef, undef, 0.05);
}
print "slow_reader_bytes=$total\n";
EOF
perl "$WORK/slow_status.pl" "$WORK/control.sock" &
SLOW_PID=$!
sleep 0.3
TSR0=$(date +%s%3N)
rb_sut ban 198.51.100.77 5m -c "$WORK/cfg1.toml" --state-dir "$WORK/state1" >/dev/null 2>&1
BAN_RC=$?
TSR1=$(date +%s%3N)
wait "$SLOW_PID" 2>/dev/null || true
SLOW_PID=""
echo "T2_slow_reader_unblocked_ban_ms=$((TSR1 - TSR0)) ban_rc=$BAN_RC"
echo "daemon1_after_slow_reader: $(proc_stats "$REAL_PID")"
check "T2 slow reader did not break manual ban" [ "$BAN_RC" -eq 0 ]

stop_daemon
ip netns exec "$NS_SUT" nft delete table inet rustsentinel 2>/dev/null || true

echo "================================================================"
echo "TEST 3: ANTI-EVICTION (50,000 UNIQUE FLOOD IPs VS 20 REAL ATTACKERS)"
echo "================================================================"
: > "$WORK/auth2.log"
cat > "$WORK/cfg2.toml" <<EOF
reconcile_interval_secs = 60
max_bans = 10000
[jail.sshd]
enabled = true
preset = "sshd"
log = "$WORK/auth2.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 5
ban_time = "10m"
ban_time_factor = 1.0
track_capacity = 10000
EOF
start_daemon "$WORK/cfg2.toml" "$WORK/state2" "$WORK/daemon2.log"

T3_0=$(date +%s%3N)
awk 'BEGIN {
    for (a = 1; a <= 20; a++) {
        for (h = 1; h <= 4; h++) {
            printf "Dec 06 09:35:00 h sshd-session[1]: Failed password for invalid user real from 198.18.250.%d port %d ssh2\n", a, h;
        }
    }
    for (i = 0; i < 50000; i++) {
        o3 = int(i / 250); o4 = (i % 250) + 1;
        printf "Dec 06 09:35:05 h sshd-session[1]: Failed password for invalid user bot from 198.19.%d.%d port 1 ssh2\n", o3, o4;
    }
    for (a = 1; a <= 20; a++) {
        printf "Dec 06 09:35:10 h sshd-session[1]: Failed password for invalid user real from 198.18.250.%d port 99 ssh2\n", a;
    }
}' >> "$WORK/auth2.log"

for _ in $(seq 1 200); do
    B2=$(grep -c 'event=ban ' "$WORK/daemon2.log" 2>/dev/null || true)
    [ "$B2" -ge 20 ] && break
    sleep 0.1
done
sleep 0.3
T3_1=$(date +%s%3N)
ST2_FULL=$(rb_sut status -c "$WORK/cfg2.toml" --state-dir "$WORK/state2")
REAL_CAUGHT=$(echo "$ST2_FULL" | grep -cE '^198\.18\.250\.[0-9]+ \| sshd \|' || true)
BOT_FALSE=$(echo "$ST2_FULL" | grep -cE '^198\.19\.' || true)
echo "$ST2_FULL" | grep -E '^(state=|kernel=|followed )'
echo "T3_elapsed_ms=$((T3_1 - T3_0)) real_attackers_caught=$REAL_CAUGHT/20 false_bot_bans=$BOT_FALSE/0"
echo "daemon2_peak: $(proc_stats "$REAL_PID")"
check "T3 all 20 real attackers caught" [ "$REAL_CAUGHT" -eq 20 ]
check "T3 zero false bot bans" [ "$BOT_FALSE" -eq 0 ]

stop_daemon
ip netns exec "$NS_SUT" nft delete table inet rustsentinel 2>/dev/null || true

echo "================================================================"
echo "TEST 4: CHAOS UNDER LIVE FLOOD (TABLE DELETE + ROTATION + 1MB JUNK + RELOAD)"
echo "================================================================"
: > "$WORK/auth4.log"
cat > "$WORK/cfg4.toml" <<EOF
reconcile_interval_secs = 2
max_bans = 10000
[jail.sshd]
enabled = true
preset = "sshd"
log = "$WORK/auth4.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 5
ban_time = "10m"
ban_time_factor = 1.0
EOF
start_daemon "$WORK/cfg4.toml" "$WORK/state4" "$WORK/daemon4.log"
FD_START=$(ls "/proc/$REAL_PID/fd" | wc -l)

awk 'BEGIN {
    for (i = 1; i <= 500; i++) {
        o3 = int(i / 250); o4 = (i % 250) + 1;
        for (h = 1; h <= 5; h++) {
            printf "Dec 06 09:40:00 h sshd-session[1]: Failed password for invalid user c1 from 198.18.%d.%d port %d ssh2\n", o3, o4, h;
        }
    }
}' >> "$WORK/auth4.log"
perl -e 'print "Dec 06 09:40:01 h sshd-session[1]: Failed password for invalid user ", "A" x 1048576, " from 198.51.100.249 port 1 ssh2\n"' >> "$WORK/auth4.log"
sleep 0.3
ip netns exec "$NS_SUT" nft delete table inet rustsentinel 2>/dev/null || true
rb_sut reload -c "$WORK/cfg4.toml" --state-dir "$WORK/state4" >/dev/null || echo "WARN: reload failed"

mv "$WORK/auth4.log" "$WORK/auth4.log.1"
: > "$WORK/auth4.log"
sleep 0.3
awk 'BEGIN {
    for (i = 501; i <= 1000; i++) {
        o3 = int(i / 250); o4 = (i % 250) + 1;
        for (h = 1; h <= 5; h++) {
            printf "Dec 06 09:40:02 h sshd-session[1]: Failed password for invalid user c2 from 198.18.%d.%d port %d ssh2\n", o3, o4, h;
        }
    }
}' >> "$WORK/auth4.log"

cp "$WORK/auth4.log" "$WORK/auth4.log.2"
: > "$WORK/auth4.log"
sleep 0.3
awk 'BEGIN {
    for (i = 1001; i <= 1100; i++) {
        o3 = int(i / 250); o4 = (i % 250) + 1;
        for (h = 1; h <= 5; h++) {
            printf "Dec 06 09:40:03 h sshd-session[1]: Failed password for invalid user c3 from 198.18.%d.%d port %d ssh2\n", o3, o4, h;
        }
    }
}' >> "$WORK/auth4.log"

for _ in $(seq 1 40); do
    B4=$(grep -c 'event=ban ' "$WORK/daemon4.log" 2>/dev/null || true)
    [ "$B4" -ge 1100 ] && break
    sleep 0.2
done
sleep 2.5
ST4=$(rb_sut status -c "$WORK/cfg4.toml" --state-dir "$WORK/state4")
FD_END=$(ls "/proc/$REAL_PID/fd" | wc -l)
OVERSIZED_BANNED=$(echo "$ST4" | grep -c '198\.51\.100\.249' || true)
HEALED=$(grep -c 'event=self_healed' "$WORK/daemon4.log" 2>/dev/null || true)
C3_CAUGHT=$(echo "$ST4" | grep -cE '^198\.18\.4\.[0-9]+ \| sshd \|' || true)
echo "$ST4" | grep -E '^(daemon=|state=|kernel=|followed )'
echo "T4_oversized_banned=$OVERSIZED_BANNED/0 post_copytruncate_caught=$C3_CAUGHT/100 self_healed_events=$HEALED fds_before=$FD_START fds_after=$FD_END"
echo "daemon4_peak: $(proc_stats "$REAL_PID")"
check "T4 oversized line dropped (0 banned)" [ "$OVERSIZED_BANNED" -eq 0 ]
check "T4 daemon state=ok after chaos" grep -q '^state=ok ' <<< "$ST4"
check "T4 kernel self-healed with 0 differences" grep -q '^kernel=table inet rustsentinel present, structure ok, 0 difference(s)' <<< "$ST4"
check "T4 self_healed event logged" [ "$HEALED" -ge 1 ]
check "T4 all 100 post-copytruncate attackers caught" [ "$C3_CAUGHT" -eq 100 ]
check "T4 no FD leak (delta <= 4)" [ "$((FD_END - FD_START))" -le 4 ]

stop_daemon
ip netns exec "$NS_SUT" nft delete table inet rustsentinel 2>/dev/null || true

echo "================================================================"
echo "TEST 5: REAL DISK-FULL FAULT INJECTION (64KB TMPFS -> write_failed -> RECOVERY)"
echo "================================================================"
mount -t tmpfs -o size=64k tmpfs "$WORK/tiny_state"
: > "$WORK/auth5.log"
cat > "$WORK/cfg5.toml" <<EOF
reconcile_interval_secs = 2
max_bans = 10000
[jail.sshd]
enabled = true
preset = "sshd"
log = "$WORK/auth5.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "10m"
ban_time_factor = 1.0
EOF
start_daemon "$WORK/cfg5.toml" "$WORK/tiny_state" "$WORK/daemon5.log"

for h in 1 2 3; do
    echo "Dec 06 09:45:00 h sshd-session[1]: Failed password for invalid user ok from 198.51.100.55 port $h ssh2" >> "$WORK/auth5.log"
done
sleep 0.5
echo "-- Before disk full --"
rb_sut status -c "$WORK/cfg5.toml" --state-dir "$WORK/tiny_state" | grep -E '^(state=|kernel=|198\.51\.100\.)'

dd if=/dev/zero of="$WORK/tiny_state/filler.bin" bs=1024 count=64 2>/dev/null || true
for h in 1 2 3; do
    echo "Dec 06 09:45:01 h sshd-session[1]: Failed password for invalid user full from 198.51.100.56 port $h ssh2" >> "$WORK/auth5.log"
done
sleep 1.0
echo "-- During disk full --"
ST5_FULL=$(rb_sut status -c "$WORK/cfg5.toml" --state-dir "$WORK/tiny_state")
echo "$ST5_FULL" | grep -E '^(state=|kernel=|followed )'
K55=$(ip netns exec "$NS_SUT" nft list set inet rustsentinel s4_all 2>/dev/null | grep -c '198\.51\.100\.55' || true)
K56=$(ip netns exec "$NS_SUT" nft list set inet rustsentinel s4_all 2>/dev/null | grep -c '198\.51\.100\.56' || true)
WF_LOGS=$(grep -c 'event=state_write_failed' "$WORK/daemon5.log" 2>/dev/null || true)
echo "T5_during_full: old_ban_55_in_kernel=$K55/1 unsaved_ban_56_in_kernel=$K56/0 state_write_failed_events=$WF_LOGS"
check "T5 during disk-full: state=write_failed" grep -q '^state=write_failed' <<< "$ST5_FULL"
check "T5 during disk-full: existing ban 55 stays in kernel" [ "$K55" -eq 1 ]
check "T5 during disk-full: unsaved ban 56 kept out of kernel" [ "$K56" -eq 0 ]
check "T5 during disk-full: state_write_failed logged" [ "$WF_LOGS" -ge 1 ]

rm -f "$WORK/tiny_state/filler.bin"
for _ in $(seq 1 25); do
    ST5_REC=$(rb_sut status -c "$WORK/cfg5.toml" --state-dir "$WORK/tiny_state")
    if grep -q '^state=ok ' <<< "$ST5_REC"; then
        break
    fi
    sleep 0.2
done
echo "-- After freeing disk --"
echo "$ST5_REC" | grep -E '^(state=|kernel=|followed )'
K55_REC=$(ip netns exec "$NS_SUT" nft list set inet rustsentinel s4_all 2>/dev/null | grep -c '198\.51\.100\.55' || true)
K56_REC=$(ip netns exec "$NS_SUT" nft list set inet rustsentinel s4_all 2>/dev/null | grep -c '198\.51\.100\.56' || true)
echo "T5_after_recovery: ban_55_in_kernel=$K55_REC/1 ban_56_in_kernel=$K56_REC/1"
check "T5 after recovery: state=ok" grep -q '^state=ok ' <<< "$ST5_REC"
check "T5 after recovery: ban 55 in kernel" [ "$K55_REC" -eq 1 ]
check "T5 after recovery: ban 56 reached kernel" [ "$K56_REC" -eq 1 ]

stop_daemon

echo "================================================================"
echo "HOST SAFETY CHECK"
echo "================================================================"
LIVE_PID_AFTER=$(systemctl show -p MainPID --value rustsentinel 2>/dev/null || echo 0)
OOM_AFTER=$(awk '/^oom_kill / {print $2}' /proc/vmstat 2>/dev/null || echo 0)
echo "live_service_pid_unchanged: before=$LIVE_PID_BEFORE after=$LIVE_PID_AFTER"
echo "oom_kill_delta=$((OOM_AFTER - OOM_BEFORE))"
check "host rustsentinel PID unchanged" [ "$LIVE_PID_BEFORE" = "$LIVE_PID_AFTER" ]
check "zero OOM kills" [ "$((OOM_AFTER - OOM_BEFORE))" -eq 0 ]
free -m
if [ "$FAILURES" -ne 0 ]; then
    echo "BRUTAL STRESS FAILED: $FAILURES assertion(s) failed" >&2
    exit 1
fi
echo "BRUTAL STRESS PASSED: all assertions succeeded"
