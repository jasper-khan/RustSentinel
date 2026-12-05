#!/usr/bin/env bash
# rustsentinel test topology: ns_atk (attacker) -> ns_sut (system under test) -> ns_dst (backend).
# The host's main namespace is never touched: management sshd and its ruleset stay as they are.
#
# usage: tests/netns_harness.sh up|down|status|baseline|check-main
#        tests/netns_harness.sh atk|sut|dst [--] CMD...
#        eval "$(tests/netns_harness.sh env)"     # export the constants below
#        eval "$(tests/netns_harness.sh lib)"      # the test library the stage scripts use
set -euo pipefail

ATK=ns_atk
SUT=ns_sut
DST=ns_dst
ATK_IF=veth_atk
SUT_IN=veth_sut_in
SUT_OUT=veth_sut_out
DST_IF=veth_dst
export ATK4=10.200.99.2 ATK6=fd00:200:99::2 ATK6B=fd00:200:99::3
export SUT4=10.200.99.1 SUT6=fd00:200:99::1
export DST4=10.200.100.2
export SUT_SSH_PORT=2222 SUT_ECHO_PORT=2223 SUT_OTHER_PORT=8081 SUT_PUB_PORT=8080 DST_WEB_PORT=80
export RUSTSENTINEL_WORK="${RUSTSENTINEL_WORK:-/data/rustsentinel-dev}"
BASELINE="$RUSTSENTINEL_WORK/baseline"

need_root() { [ "$(id -u)" = 0 ] || { echo "netns_harness: run as root (sudo)" >&2; exit 1; }; }
x() { echo "+ $*"; "$@"; }
ns_exists() { ip netns list | awk '{print $1}' | grep -qx "$1"; }

# The host ruleset carries live packet counters, so compare it with them stripped.
normalize_ruleset() { nft list ruleset 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; }

# ---- test library for the stage scripts: eval "$(tests/netns_harness.sh lib)" ----
# A stage script sets ROOT, BIN and CFG, calls stage_init, and uses the rest from there.
export SSH_TIMEOUT=3 SSHD_UNIT=rustsentinel-test-sshd
ELEM_JQ='
    def val: if type == "object" and has("prefix") then "\(.prefix.addr)/\(.prefix.len)" else . end;
    [.nftables[] | .set? // empty | .elem[]? |
     (if type == "string" then {val: .} elif has("elem") then (.elem + {timeout: (.elem.timeout // .timeout)}) else . end) |
     . as $e | (($e.val // $e) | val) as $v | select($v == $a) |
     (if $e.expires then ($e.expires | tostring) else "permanent" end)] | first // "absent"'

# Poll a shell condition until it holds (0.1s steps); non-zero when `limit` seconds pass first.
wait_for() {
    local what=$1 limit=${2:-10}
    local deadline=$((SECONDS + limit))
    until eval "$what" >/dev/null 2>&1; do
        ((SECONDS < deadline)) || return 1
        sleep 0.1
    done
    return 0
}
pass() { PASS=$((PASS + 1)); echo "PASS: $*"; }
fail() { FAIL=$((FAIL + 1)); FAILED+=("$*"); echo "FAIL: $*"; }
check() { local what=$1; shift; if "$@" >/dev/null 2>&1; then pass "$what"; else fail "$what"; fi; }
now_ms() { date +%s%3N; }

# stage_init NAME: a fresh work directory, a clean table, and a record of everything printed.
stage_init() {
    [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
    local name=$1 stamp
    if pgrep -f "$BIN run" >/dev/null 2>&1; then
        echo "a rustsentinel daemon is still running; stop it first:" >&2
        pgrep -af "$BIN run" >&2
        exit 3
    fi
    stamp=$(date +%Y%m%dT%H%M%S)
    WORK="$RUSTSENTINEL_WORK/runs/$name-$stamp"
    # A unit name of this run alone: a unit an earlier run left behind cannot be in the way.
    SSHD_UNIT="rustsentinel-test-sshd-$$"
    mkdir -p "$WORK" "$RUSTSENTINEL_WORK/records"
    STATE_DIR="$WORK/state"
    SOCK="$WORK/control.sock"
    NFT=/usr/sbin/nft
    DAEMON_LOG="$WORK/daemon.log"
    exec > >(tee -a "$RUSTSENTINEL_WORK/records/$name-$stamp.log") 2>&1
    echo "== $name: $(date -u +%FT%TZ), $("$BIN" --version), kernel $(uname -r), $(nft --version | head -1), $(sshd -V 2>&1 | head -1) =="
    nft_sut list tables | grep -q 'table inet rustsentinel' && nft_sut delete table inet rustsentinel
    return 0
}
stage_done() {
    echo "== $1: $PASS passed, $FAIL failed =="
    ((${#FAILED[@]} == 0)) || printf 'failed: %s\n' "${FAILED[@]}"
    printf '%s %s passed=%d failed=%d\n' "$1" "${WORK##*/}" "$PASS" "$FAIL" >>"$RUSTSENTINEL_WORK/records/summary.txt"
    ((FAIL == 0))
}

# The drill installs a unit, an account and paths on the host itself. A marker in the state
# directory records that these resources belong to the drill; without it, existing resources
# may be a real installation the drill must never wipe.
DRILL_MARKER=/var/lib/rustsentinel/.rustsentinel-drill-owned
drill_guard() {
    [ "$(id -u)" = 0 ] || { echo "run as root (sudo)" >&2; exit 1; }
    [ -e "$DRILL_MARKER" ] && return 0
    local conflicts=() path
    for path in /usr/local/sbin/rustsentinel /etc/systemd/system/rustsentinel.service /etc/rustsentinel /var/lib/rustsentinel /run/rustsentinel; do
        [ -e "$path" ] && conflicts+=("$path")
    done
    id rustsentinel >/dev/null 2>&1 && conflicts+=("the rustsentinel account")
    systemctl list-unit-files 'rustsentinel*' --no-legend 2>/dev/null | grep -q . && conflicts+=("a rustsentinel systemd unit")
    nft list table inet rustsentinel >/dev/null 2>&1 && conflicts+=("nft table inet rustsentinel in the main namespace")
    if ns_exists "$SUT" && ip netns exec "$SUT" nft list table inet rustsentinel >/dev/null 2>&1; then
        conflicts+=("nft table inet rustsentinel in $SUT")
    fi
    if ((${#conflicts[@]})); then
        echo "refusing to run: these resources exist and were not created by this drill:" >&2
        printf '  %s\n' "${conflicts[@]}" >&2
        echo "remove them, or run the drill on a host without that installation" >&2
        exit 3
    fi
}
drill_claim() {
    install -d -m 0700 /var/lib/rustsentinel
    : >"$DRILL_MARKER"
}

# nft inside ns_sut, and questions about the rustsentinel table.
nft_sut() { ip netns exec "$SUT" nft "$@"; }
# Seconds left on SET's element ADDR ("permanent" for one without end, "absent" when gone).
elem_left() { nft_sut -j list set inet rustsentinel "$1" | jq -r --arg a "$2" "$ELEM_JQ"; }
# Packets the drop rule of SET counted.
drop_packets() { nft_sut list chain inet rustsentinel prerouting | awk -v s="@${1:-s4_all}" 'index($0, s " counter") { for (i = 1; i <= NF; i++) if ($i == "packets") print $(i + 1) }'; }
table_present() { nft_sut list tables | grep -q 'table inet rustsentinel'; }

# The CLI, run inside ns_sut against this stage's daemon (or offline when it is stopped).
rb() { ip netns exec "$SUT" "$BIN" "$@" -c "$CFG" --state-dir "$STATE_DIR" --socket "$SOCK" --nft "$NFT"; }
rb_pid() { rb status 2>/dev/null | sed -n 's/^daemon=running pid=\([0-9]*\).*/\1/p'; }
# When the ban of IP (as `status` lists it) runs out, in ms since the epoch.
ban_until() { rb status | awk -v ip="$1" -v jail="$2" '$1 == ip && $3 == jail { print $NF }' | tr -d ')' | while read -r at; do date -d "$at" +%s%3N; done; }
rb_start() {
    ip netns exec "$SUT" setsid nohup "$BIN" run -c "$CFG" --state-dir "$STATE_DIR" --socket "$SOCK" --nft "$NFT" >>"$DAEMON_LOG" 2>&1 </dev/null &
    wait_for 'test -n "$(rb_pid)"' "${1:-10}" || { echo "---- daemon log:" >&2; tail -n 20 "$DAEMON_LOG" >&2; return 1; }
    return 0
}
rb_stop() {
    local pid
    pid=$(rb_pid)
    [ -n "$pid" ] || return 0
    kill "$pid"
    wait_for '! kill -0 "$pid" 2>/dev/null' 10 || { echo "daemon $pid did not exit" >&2; kill -9 "$pid"; return 1; }
    return 0
}

# A real sshd in ns_sut, run by systemd (so its lines reach the journal with a trusted unit)
# and fed by real ssh clients from ns_atk that always give a wrong password.
sshd_prepare() {
    ssh-keygen -q -N '' -t ed25519 -f "$WORK/ssh_host_ed25519_key"
    cat >"$WORK/sshd_config" <<EOF
Port $SUT_SSH_PORT
HostKey "$WORK/ssh_host_ed25519_key"
PidFile "$WORK/sshd.pid"
PasswordAuthentication yes
KbdInteractiveAuthentication no
PubkeyAuthentication no
PermitRootLogin prohibit-password
PerSourcePenalties no
UsePAM no
LogLevel VERBOSE
EOF
    printf '#!/bin/sh\necho definitely-the-wrong-password\n' >"$WORK/askpass"
    chmod 755 "$WORK/askpass"
}
sshd_start() {
    systemctl reset-failed "$SSHD_UNIT.service" 2>/dev/null
    systemd-run --quiet --unit="$SSHD_UNIT" --property="NetworkNamespacePath=/run/netns/$SUT" --property=Restart=no \
        /usr/sbin/sshd -D -f "$WORK/sshd_config" || return 1
    wait_for 'echo | ip netns exec "$ATK" nc -w 2 "$SUT4" "$SUT_SSH_PORT" 2>/dev/null | grep -q "^SSH-"' 10 || return 1
    return 0
}
sshd_stop() { systemctl stop "$SSHD_UNIT.service" 2>/dev/null; systemctl reset-failed "$SSHD_UNIT.service" 2>/dev/null; }
# One attempt from ns_atk (optionally from SOURCE): 0 when sshd answered and refused the
# password, 1 when nothing answered.
ssh_try() {
    local target=$1 source=${2:-}
    SSH_ASKPASS="$WORK/askpass" SSH_ASKPASS_REQUIRE=force ip netns exec "$ATK" ssh -n \
        -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR \
        -o NumberOfPasswordPrompts=1 -o PreferredAuthentications=password -o PubkeyAuthentication=no \
        -o ConnectTimeout="$SSH_TIMEOUT" ${source:+-b "$source"} -p "$SUT_SSH_PORT" "$target" true \
        </dev/null >/dev/null 2>"$WORK/ssh.err"
    grep -q "Permission denied" "$WORK/ssh.err"
}
# N refused attempts; 0 when sshd answered all of them.
fail_ssh() {
    local n=$1 target=$2 source=${3:-} i
    for ((i = 0; i < n; i++)); do
        ssh_try "$target" "$source" || return 1
    done
    return 0
}
atk_addr() { ip -n "$ATK" addr show dev "$ATK_IF" | grep -qw "$1" || ip -n "$ATK" addr add "$1/24" dev "$ATK_IF"; }

# An echo server in ns_sut that logs what it receives, and a client that keeps one
# connection open across a ban.
echo_start() {
    cat >"$WORK/echo_server.py" <<'PY'
import socket, sys, threading, time
def serve(conn):
    with open(sys.argv[2], "a") as log, conn:
        while data := conn.recv(1024):
            log.write(f"{time.time():.3f} {data!r}\n")
            log.flush()
            conn.sendall(data)
srv = socket.socket()
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("0.0.0.0", int(sys.argv[1])))
srv.listen(16)
while conn := srv.accept()[0]:
    threading.Thread(target=serve, args=(conn,)).start()
PY
    cat >"$WORK/echo_probe.py" <<'PY'
import os, socket, sys, time
host, port, source, flag = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4]
with socket.socket() as s:
    s.settimeout(5)
    s.bind((source, 0))
    s.connect((host, port))
    s.sendall(b"ping1\n")
    print("ping1 ->", s.recv(100).decode().strip(), flush=True)
    deadline = time.time() + 60
    while not os.path.exists(flag) and time.time() < deadline:
        time.sleep(0.05)
    s.sendall(b"ping2\n")
    try:
        print("ping2 ->", s.recv(100).decode().strip() or "closed", flush=True)
    except socket.timeout:
        print("ping2 -> no reply within 5s", flush=True)
PY
    : >"$WORK/echo.log"
    ip netns exec "$SUT" setsid nohup python3 "$WORK/echo_server.py" "$SUT_ECHO_PORT" "$WORK/echo.log" >/dev/null 2>&1 </dev/null &
    ECHO_PID=$!
    wait_for 'echo | ip netns exec "$ATK" nc -w 2 -q 1 "$SUT4" "$SUT_ECHO_PORT" 2>/dev/null | grep -q . || [ -s "$WORK/echo.log" ]' 10
}
echo_stop() { [ -n "${ECHO_PID:-}" ] && kill "$ECHO_PID" 2>/dev/null || true; }
echo_probe() {   # SOURCE FLAGFILE: one connection held open; prints both replies
    ip netns exec "$ATK" python3 "$WORK/echo_probe.py" "$SUT4" "$SUT_ECHO_PORT" "$1" "$2"
}

case "${1:-}" in
up)
    need_root
    conflicts=()
    for ns in $ATK $SUT $DST; do
        ns_exists "$ns" && conflicts+=("network namespace $ns already exists")
    done
    for l in $ATK_IF $SUT_IN $SUT_OUT $DST_IF; do
        ip link show "$l" >/dev/null 2>&1 && conflicts+=("link $l already exists in the main namespace")
    done
    if ((${#conflicts[@]})); then
        printf 'netns_harness: refusing to build, conflicts:\n  %s\n' "${conflicts[@]}" >&2
        exit 3
    fi
    for ns in $ATK $SUT $DST; do x ip netns add "$ns"; done
    x ip link add "$ATK_IF" netns "$ATK" type veth peer name "$SUT_IN" netns "$SUT"
    x ip link add "$SUT_OUT" netns "$SUT" type veth peer name "$DST_IF" netns "$DST"
    for ns in $ATK $SUT $DST; do ip netns exec "$ns" ip link set lo up; done
    ip netns exec "$ATK" ip link set "$ATK_IF" up
    ip netns exec "$SUT" ip link set "$SUT_IN" up
    ip netns exec "$SUT" ip link set "$SUT_OUT" up
    ip netns exec "$DST" ip link set "$DST_IF" up
    x ip -n "$ATK" addr add 10.200.99.2/24 dev "$ATK_IF"
    x ip -n "$ATK" addr add fd00:200:99::2/64 dev "$ATK_IF"
    x ip -n "$ATK" addr add fd00:200:99::3/64 dev "$ATK_IF"
    x ip -n "$SUT" addr add 10.200.99.1/24 dev "$SUT_IN"
    x ip -n "$SUT" addr add fd00:200:99::1/64 dev "$SUT_IN"
    x ip -n "$SUT" addr add 10.200.100.1/24 dev "$SUT_OUT"
    x ip -n "$DST" addr add 10.200.100.2/24 dev "$DST_IF"
    # Published port 8080 on the sut is DNATed to the backend web port: rustsentinel must
    # match the pre-DNAT port 8080 from prerouting -110, ahead of dstnat at -100.
    ip netns exec "$SUT" sysctl -qw net.ipv4.ip_forward=1
    ip netns exec "$SUT" nft -f - <<'EOF'
table ip test_nat {
    chain prerouting {
        type nat hook prerouting priority dstnat; policy accept;
        iifname "veth_sut_in" tcp dport 8080 dnat to 10.200.100.2:80
    }
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;
        ip daddr 10.200.100.2 oifname "veth_sut_out" masquerade
    }
}
EOF
    echo "netns_harness: topology up ($ATK <-> $SUT <-> $DST, $SUT4:8080 -> $DST4:80)"
    ;;
down)
    need_root
    for ns in $ATK $SUT $DST; do
        if ns_exists "$ns"; then
            pids=$(ip netns pids "$ns" || true)
            if [ -n "$pids" ]; then
                echo "netns_harness: killing leftover test processes in $ns: $(echo $pids | tr '\n' ' ')"
                kill $pids 2>/dev/null || true
                for _ in 1 2 3 4 5 6 7 8 9 10; do
                    sleep 0.3
                    pids=$(ip netns pids "$ns" || true)
                    [ -z "$pids" ] && break
                done
                [ -z "$pids" ] || { echo "netns_harness: processes still alive in $ns: $pids" >&2; exit 1; }
            fi
            x ip netns del "$ns"
        fi
    done
    for l in $ATK_IF $SUT_IN $SUT_OUT $DST_IF; do
        ip link show "$l" >/dev/null 2>&1 && x ip link del "$l"
    done
    echo "netns_harness: topology down"
    ;;
status)
    for ns in $ATK $SUT $DST; do
        if ns_exists "$ns"; then
            echo "== $ns"
            ip -n "$ns" -br addr
            echo "-- nft tables: $(ip netns exec "$ns" nft list tables | tr '\n' ';' || true)"
        else
            echo "== $ns: absent"
        fi
    done
    ;;
atk) shift; exec ip netns exec "$ATK" "$@" ;;
sut) shift; exec ip netns exec "$SUT" "$@" ;;
dst) shift; exec ip netns exec "$DST" "$@" ;;
env)
    cat <<EOF
export ATK=$ATK SUT=$SUT DST=$DST ATK_IF=$ATK_IF SUT_IN=$SUT_IN SUT_OUT=$SUT_OUT DST_IF=$DST_IF
export ATK4=$ATK4 ATK6=$ATK6 ATK6B=$ATK6B SUT4=$SUT4 SUT6=$SUT6 DST4=$DST4
export SUT_SSH_PORT=$SUT_SSH_PORT SUT_ECHO_PORT=$SUT_ECHO_PORT SUT_OTHER_PORT=$SUT_OTHER_PORT SUT_PUB_PORT=$SUT_PUB_PORT DST_WEB_PORT=$DST_WEB_PORT
export RUSTSENTINEL_WORK=$RUSTSENTINEL_WORK
EOF
    ;;
lib)
    echo 'PASS=0; FAIL=0; FAILED=(); ECHO_PID='
    declare -p SSH_TIMEOUT SSHD_UNIT ELEM_JQ DRILL_MARKER
    declare -f wait_for pass fail check now_ms stage_init stage_done drill_guard drill_claim nft_sut elem_left drop_packets table_present \
        rb rb_pid ban_until rb_start rb_stop sshd_prepare sshd_start sshd_stop ssh_try fail_ssh atk_addr ns_exists \
        echo_start echo_stop echo_probe
    ;;
baseline)
    need_root
    mkdir -p "$BASELINE"
    normalize_ruleset >"$BASELINE/main-nft.txt"
    nft list tables >"$BASELINE/main-nft-tables.txt"
    echo "netns_harness: saved main namespace baseline to $BASELINE ($(wc -l <"$BASELINE/main-nft.txt") lines)"
    ;;
check-main)
    need_root
    rc=0
    if ! diff -u "$BASELINE/main-nft.txt" <(normalize_ruleset); then
        echo "FAIL: main namespace ruleset differs from the Stage 0 baseline"
        rc=1
    fi
    if ! diff -u "$BASELINE/main-nft-tables.txt" <(nft list tables); then
        echo "FAIL: main namespace table list differs from the Stage 0 baseline"
        rc=1
    fi
    if [ -e /run/netns/"$SUT" ] && ip netns exec "$SUT" nft list ruleset | grep -q 'inet rustsentinel'; then
        : # the table under test lives in ns_sut, which is expected
    elif nft list tables | grep -q 'inet rustsentinel'; then
        echo "FAIL: table inet rustsentinel found in the main namespace"
        rc=1
    fi
    ((rc == 0)) && echo "PASS: main namespace ruleset and table list match the Stage 0 baseline"
    exit $rc
    ;;
*)
    sed -n '2,9p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
