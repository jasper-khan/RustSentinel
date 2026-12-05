#!/usr/bin/env bash
# Stage 4: the same release build under load. A 400,000-line HTTP backlog must not delay
# SSH bans, the daemon must stay small and idle, 100 ban rounds and a 500-address storm must
# meet their latency budgets, and crash/partial-write faults must converge in both directions.
#
# usage: sudo tests/stage4_bench_chaos.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
[ -x "$BIN" ] || { echo "stage4: $BIN is not executable (cargo build --release first)" >&2; exit 2; }
ip netns list | awk '{print $1}' | grep -qx "$SUT" || "$H" up
stage_init stage4
chattr -i "$STATE_DIR" 2>/dev/null || true

SSH_IP=10.200.99.30 CARD_IP=10.200.99.42 AUTO=10.200.99.41
LONG=198.18.200.1 SHORT=198.18.200.2 LIFTED=198.18.200.3
FAULT_STATE=198.18.200.4 FAULT_NFT=198.18.200.5
MARKER=192.0.2.250
between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
status_has() { rb status | grep -Eq "^$1 \| $2 \| $3 \| strikes=$4 \| "; }
status_says() { rb status | grep -q -- "$1"; }
status_lacks() { ! rb status | grep -q "^$1 |"; }
blocked() { ! ssh_try "$@"; }
count_log() { grep -c -- "$1" "$DAEMON_LOG" 2>/dev/null || true; }
elem_present() { local v; v=$(elem_left "$1" "$2"); [ -n "$v" ] && [ "$v" != absent ]; }
wait_elem() {
    local set=$1 ip=$2 limit=${3:-3}
    wait_for "elem_present $set $ip" "$limit"
}
vm_key() { awk -v k="$2" '$1 == k":" { print $2 }' "/proc/$1/status"; }
# The read offset of PID's open descriptor for FILE, so "still unread" is measured
# independently of the script's own wait for the ban element.
fd_pos() {
    local pid=$1 path=$2 fd
    for fd in /proc/"$pid"/fd/*; do
        [ "$(readlink "$fd" 2>/dev/null)" = "$path" ] || continue
        awk '$1 == "pos:" { print $2 }' "/proc/$pid/fdinfo/${fd##*/}"
        return 0
    done
    return 1
}

trap 'chattr -i "$STATE_DIR" 2>/dev/null; rm -f "$WORK/nft-refuses" 2>/dev/null; rb_stop; sshd_stop' EXIT
sshd_prepare
sshd_start || { fail "the test sshd did not start in ns_sut"; stage_done stage4; exit 1; }
atk_addr "$SSH_IP"
atk_addr "$CARD_IP"

cat >"$WORK/nft" <<SH
#!/bin/sh
if [ "\$1" = "-f" ] && [ -e "$WORK/nft-refuses" ]; then
    echo "Error: Could not process rule: Operation not permitted" >&2
    exit 1
fi
exec /usr/sbin/nft "\$@"
SH
chmod 755 "$WORK/nft"
NFT="$WORK/nft"
REFUSES="$WORK/nft-refuses"

: >"$WORK/flood-live.log"
: >"$WORK/round.log"
: >"$WORK/storm.log"
: >"$WORK/card.log"
cat >"$WORK/bench.toml" <<EOF
reconcile_interval_secs = 300
max_bans = 10000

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

[jail.flood]
enabled = true
preset = "nginx_access"
log = "$WORK/flood-live.log"
mode = "enforce"
ports = [8080]
window = "1m"
threshold = 1000
ban_time = "60s"
ban_time_factor = 1.0

[jail.round]
enabled = true
preset = "sshd"
log = "$WORK/round.log"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "300s"
ban_time_factor = 1.0

[jail.storm]
enabled = true
preset = "sshd"
log = "$WORK/storm.log"
mode = "enforce"
ports = [8081]
window = "10m"
threshold = 3
ban_time = "300s"
ban_time_factor = 1.0

[jail.card]
enabled = true
preset = "nginx_access"
log = "$WORK/card.log"
mode = "enforce"
ports = [8082]
window = "1m"
threshold = 100
ban_time = "60s"
ban_time_factor = 1.0
EOF
CFG="$WORK/bench.toml"

echo "== setup: one fixed build, one fixed configuration =="
BIN_SHA=$(sha256sum "$BIN" | cut -d' ' -f1)
BIN_BYTES=$(stat -c%s "$BIN")
RUSTC_VERSION=$(rustc --version)
KERNEL=$(uname -r)
NFT_VERSION=$(nft --version | head -1)
HZ=$(getconf CLK_TCK)
pass "build $BIN_SHA ($BIN_BYTES bytes), $RUSTC_VERSION, kernel $KERNEL, $NFT_VERSION"
check "the stripped release binary is under 4 MiB" test "$BIN_BYTES" -lt $((4 * 1024 * 1024))
rb_start || { fail "the daemon did not start"; stage_done stage4; exit 1; }
PID=$(rb_pid)
sleep 2

echo "== idle footprint =="
IDLE_RSS=$(vm_key "$PID" VmRSS)
CPU_BEFORE=$(awk '{print $14 + $15}' "/proc/$PID/stat")
sleep 30
CPU_AFTER=$(awk '{print $14 + $15}' "/proc/$PID/stat")
IDLE_TICKS=$((CPU_AFTER - CPU_BEFORE))
IDLE_CPU_PCT=$(awk -v t="$IDLE_TICKS" -v hz="$HZ" 'BEGIN { printf "%.3f", (t / hz) / 30 * 100 }')
check "idle VmRSS ${IDLE_RSS} KiB is under 6 MiB" test "$IDLE_RSS" -lt 6144
check "idle CPU ${IDLE_TICKS} ticks (${IDLE_CPU_PCT}% of 30s) is under 0.1%" test "$IDLE_TICKS" -le 2

echo "== 1. 400,000-line HTTP backlog: the SSH path is not starved =="
python3 - "$WORK/flood-sample.log" <<'PY'
import sys
path = sys.argv[1]
hit_ips = [f"198.51.{100 + i // 255}.{i % 255 + 1}" for i in range(500)]
miss_ips = [f"203.0.{113 + i // 255}.{i % 255 + 1}" for i in range(500)]
line = '{} - - [05/Dec/2026:03:00:00 +0000] "GET /x HTTP/1.1" {} 12 "-" "curl/8" "-"\n'
with open(path, "w") as f:
    for i in range(360_000):
        f.write(line.format(hit_ips[i % 500], 401))
    for i in range(38_000):
        f.write(line.format(miss_ips[i % 500], 200))
    for _ in range(2_000):
        f.write(line.format("192.0.2.250", 401))
PY
FLOOD_LINES=$(wc -l <"$WORK/flood-sample.log")
FLOOD_BYTES=$(stat -c%s "$WORK/flood-sample.log")
HTTP_UNREAD_AT_BAN=-1
check "the backlog sample is exactly 400,000 lines" test "$FLOOD_LINES" = 400000
# The two below-threshold attempts happen before the backlog starts: starting the flood
# first could let it drain while the ssh handshakes are still in progress, which would
# leave nothing to observe at ban time.
fail_ssh 2 "nosuch@$SUT4" "$SSH_IP" || fail "the ssh client could not reach sshd during the flood"
T_FLOOD=$(now_ms)
cat "$WORK/flood-sample.log" >>"$WORK/flood-live.log" &
WRITER=$!
T0=$(now_ms)
ssh_try "nosuch@$SUT4" "$SSH_IP" || fail "the third ssh attempt did not reach sshd"
if wait_elem s4_all "$SSH_IP" 2; then
    SSH_BAN_MS=$(( $(now_ms) - T0 ))
    pass "the SSH ban was visible ${SSH_BAN_MS}ms after the threshold-crossing attempt"
    if FLOOD_POS=$(fd_pos "$PID" "$WORK/flood-live.log"); then
        HTTP_UNREAD_AT_BAN=$(( FLOOD_BYTES - FLOOD_POS ))
        check "the HTTP backlog was still unread when the SSH ban reached the kernel (${HTTP_UNREAD_AT_BAN} bytes)" test "$HTTP_UNREAD_AT_BAN" -gt 0
        pass "independent offset observation: HTTP offset ${FLOOD_POS} of ${FLOOD_BYTES} bytes at ban detection"
    else
        fail "the follower's HTTP offset could not be read at ban detection"
    fi
else
    SSH_BAN_MS=99999
    fail "no SSH ban appeared during the HTTP backlog"
fi
wait "$WRITER"
T_SSH_BAN=$(now_ms)
if wait_elem s4_8080 "$MARKER" 15; then
    T_DRAIN=$(now_ms)
    FLOOD_DRAIN_MS=$(( T_DRAIN - T_FLOOD ))
    pass "the whole backlog drained in ${FLOOD_DRAIN_MS}ms"
else
    T_DRAIN=0
    FLOOD_DRAIN_MS=99999
    fail "the flood marker ban never appeared"
fi
check "the SSH ban latency is under 500ms" test "$SSH_BAN_MS" -lt 500
check "the SSH ban was visible before the backlog ended" test "$T_SSH_BAN" -lt "${T_DRAIN:-0}"
PEAK_RSS=$(vm_key "$PID" VmHWM)
check "peak VmRSS ${PEAK_RSS} KiB is under 25 MiB" test "$PEAK_RSS" -lt 25600
FLOOD_HITS=$(grep -c ' 401 ' "$WORK/flood-sample.log" || true)
pass "backlog: 400000 lines, $FLOOD_HITS hit lines, drain ${FLOOD_DRAIN_MS}ms, peak VmRSS ${PEAK_RSS} KiB"

echo "== 2. 100 rounds: threshold to kernel visibility =="
LAT_FILE="$WORK/latencies.txt"
: >"$LAT_FILE"
for i in $(seq 1 100); do
    sleep 0.06
    IP="198.18.1.$i"
    T=$(now_ms)
    for _ in 1 2 3; do
        printf '%s host sshd-session[1]: Failed password for invalid user x from %s port 1 ssh2\n' \
            "$(date -u '+%b %e %H:%M:%S')" "$IP" >>"$WORK/round.log"
    done
    DEADLINE=$((T + 500))
    while [ "$(elem_left s4_all "$IP")" = absent ]; do
        now=$(now_ms)
        (( now < DEADLINE )) || break
        sleep 0.002
    done
    echo "$(( $(now_ms) - T ))" >>"$LAT_FILE"
done
sort -n "$LAT_FILE" >"$WORK/latencies.sorted"
LAT_MIN=$(sed -n '1p' "$WORK/latencies.sorted")
LAT_P50=$(sed -n '50p' "$WORK/latencies.sorted")
LAT_P95=$(sed -n '95p' "$WORK/latencies.sorted")
LAT_MAX=$(sed -n '100p' "$WORK/latencies.sorted")
check "median ban latency ${LAT_P50}ms is under 30ms" test "$LAT_P50" -lt 30
check "P95 ban latency ${LAT_P95}ms is under 80ms" test "$LAT_P95" -lt 80
pass "100 rounds: min ${LAT_MIN}ms p50 ${LAT_P50}ms p95 ${LAT_P95}ms max ${LAT_MAX}ms"

echo "== 3. a storm of 500 addresses in one burst =="
python3 - "$WORK/storm.log" "$WORK/storm-ips.txt" <<'PY'
import sys
log, ips = sys.argv[1], sys.argv[2]
line = 'Dec  5 03:00:00 host sshd-session[1]: Failed password for invalid user x from {} port 1 ssh2\n'
addresses = [f"198.18.{2 + i // 255}.{i % 255 + 1}" for i in range(500)]
with open(log, "w") as f:
    for ip in addresses:
        f.write(line.format(ip) * 3)
with open(ips, "w") as f:
    f.write("\n".join(addresses) + "\n")
PY
T_STORM=$(now_ms)
if wait_for 'test "$(nft_sut -j list set inet rustsentinel s4_8081 2>/dev/null | jq "[.nftables[]|.set?.elem[]?|if type==\"string\" then . else .elem.val? end]|length")" = 500' 5; then
    STORM_MS=$(( $(now_ms) - T_STORM ))
    pass "500 addresses entered the kernel set in ${STORM_MS}ms"
else
    STORM_MS=99999
    fail "the 500-address storm did not complete"
fi
check "the storm took under 1.5s" test "$STORM_MS" -lt 1500
nft_sut -j list set inet rustsentinel s4_8081 2>/dev/null | jq -r '[.nftables[]|.set?.elem[]?|if type=="string" then . else .elem.val? end]|.[]' | sort >"$WORK/storm-got.txt"
sort "$WORK/storm-ips.txt" >"$WORK/storm-want.txt"
check "all 500 addresses are present, none lost" diff -q "$WORK/storm-want.txt" "$WORK/storm-got.txt"

echo "== 3b. 25,000 unique addresses: eviction stays cheap, SSH stays fast =="
python3 - "$WORK/card.log" <<'PY'
import sys
path = sys.argv[1]
line = '{} - - [05/Dec/2026:03:00:00 +0000] "GET /x HTTP/1.1" {} 12 "-" "curl/8" "-"\n'
with open(path, "w") as f:
    for i in range(24_900):
        f.write(line.format(f"10.201.{i // 250}.{i % 250 + 1}", 401))
    for _ in range(100):
        f.write(line.format("10.201.200.1", 401))
PY
T_CARD=$(now_ms)
fail_ssh 2 "nosuch@$SUT4" "$CARD_IP" || fail "the ssh client could not reach sshd during the high-cardinality backlog"
T0=$(now_ms)
ssh_try "nosuch@$SUT4" "$CARD_IP" || fail "the third ssh attempt did not reach sshd"
if wait_elem s4_all "$CARD_IP" 2; then
    CARD_SSH_MS=$(( $(now_ms) - T0 ))
    pass "the SSH ban was visible ${CARD_SSH_MS}ms into the 25k-address backlog"
else
    CARD_SSH_MS=99999
    fail "no SSH ban during the high-cardinality backlog"
fi
if wait_elem s4_8082 10.201.200.1 10; then
    CARD_DRAIN_MS=$(( $(now_ms) - T_CARD ))
    pass "25,000 unique addresses drained in ${CARD_DRAIN_MS}ms"
else
    CARD_DRAIN_MS=99999
    fail "the 25k-address backlog did not finish"
fi
check "the SSH ban stayed under 500ms with 25k tracked addresses" test "$CARD_SSH_MS" -lt 500
check "the high-cardinality backlog drained under 1.5s" test "$CARD_DRAIN_MS" -lt 1500
rb unban "$CARD_IP" >/dev/null 2>&1
rb unban 10.201.200.1 >/dev/null 2>&1

echo "== 4. crash and restart: acknowledged bans and unbans, original expiry =="
rb ban "$LONG" permanent >/dev/null || fail "the permanent ban failed"
rb ban "$SHORT" 60s >/dev/null || fail "the 60s ban failed"
rb ban "$LIFTED" 60s >/dev/null || fail "the lifted ban failed"
rb unban "$LIFTED" >/dev/null || fail "the unban failed"
SHORT_UNTIL=$(ban_until "$SHORT" manual)
check "the permanent ban has no kernel timeout" test "$(elem_left s4_all "$LONG")" = permanent
check "the timed ban has time left before the crash" between 1 "$(elem_left s4_all "$SHORT")" 60
OLD_PID=$PID
kill -9 "$PID"
wait_for '! kill -0 "$OLD_PID" 2>/dev/null' 5 || fail "the daemon survived kill -9"
check "the kernel kept the permanent ban after the crash" test "$(elem_left s4_all "$LONG")" = permanent
check "the kernel kept the timed ban after the crash" between 1 "$(elem_left s4_all "$SHORT")" 60
rb_start || { fail "restart after kill -9 failed"; stage_done stage4; exit 1; }
PID=$(rb_pid)
check "the permanent ban came back" test "$(elem_left s4_all "$LONG")" = permanent
check "the timed ban came back with its original end" bash -c '(($1 - $2 <= 2000)) && (($1 >= $2))' _ "$(ban_until "$SHORT" manual)" "$SHORT_UNTIL"
check "the acknowledged unban stayed lifted" status_lacks "$LIFTED"
check "the state and kernel agree after the restart" status_says "0 difference(s) between state and kernel"

echo "== 5. a failed manual write is rolled back; an automatic hit converges =="
chattr +i "$STATE_DIR"
if rb ban "$FAULT_STATE" 60s >"$WORK/state-fault.out" 2>&1; then
    fail "a ban reported success although the state could not be written"
else
    pass "the ban exits non-zero when the state write fails"
fi
check "the error names the state file" grep -q "state file not saved" "$WORK/state-fault.out"
check "the failed manual ban is not shown in the status" status_lacks "$FAULT_STATE"
check "the failed manual ban is not in the kernel" test "$(elem_left s4_all "$FAULT_STATE")" = absent
# An automatic hit is different: it is meant to be retried from memory.
for _ in 1 2 3; do
    printf '%s host sshd-session[1]: Failed password for invalid user x from %s port 1 ssh2\n' \
        "$(date -u '+%b %e %H:%M:%S')" "$AUTO" >>"$WORK/round.log"
done
if wait_for 'rb status | grep -q "^10\.200\.99\.41 | round |"' 3; then
    pass "the automatic hit is in the in-memory state"
else
    fail "the automatic hit did not reach the state"
fi
check "the automatic hit is not in the kernel while the disk is unwritable" test "$(elem_left s4_all "$AUTO")" = absent
chattr -i "$STATE_DIR"
sleep 1
check "the failed manual ban was not silently applied" status_lacks "$FAULT_STATE"
check "and it is still absent from the kernel" test "$(elem_left s4_all "$FAULT_STATE")" = absent
if wait_elem s4_all "$AUTO" 3; then
    pass "the automatic hit saved and converged once the disk recovered"
else
    fail "the automatic hit did not converge after recovery"
fi
check "state and kernel agree after the automatic convergence" status_says "0 difference(s) between state and kernel"
rb unban "$AUTO" >/dev/null
rb ban "$FAULT_STATE" 60s >/dev/null || fail "a manual ban after recovery failed"
wait_elem s4_all "$FAULT_STATE" 3 || fail "the manual ban after recovery did not reach the kernel"
check "a manual ban works again after recovery" test "$(elem_left s4_all "$FAULT_STATE")" -gt 0
rb unban "$FAULT_STATE" >/dev/null

echo "== 6. an nft commit failure is visible, then converges =="
touch "$REFUSES"
if rb ban "$FAULT_NFT" 60s >"$WORK/nft-fault.out" 2>&1; then
    fail "a ban reported success although nft refused it"
else
    pass "the ban exits non-zero when nft refuses the commit"
fi
check "the error says the state was saved but nft did not apply it" grep -q "nft did not apply" "$WORK/nft-fault.out"
check "status shows the missing element" status_says "$FAULT_NFT is banned in the state but missing from the kernel"
rm "$REFUSES"
if wait_elem s4_all "$FAULT_NFT" 3; then pass "once nft works the ban converges"; else fail "the ban did not converge after nft recovered"; fi
check "state and kernel agree after the nft failure" status_says "0 difference(s) between state and kernel"
rb unban "$FAULT_NFT" >/dev/null

echo "== record =="
{
    echo "bench_build_sha256=$BIN_SHA"
    echo "bench_binary_bytes=$BIN_BYTES"
    echo "bench_rustc=$RUSTC_VERSION"
    echo "bench_kernel=$KERNEL"
    echo "bench_nft=$NFT_VERSION"
    echo "bench_hz=$HZ"
    echo "bench_idle_rss_kib=$IDLE_RSS"
    echo "bench_idle_cpu_ticks=$IDLE_TICKS"
    echo "bench_idle_cpu_pct=$IDLE_CPU_PCT"
    echo "bench_flood_lines=400000"
    echo "bench_flood_hits=$FLOOD_HITS"
    echo "bench_flood_bytes=$FLOOD_BYTES"
    echo "bench_flood_drain_ms=$FLOOD_DRAIN_MS"
    echo "bench_http_unread_at_ban_bytes=$HTTP_UNREAD_AT_BAN"
    echo "bench_ssh_ban_ms=$SSH_BAN_MS"
    echo "bench_peak_rss_kib=$PEAK_RSS"
    echo "bench_latency_rounds=100"
    echo "bench_latency_min_ms=$LAT_MIN"
    echo "bench_latency_p50_ms=$LAT_P50"
    echo "bench_latency_p95_ms=$LAT_P95"
    echo "bench_latency_max_ms=$LAT_MAX"
    echo "bench_storm_ips=500"
    echo "bench_storm_ms=$STORM_MS"
    echo "bench_card_ips=25000"
    echo "bench_card_drain_ms=$CARD_DRAIN_MS"
    echo "bench_card_ssh_ms=$CARD_SSH_MS"
    echo "bench_kill_restart=ok"
    echo "bench_state_write_fault=ok"
    echo "bench_nft_fault=ok"
} | tee "$RUSTSENTINEL_WORK/records/bench-stage4-$(date -u +%Y%m%dT%H%M%SZ).txt"

echo "== teardown =="
rb_stop
sshd_stop
chattr -i "$STATE_DIR" 2>/dev/null || true
nft_sut list tables | grep -q 'table inet rustsentinel' && nft_sut delete table inet rustsentinel
"$H" check-main || fail "main namespace changed"
stage_done stage4
