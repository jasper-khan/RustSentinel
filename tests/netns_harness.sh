#!/usr/bin/env bash
# rustban test topology: ns_atk (attacker) -> ns_sut (system under test) -> ns_dst (backend).
# The host's main namespace is never touched: management sshd and its ruleset stay as they are.
#
# usage: tests/netns_harness.sh up|down|status|baseline|check-main
#        tests/netns_harness.sh atk|sut|dst [--] CMD...
#        eval "$(tests/netns_harness.sh env)"     # export the constants below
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
export RUSTBAN_WORK="${RUSTBAN_WORK:-/data/rustban-dev}"
BASELINE="$RUSTBAN_WORK/baseline"

need_root() { [ "$(id -u)" = 0 ] || { echo "netns_harness: run as root (sudo)" >&2; exit 1; }; }
x() { echo "+ $*"; "$@"; }
ns_exists() { ip netns list | awk '{print $1}' | grep -qx "$1"; }

# The host ruleset carries live packet counters, so compare it with them stripped.
normalize_ruleset() { nft list ruleset 2>/dev/null | sed -E 's/counter packets [0-9]+ bytes [0-9]+/counter/'; }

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
    # Published port 8080 on the sut is DNATed to the backend web port: rustban must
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
export RUSTBAN_WORK=$RUSTBAN_WORK
EOF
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
    if [ -e /run/netns/"$SUT" ] && ip netns exec "$SUT" nft list ruleset | grep -q 'inet rustban'; then
        : # the table under test lives in ns_sut, which is expected
    elif nft list tables | grep -q 'inet rustban'; then
        echo "FAIL: table inet rustban found in the main namespace"
        rc=1
    fi
    ((rc == 0)) && echo "PASS: main namespace ruleset and table list match the Stage 0 baseline"
    exit $rc
    ;;
*)
    sed -n '2,8p' "$0" | sed 's/^# \{0,1\}//'
    exit 2
    ;;
esac
