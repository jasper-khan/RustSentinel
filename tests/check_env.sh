#!/usr/bin/env bash
# Stage 0 probe: verify, inside ns_sut, every nftables semantic rustsentinel relies on, then
# remove everything it created. Exits non-zero if any expectation fails on this platform.
#
# usage: sudo tests/check_env.sh
set -euo pipefail
cd "$(dirname "$0")/.."
H=tests/netns_harness.sh
eval "$($H env)"
N=("$H" sut nft)
TBL=rustsentinel_probe
fail=0
bad() { echo "FAIL: $*"; fail=1; }
ok() { echo "PASS: $*"; }
expect_ok() { local d=$1; shift; if "$@" >/dev/null 2>&1; then ok "$d"; else bad "$d: '$*' failed"; fi; }
expect_fail() { local d=$1; shift; if "$@" >/dev/null 2>&1; then bad "$d: '$*' unexpectedly succeeded"; else ok "$d"; fi; }
# element_timeout SET ADDR -> timeout in seconds, "permanent" or "absent"
element_timeout() {
    local t
    t=$("${N[@]}" -j list set inet "$TBL" "$1" | jq -r --arg a "$2" '
        def val:
            if type == "object" and has("prefix") then "\(.prefix.addr)/\(.prefix.len)"
            else . end;
        .nftables[] | .set? // empty | .elem[]? |
        (if type == "string" then {val: .}
         elif has("elem") then (.elem + {timeout: (.elem.timeout // .timeout)})
         else . end) |
        . as $e | (($e.val // $e) | val) as $v |
        select($v == $a) | (if $e.timeout then ($e.timeout | tostring) else "permanent" end)' | head -1)
    echo "${t:-absent}"
}
rule_packets() { "${N[@]}" list chain inet "$TBL" prerouting | grep 'dport 8080' | sed -E 's/.*packets ([0-9]+).*/\1/'; }
web() { "$H" atk curl -s -o /dev/null -w '%{http_code}' --connect-timeout 2 --max-time 4 "http://$SUT4:$1/" || true; }
cleanup() {
    "${N[@]}" delete table inet "$TBL" 2>/dev/null || true
    pkill -f "http.server ($DST_WEB_PORT|$SUT_OTHER_PORT) --bind" 2>/dev/null || true
}
trap cleanup EXIT

ns_list() { ip netns list | awk '{print $1}'; }
ns_list | grep -qx "$SUT" || "$H" up
[ -f "$RUSTSENTINEL_WORK/baseline/main-nft.txt" ] || "$H" baseline

echo "== creating probe table at prerouting -110 =="
"${N[@]}" -f - <<EOF
table inet $TBL {
    set allow_v4 { type ipv4_addr; flags interval; }
    set allow_v6 { type ipv6_addr; flags interval; }
    set s4 { type ipv4_addr; flags timeout; }
    set s6 { type ipv6_addr; flags interval, timeout; }
    set s4_8080 { type ipv4_addr; flags timeout; }
    chain prerouting {
        type filter hook prerouting priority -110; policy accept;
        iifname "lo" return
        ip saddr @allow_v4 return
        ip6 saddr @allow_v6 return
        counter ip saddr @s4 drop
        counter ip6 saddr @s6 drop
        tcp dport { 8080 } ip saddr @s4_8080 counter drop
    }
}
EOF
expect_ok "table and chain created" "${N[@]}" list table inet "$TBL"
prio=$("${N[@]}" -j list chain inet "$TBL" prerouting | jq -r '.nftables[] | .chain? // empty | .prio')
hook=$("${N[@]}" -j list chain inet "$TBL" prerouting | jq -r '.nftables[] | .chain? // empty | .hook')
if [ "$prio" = "-110" ] && [ "$hook" = "prerouting" ]; then
    ok "chain hook prerouting priority -110 (json prio=$prio)"
else
    bad "chain hook/prio: hook=$hook prio=$prio"
fi

echo "== timed and permanent elements =="
"${N[@]}" add element inet "$TBL" s4 "{ $ATK4 timeout 30s, 10.200.99.50 }"
"${N[@]}" add element inet "$TBL" s6 "{ fd00:200:99::/64 timeout 30s, 2001:db8::/64 }"
t=$(element_timeout s4 "$ATK4")
if [ "$t" = 30 ]; then ok "ipv4 timed element reports its timeout in seconds"; else bad "ipv4 timed element: got '$t', expected 30 (JSON time unit differs on this nftables)"; fi
t=$(element_timeout s4 10.200.99.50)
if [ "$t" = permanent ]; then ok "ipv4 element without timeout is permanent"; else bad "ipv4 permanent element: got '$t'"; fi
t=$(element_timeout s6 fd00:200:99::/64)
if [ "$t" = 30 ]; then ok "ipv6 /64 prefix in an interval,timeout set"; else bad "ipv6 /64 timed element: got '$t'"; fi
t=$(element_timeout s6 2001:db8::/64)
if [ "$t" = permanent ]; then ok "ipv6 /64 permanent element"; else bad "ipv6 permanent element: got '$t'"; fi

echo "== renew and switch timed/permanent on existing elements =="
expect_ok "renew an existing element with a new timeout" "${N[@]}" add element inet "$TBL" s4 "{ $ATK4 timeout 60s }"
t=$(element_timeout s4 "$ATK4")
if [ "$t" = 60 ]; then ok "renewal took effect (timeout $t)"; else bad "renewal: got '$t', expected 60"; fi
expect_ok "add with timeout onto a permanent element" "${N[@]}" add element inet "$TBL" s4 "{ 10.200.99.50 timeout 45s }"
t=$(element_timeout s4 10.200.99.50)
if [ "$t" = 45 ]; then ok "permanent -> timed"; else bad "permanent -> timed: got '$t'"; fi
expect_ok "add without timeout onto a timed element" "${N[@]}" add element inet "$TBL" s4 "{ 10.200.99.50 }"
t=$(element_timeout s4 10.200.99.50)
if [ "$t" = permanent ]; then ok "timed -> permanent"; else bad "timed -> permanent: got '$t'"; fi
expect_ok "renew an existing ipv6 /64" "${N[@]}" add element inet "$TBL" s6 "{ fd00:200:99::/64 timeout 2s }"
expect_fail "delete a missing element is an error" "${N[@]}" delete element inet "$TBL" s4 "{ 10.9.9.9 }"

echo "== atomic batch =="
expect_fail "batch with one bad command fails" "${N[@]}" -f - <<EOF
add element inet $TBL s4 { 10.1.1.1 timeout 60s }
delete element inet $TBL s4 { 10.9.9.9 }
EOF
t=$(element_timeout s4 10.1.1.1)
if [ "$t" = absent ]; then ok "failed batch applied nothing"; else bad "failed batch left an element ('$t')"; fi

echo "== auto expiry (2s) =="
sleep 2.6
t=$(element_timeout s6 fd00:200:99::/64)
if [ "$t" = absent ]; then ok "ipv6 /64 element expired by itself"; else bad "ipv6 element did not expire ('$t')"; fi
t=$(element_timeout s4 "$ATK4")
if [ "$t" = 60 ]; then ok "other element untouched (timeout $t)"; else bad "other element changed ('$t')"; fi

echo "== drop ahead of DNAT ($SUT4:8080 -> $DST4:80) =="
"$H" dst setsid nohup python3 -m http.server "$DST_WEB_PORT" --bind 0.0.0.0 >"$RUSTSENTINEL_WORK/check_env_dst.log" 2>&1 </dev/null &
"$H" sut setsid nohup python3 -m http.server "$SUT_OTHER_PORT" --bind 0.0.0.0 >"$RUSTSENTINEL_WORK/check_env_sut.log" 2>&1 </dev/null &
for _ in $(seq 30); do
    if [ "$(web "$SUT_PUB_PORT")" = 200 ] && [ "$(web "$SUT_OTHER_PORT")" = 200 ]; then break; fi
    sleep 0.2
done
c=$(web "$SUT_PUB_PORT")
if [ "$c" = 200 ]; then ok "published port reachable before the ban (http $c)"; else bad "published port unreachable before the ban (http $c)"; fi
"${N[@]}" add element inet "$TBL" s4_8080 "{ $ATK4 timeout 60s }"
c=$(web "$SUT_PUB_PORT")
if [ "$c" = 000 ]; then ok "banned source times out on the published port (DNAT target gets nothing)"; else bad "published port still reachable while banned (http $c)"; fi
c=$(web "$SUT_OTHER_PORT")
if [ "$c" = 200 ]; then ok "other port on the same address unaffected (http $c)"; else bad "other port affected (http $c)"; fi
p=$(rule_packets)
if [ "${p:-0}" -gt 0 ]; then ok "drop rule counted packets (packets $p)"; else bad "drop rule counter is $p"; fi
"${N[@]}" delete element inet "$TBL" s4_8080 "{ $ATK4 }"
c=$(web "$SUT_PUB_PORT")
if [ "$c" = 200 ]; then ok "published port reachable again after removal (http $c)"; else bad "published port not restored (http $c)"; fi

echo "== error shapes =="
expect_ok "nft -j list table of an existing table" "${N[@]}" -j list table inet "$TBL"
expect_fail "nft -j list table of a missing table" "${N[@]}" -j list table inet rustsentinel_nope
expect_ok "nft -j list tables always works" "${N[@]}" -j list tables

echo "== cleanup =="
"${N[@]}" delete table inet "$TBL"
trap - EXIT
pkill -f "http.server ($DST_WEB_PORT|$SUT_OTHER_PORT) --bind" 2>/dev/null || true
left=$("${N[@]}" list tables | awk '{print $3}' | tr '\n' ' ')
if [ "$left" = "test_nat " ]; then ok "probe table removed, ns_sut holds only test_nat again"; else bad "leftover tables in ns_sut: $left"; fi
"$H" check-main || fail=1
if [ "$fail" = 0 ]; then echo "check_env: all probes passed (topology left up; tests/netns_harness.sh down removes it)"; fi
exit "$fail"
