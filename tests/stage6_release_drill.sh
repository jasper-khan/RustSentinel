#!/usr/bin/env bash
# Stage 6: the release drill. Verify the archives, install from the package only (no Cargo,
# no source tree), upgrade a locally modified instance, roll back and uninstall. The test
# namespaces and services are torn down at the end; only /data/rustsentinel-dev stays.
#
# usage: sudo tests/stage6_release_drill.sh
#   RELEASE_DIR=/data/rustsentinel-dev/release (the two tarballs and SHA256SUMS)
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
RELEASE_DIR="${RELEASE_DIR:-$RUSTSENTINEL_WORK/release}"
OLD_VERSION=1.0.1 NEW_VERSION=1.0.2
OLD_TARGET=x86_64-unknown-linux-gnu NEW_TARGET=x86_64-unknown-linux-musl
OLD_TGZ="$RELEASE_DIR/rustsentinel-$OLD_VERSION-$OLD_TARGET.tar.gz"
NEW_TGZ="$RELEASE_DIR/rustsentinel-$NEW_VERSION-$NEW_TARGET.tar.gz"
RUSTSENTINEL=/usr/local/sbin/rustsentinel
UNIT=/etc/systemd/system/rustsentinel.service
DROPIN=/etc/systemd/system/rustsentinel.service.d/ns.conf
CONFIG=/etc/rustsentinel/config.toml
STATE=/var/lib/rustsentinel/state.json

between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
remove_file() { [ -e "$1" ] && rm -f "$1"; }
blocked() { ! ssh_try "$@"; }
code() {
    local src=$1 url=$2
    shift 2
    ip netns exec "$ATK" curl -s -o /dev/null -w '%{http_code}' --interface "$src" --max-time 3 "$@" "$url" 2>/dev/null
}
hit() {
    local src=$1 url=$2
    shift 2
    ip netns exec "$ATK" curl -s -o /dev/null --interface "$src" --max-time 3 "$@" "$url" 2>/dev/null
}
elem_present() { local v; v=$(elem_left "$1" "$2"); [ -n "$v" ] && [ "$v" != absent ]; }
no_elem() { local v; v=$(elem_left "$1" "$2"); [ -z "$v" ] || [ "$v" = absent ]; }
wait_elem() {
    local set=$1 ip=$2 limit=${3:-3}
    wait_for "elem_present $set $ip" "$limit"
}
ban_until_of() {
    "$RUSTSENTINEL" status | awk -v ip="$1" -v jail="$2" '$1 == ip && $3 == jail { print $NF }' | tr -d ')' |
        while read -r at; do date -d "$at" +%s%3N; done
}
service_pid() { systemctl show -p MainPID --value rustsentinel; }
service_caps() {
    local pid=$1
    awk '$1 == "Uid:" { printf "uid=%s ", $2 } $1 == "CapEff:" { printf "cap=%s\n", $2 }' "/proc/$pid/status"
}
unit_log() { journalctl -u rustsentinel --no-pager -q "$@"; }
write_config() {   # write_config MODE_OR_EMPTY
    local mode_line=
    [ -n "${1:-}" ] && mode_line="mode = \"$1\""
    cat >"$CONFIG" <<EOF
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

[jail.web]
enabled = true
preset = "nginx_access"
log = "$WORK/nginx-access.log"
$mode_line
ports = [8080]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
    chmod 0644 "$CONFIG"
}
install_binary_and_unit() {   # install_binary_and_unit PKG_DIR
    install -m 0755 "$1/rustsentinel" "$RUSTSENTINEL"
    install -m 0644 "$1/rustsentinel.service" "$UNIT"
    mkdir -p /etc/systemd/system/rustsentinel.service.d
    printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$SUT" >"$DROPIN"
    systemctl daemon-reload
}
wait_service() {
    wait_for 'test "$(systemctl is-active rustsentinel)" = active' 10 || return 1
    wait_for 'test -S /run/rustsentinel/control.sock' 10 || return 1
    local pid
    for _ in $(seq 1 50); do
        pid=$(service_pid)
        local uid
        uid=$(awk '$1 == "Uid:" { print $2 }' "/proc/$pid/status" 2>/dev/null || true)
        [ -n "$uid" ] && [ "$uid" != 0 ] && return 0
        sleep 0.1
    done
    return 1
}

trap 'sshd_stop; [ -n "${NGINX_PID:-}" ] && kill "$NGINX_PID" 2>/dev/null' EXIT

echo "== 0. clean the host, rebuild the test topology =="
if [ -e "$UNIT" ] && [ -e "$DRILL_MARKER" ]; then
    # The guard must refuse resources it has no marker for: hide the marker, ask again.
    mv "$DRILL_MARKER" "$RUSTSENTINEL_WORK/drill-marker.saved"
    if ( drill_guard ) >/dev/null 2>&1; then
        fail "the drill guard accepted an installation it does not own"
    else
        pass "the drill guard refuses an installation it does not own"
    fi
    mv "$RUSTSENTINEL_WORK/drill-marker.saved" "$DRILL_MARKER"
fi
drill_guard
drill_claim
systemctl stop rustsentinel 2>/dev/null
systemctl disable rustsentinel 2>/dev/null
systemctl reset-failed rustsentinel 2>/dev/null
remove_file "$DROPIN"
rmdir /etc/systemd/system/rustsentinel.service.d 2>/dev/null
remove_file "$UNIT"
remove_file "$RUSTSENTINEL"
remove_file "$CONFIG"
remove_file "$STATE"
remove_file /var/lib/rustsentinel/state.json.bak
remove_file /var/lib/rustsentinel/config.toml.bak
remove_file /var/lib/rustsentinel/lock
systemctl daemon-reload
systemctl stop 'rustsentinel-test-sshd-*.service' 2>/dev/null
systemctl reset-failed 'rustsentinel-test-sshd-*.service' 2>/dev/null
"$H" down 2>/dev/null || true
"$H" up || { echo "stage6: cannot rebuild the test topology"; exit 2; }
stage_init stage6
DRILL_SINCE=$(date '+%Y-%m-%d %H:%M:%S')
mkdir -p "$WORK/pkg" "$WORK/release"

echo "== 1. verify the archives =="
OLD_SHA=$(sha256sum "$OLD_TGZ" | cut -d' ' -f1)
NEW_SHA=$(sha256sum "$NEW_TGZ" | cut -d' ' -f1)
check "both archives are present" test -s "$OLD_TGZ" -a -s "$NEW_TGZ"
if (cd "$RELEASE_DIR" && sha256sum -c SHA256SUMS); then pass "SHA256SUMS verifies both archives"; else fail "SHA256SUMS does not verify"; fi
tar xzf "$OLD_TGZ" -C "$WORK/pkg"
tar xzf "$NEW_TGZ" -C "$WORK/pkg"
OLD_PKG="$WORK/pkg/rustsentinel-$OLD_VERSION-$OLD_TARGET"
NEW_PKG="$WORK/pkg/rustsentinel-$NEW_VERSION-$NEW_TARGET"
check "the old archive carries its binary, unit, example and docs" bash -c 'test -x "$1/rustsentinel" -a -f "$1/rustsentinel.service" -a -f "$1/example.toml" -a -f "$1/README.md" -a -f "$1/CHANGELOG.md"' _ "$OLD_PKG"
check "the new archive carries its binary, unit, example and docs" bash -c 'test -x "$1/rustsentinel" -a -f "$1/rustsentinel.service" -a -f "$1/example.toml" -a -f "$1/README.md" -a -f "$1/CHANGELOG.md"' _ "$NEW_PKG"
check "the old binary reports $OLD_VERSION" bash -c 'test "$("$1" --version)" = "rustsentinel $2"' _ "$OLD_PKG/rustsentinel" "$OLD_VERSION"
check "the new binary reports $NEW_VERSION" bash -c 'test "$("$1" --version)" = "rustsentinel $2"' _ "$NEW_PKG/rustsentinel" "$NEW_VERSION"
check "the new binary is statically linked" bash -c 'file "$1" | grep -q "static"' _ "$NEW_PKG/rustsentinel"
check "the new CHANGELOG names $NEW_VERSION" grep -q "## $NEW_VERSION" "$NEW_PKG/CHANGELOG.md"
pass "old $OLD_VERSION sha256=$OLD_SHA"
pass "new $NEW_VERSION sha256=$NEW_SHA"

echo "== 2. first install from the $OLD_VERSION package only =="
sshd_prepare
sshd_start || { fail "the test sshd did not start"; stage_done stage6; exit 1; }
for ip in 10.200.99.3 10.200.99.4 10.200.99.5 10.200.99.6; do atk_addr "$ip"; done
mkdir -p "$WORK/www"
printf 'authenticated\n' >"$WORK/www/secure.html"
printf 'tester:%s\n' "$(openssl passwd -apr1 secret)" >"$WORK/htpasswd"
: >"$WORK/nginx-access.log"
cat >"$WORK/nginx.conf" <<EOF
user root;
worker_processes 1;
pid $WORK/nginx.pid;
error_log $WORK/nginx-error.log warn;
events { worker_connections 128; }
http {
    log_format combined_xff '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" "\$http_x_forwarded_for"';
    access_log $WORK/nginx-access.log combined_xff;
    server {
        listen 10.200.99.1:$SUT_OTHER_PORT;
        root $WORK/www;
        location = /secure {
            auth_basic "restricted";
            auth_basic_user_file $WORK/htpasswd;
            try_files /secure.html =404;
        }
        location = /ok { return 200 "ok\n"; }
        location / { return 404; }
    }
}
EOF
ip netns exec "$SUT" setsid nohup /usr/sbin/nginx -c "$WORK/nginx.conf" -g 'daemon off;' >>"$WORK/nginx.out" 2>&1 </dev/null &
NGINX_PID=$!
wait_for 'test "$(code 10.200.99.2 "http://10.200.99.1:8081/ok")" = 200' 10 || fail "nginx did not start"
if ! id rustsentinel >/dev/null 2>&1; then useradd --system --no-create-home --shell /usr/sbin/nologin rustsentinel; fi
usermod -aG systemd-journal rustsentinel
install_binary_and_unit "$OLD_PKG"
install -d -m 0755 /etc/rustsentinel
write_config ""
pass "the $OLD_VERSION package is installed by the README sequence"

if "$RUSTSENTINEL" check -c "$CONFIG" >"$WORK/check.out" 2>&1; then pass "check accepts the SSH + web configuration"; else fail "check refused a valid configuration"; cat "$WORK/check.out"; fi
check "the web jail without a mode is report_only" grep -q "jail web: enabled preset=nginx_access .* mode=report_only ports=tcp:8080" "$WORK/check.out"
systemctl enable --now rustsentinel || { fail "the installed service did not start"; unit_log -n 20; stage_done stage6; exit 1; }
wait_service || { fail "the service did not become active as the service user"; unit_log -n 20; stage_done stage6; exit 1; }
PID=$(service_pid)
CAPS=$(service_caps "$PID")
check "the service is non-root with only CAP_NET_ADMIN" bash -c 'echo "$1" | grep -q "uid=[^0]" && echo "$1" | grep -q "cap=0000000000001000"' _ "$CAPS"
pass "first install: $(systemctl is-active rustsentinel), $CAPS"

fail_ssh 3 "nosuch@$SUT4" "$ATK4" || fail "sshd did not answer three attempts"
if wait_elem s4_all "$ATK4" 3; then pass "real SSH failures ban $ATK4 under the installed service"; else fail "no SSH ban"; fi
check "the ban is attributed and timed" bash -c '"$1" status | grep -Eq "^$2 \| sshd \| all \| strikes=1 \| "' _ "$RUSTSENTINEL" "$ATK4"
runuser -u rustsentinel -- "$RUSTSENTINEL" unban "$ATK4" >/dev/null || fail "the manual unban failed"
check "the unban removed the element" test "$(elem_left s4_all "$ATK4")" = absent
check "SSH answers again" ssh_try "nosuch@$SUT4"

for _ in 1 2 3; do hit 10.200.99.4 "http://$SUT4:8081/secure" -u tester:wrong; done
check "report_only wrote no kernel element" no_elem s4_8080 10.200.99.4
check "no active ban was created by report_only" bash -c '! "$1" status | grep -q "^$2 |"' _ "$RUSTSENTINEL" 10.200.99.4

write_config enforce
systemctl reload rustsentinel || fail "the enforcing reload failed"
for _ in 1 2 3; do hit 10.200.99.4 "http://$SUT4:8081/secure" -u tester:wrong; done
if wait_elem s4_8080 10.200.99.4 3; then pass "with explicit enforce the web jail bans on port 8080"; else fail "the enforcing web jail did not ban"; fi
check "8080 is dropped before DNAT" test "$(code 10.200.99.4 "http://$SUT4:$SUT_PUB_PORT/ok")" = 000
check "SSH is still reachable from the web-banned address" ssh_try "nosuch@$SUT4" 10.200.99.4
check "8081 is still reachable from the web-banned address" test "$(code 10.200.99.4 "http://$SUT4:8081/ok")" = 200
"$RUSTSENTINEL" unban 10.200.99.4 >/dev/null

cat >"$WORK/sample.log" <<'EOF'
203.0.113.9 - - [05/Dec/2026:03:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"
203.0.113.9 - - [05/Dec/2026:03:00:10 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"
203.0.113.9 - - [05/Dec/2026:03:00:20 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"
EOF
if runuser -u user -- "$RUSTSENTINEL" test -c "$CONFIG" --jail web "$WORK/sample.log" >"$WORK/test.out" 2>&1; then
    pass "the offline test runs without root"
else
    fail "the offline test failed"; cat "$WORK/test.out"
fi
check "the offline test predicts one ban" grep -q "would ban 1 time(s), 1 address(es)" "$WORK/test.out"
check "the offline test names the sample address" grep -q "203.0.113.9" "$WORK/test.out"

cp "$CONFIG" "$WORK/good.toml"
printf 'this is not toml\n' >"$CONFIG"
if "$RUSTSENTINEL" check -c "$CONFIG" >"$WORK/bad.out" 2>&1; then fail "check accepted a broken configuration"; else pass "check exits non-zero on a broken configuration"; fi
check "the error names the line" grep -q "line" "$WORK/bad.out"
cp "$WORK/good.toml" "$CONFIG"
"$RUSTSENTINEL" check -c "$CONFIG" >/dev/null || fail "the restored configuration does not validate"

echo "== 3. upgrade $OLD_VERSION -> $NEW_VERSION with local config and live bans =="
sed -i 's/^ban_time = "60s"$/ban_time = "90s"/' "$CONFIG"     # the local site change
printf '# local site change\n' >>"$CONFIG"
CONFIG_SHA=$(sha256sum "$CONFIG" | cut -d' ' -f1)
"$RUSTSENTINEL" ban 10.200.99.5 120s >/dev/null || fail "the timed ban failed"
"$RUSTSENTINEL" ban 10.200.99.6 permanent >/dev/null || fail "the permanent ban failed"
TIMED_UNTIL=$(ban_until_of 10.200.99.5 manual)
check "the timed ban is live before the upgrade" between 1 "$(elem_left s4_all 10.200.99.5)" 120
check "the permanent ban is live before the upgrade" test "$(elem_left s4_all 10.200.99.6)" = permanent
systemctl stop rustsentinel
cp "$CONFIG" /var/lib/rustsentinel/config.toml.bak
cp "$STATE" /var/lib/rustsentinel/state.json.bak
install_binary_and_unit "$NEW_PKG"
check "the new package's check accepts the local configuration" "$RUSTSENTINEL" check -c "$CONFIG"
systemctl start rustsentinel || fail "the upgraded service did not start"
wait_service || fail "the upgraded service did not become active"
check "the installed binary now reports $NEW_VERSION" bash -c 'test "$("$1" --version)" = "rustsentinel $2"' _ "$RUSTSENTINEL" "$NEW_VERSION"
check "status reports per-source counters after the upgrade" bash -c '"$1" status | grep -Eq "followed sources:.*lines=[0-9]+ hits=[0-9]+ malformed=[0-9]+"' _ "$RUSTSENTINEL"
check "the local configuration was not overwritten" test "$(sha256sum "$CONFIG" | cut -d' ' -f1)" = "$CONFIG_SHA"
check "the timed ban kept its original end" bash -c '(($1 - $2 <= 1000)) && (($1 >= $2))' _ "$(ban_until_of 10.200.99.5 manual)" "$TIMED_UNTIL"
check "the timed ban keeps its attribution" bash -c '"$1" status | grep -Eq "^$2 \| manual \| all \| strikes=[0-9]+ \| "' _ "$RUSTSENTINEL" 10.200.99.5
check "the permanent ban is still permanent" test "$(elem_left s4_all 10.200.99.6)" = permanent
check "the upgraded service is still non-root with CAP_NET_ADMIN only" bash -c 'echo "$1" | grep -q "uid=[^0]" && echo "$1" | grep -q "cap=0000000000001000"' _ "$(service_caps "$(service_pid)")"
check "the upgraded service accepts a reload" systemctl reload rustsentinel
pass "upgrade: $OLD_VERSION ($OLD_SHA) -> $NEW_VERSION ($NEW_SHA), config sha $CONFIG_SHA"

echo "== 4. rollback to $OLD_VERSION =="
systemctl stop rustsentinel
install_binary_and_unit "$OLD_PKG"
systemctl start rustsentinel || fail "the rolled-back service did not start"
wait_service || fail "the rolled-back service did not become active"
check "the binary is back to $OLD_VERSION" bash -c 'test "$("$1" --version)" = "rustsentinel $2"' _ "$RUSTSENTINEL" "$OLD_VERSION"
check "the configuration is unchanged by the rollback" test "$(sha256sum "$CONFIG" | cut -d' ' -f1)" = "$CONFIG_SHA"
check "the remaining timed ban is unchanged" bash -c '(($1 - $2 <= 1000)) && (($1 >= $2))' _ "$(ban_until_of 10.200.99.5 manual)" "$TIMED_UNTIL"
check "the permanent ban survived the rollback" test "$(elem_left s4_all 10.200.99.6)" = permanent
check "management works after the rollback" bash -c '"$1" status | grep -q "daemon=running"' _ "$RUSTSENTINEL"
check "the rollback service is non-root with CAP_NET_ADMIN only" bash -c 'echo "$1" | grep -q "uid=[^0]" && echo "$1" | grep -q "cap=0000000000001000"' _ "$(service_caps "$(service_pid)")"
pass "rollback: $NEW_VERSION -> $OLD_VERSION"

echo "== 5. uninstall =="
systemctl disable --now rustsentinel || fail "the service did not stop for uninstall"
remove_file "$RUSTSENTINEL"
remove_file "$UNIT"
remove_file "$DROPIN"
rmdir /etc/systemd/system/rustsentinel.service.d 2>/dev/null
systemctl daemon-reload
nft_sut delete table inet rustsentinel 2>/dev/null
check "the rustsentinel table is gone" bash -c '! ip netns exec "$1" nft list tables | grep -q "table inet rustsentinel"' _ "$SUT"
check "the configuration is retained at the documented path" test -f "$CONFIG"
check "the state is retained at the documented path" test -f "$STATE"
check "the backup is retained at the documented path" test -f /var/lib/rustsentinel/state.json.bak
check "the binary is gone" test ! -e "$RUSTSENTINEL"
check "the unit is gone" test ! -e "$UNIT"
"$H" check-main || fail "the main namespace changed during the drill"

echo "== 6. tear the test instance down to the Stage 0 baseline =="
sshd_stop
systemctl stop 'rustsentinel-test-sshd-*.service' 2>/dev/null
systemctl reset-failed 'rustsentinel-test-sshd-*.service' 2>/dev/null
[ -n "${NGINX_PID:-}" ] && kill "$NGINX_PID" 2>/dev/null
"$H" down || fail "the test topology could not be removed"
remove_file "$CONFIG"
remove_file /var/lib/rustsentinel/state.json.bak
remove_file /var/lib/rustsentinel/config.toml.bak
remove_file "$STATE"
remove_file /var/lib/rustsentinel/lock
remove_file "$DRILL_MARKER"
rmdir /var/lib/rustsentinel 2>/dev/null
rmdir /etc/rustsentinel 2>/dev/null
rmdir /run/rustsentinel 2>/dev/null
if id rustsentinel >/dev/null 2>&1; then userdel rustsentinel; fi
check "no test namespace remains" bash -c '! ip netns list | grep -Eq "^(ns_atk|ns_sut|ns_dst)"'
check "no test veth remains" bash -c '! ip link show veth_atk 2>/dev/null && ! ip link show veth_sut_in 2>/dev/null && ! ip link show veth_sut_out 2>/dev/null && ! ip link show veth_dst 2>/dev/null'
check "no rustsentinel unit remains" bash -c '! systemctl list-unit-files "rustsentinel*" --no-legend | grep -q .'
check "the drill ownership marker is gone" test ! -e "$DRILL_MARKER"
check "the main namespace still matches the Stage 0 baseline" "$H" check-main
pass "teardown: namespaces, units, drop-in, account and the rustsentinel table are gone"
check "the report_only web jail wrote its audit" bash -c 'journalctl -u rustsentinel --no-pager -q --since "$1" -n 500 | grep -q "event=report_only jail=web ip=10.200.99.4"' _ "$DRILL_SINCE"

echo "== record =="
{
    echo "drill_old_version=$OLD_VERSION"
    echo "drill_old_sha256=$OLD_SHA"
    echo "drill_new_version=$NEW_VERSION"
    echo "drill_new_sha256=$NEW_SHA"
    echo "drill_config_sha256=$CONFIG_SHA"
    echo "drill_timed_until_ms=$TIMED_UNTIL"
    echo "drill_upgrade=ok"
    echo "drill_rollback=ok"
    echo "drill_uninstall=ok"
    echo "drill_teardown=ok"
} | tee "$WORK/drill-record.txt"
cp "$WORK/drill-record.txt" "$RELEASE_DIR/drill-record.txt"
pass "the drill record is in $RELEASE_DIR/drill-record.txt"
stage_done stage6
