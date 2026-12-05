#!/usr/bin/env bash
# Stage 5: the shipped systemd unit, run as a dedicated non-root account with only
# CAP_NET_ADMIN. The test drop-in binds it to ns_sut. The service is left running for the
# release drill in Stage 6.
#
# usage: sudo tests/stage5_service_e2e.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
[ -x "$BIN" ] || { echo "stage5: $BIN is not executable (cargo build --release first)" >&2; exit 2; }
drill_guard
drill_claim
ip netns list | awk '{print $1}' | grep -qx "$SUT" || "$H" up

# Replace whatever an earlier drill run left, so the drill starts from a known state.
systemctl stop rustsentinel 2>/dev/null
systemctl reset-failed rustsentinel 2>/dev/null
rm -f /var/lib/rustsentinel/state.json
stage_init stage5

A=$ATK4 B=10.200.99.3 C=10.200.99.4 D=10.200.99.5
DIRECT=$SUT_OTHER_PORT
between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
status_has() { rustsentinel status | grep -Eq "^$1 \| $2 \| $3 \| strikes=$4 \| "; }
status_lacks() { ! rustsentinel status | grep -q "^$1 |"; }
status_says() { rustsentinel status | grep -q -- "$1"; }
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
wait_elem() {
    local set=$1 ip=$2 limit=${3:-3}
    wait_for "elem_present $set $ip" "$limit"
}
rustsentinel() { /usr/local/sbin/rustsentinel "$@"; }
unit_log() { journalctl -u rustsentinel --no-pager -q "$@"; }

trap 'sshd_stop; [ -n "${NGINX_PID:-}" ] && kill "$NGINX_PID" 2>/dev/null' EXIT

echo "== setup: a real sshd, a real nginx, the service account and the unit =="
sshd_prepare
sshd_start || { fail "the test sshd did not start in ns_sut"; stage_done stage5; exit 1; }
for ip in "$B" "$C" "$D"; do atk_addr "$ip"; done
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
        listen 10.200.99.1:$DIRECT;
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
wait_for 'test "$(code '"$A"' "http://$SUT4:$DIRECT/ok")" = 200' 10 || fail "nginx did not start in ns_sut"

if ! id rustsentinel >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /usr/sbin/nologin rustsentinel
fi
usermod -aG systemd-journal rustsentinel
install -D -m 0755 "$BIN" /usr/local/sbin/rustsentinel
install -D -m 0644 "$ROOT/deploy/rustsentinel.service" /etc/systemd/system/rustsentinel.service
mkdir -p /etc/systemd/system/rustsentinel.service.d
printf '[Service]\nNetworkNamespacePath=/run/netns/%s\n' "$SUT" >/etc/systemd/system/rustsentinel.service.d/ns.conf
install -d -m 0755 /etc/rustsentinel
cat >/etc/rustsentinel/config.toml <<EOF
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
mode = "enforce"
ports = [8080]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0
EOF
chmod 0644 /etc/rustsentinel/config.toml
chmod 0755 "$WORK" "$RUSTSENTINEL_WORK" 2>/dev/null || true
systemctl daemon-reload
pass "the unit, the account and the configuration are installed"

echo "== 1. least privilege: non-root, only CAP_NET_ADMIN =="
systemctl enable --now rustsentinel || { fail "the service did not start"; unit_log -n 30; stage_done stage5; exit 1; }
wait_for 'test "$(systemctl is-active rustsentinel)" = active' 10 || fail "rustsentinel is not active"
wait_for 'test -S /run/rustsentinel/control.sock' 10 || fail "the control socket did not appear"
pass "systemctl is-active rustsentinel: $(systemctl is-active rustsentinel)"
# MainPID is published at fork; read it again until the child has dropped to the service user.
PID=0
for _ in $(seq 1 50); do
    PID=$(systemctl show -p MainPID --value rustsentinel)
    UID_REAL=$(awk '$1 == "Uid:" { print $2 }' "/proc/$PID/status" 2>/dev/null || true)
    [ -n "$UID_REAL" ] && [ "$UID_REAL" != 0 ] && break
    sleep 0.1
done
[ -n "$PID" ] && [ "$PID" != 0 ] || fail "the service has no main pid"
UID_LINE=$(awk '$1 == "Uid:" { print $2, $3, $4, $5 }' "/proc/$PID/status")
CAP_LINE=$(awk '$1 == "CapEff:" { print $2 }' "/proc/$PID/status")
pass "the service runs as Uid: $UID_LINE, CapEff: $CAP_LINE"
check "the real uid is not root" test "$(awk '$1 == "Uid:" { print $2 }' "/proc/$PID/status")" != 0
check "CapEff is exactly CAP_NET_ADMIN (0000000000001000)" test "$CAP_LINE" = 0000000000001000
check "the control socket is 0660 and owned by the service user" bash -c 'test "$(stat -c %a "$1")" = 660 && test "$(stat -c %U "$1")" = rustsentinel' _ /run/rustsentinel/control.sock
check "the service user can use the control socket" runuser -u rustsentinel -- /usr/local/sbin/rustsentinel status
check "a user outside the group cannot use it" bash -c '! runuser -u user -- /usr/local/sbin/rustsentinel status >/dev/null 2>&1'
check "the service user can read the test sshd journal" bash -c 'runuser -u rustsentinel -- journalctl -q -n 1 "_SYSTEMD_UNIT=$1" >/dev/null' _ "$SSHD_UNIT.service"
check "the service user can read the web log" runuser -u rustsentinel -- head -c 1 "$WORK/nginx-access.log"
wait_for table_present 5 || fail "the daemon did not create its table"
wait_for 'test "$(elem_left allow_v4 127.0.0.0/8)" = permanent' 5 || fail "the allow set did not appear"
check "nft works under RestrictAddressFamilies and the capability set" test "$(elem_left allow_v4 127.0.0.0/8)" = permanent
check "the daemon created the allow sets in the kernel" nft_sut list set inet rustsentinel allow_v4

echo "== 2. the sandboxed service protects: SSH ban, unban, no rebound =="
fail_ssh 3 "nosuch@$SUT4" "$A" || fail "sshd did not answer three attempts from $A"
if wait_elem s4_all "$A" 3; then pass "three failures ban $A under systemd"; else fail "no ban under systemd"; fi
check "the audit log names the systemd-managed daemon" bash -c 'journalctl -u rustsentinel --no-pager -q -n 100 | grep -q "event=ban jail=sshd ip=$1"' _ "$A"
check "state.json is 0600 and owned by the service user" bash -c 'test "$(stat -c %a "$1")" = 600 && test "$(stat -c %U "$1")" = rustsentinel' _ /var/lib/rustsentinel/state.json
check "$A is blocked" blocked "nosuch@$SUT4"
runuser -u rustsentinel -- /usr/local/sbin/rustsentinel unban "$A" >/dev/null || fail "the service-user unban failed"
check "the element is gone" test "$(elem_left s4_all "$A")" = absent
sleep 2
check "the ban did not rebound after the unban" test "$(elem_left s4_all "$A")" = absent
check "$A is reachable again" ssh_try "nosuch@$SUT4"

echo "== 3. the published 8080 port under the sandbox =="
for _ in 1 2 3; do hit "$C" "http://$SUT4:$DIRECT/secure" -u tester:wrong; done
if wait_elem s4_8080 "$C" 3; then pass "three web 401s ban $C on the entry port 8080"; else fail "no web ban"; fi
check "8080 is dropped before DNAT" test "$(code "$C" "http://$SUT4:$SUT_PUB_PORT/ok")" = 000
check "SSH on 2222 still answers $C" ssh_try "nosuch@$SUT4" "$C"
check "the direct web port 8081 still answers $C" test "$(code "$C" "http://$SUT4:$DIRECT/ok")" = 200
rustsentinel unban "$C" >/dev/null

echo "== 4. systemctl reload is synchronous and validated =="
count=$(unit_log | grep -c "event=reload" || true)
sed -i 's/^reconcile_interval_secs = 2$/reconcile_interval_secs = 2\nignore_ips = ["10.200.99.3"]/' /etc/rustsentinel/config.toml
if systemctl reload rustsentinel; then pass "systemctl reload returned success"; else fail "systemctl reload failed"; fi
check "the reload is audited" bash -c 'test "$(journalctl -u rustsentinel --no-pager -q | grep -c "event=reload")" -gt "$1"' _ "$count"
check "the new allow entry reached the kernel" test "$(elem_left allow_v4 10.200.99.3)" = permanent
check "$B is reachable although not banned" ssh_try "nosuch@$SUT4" "$B"
sed -i '/^ignore_ips = /d' /etc/rustsentinel/config.toml
systemctl reload rustsentinel || fail "the restoring reload failed"
check "the allow entry left the kernel again" test "$(elem_left allow_v4 10.200.99.3)" = absent
printf 'bad [\n' >>/etc/rustsentinel/config.toml
if systemctl reload rustsentinel 2>"$WORK/reload.out"; then
    fail "systemctl reload accepted a broken configuration"
else
    pass "systemctl reload fails on a broken configuration"
fi
check "the error is visible to the operator" bash -c 'journalctl -u rustsentinel --no-pager -q -n 20 | grep -q "not valid TOML"'
check "the service kept running through the refused reload" test "$(systemctl is-active rustsentinel)" = active
# Undo the broken line: the file was valid before it.
sed -i '/^bad \[$/d' /etc/rustsentinel/config.toml
systemctl reload rustsentinel || fail "the final reload failed"

echo "== 5. background self-heal under systemd =="
rustsentinel ban "$D" 60s >/dev/null || fail "the manual ban failed"
wait_elem s4_all "$D" 3 || fail "the ban is not in the kernel"
nft_sut delete table inet rustsentinel
if wait_for table_present 5; then pass "the table was rebuilt without any new log event"; else fail "the table was not rebuilt"; fi
if wait_elem s4_all "$D" 3; then pass "the active ban came back with the table"; else fail "the active ban did not come back"; fi
V=$(elem_left s4_all "$D")
if between 1 "$V" 60; then
    pass "the restored ban still has time left"
else
    fail "the restored ban has [$V] seconds, expected 1..60"
fi
check "the service is still active after the self-heal" test "$(systemctl is-active rustsentinel)" = active
rustsentinel unban "$D" >/dev/null

echo "== 6. main namespace untouched =="
"$H" check-main || fail "main namespace changed"
check "the service is left running for the release drill" test "$(systemctl is-active rustsentinel)" = active

stage_done stage5
