#!/usr/bin/env bash
# Stage 2: the web presets on real servers. nginx and Caddy in ns_sut feed real access,
# error and JSON logs; a proxy in front exercises remote_ip vs client_ip; the published
# 8080 port is DNATed to ns_dst:80 so a ports = [8080] ban must drop packets before DNAT
# while SSH (2222) and another web port (8081) stay reachable.
#
# usage: sudo tests/stage2_web_dnat_e2e.sh
set -uo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
BIN="${RUSTSENTINEL_BIN:-$ROOT/target/release/rustsentinel}"
H="$ROOT/tests/netns_harness.sh"
eval "$($H env)"
eval "$($H lib)"
[ -x "$BIN" ] || { echo "stage2: $BIN is not executable (cargo build --release first)" >&2; exit 2; }
ip netns list | awk '{print $1}' | grep -qx "$SUT" || "$H" up
stage_init stage2

A=$ATK4 B=10.200.99.3 C=10.200.99.4 D=10.200.99.5 E=10.200.99.6 WHITE=10.200.99.10
DIRECT=$SUT_OTHER_PORT                         # 8081: nginx in ns_sut, direct clients
CADDY_DIRECT=8082                              # Caddy in ns_sut, direct clients
EDGE=8083                                      # proxy in ns_sut, two clients
BACK_NGINX=9001 BACK_CADDY=9002                # the servers behind the proxy
between() { [[ ${2:-} =~ ^[0-9]+$ ]] && (( $2 >= $1 && $2 <= $3 )); }
status_has() { rb status | grep -Eq "^$1 \| $2 \| $3 \| strikes=$4 \| "; }
status_lacks() { ! rb status | grep -q "^$1 |"; }
status_lacks_jail() { ! rb status | grep -q "^$1 | $2 |"; }
status_says() { rb status | grep -q -- "$1"; }
blocked() { ! ssh_try "$@"; }
code() {   # SRC URL [curl args]: the HTTP status, 000 when nothing answered
    local src=$1 url=$2
    shift 2
    ip netns exec "$ATK" curl -s -o /dev/null -w '%{http_code}' --interface "$src" --max-time 3 "$@" "$url" 2>/dev/null
}
hit() {    # SRC URL [curl args]: one request, status ignored
    local src=$1 url=$2
    shift 2
    ip netns exec "$ATK" curl -s -o /dev/null --interface "$src" --max-time 3 "$@" "$url" 2>/dev/null
}
wait_code() {   # SRC URL LIMIT: wait until an HTTP 200 comes back
    local src=$1 url=$2 limit=${3:-10}
    local deadline=$((SECONDS + limit))
    until test "$(code "$src" "$url")" = 200; do
        ((SECONDS < deadline)) || return 1
        sleep 0.1
    done
}

echo "== setup: nginx, caddy, a proxy and the backend on 8080 =="
sshd_prepare
sshd_start || { fail "the test sshd did not start in ns_sut"; stage_done stage2; exit 1; }
for ip in "$B" "$C" "$D" "$E" "$WHITE"; do atk_addr "$ip"; done
mkdir -p "$WORK/www" "$WORK/caddy"
printf 'authenticated\n' >"$WORK/www/secure.html"
printf 'limited\n' >"$WORK/www/limited.html"
printf 'tester:%s\n' "$(openssl passwd -apr1 secret)" >"$WORK/htpasswd"
: >"$WORK/nginx-access.log"
: >"$WORK/nginx-json.log"
: >"$WORK/nginx-direct-error.log"
: >"$WORK/nginx-proxy-access.log"
: >"$WORK/nginx-proxy-error.log"
: >"$WORK/caddy-direct.json"
: >"$WORK/caddy-proxy.json"
: >"$WORK/dst-access.log"
: >"$WORK/app.log"

cat >"$WORK/nginx-direct.conf" <<EOF
user root;
worker_processes 1;
pid $WORK/nginx-direct.pid;
error_log $WORK/nginx-direct-error.log info;
events { worker_connections 256; }
http {
    log_format combined_xff '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" "\$http_x_forwarded_for"';
    log_format json_access escape=json '{"time_iso8601":"\$time_iso8601","remote_addr":"\$remote_addr","http_x_forwarded_for":"\$http_x_forwarded_for","host":"\$host","request_method":"\$request_method","request_uri":"\$request_uri","status":\$status,"http_user_agent":"\$http_user_agent"}';
    access_log $WORK/nginx-access.log combined_xff;
    access_log $WORK/nginx-json.log json_access;
    limit_req_zone \$binary_remote_addr zone=one:1m rate=1r/s;
    server {
        listen 10.200.99.1:$DIRECT;
        server_name _;
        root $WORK/www;
        location = /secure {
            auth_basic "restricted";
            auth_basic_user_file $WORK/htpasswd;
            try_files /secure.html =404;
        }
        location = /ok { return 200 "ok\n"; }
        location = /api/busy { return 200 "busy\n"; }
        location = /assets/app.js { return 200 "console.log(1)\n"; }
        location = /wp-login.php { return 200 "wp\n"; }
        location = /limited { limit_req zone=one burst=1 nodelay; try_files /limited.html =404; }
        location / { return 404; }
    }
}
EOF
cat >"$WORK/nginx-proxy.conf" <<EOF
user root;
worker_processes 1;
pid $WORK/nginx-proxy.pid;
error_log $WORK/nginx-proxy-error.log info;
events { worker_connections 256; }
http {
    log_format combined_xff '\$remote_addr - \$remote_user [\$time_local] "\$request" \$status \$body_bytes_sent "\$http_referer" "\$http_user_agent" "\$http_x_forwarded_for"';
    access_log $WORK/nginx-proxy-access.log combined_xff;
    server {
        listen 10.200.99.1:$BACK_NGINX;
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
cat >"$WORK/nginx-edge.conf" <<EOF
user root;
worker_processes 1;
pid $WORK/nginx-edge.pid;
error_log $WORK/nginx-edge-error.log info;
events { worker_connections 256; }
http {
    access_log off;
    server {
        listen 10.200.99.1:$EDGE;
        location /nginx/ {
            proxy_pass http://10.200.99.1:$BACK_NGINX/;
            proxy_bind 10.200.99.1;
            proxy_set_header X-Forwarded-For \$remote_addr;
        }
        location /caddy/ {
            proxy_pass http://10.200.99.1:$BACK_CADDY/;
            proxy_bind 10.200.99.1;
            proxy_set_header X-Forwarded-For \$remote_addr;
        }
        location / { return 404; }
    }
}
EOF
cat >"$WORK/nginx-dst.conf" <<EOF
user root;
worker_processes 1;
pid $WORK/nginx-dst.pid;
error_log $WORK/nginx-dst-error.log warn;
events { worker_connections 64; }
http {
    access_log $WORK/dst-access.log combined;
    server {
        listen 10.200.100.2:80;
        location = /ok { return 200 "dst\n"; }
        location / { return 404; }
    }
}
EOF
cat >"$WORK/Caddyfile.direct" <<EOF
{
    admin off
    auto_https off
}
:$CADDY_DIRECT {
    log {
        output file $WORK/caddy-direct.json
        format json
    }
    route /secure* {
        respond 401
    }
    route /ok {
        respond 200
    }
    respond 404
}
EOF
cat >"$WORK/Caddyfile.proxy" <<EOF
{
    admin off
    auto_https off
}
:$BACK_CADDY {
    log {
        output file $WORK/caddy-proxy.json
        format json
    }
    route /secure* {
        respond 401
    }
    route /ok {
        respond 200
    }
    respond 404
}
EOF

ip netns exec "$SUT" setsid nohup /usr/sbin/nginx -c "$WORK/nginx-direct.conf" -g 'daemon off;' >>"$WORK/nginx-direct.out" 2>&1 </dev/null &
NGINX_DIRECT=$!
ip netns exec "$SUT" setsid nohup /usr/sbin/nginx -c "$WORK/nginx-proxy.conf" -g 'daemon off;' >>"$WORK/nginx-proxy.out" 2>&1 </dev/null &
NGINX_PROXY=$!
ip netns exec "$SUT" setsid nohup /usr/sbin/nginx -c "$WORK/nginx-edge.conf" -g 'daemon off;' >>"$WORK/nginx-edge.out" 2>&1 </dev/null &
NGINX_EDGE=$!
ip netns exec "$DST" setsid nohup /usr/sbin/nginx -c "$WORK/nginx-dst.conf" -g 'daemon off;' >>"$WORK/nginx-dst.out" 2>&1 </dev/null &
NGINX_DST=$!
env HOME="$WORK/caddy" XDG_CONFIG_HOME="$WORK/caddy/config" XDG_DATA_HOME="$WORK/caddy/data" \
    ip netns exec "$SUT" setsid nohup /usr/bin/caddy run --config "$WORK/Caddyfile.direct" --adapter caddyfile >>"$WORK/caddy-direct.out" 2>&1 </dev/null &
CADDY_DIRECT_PID=$!
env HOME="$WORK/caddy" XDG_CONFIG_HOME="$WORK/caddy/config" XDG_DATA_HOME="$WORK/caddy/data" \
    ip netns exec "$SUT" setsid nohup /usr/bin/caddy run --config "$WORK/Caddyfile.proxy" --adapter caddyfile >>"$WORK/caddy-proxy.out" 2>&1 </dev/null &
CADDY_PROXY_PID=$!
UDP_PORT=8443
ip netns exec "$SUT" setsid nohup perl -MIO::Socket::INET -e '
    my $s = IO::Socket::INET->new(LocalAddr => "'"$SUT4"'", LocalPort => '"$UDP_PORT"', Proto => "udp", ReuseAddr => 1) or die $!;
    while (my $peer = $s->recv(my $buf, 128)) { $s->send("pong\n", 0, $peer); }
' >>"$WORK/udp-echo.out" 2>&1 </dev/null &
UDP_ECHO_PID=$!
udp_ping() {
    local src=$1
    ip netns exec "$ATK" perl -MIO::Socket::INET -e '
        my $s = IO::Socket::INET->new(LocalAddr => $ARGV[0], PeerAddr => $ARGV[1], PeerPort => $ARGV[2], Proto => "udp") or exit 2;
        $s->send("ping\n");
        my $rin = ""; vec($rin, fileno($s), 1) = 1;
        exit(1) unless select($rin, undef, undef, 0.5) > 0;
        $s->recv(my $buf, 64);
        exit($buf eq "pong\n" ? 0 : 1);
    ' "$src" "$SUT4" "$UDP_PORT"
}
web_stop() {
    local pid pids=("${NGINX_DIRECT:-}" "${NGINX_PROXY:-}" "${NGINX_EDGE:-}" "${NGINX_DST:-}" "${CADDY_DIRECT_PID:-}" "${CADDY_PROXY_PID:-}" "${UDP_ECHO_PID:-}")
    for pid in "${pids[@]}"; do [ -n "$pid" ] && kill "$pid" 2>/dev/null; done
    for pid in "${pids[@]}"; do [ -n "$pid" ] && wait "$pid" 2>/dev/null; done
    return 0
}
trap 'web_stop; rb_stop; sshd_stop' EXIT

for target in "$DIRECT /ok" "$EDGE /nginx/ok" "$EDGE /caddy/ok" "$SUT_PUB_PORT /ok" "$CADDY_DIRECT /ok"; do
    set -- $target
    wait_code "$A" "http://$SUT4:$1$2" 10 || {
        fail "a server on port $1 did not answer"
        echo "---- nginx/caddy logs:"; tail -n 5 "$WORK"/*.out 2>/dev/null
        stage_done stage2
        exit 1
    }
done
pass "nginx on $DIRECT and $SUT_PUB_PORT (via ns_dst), Caddy on $CADDY_DIRECT, and the proxy on $EDGE answer"

write_cfg() {
    cat >"$WORK/web.toml" <<EOF
reconcile_interval_secs = 2
ignore_ips = ["$WHITE"]

[jail.sshd]
enabled = true
preset = "sshd"
journal = "$SSHD_UNIT.service"
mode = "enforce"
scope = "all"
window = "10m"
threshold = 3
ban_time = "15s"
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

[jail.limit]
enabled = true
preset = "nginx_limit_req"
log = "$WORK/nginx-direct-error.log"
mode = "enforce"
ports = [8080]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[jail.caddy]
enabled = true
preset = "caddy"
log = "$WORK/caddy-direct.json"
mode = "enforce"
ports = [8082]
window = "1m"
threshold = 3
ban_time = "60s"
ban_time_factor = 1.0

[jail.custom]
enabled = true
preset = "custom"
log = "$WORK/app.log"
mode = "enforce"
ports = [8080]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[[jail.custom.rules]]
pattern = '(?P<ip>[0-9A-Fa-f:.]+) login failed'
weight = 1

[jail.nginx_proxy_default]
enabled = true
preset = "nginx_access"
log = "$WORK/nginx-proxy-access.log"
mode = "report_only"
ports = [8083]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[jail.nginx_proxy_client]
enabled = true
preset = "nginx_access"
log = "$WORK/nginx-proxy-access.log"
address = "client_ip"
mode = "report_only"
ports = [8083]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[jail.caddy_proxy_default]
enabled = true
preset = "caddy"
log = "$WORK/caddy-proxy.json"
mode = "report_only"
ports = [8083]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[jail.caddy_proxy_client]
enabled = false
preset = "caddy"
log = "$WORK/caddy-proxy.json"
address = "client_ip"
mode = "report_only"
ports = [8083]
window = "1m"
threshold = 2
ban_time = "60s"
ban_time_factor = 1.0

[jail.nginx_json]
enabled = true
preset = "json_access"
log = "$WORK/nginx-json.log"
mode = "enforce"
ports = [8081]
udp_ports = [8443]
hosts = ["app.test"]
status_weight = { "*" = 1 }
ignore_paths = ["/assets/", ".js"]
window = "1m"
threshold = 4
ban_time = "60s"
ban_time_factor = 1.0
EOF
}

echo "== config check and the shipped example =="
write_cfg
CFG="$WORK/web.toml"
rb check >"$WORK/check.out" 2>&1 || fail "the test configuration does not validate"
check "check shows the enforced mode and the pre-DNAT entry port" grep -Eq "jail web: enabled preset=nginx_access .* mode=enforce ports=tcp:8080" "$WORK/check.out"
check "check shows the web default report_only with remote_ip" bash -c 'grep -Eq "jail nginx_proxy_default: .*mode=report_only" "$1" && grep -q "address=remote_ip" "$1"' _ "$WORK/check.out"
check "check shows client_ip and its trusted-proxy warning" bash -c 'grep -q "address=client_ip" "$1" && grep -q "client_ip. That field is only what the log says" "$1"' _ "$WORK/check.out"
check "check names the CDN/reverse-proxy limitation of an enforcing web jail" grep -q "behind a reverse proxy, a load balancer or a CDN" "$WORK/check.out"
if runuser -u user -- "$BIN" check -c "$ROOT/configs/example.toml" >"$WORK/example.out" 2>&1; then
    pass "the shipped example.toml validates without root"
else
    fail "the shipped example.toml does not validate"; cat "$WORK/example.out"
fi
check "the example keeps the web jails disabled and report_only" grep -Eq "jail nginx_bad_requests: disabled .*mode=report_only ports=tcp:80,443" "$WORK/example.out"

rb_start || { fail "the daemon did not start"; stage_done stage2; exit 1; }
pass "the daemon follows five enforcing sources and four report-only web jails"

echo "== 1. direct traffic: normal requests stay clean, 401s ban on the entry port =="
for _ in 1 2 3 4 5; do hit "$A" "http://$SUT4:$DIRECT/wp-login.php"; done
sleep 0.5
check "five normal /wp-login.php requests (200) are not banned" status_lacks "$A"
check "and they left no ban audit" bash -c '! grep -q "event=ban jail=web ip=$1" "$2"' _ "$A" "$DAEMON_LOG"
for _ in 1 2 3; do hit "$A" "http://$SUT4:$DIRECT/secure" -u tester:wrong; done
if wait_for 'test "$(elem_left s4_8080 '"$A"')" != absent' 8; then
    pass "three 401s from the protected path ban $A on port 8080 only"
else
    fail "no ban appeared for $A"; tail -n 5 "$DAEMON_LOG"
fi
check "the ban is attributed to the web jail with the pre-DNAT port" status_has "$A" web tcp:8080 1
check "the audit line shows the 401 score" grep -q "event=ban jail=web ip=$A score=3" "$DAEMON_LOG"
DST_BEFORE=$(wc -l <"$WORK/dst-access.log")
check "the published 8080 is dropped before DNAT: no reply" test "$(code "$A" "http://$SUT4:$SUT_PUB_PORT/ok")" = 000
check "the backend behind 8080 never saw the dropped request" test "$DST_BEFORE" = "$(wc -l <"$WORK/dst-access.log")"
check "the drop counter on the 8080 set counted the packets" test "$(drop_packets s4_8080)" -gt 0
check "SSH on 2222 still answers the banned address" ssh_try "nosuch@$SUT4" "$A"
check "the direct web port 8081 still answers the banned address" test "$(code "$A" "http://$SUT4:$DIRECT/ok")" = 200
rb unban "$A" >/dev/null
check "after unban 8080 reaches the backend again" test "$(code "$A" "http://$SUT4:$SUT_PUB_PORT/ok")" = 200

hit "$A" "http://$SUT4:$DIRECT/.env"
if wait_for 'test "$(elem_left s4_8080 '"$A"')" != absent' 8; then
    pass "one 404 for /.env scores the path weight and bans at once"
else
    fail "the .env path did not ban $A"
fi
check "the path hit weighs 20, so one line passes the threshold of 3" grep -q "event=ban jail=web ip=$A score=20" "$DAEMON_LOG"
rb unban "$A" >/dev/null

echo "== 2. nginx limit_req rejections =="
for _ in 1 2 3 4 5 6 7 8; do hit "$C" "http://$SUT4:$DIRECT/limited"; done
if wait_for 'test "$(elem_left s4_8080 '"$C"')" != absent' 8; then
    pass "the error log's limiting-requests lines ban $C on 8080"
else
    fail "$C was not banned from the nginx error log"; tail -n 5 "$WORK/nginx-direct-error.log"
fi
check "the audit attributes the limit_req ban" grep -q "event=ban jail=limit ip=$C" "$DAEMON_LOG"
check "8081 still answers $C although 8080 is banned" test "$(code "$C" "http://$SUT4:$DIRECT/ok")" = 200
check "8080 is dropped for $C" test "$(code "$C" "http://$SUT4:$SUT_PUB_PORT/ok")" = 000
rb unban "$C" >/dev/null

echo "== 3. Caddy JSON access log, enforced on its own port =="
for _ in 1 2 3; do hit "$D" "http://$SUT4:$CADDY_DIRECT/secure"; done
if wait_for 'test "$(elem_left s4_8082 '"$D"')" != absent' 8; then
    pass "three Caddy 401s ban $D on port 8082"
else
    fail "$D was not banned from the Caddy log"; tail -n 3 "$WORK/caddy-direct.json"
fi
check "the ban is attributed to the caddy jail" status_has "$D" caddy tcp:8082 1
check "Caddy itself now drops $D" test "$(code "$D" "http://$SUT4:$CADDY_DIRECT/ok")" = 000
check "the nginx ports stay reachable for $D" test "$(code "$D" "http://$SUT4:$DIRECT/ok")" = 200
check "SSH stays reachable for $D" ssh_try "nosuch@$SUT4" "$D"
rb unban "$D" >/dev/null

echo "== 4. custom rules: the same sample offline and online =="
cat >"$WORK/custom-sample.log" <<EOF
$(date -u +%Y/%m/%d\ %H:%M:%S) $B login failed for user admin
$(date -u +%Y/%m/%d\ %H:%M:%S) $B login failed for user admin
EOF
"$BIN" test -c "$CFG" --jail custom "$WORK/custom-sample.log" >"$WORK/custom.out" 2>&1
check "offline test predicts the custom ban from two lines" bash -c 'grep -q "would ban 1 time(s), 1 address(es)" "$1" && grep -q "'"$B"'" "$1"' _ "$WORK/custom.out"
cp "$WORK/custom-sample.log" "$WORK/app.log"
if wait_for 'test "$(elem_left s4_8080 '"$B"')" != absent' 8; then
    pass "the live file source bans the same address with the same rule"
else
    fail "the custom file source did not ban $B"; tail -n 5 "$DAEMON_LOG"
fi
check "the online audit names the custom jail" grep -q "event=ban jail=custom ip=$B" "$DAEMON_LOG"
rb unban "$B" >/dev/null

echo "== 5. permanent ban, restart, and unban =="
rb ban "$B" permanent >/dev/null || fail "permanent ban failed"
check "status shows a permanent ban" test -n "$(rb status | grep -E "^$B \| manual \| all \| strikes=1 \| permanent$")"
check "the kernel element has no timeout" test "$(elem_left s4_all "$B")" = permanent
check "SSH is blocked while the permanent ban lives" blocked "nosuch@$SUT4" "$B"
rb_stop
rb_start || { fail "restart failed"; stage_done stage2; exit 1; }
check "the permanent ban survives a restart" test -n "$(rb status | grep -E "^$B \| manual \| all \| strikes=1 \| permanent$")"
check "and the kernel still has it after the restart" test "$(elem_left s4_all "$B")" = permanent
rb unban "$B" >/dev/null
check "unban restores SSH" ssh_try "nosuch@$SUT4" "$B"
check "unban restores 8080" test "$(code "$B" "http://$SUT4:$SUT_PUB_PORT/ok")" = 200

echo "== 6. overlapping bans: all ports (SSH) and port 8080 (web) =="
for _ in 1 2 3; do hit "$E" "http://$SUT4:$DIRECT/secure" -u tester:wrong; done
wait_for 'test "$(elem_left s4_8080 '"$E"')" != absent' 8 || fail "the web ban did not come"
fail_ssh 3 "nosuch@$SUT4" "$E" || fail "sshd did not answer three attempts from $E"
wait_for 'test "$(elem_left s4_all '"$E"')" != absent' 5 || fail "the sshd ban did not come"
check "the web source is listed for $E" test -n "$(rb status | grep -E "^$E \| web \| tcp:8080 \|")"
check "the sshd source is listed for $E too" test -n "$(rb status | grep -E "^$E \| sshd \| all \|")"
check "the shorter all-port ban blocks SSH for now" blocked "nosuch@$SUT4" "$E"
sleep 16
check "the 15s SSH ban is gone from the status" status_lacks_jail "$E" sshd
check "SSH is reachable again while the web ban lives" ssh_try "nosuch@$SUT4" "$E"
check "8080 is still banned by the web source" test "$(code "$E" "http://$SUT4:$SUT_PUB_PORT/ok")" = 000
check "the web element still has time left" between 1 "$(elem_left s4_8080 "$E")" 60
rb unban "$E" >/dev/null
check "one unban lifts both sources" status_lacks "$E"
check "8080 works after the full unban" test "$(code "$E" "http://$SUT4:$SUT_PUB_PORT/ok")" = 200

echo "== 7. the proxy: remote_ip sees the proxy, client_ip sees the clients (report only) =="
for _ in 1 2 3; do
    hit "$A" "http://$SUT4:$EDGE/nginx/secure" -u tester:wrong
    hit "$B" "http://$SUT4:$EDGE/nginx/secure" -u tester:wrong
    hit "$A" "http://$SUT4:$EDGE/caddy/secure"
    hit "$B" "http://$SUT4:$EDGE/caddy/secure"
done
check "default remote_ip: the proxy address is reported for the nginx backend" grep -q "event=report_only jail=nginx_proxy_default ip=10.200.99.1" "$DAEMON_LOG"
check "client_ip: the first client is reported for the nginx backend" grep -q "event=report_only jail=nginx_proxy_client ip=$A" "$DAEMON_LOG"
check "client_ip: the second client is reported too" grep -q "event=report_only jail=nginx_proxy_client ip=$B" "$DAEMON_LOG"
check "default remote_ip: the proxy address is reported for the Caddy backend" grep -q "event=report_only jail=caddy_proxy_default ip=10.200.99.1" "$DAEMON_LOG"
echo "note: Debian 13 ships Caddy 2.6.2, which has no trusted_proxies and cannot write request.client_ip; its client_ip mode is checked below against a Caddy-shaped sample. Caddy 2.7+ populates the field."
check "report_only never wrote a kernel ban for the proxy address" test "$(elem_left s4_all 10.200.99.1)" = absent
check "no ban is active after the proxy traffic" status_says "no active bans"
check "the other client is still reachable" test "$(code "$B" "http://$SUT4:$DIRECT/ok")" = 200
check "both clients still reach 8080 through the NAT from the first one" test "$(code "$A" "http://$SUT4:$SUT_PUB_PORT/ok")" = 200
check "both clients still reach 8080 through the NAT from the second one" test "$(code "$B" "http://$SUT4:$SUT_PUB_PORT/ok")" = 200

echo "== 8. offline test: windows, weights, whitelist, client_ip, spoofing, no timestamps =="
SAMPLE="$WORK/sample.log"
{
    printf '%s\n' \
        '203.0.113.9 - - [05/Dec/2026:03:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        '203.0.113.9 - - [05/Dec/2026:03:00:10 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        '203.0.113.9 - - [05/Dec/2026:03:00:20 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        '198.51.100.7 - - [05/Dec/2026:03:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        '198.51.100.7 - - [05/Dec/2026:03:02:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        '198.51.100.7 - - [05/Dec/2026:03:04:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "-"' \
        "10.200.99.10 - - [05/Dec/2026:03:00:00 +0000] \"GET /admin HTTP/1.1\" 401 12 \"-\" \"curl/8\" \"-\"" \
        '203.0.113.9 - - [05/Dec/2026:03:30:00 +0000] "GET /index.html HTTP/1.1" 200 12 "-" "curl/8" "-"'
} >"$SAMPLE"
if runuser -u user -- "$BIN" test -c "$CFG" --jail web --nft /nonexistent/never --state-dir /nonexistent "$SAMPLE" >"$WORK/offline.out" 2>&1; then
    pass "offline test needs no root and never runs nft"
else
    fail "offline test failed"; cat "$WORK/offline.out"
fi
check "one address crosses the threshold, the spread-out one does not" bash -c 'grep -q "would ban 1 time(s), 1 address(es)" "$1" && grep -q "^  203\.0\.113\.9 .*(score " "$1" && ! grep -q "^  198\.51\.100\.7 .*(score " "$1"' _ "$WORK/offline.out"
check "the extracted addresses are listed with their hit counts" grep -Eq "^  203\.0\.113\.9 +3 hit\(s\)$" "$WORK/offline.out"
check "the whitelisted address is listed as skipped" grep -Eq "^  10\.200\.99\.10 +1 hit\(s\)$" "$WORK/offline.out"
check "the whitelisted address is counted as skipped" grep -q "1 skipped by the whitelist" "$WORK/offline.out"

cat >"$WORK/client-sample.log" <<'EOF'
10.200.99.1 - - [05/Dec/2026:03:00:00 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "203.0.113.9, 10.0.0.1"
10.200.99.1 - - [05/Dec/2026:03:00:10 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "203.0.113.9, 10.0.0.1"
10.200.99.1 - - [05/Dec/2026:03:00:20 +0000] "GET /admin HTTP/1.1" 401 12 "-" "curl/8" "203.0.113.9, 10.0.0.1"
EOF
runuser -u user -- "$BIN" test -c "$CFG" --jail nginx_proxy_client "$WORK/client-sample.log" >"$WORK/client.out" 2>&1
check "client_ip takes the first X-Forwarded-For hop, not the peer" bash -c 'grep -q "203.0.113.9" "$1" && ! grep -q "10.0.0.1" "$1" && ! grep -q "10.200.99.1" "$1"' _ "$WORK/client.out"

cat >"$WORK/caddy-client.jsonl" <<'EOF'
{"ts":1796428800.0,"status":401,"request":{"remote_ip":"10.200.99.1","client_ip":"203.0.113.9","uri":"/secure","host":"example"}}
{"ts":1796428810.0,"status":401,"request":{"remote_ip":"10.200.99.1","client_ip":"203.0.113.9","uri":"/secure","host":"example"}}
{"ts":1796428820.0,"status":401,"request":{"remote_ip":"10.200.99.1","client_ip":"203.0.113.9","uri":"/secure","host":"example"}}
EOF
runuser -u user -- "$BIN" test -c "$CFG" --jail caddy_proxy_client "$WORK/caddy-client.jsonl" >"$WORK/caddy-client.out" 2>&1
check "Caddy client_ip: the trusted proxy's X-Forwarded-For wins over the peer" bash -c 'grep -q "203.0.113.9" "$1" && ! grep -q "10.200.99.1" "$1"' _ "$WORK/caddy-client.out"

cat >"$WORK/spoof.log" <<'EOF'
203.0.113.9 - - [05/Dec/2026:03:00:00 +0000] "GET /x?note=10.200.99.99%20401 HTTP/1.1" 401 12 "-" "Mozilla 10.200.99.98" "-"
203.0.113.9 - - [05/Dec/2026:03:00:10 +0000] "GET /x?note=10.200.99.99%20401 HTTP/1.1" 401 12 "-" "Mozilla 10.200.99.98" "-"
203.0.113.9 - - [05/Dec/2026:03:00:20 +0000] "GET /x?note=10.200.99.99%20401 HTTP/1.1" 401 12 "-" "Mozilla 10.200.99.98" "-"
EOF
runuser -u user -- "$BIN" test -c "$CFG" --jail web "$WORK/spoof.log" >"$WORK/spoof.out" 2>&1
check "URI and User-Agent text cannot stand in for the address field" bash -c 'grep -q "203.0.113.9" "$1" && ! grep -q "10.200.99.98" "$1" && ! grep -q "10.200.99.99" "$1"' _ "$WORK/spoof.out"

cat >"$WORK/undated.log" <<'EOF'
203.0.113.9 login failed for user admin
203.0.113.9 login failed for user admin
EOF
runuser -u user -- "$BIN" test -c "$CFG" --jail custom "$WORK/undated.log" >"$WORK/undated.out" 2>&1
check "a sample without readable time stamps says that timing is unverified" grep -q "carry no time stamp this preset reads" "$WORK/undated.out"

echo "== 9. config validation names the jail and the field =="
bad_config() {
    local name=$1 want=$2 file="$WORK/bad-$1.toml"
    cat >"$file"
    if "$BIN" check -c "$file" >"$WORK/bad-$1.out" 2>&1; then
        fail "$name: check accepted an invalid config"
    elif grep -q -- "$want" "$WORK/bad-$1.out"; then
        pass "$name: $want"
    else
        fail "$name: expected $want, got: $(head -n 1 "$WORK/bad-$1.out")"
    fi
}
BASE_JAIL='[jail.x]
enabled = true
preset = "custom"
log = "/tmp/x.log"
ports = [8080]
window = "1m"
threshold = 3
ban_time = "10m"

[[jail.x.rules]]
pattern = "(?P<ip>[0-9.]+) hit"'
bad_config cidr '`ignore_ips`: "10.1.2.3/8"' <<EOF
ignore_ips = ["10.1.2.3/8"]
$BASE_JAIL
EOF
bad_config port '`ports`: 0 is not a TCP port' <<EOF
[jail.x]
enabled = true
preset = "sshd"
journal = "ssh.service"
ports = [0]
window = "1m"
threshold = 3
ban_time = "10m"
EOF
bad_config mode '`mode`: unknown value "on"' <<EOF
[jail.x]
enabled = true
preset = "sshd"
journal = "ssh.service"
mode = "on"
scope = "all"
window = "1m"
threshold = 3
ban_time = "10m"
EOF
bad_config capture 'needs a named capture (?P<ip>...)' <<EOF
[jail.x]
enabled = true
preset = "custom"
log = "/tmp/x.log"
ports = [8080]
window = "1m"
threshold = 3
ban_time = "10m"

[[jail.x.rules]]
pattern = "no address"
EOF
bad_config regex 'is not a valid regex' <<EOF
[jail.x]
enabled = true
preset = "custom"
log = "/tmp/x.log"
ports = [8080]
window = "1m"
threshold = 3
ban_time = "10m"

[[jail.x.rules]]
pattern = "("
EOF
bad_config threshold '`threshold`: 0 is not between' <<EOF
[jail.x]
enabled = true
preset = "sshd"
journal = "ssh.service"
scope = "all"
window = "1m"
threshold = 0
ban_time = "10m"
EOF
bad_config duplicate 'duplicate key' <<EOF
[jail.x]
enabled = true
preset = "sshd"
journal = "ssh.service"
scope = "all"
window = "1m"
threshold = 3
ban_time = "10m"

[jail.x]
enabled = false
preset = "sshd"
journal = "ssh.service"
scope = "all"
window = "1m"
threshold = 3
ban_time = "10m"
EOF
bad_config unknown 'unknown field' <<EOF
$BASE_JAIL
bogus = 1
EOF

echo "== 10. json_access, hosts, ignore_paths, CC, scanner UA, multi-decode, and UDP drop =="
check "UDP port $UDP_PORT answers before any ban" udp_ping "$D"
for _ in 1 2 3 4 5 6; do hit "$D" "http://$SUT4:$DIRECT/api/busy" -H "Host: other.test"; done
sleep 0.5
check "json_access ignores requests for other hosts" status_lacks "$D"
for _ in 1 2 3 4 5 6; do hit "$D" "http://$SUT4:$DIRECT/assets/app.js" -H "Host: app.test"; done
sleep 0.5
check "ignore_paths spares static assets under wildcard CC status_weight" status_lacks "$D"
for _ in 1 2 3 4; do hit "$D" "http://$SUT4:$DIRECT/api/busy" -H "Host: app.test"; done
if wait_for 'test "$(elem_left s4_8081_u8443 '"$D"')" != absent' 8; then
    pass "four dynamic requests to app.test ban $D in shared TCP+UDP set"
else
    fail "CC requests did not ban $D"; tail -n 5 "$WORK/nginx-json.log"; tail -n 5 "$DAEMON_LOG"
fi
check "status attributes the ban to nginx_json with tcp+udp scope" status_has "$D" nginx_json "tcp:8081;udp:8443" 1
check "TCP $DIRECT is dropped for $D" test "$(code "$D" "http://$SUT4:$DIRECT/ok" -H "Host: app.test")" = 000
if ! udp_ping "$D"; then
    pass "UDP $UDP_PORT packets from $D are dropped by nft (HTTP/3 parity)"
else
    fail "UDP $UDP_PORT still answered banned $D"
fi
check "UDP $UDP_PORT still answers whitelisted $WHITE" udp_ping "$WHITE"
check "SSH on 2222 still answers $D while web TCP+UDP is banned" ssh_try "nosuch@$SUT4" "$D"
check "kernel rules match TCP+UDP signatures with zero drift" status_says "0 difference(s) between state and kernel"
rb unban "$D" >/dev/null
check "after unban TCP $DIRECT answers $D again" test "$(code "$D" "http://$SUT4:$DIRECT/ok" -H "Host: app.test")" = 200
check "after unban UDP $UDP_PORT answers $D again" udp_ping "$D"

# Scanner UA and double-encoded path must still ban even when hitting an ignored static path.
hit "$C" "http://$SUT4:$DIRECT/assets/app.js" -H "Host: app.test" -A "sqlmap/1.8"
if wait_for 'test "$(elem_left s4_8081_u8443 '"$C"')" != absent' 8; then
    pass "default scanner UA bans $C immediately even on ignored /assets/app.js"
else
    fail "scanner UA did not ban $C"; tail -n 5 "$WORK/nginx-json.log"
fi
rb unban "$C" >/dev/null

hit "$C" "http://$SUT4:$DIRECT/%252eenv" -H "Host: app.test"
if wait_for 'test "$(elem_left s4_8081_u8443 '"$C"')" != absent' 8; then
    pass "double-encoded /%252eenv bans $C immediately"
else
    fail "double-encoded /%252eenv did not ban $C"; tail -n 5 "$WORK/nginx-json.log"
fi
rb unban "$C" >/dev/null

# Raw non-UTF-8 byte (0xFF) in User-Agent: nginx escape=json passes bytes >= 0x80 verbatim,
# so json_access must tolerate invalid UTF-8 and still ban instead of marking it Malformed.
ip netns exec "$ATK" perl -MIO::Socket::INET -e '
    my $s = IO::Socket::INET->new(LocalAddr => $ARGV[0], PeerAddr => $ARGV[1], PeerPort => $ARGV[2], Proto => "tcp", Timeout => 3) or die $!;
    print $s "GET /.env HTTP/1.1\r\nHost: app.test\r\nUser-Agent: bad\xffua\r\nConnection: close\r\n\r\n";
    local $/; <$s>;
' "$C" "$SUT4" "$DIRECT"
if wait_for 'test "$(elem_left s4_8081_u8443 '"$C"')" != absent' 8; then
    pass "invalid UTF-8 (0xFF) in User-Agent does not bypass json_access"
else
    fail "invalid UTF-8 in User-Agent bypassed json_access"; tail -n 5 "$WORK/nginx-json.log"; tail -n 5 "$DAEMON_LOG"
fi
rb unban "$C" >/dev/null

# Backslash-escaped quotes inside quoted fields must not turn an access line into Malformed.
printf '203.0.113.9 - - [05/Dec/2026:03:00:00 +0000] "GET /.env HTTP/1.1" 401 12 "http://x/\\"y" "Mozilla/\\"5.0"\n' >"$WORK/escaped-quote.log"
runuser -u user -- "$BIN" test -c "$CFG" --jail web "$WORK/escaped-quote.log" >"$WORK/escaped-quote.out" 2>&1
check "backslash-escaped quotes in combined log still score and ban" grep -q "would ban 1 time(s), 1 address(es)" "$WORK/escaped-quote.out"

echo "== teardown =="
check "state and kernel still agree" status_says "0 difference(s) between state and kernel"
rb_stop
web_stop
sshd_stop
nft_sut list tables | grep -q 'table inet rustsentinel' && nft_sut delete table inet rustsentinel
"$H" check-main || fail "main namespace changed"
stage_done stage2
