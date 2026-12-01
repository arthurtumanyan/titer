#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# Builds the container image (packaging/container/Dockerfile) and checks what docs/INSTALL.md
# "Container image" promises: the image holds one static binary, refuses to start without logins,
# runs as an unprivileged user with every capability dropped and a read-only file system, serves
# logged-in clients only, offers nothing on its loopback to them, logs to docker logs, reloads on SIGHUP
# and stops on SIGTERM. No request leaves the host: the proxied requests go to the metrics of a second
# titer container ("target") on a Docker network of the test's own.
# Prints "ok" and "FAIL" lines; every wait is bounded.
# usage: packaging/test-container.sh [IMAGE-TAG]   (make container-test; default titer:test)
# proves: F-CONTAINER F-CONFIG-SET F-LICENCES F-STRIPPED
set -u
ROOT=$(cd "$(dirname "$0")/.." && pwd)
TAG=${1:-titer:test}
max=5000000
# no build arguments: the positional parameters are empty for docker build "$@"
set --
fail=0
ok()  { printf 'ok   %s\n' "$1"; }
bad() { printf 'FAIL %s\n' "$1"; fail=1; }
check() { name=$1; shift; if "$@" > /dev/null 2>&1; then ok "$name"; else bad "$name"; fi; }
wait_for() { n=$1; shift; i=0; until "$@" > /dev/null 2>&1; do i=$((i + 1)); [ $i -lt "$n" ] || return 1; sleep 0.1; done; }

tmp=$(mktemp -d)
ctr=titer-ctest-$$
net=$ctr-net
trap 'docker rm -f "$ctr" "$ctr-target" "$ctr-own" "$ctr-drain" "$ctr-low" "$ctr-x" "$ctr-srv" > /dev/null 2>&1; docker network rm "$net" > /dev/null 2>&1
      [ ! -d "$tmp/x" ] || docker run --rm --memory=256m --memory-swap=256m -v "$tmp/x:/w" alpine:latest chown -R "$(id -u):$(id -g)" /w > /dev/null 2>&1
      rm -rf "$tmp"' EXIT
echo 'alice:s3cret' > "$tmp/proxy_users"
chmod 644 "$tmp/proxy_users"          # readable by the container's uid 65532 (titer warns about the mode)
printf 'host blocked.example -> deny\n* -> allow\n' > "$tmp/rules.conf"
chmod 644 "$tmp/rules.conf"
# the target: titer's metrics on the test network (a loopback proxy listener, since titer needs one)
printf 'listen 127.0.0.1:3910 proxy\nadmin 0.0.0.0:9180\nrules rules.conf\n' > "$tmp/target.conf"
chmod 644 "$tmp/target.conf"

check "image builds" docker build -q -f "$ROOT/packaging/container/Dockerfile" "$@" -t "$TAG" "$ROOT"
size=$(docker image inspect -f '{{.Size}}' "$TAG" 2> /dev/null || echo 0)
check "image is smaller than $((max / 1000000)) MB ($size bytes)" test "$size" -gt 0 -a "$size" -lt "$max"
check "image runs as uid 65532" sh -c "test \"\$(docker image inspect -f '{{.Config.User}}' $TAG)\" = 65532:65532"
check "titer -V in the image" sh -c "docker run --rm --memory=1g --memory-swap=1g $TAG -V | grep -q '^titer '"
check "one static binary: no shell in the image" sh -c "! docker run --rm --memory=1g --memory-swap=1g --entrypoint /bin/sh $TAG -c true"
# /etc/titer: the default configuration and the example configurations of the build's features (make list-examples)
docker create --name "$ctr-files" "$TAG" > /dev/null 2>&1
docker export "$ctr-files" 2> /dev/null | tar -t 2> /dev/null | sed -n 's,^etc/titer/examples/,,p' | grep -v '/$' | grep . | sort > "$tmp/image-examples"
# the licence and the third-party notices in /usr/share/doc/titer, as in the source; titer --licences prints both
mkdir -p "$tmp/lic"
docker export "$ctr-files" 2> /dev/null | tar -x -C "$tmp/lic" usr/sbin/titer usr/share/doc/titer/LICENSE usr/share/doc/titer/THIRD-PARTY-NOTICES 2> /dev/null
docker rm -f "$ctr-files" > /dev/null 2>&1
# the image's binary is stripped (no symbol table, no debug sections)
check "the image's /usr/sbin/titer is stripped (no .symtab, no debug sections)" "$ROOT/packaging/check-stripped.sh" image:"$tmp/lic/usr/sbin/titer"
check "the image's /usr/share/doc/titer/LICENSE is LICENSE" cmp -s "$tmp/lic/usr/share/doc/titer/LICENSE" "$ROOT/LICENSE"
check "the image's /usr/share/doc/titer/THIRD-PARTY-NOTICES is THIRD-PARTY-NOTICES" \
    cmp -s "$tmp/lic/usr/share/doc/titer/THIRD-PARTY-NOTICES" "$ROOT/THIRD-PARTY-NOTICES"
{ cat "$ROOT/LICENSE"; echo; cat "$ROOT/THIRD-PARTY-NOTICES"; } > "$tmp/licences.want"
check "titer --licences in the image prints both" sh -c "docker run --rm --memory=1g --memory-swap=1g $TAG --licences | cmp -s - '$tmp/licences.want'"
# the licence label: titer's and MIT (musl)
want_lic='AGPL-3.0-only AND MIT'
check "the image's licence label ($want_lic)" sh -c "test -n '$want_lic' && test \"\$(docker image inspect -f '{{index .Config.Labels \"org.opencontainers.image.licenses\"}}' $TAG)\" = '$want_lic'"
make -s --no-print-directory -C "$ROOT" list-examples ${FEATURES:+FEATURES=$FEATURES} | sort > "$tmp/want-examples"
check "the image's /etc/titer/examples holds the examples of its features ($(wc -l < "$tmp/want-examples") files)" \
    sh -c "test -s '$tmp/want-examples' && cmp -s '$tmp/want-examples' '$tmp/image-examples'"
check "an example of the image passes titer -t (/etc/titer/examples/elite.conf)" \
    docker run --rm --memory=1g --memory-swap=1g "$TAG" -t -c /etc/titer/examples/elite.conf
out=$(docker run --rm --memory=1g --memory-swap=1g "$TAG" 2>&1); rc=$?
check "refuses to start without proxy_users" sh -c "test $rc = 1 && echo '$out' | grep -q 'proxy_users: No such file'"

docker network create "$net" > /dev/null
docker run -d --memory=1g --memory-swap=1g --name "$ctr-target" --network "$net" --network-alias target \
    -v "$tmp/target.conf:/etc/titer/titer.conf:ro" "$TAG" > /dev/null
# the hardened run of docs/INSTALL.md: no capabilities, read-only root, tmpfs for the control socket
docker run -d --memory=1g --memory-swap=1g --name "$ctr" --network "$net" --cap-drop ALL --security-opt no-new-privileges --read-only \
    --memory=1g --memory-swap=1g --tmpfs /run/titer:uid=65532,gid=65532,mode=0750,size=64m --health-interval 1s \
    -v "$tmp/proxy_users:/etc/titer/proxy_users:ro" -v "$tmp/rules.conf:/etc/titer/rules.conf:ro" \
    -p 127.0.0.1::3910 -p 127.0.0.1::1080 "$TAG" > /dev/null
http=$(docker port "$ctr" 3910/tcp | head -1); socks=$(docker port "$ctr" 1080/tcp | head -1)
check "running" wait_for 50 sh -c "docker logs $ctr 2>&1 | grep -q 'started .* worker(s)'"
check "runs as uid 65532" sh -c "docker top $ctr -o pid,uid | tail -n +2 | awk '{ print \$2 }' | grep -qx 65532"
check "no capabilities" sh -c "p=\$(docker top $ctr -o pid | tail -n +2); test -n \"\$p\" && for i in \$p; do grep -q '^CapEff:.*0000000000000000$' /proc/\$i/status || exit 1; done"
check "seccomp filter in place" sh -c "docker logs $ctr 2>&1 | grep -q 'seccomp: system call filter in place'"
check "landlock in place" sh -c "docker logs $ctr 2>&1 | grep -q 'landlock: file system access restricted'"
check "target reachable for the test" wait_for 50 sh -c "docker logs $ctr-target 2>&1 | grep -q 'started .* worker(s)'"
check "HTTP proxy without a login: 407" sh -c "test \"\$(curl -sS -o /dev/null -w '%{http_code}' -x http://$http http://target:9180/metrics)\" = 407"
check "HTTP proxy with a login" sh -c "curl -fsS -x http://alice:s3cret@$http http://target:9180/metrics | grep -q '^titer_'"
check "SOCKS5 with a login" sh -c "curl -fsS -x socks5h://alice:s3cret@$socks http://target:9180/metrics | grep -q '^titer_'"
check "SOCKS5 without a login refused" sh -c "! curl -fsS -o /dev/null -x socks5h://$socks http://target:9180/metrics"
# SOCKS 4 has no password: with proxy_users every SOCKS 4 request gets reply 91, logged as auth-required
check "SOCKS 4a with proxy_users: reply 91, logged as auth-required" sh -c "a=\$(docker logs $ctr 2> /dev/null | grep -c '\"listener\":\"socks\".*\"result\":\"auth-required\"'); curl -sS -o /dev/null --socks4a $socks http://target:9180/metrics 2>&1 | grep -q '(91)' && n=0; until test \$(docker logs $ctr 2> /dev/null | grep -c '\"listener\":\"socks\".*\"result\":\"auth-required\"') -gt \$a; do n=\$((n + 1)); test \$n -lt 50 || exit 1; sleep 0.1; done"
# nothing on the container's loopback for proxy clients: no admin endpoint, titer refuses itself
check "no admin endpoint on the loopback" sh -c "test \"\$(curl -sS -o /dev/null -w '%{http_code}' -x http://alice:s3cret@$http http://127.0.0.1:9180/metrics)\" = 502"
check "the proxy refuses to connect to itself" sh -c "curl -sS -o /dev/null -x http://alice:s3cret@$http http://127.0.0.1:3910/; docker logs $ctr 2> /dev/null | grep -q '\"result\":\"loop\"'"
# the image's own rules: no loopback or link-local destination, also not through a name
docker run -d --memory=1g --memory-swap=1g --name "$ctr-own" --network "$net" -v "$tmp/proxy_users:/etc/titer/proxy_users:ro" \
    -p 127.0.0.1::3910 "$TAG" > /dev/null
own=$(docker port "$ctr-own" 3910/tcp | head -1)
check "image rules running" wait_for 50 sh -c "docker logs $ctr-own 2>&1 | grep -q 'started .* worker(s)'"
for u in http://127.0.0.1:3910/ http://localhost:3910/ http://169.254.169.254/latest/meta-data/; do
    check "image rules: $u denied (dst)" sh -c "test \"\$(curl -sS -o /dev/null -w '%{http_code}' -x http://alice:s3cret@$own $u)\" = 403 && docker logs $ctr-own 2> /dev/null | grep -q '\"rule\":1,\"result\":\"denied\"'"
done
check "image rules: other destinations allowed" sh -c "curl -fsS -x http://alice:s3cret@$own http://target:9180/metrics | grep -q '^titer_'"
docker rm -f "$ctr-own" > /dev/null
check "mounted rules.conf: denied host" sh -c "test \"\$(curl -sS -o /dev/null -w '%{http_code}' -x http://alice:s3cret@$http http://blocked.example/)\" = 403"
check "access log on stdout (docker logs)" wait_for 50 sh -c "docker logs $ctr 2> /dev/null | grep -q '\"result\":\"auth-required\"'"
check "titer's messages on stderr" sh -c "docker logs $ctr 2>&1 > /dev/null | grep -q 'started .* worker(s)'"
check "a logins file readable by others: a warning at the start" sh -c "docker logs $ctr 2>&1 > /dev/null | grep -q 'the logins are readable by group and others'"
check "titerctl stats (docker exec)" sh -c "docker exec $ctr titerctl stats | grep -q '\"connections\"'"
check "health check healthy" wait_for 150 sh -c "test \"\$(docker inspect -f '{{.State.Health.Status}}' $ctr)\" = healthy"
check "reload on SIGHUP" sh -c "docker kill -s HUP $ctr && n=0; until docker logs $ctr 2>&1 | grep -q 'configuration and rules reloaded'; do n=\$((n + 1)); test \$n -lt 50 || exit 1; sleep 0.1; done"
check "access log after the reload" sh -c "a=\$(docker logs $ctr 2> /dev/null | wc -l); curl -fsS -o /dev/null -x http://alice:s3cret@$http http://target:9180/metrics && sleep 0.3 && test \"\$(docker logs $ctr 2> /dev/null | wc -l)\" -gt \$a"
check "docker stop within 5 s" sh -c "s=\$(date +%s); docker stop -t 10 $ctr && test \$((\$(date +%s) - s)) -le 5"
check "exit status 0 after SIGTERM" sh -c "test \"\$(docker inspect -f '{{.State.ExitCode}}' $ctr)\" = 0"
check "titer stopped cleanly" sh -c "docker logs $ctr 2>&1 | grep -q 'titer\[info\]: stopped'"

# handbook chapter 19: a drain, then docker stop: titer ends when the drain ends, the open connection finished
docker run -d --memory=1g --memory-swap=1g --name "$ctr-drain" --network "$net" -v "$tmp/proxy_users:/etc/titer/proxy_users:ro" \
    -v "$tmp/rules.conf:/etc/titer/rules.conf:ro" -p 127.0.0.1::3910 "$TAG" > /dev/null
dp=$(docker port "$ctr-drain" 3910/tcp | head -1)
check "drain container running" wait_for 50 sh -c "docker logs $ctr-drain 2>&1 | grep -q 'started .* worker(s)'"
# a connection that stays open: a CONNECT tunnel to the target, held for 3 s, then a request through it
( { printf 'CONNECT target:9180 HTTP/1.1\r\nHost: target:9180\r\nProxy-Authorization: Basic %s\r\n\r\n' \
      "$(printf alice:s3cret | base64)"; sleep 3; printf 'GET /metrics HTTP/1.1\r\nHost: target\r\nConnection: close\r\n\r\n'; sleep 2; } |
  nc -q 5 "${dp%:*}" "${dp##*:}" > "$tmp/drain.out" 2>&1 & )
sleep 0.5
check "titerctl drain 25s in the container" sh -c "docker exec $ctr-drain titerctl drain 25s"
s0=$(date +%s)
check "docker stop -t 30 during the drain: exits 0 once the open connection ended" sh -c "docker stop -t 30 $ctr-drain > /dev/null && test \"\$(docker inspect -f '{{.State.ExitCode}}' $ctr-drain)\" = 0"
check "... after the tunnel's request (it waited for it: 2 s or more, under 30)" sh -c "d=\$((\$(date +%s) - $s0)); test \$d -ge 2 -a \$d -lt 30"
check "... and the request through the tunnel was answered" grep -q '^titer_' "$tmp/drain.out"
docker rm -f "$ctr-drain" > /dev/null

# handbook chapter 19: ports below 1024 as uid 65532 without capabilities (Docker sets the container network
# namespace's ip_unprivileged_port_start to 0)
printf 'listen 0.0.0.0:443 proxy\nproxy_users proxy_users\ndefault allow\n' > "$tmp/low.conf"; chmod 644 "$tmp/low.conf"
docker run -d --memory=1g --memory-swap=1g --name "$ctr-low" --cap-drop ALL -v "$tmp/low.conf:/etc/titer/titer.conf:ro" \
    -v "$tmp/proxy_users:/etc/titer/proxy_users:ro" "$TAG" > /dev/null
check "port 443 as uid 65532 with no capability" wait_for 50 sh -c "docker logs $ctr-low 2>&1 | grep -q 'started .* worker(s)'"
docker rm -f "$ctr-low" > /dev/null
exit $fail
