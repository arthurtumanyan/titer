# 19. Containers, Kubernetes, OpenWrt and fleets

<!-- handbook: part IV, kind task -->

This chapter covers sidecar and gateway patterns, OpenWrt, many titers from one source.

## What it does and when to use it

The same titer runs on a server, in a container, in a Kubernetes pod and on a router; what changes is how it is started, where its configuration comes from and which capabilities the mode needs:

| Where | Form | Typical use |
|---|---|---|
| a container (Docker, Podman) | the image of `make container`: one static binary, uid 65532, no capabilities, nothing else | a proxy or reverse proxy on a host that runs containers |
| Kubernetes, gateway | a Deployment behind a Service, the proxy of many pods (or a reverse proxy in front of them) | one policy and one log for a namespace or a cluster |
| Kubernetes, node gateway | a DaemonSet on the host's network, transparent or tproxy (chapters 6, 7) | the traffic of every pod of a node, without settings in the pods |
| OpenWrt | the ipk/apk packages with procd and UCI | a home or branch router: a transparent proxy for the LAN |
| a fleet | many titers of any of these forms reading their rules and lists from one Redis (or Riak), reporting to one Prometheus and one Redis | one policy everywhere, changed in one place |
| Kubernetes, sidecar | a titer container next to the application in its pod, listening on the pod's loopback | the egress of one application: its HTTPS_PROXY |

## Diagram

![A sidecar titer in an application's pod is the proxy of that pod alone, on its loopback; a gateway titer is a Deployment behind a Service, the proxy of many pods or of the clients of a site; many titers, on routers, in pods or on OpenWrt, read their rules and lists from one Redis and are reloaded by a PUBLISH, while their metrics go to one Prometheus](../img/deploy-patterns.svg)

## What is needed

- Containers: Docker (29.10 runs the checks), the image `titer:VERSION` of `make container` (docs/INSTALL.md "Container image").
- Kubernetes: a cluster that can pull or has the image (`kind load docker-image` for a local one), kubectl.
- OpenWrt 24.10 or later and the packages of `make openwrt` (docs/INSTALL.md "OpenWrt").
- A fleet: a Redis 6 or later (or Riak KV 2.x) that every titer reaches, chapter 12 for the sources themselves.

**Sizing**, the same for every form. The numbers are sizes of an x86_64 build and resident memory measured on one machine, and those of docs/BENCHMARKS.md.

| What | Memory in titer | Kernel |
|---|---|---|
| relayed connection | 2176 bytes of state (2548 bytes measured per open connection) | two sockets and two pipes; pipe pages only while data waits |
| connection waiting for its hello | the same and a `hello_max` buffer (16704 bytes by default) | one socket |
| quic flow | 1336 bytes; 9752 more while its hello is read, and again after a second hello (TLS HelloRetryRequest) | two UDP sockets |
| host list name | a list of a million names: 42.7 MiB | |
| rule | 447 bytes per host rule, its text included | |

A reload holds the old and the new rule set until the last connection decided by the old one ends, so a large rule set or list needs twice its size at a reload. The socket buffers of the kernel (`tcp_rmem`, `tcp_wmem`) usually cost more than titer's own state; `ss -tm` shows them.

CPU: titer moves the bytes with `splice(2)` and does not copy them into its memory, so throughput is bounded by the network and the kernel, not by titer (BENCHMARKS.md: 45.08 Gbit/s over one connection, 55.93 Gbit/s over 64 on the test machine). New connections cost about 48 µs of CPU each, 93% of it in the kernel; one worker thread per CPU (`workers`, by default the number of CPUs) took 145301 connections a second at 64 at a time. A machine that serves many short connections is sized by connections per second, one that serves long downloads by its network interfaces.

What each listener mode needs in a container:

| Modes | Network | Capabilities | User |
|---|---|---|---|
| proxy, socks, reverse, sni on ports of 1024 and above | the container's own, ports published | none | 65532 |
| the same on ports below 1024 | the container's own | none where the runtime sets `net.ipv4.ip_unprivileged_port_start` to 0 in the container's network namespace (Docker 29.10 does; so does the containerd of the kind cluster below, Kubernetes 1.33.1: its pods read 0); on the host's network, or with a runtime that leaves it at 1024, NET_BIND_SERVICE as root with `user titer` | 65532 |
| transparent | `--network host` (the host's nftables redirects to it), on a port of 1024 or above | none | 65532 |
| tproxy, `keep_client_ip`, quic, `mark` | `--network host` | NET_ADMIN, and SETUID, SETGID, CHOWN for the switch | root with `user titer` in titer.conf |
| `dev` rules | `--network host` | NET_RAW, and the three above | root with `user titer` |
| dns on port 53 | the container's own (as above); with the host's network NET_BIND_SERVICE | none in its own network namespace | 65532 |

## Files

**Several customers on one service.** A proxy sold to several customers keeps them apart in one of two ways:

- **One instance per customer** (`titer@customer.service`): separate configuration, logins, rules, logs, limits and admin endpoint; a reload, an error in one customer's rules or a restart touches no one else. This is the safer form, and the cost is small (a titer with no connections had a resident size of 3160 KiB).
- **One instance, one listener per customer**: each listener has its own address or port and `name=`; rules with `listener NAME` give each customer its own policy, and the access log, events and accounting carry the listener's name. The logins (`proxy_users`) and the global limits are shared.

```titer-rules
listener acme   host .acme-internal.example -> deny
listener globex dst 10.0.0.0/8              -> deny
*                                           -> allow
```

```titer-check
listener acme host www.acme-internal.example   => 1
listener globex host db.example dst 10.1.2.3   => 2
listener acme host db.example dst 10.1.2.3     => 3
```

What holds in both forms:

- `max_connections_per_client` keeps one client from taking every connection; `ratelimit ... per client` bounds a client's bandwidth.
- Destinations inside the provider's network (the admin endpoint, the cloud's metadata address 169.254.169.254, internal services) are denied by a `dst` rule before any allow rule.
- `client_address truncate` or `client_address hash` keeps the customers' client addresses out of titer's records where the logs leave the customer's control (chapter 17).
- Per-customer bills come from the accounting rows (`account_clients`, `account_redis`) or from the access log's listener field.

**Several instances on one machine.** One titer process serves up to 32 listeners of any modes, so one instance is the usual setup. Several instances on one machine are for parts that must not share a configuration, a user or a fate: a customer per instance (above, "Several customers"), a test configuration next to the production one, or a listener whose rules are changed by another team. `titer@.service` (packaging/systemd, installed by the packages) runs `/etc/titer/NAME.conf` as `titer@NAME.service`. Each instance has its own directories:

| Directory | titer.service | titer@NAME.service |
|---|---|---|
| runtime (pid file, admin socket) | `/run/titer` | `/run/titer-NAME` |
| state (lists) | `/var/lib/titer` | `/var/lib/titer/NAME` |
| logs (access log) | `/var/log/titer` | `/var/log/titer/NAME` |

The runtime directory is removed when its unit stops, so an instance's is not inside `/run/titer`. Apart from these, the template is titer.service: the same user, sandbox, watchdog and `Restart=always`. NAME.conf names its own listeners, admin address, pid file and admin socket; addresses and ports differ from those of the other instances. `/etc/titer/guest.conf`:

```titer-conf
listen 192.168.2.1:3910 proxy name=guest
proxy_users /etc/titer/guest.users
admin 127.0.0.1:9182
admin_users /etc/titer/guest-admin.users
admin_socket /run/titer-guest/titer.sock
pid_file /run/titer-guest/titer.pid
rules rules.conf
access_log /var/log/titer/guest/access.log json
```

(`rules rules.conf` shares the rules of titer.service, which therefore begin with chapter 4's `dst` rule for loopback: the guests' proxy must not reach the instance's admin endpoint; `rules guest.rules` gives the instance its own.)

```
systemctl enable --now titer@guest
titerctl -s /run/titer-guest/titer.sock stats
systemctl reload titer@guest
journalctl -u titer@guest
```

A drop-in for one instance is `systemctl edit titer@guest`; one for all instances is `systemctl edit titer@`. The packages hand a new binary to every running instance on upgrade (SIGUSR2, as for titer.service) and stop them on removal; the shipped logrotate file rotates `/var/log/titer/*/*.log` too and reloads the running instances. On Alpine the OpenRC script serves one instance.

**A container.** The image's titer.conf has an HTTP proxy on 3910 and SOCKS5 on 1080 for logged-in clients, the control socket, and the access log on stdout; its rules deny the container's loopback, link-local and metadata addresses. A logins file is mounted, the ports published:

```sh
install -m 600 -o 65532 -g 65532 /dev/null proxy_users    # the container's uid 65532 alone reads it
echo "alice:$(openssl rand -hex 16)" > proxy_users
docker run -d --name titer --read-only --cap-drop ALL --security-opt no-new-privileges \
    --tmpfs /run/titer:uid=65532,gid=65532,mode=0750 \
    -v "$PWD/proxy_users:/etc/titer/proxy_users:ro" \
    -p 192.168.1.1:3910:3910 -p 192.168.1.1:1080:1080 titer:1.0.0
docker exec titer titerctl stats 0 | jq .connections
docker logs titer                      # titer's messages and one JSON line per connection
```

`-p` publishes on the address it names; without one Docker publishes on every address of the host, a public one included. The logins then are the only guard, and they cross the network in clear (chapter 4). The logins file belongs to the container's user with mode 0600: a file readable by others makes titer warn at every start.

`docker exec titer titerctl drain` ends titer once its connections have. `docker stop` sends SIGTERM, which closes them, unless a drain is under way: then titer exits when the drain ends (`docker exec titer titerctl drain 25s` followed by `docker stop -t 30 titer` finishes the open connections, as `preStop` does below); the image has no shell and no binary upgrade: a new version is a new container. Another configuration replaces /etc/titer/titer.conf (and rules.conf) by a mount. `make container-test` (packaging/test-container.sh) checks every promise of this paragraph: one static binary, no start without logins, uid 65532 without capabilities on a read-only file system, logged-in clients only, nothing on the loopback for them, `docker logs`, the warning of a logins file others may read, SIGHUP, SIGTERM, and a drain that `docker stop -t 30` waits for.

**Kubernetes: the configuration** of a gateway, as a ConfigMap (the rules) and a Secret (the logins): the proxy's clients log in, and reach nothing of the pod's loopback, the node's link-local neighbours or the cloud's metadata service:

```yaml kube
apiVersion: v1
kind: ConfigMap
metadata:
  name: titer-gateway
data:
  titer.conf: |
    listen 0.0.0.0:3910 proxy name=pods
    proxy_users /etc/titer/secret/proxy_users
    admin_socket /run/titer/titer.sock
    rules rules.conf
    access_log /dev/stdout
    drain_timeout 25s
  rules.conf: |
    dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
    host .blocked.example                            -> deny
    *                                                -> allow
---
apiVersion: v1
kind: Secret
metadata:
  name: titer-gateway-logins
stringData:
  proxy_users: |
    app:change-this-password-0123456789
```

The rules let a logged-in pod reach everything the gateway's pod reaches: the API server (`kubernetes.default.svc`, the Service network), the kubelets of the nodes (port 10250), the Services and pods of other namespaces. Those connections come from the gateway's address, so NetworkPolicies written for the client pods do not hold for them. The cluster's own networks are therefore denied before `* -> allow` (with kind's defaults `dst 10.96.0.0/12,10.244.0.0/16 -> deny`, and the nodes' network), or the rules allow a list of destination hosts and deny the rest; a NetworkPolicy on the gateway's pods limits their egress as well.

**The gateway**: a Deployment of two pods behind a Service. The probes run titerctl in the container (no admin endpoint needed); `preStop` drains, so that a rollout or a scale-down finishes the open connections before the pod goes. `titerctl drain 25s` returns at once and the kubelet then sends SIGTERM; a SIGTERM that comes during a drain lets the drain go on to its end (here 25 s, or `drain_timeout` from the signal when that is shorter), so the pod ends when its last connection has, at the latest at the drain's deadline, within the grace period:

```yaml kube
apiVersion: apps/v1
kind: Deployment
metadata:
  name: titer-gateway
spec:
  replicas: 2
  selector:
    matchLabels: {app: titer-gateway}
  template:
    metadata:
      labels: {app: titer-gateway}
    spec:
      terminationGracePeriodSeconds: 30
      securityContext: {runAsUser: 65532, runAsGroup: 65532, fsGroup: 65532, runAsNonRoot: true}
      containers:
        - name: titer
          image: titer:1.0.0
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: 3910, name: proxy}]
          securityContext:
            readOnlyRootFilesystem: true
            allowPrivilegeEscalation: false
            capabilities: {drop: [ALL]}
          volumeMounts:
            - {name: conf, mountPath: /etc/titer}
            - {name: logins, mountPath: /etc/titer/secret}
            - {name: run, mountPath: /run/titer}
          readinessProbe:
            exec: {command: [titerctl, stats, "0"]}
            periodSeconds: 5
          livenessProbe:
            exec: {command: [titerctl, stats, "0"]}
            periodSeconds: 20
            failureThreshold: 3
          lifecycle:
            preStop:
              exec: {command: [titerctl, drain, 25s]}
      volumes:
        - name: conf
          configMap: {name: titer-gateway}
        - name: logins
          secret: {secretName: titer-gateway-logins, defaultMode: 0440}
        - name: run
          emptyDir: {medium: Memory}
---
apiVersion: v1
kind: Service
metadata:
  name: titer-gateway
spec:
  selector: {app: titer-gateway}
  ports: [{port: 3910, targetPort: proxy, name: proxy}]
```

**A sidecar**: titer next to an application in its pod, on the pod's loopback (no login needed: only the pod reaches it), the application pointed at it by `HTTPS_PROXY` and `HTTP_PROXY` (and `http_proxy`: curl takes the proxy of plain HTTP from the lower-case name only). Here the application is a shell that waits; a real one is any program that reads those variables:

```yaml kube
apiVersion: v1
kind: ConfigMap
metadata:
  name: titer-sidecar
data:
  titer.conf: |
    listen 127.0.0.1:3910 proxy name=app
    admin_socket /run/titer/titer.sock
    rules rules.conf
    access_log /dev/stdout
  rules.conf: |
    dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny
    host web.default.svc.cluster.local               -> allow
    *                                                -> deny
---
apiVersion: v1
kind: Pod
metadata:
  name: app
spec:
  securityContext: {runAsUser: 65532, runAsGroup: 65532, runAsNonRoot: true}
  containers:
    - name: app
      image: nginx:1.31.9-alpine
      command: [sleep, infinity]
      env:
        - {name: HTTPS_PROXY, value: "http://127.0.0.1:3910"}
        - {name: HTTP_PROXY, value: "http://127.0.0.1:3910"}
        - {name: http_proxy, value: "http://127.0.0.1:3910"}      # curl reads only this one for http://
      securityContext: {allowPrivilegeEscalation: false, capabilities: {drop: [ALL]}}
    - name: titer
      image: titer:1.0.0
      imagePullPolicy: IfNotPresent
      securityContext:
        readOnlyRootFilesystem: true
        allowPrivilegeEscalation: false
        capabilities: {drop: [ALL]}
      volumeMounts:
        - {name: conf, mountPath: /etc/titer}
        - {name: run, mountPath: /run/titer}
      readinessProbe:
        exec: {command: [titerctl, stats, "0"]}
        periodSeconds: 5
  volumes:
    - name: conf
      configMap: {name: titer-sidecar}
    - name: run
      emptyDir: {medium: Memory}
```

A web server for the checks (any service of the cluster):

```yaml kube
apiVersion: apps/v1
kind: Deployment
metadata:
  name: web
spec:
  replicas: 1
  selector:
    matchLabels: {app: web}
  template:
    metadata:
      labels: {app: web}
    spec:
      containers:
        - name: web
          image: nginx:1.31.9-alpine
          imagePullPolicy: IfNotPresent
          ports: [{containerPort: 80}]
---
apiVersion: v1
kind: Service
metadata:
  name: web
spec:
  selector: {app: web}
  ports: [{port: 80}]
```

| Value | Meaning |
|---|---|
| `listen 0.0.0.0:3910 proxy` with `proxy_users` | a gateway reachable from every pod: logins keep it from being an open proxy (titer does not start a proxy on all addresses without them, unless `open_proxy yes`) |
| `listen 127.0.0.1:3910` | a sidecar: only the pod reaches it |
| `dst 127.0.0.0/8,... -> deny` | the pod's loopback (other sidecars, a metrics port) and the cloud metadata address out of the clients' reach |
| `access_log /dev/stdout` | one line per connection in `kubectl logs` |
| `readinessProbe: titerctl stats 0` | the pod takes traffic once titer answers on its control socket |
| `emptyDir` at /run/titer | the control socket on a writable path of a read-only root file system |
| `fsGroup: 65532`, `defaultMode: 0440` | the logins readable by titer's group only (Kubernetes mounts a Secret as root's, so the group is the only way for uid 65532 to read it); titer warns at each start that the file is readable by its group, which here is titer's own |
| `preStop: titerctl drain 25s`, `terminationGracePeriodSeconds: 30` | a pod that goes finishes its open connections first: the kubelet's SIGTERM after the preStop command waits for the drain (within the grace period) |

titer follows the symbolic links of a mounted ConfigMap and watches the link the kubelet replaces (`..data`): a changed rules.conf is used within a second of the kubelet's update of the mounted files (which the kubelet makes in its own time after `kubectl apply`); titer.conf and the logins are read again on `kubectl exec ... -- titerctl reload`, or by new pods (a checksum of the ConfigMap in the pod template's annotations rolls them on every change). Rules from Redis (below) need no mounted file at all.

**A node gateway** (transparent or tproxy for every pod of a node) is a DaemonSet with `hostNetwork: true`, the capabilities of the table above, and the node's nftables rules set by the node's own configuration or an init container with NET_ADMIN (chapters 6 and 7 hold the rules). It sees only its own node's traffic.

**A load balancer in front of a gateway** that sends the PROXY protocol (AWS NLB with proxy protocol v2, the options of other providers; the NLB's header with AWS's TLVs emulated by HAProxy in tests/integ/test_aws_proxyv2.py, no real NLB run) gives titer the clients' addresses on reverse and sni listeners (`listen 0.0.0.0:8443 reverse proxy_protocol`, chapter 8); proxy and socks listeners take no PROXY header, and `externalTrafficPolicy: Local` keeps the clients' addresses for them.

**OpenWrt**: the package installs titer with a transparent listener on 299, an HTTP proxy and SOCKS5 on loopback and the control socket; `/etc/config/titer` turns on the redirect of the LAN's ports 80 and 443 to it:

```
sha256sum -c --ignore-missing SHA256SUMS                     # the release's checksums (chapter 2)
opkg install ./titer_1.0.0-r1_mipsel_24kc.ipk                # OpenWrt 24.10 (25.12: apk add --allow-untrusted ./titer-1.0.0-r1.apk)
uci set titer.main.redirect=1 && uci commit titer && /etc/init.d/titer reload
logread -e titer
```

(`apk add --allow-untrusted` skips the signature check of OpenWrt 25.12's package manager: the checksum above is then the only check of the file.)

The files, the UCI options and the variants (`titer-forward`, `titer-mini`) are in docs/INSTALL.md "OpenWrt". `make openwrt-test` boots OpenWrt 24.10.8 and 25.12.6 in qemu and checks the packages there (install, the service, the redirect with traffic from a LAN client, reload, upgrade, removal).

**A fleet** shares one rule source, one list and one accounting prefix. On the titer machine two titers (`titer.service` and an instance `titer@edge2`) stand for two machines of the fleet; their rules and list come from Redis, their totals go to it. Whoever may write the rules key sets the fleet's policy, so titer reads with a user that may only read (chapter 12) and adds its totals with a second one that may only add to the hashes of `titer:acct:*`; the Redis administrator (`redis-cli` with `REDISCLI_AUTH`) writes the policy. The passwords are in titer.conf, which is therefore root's and readable by titer's group only:

```sh lab router needs=redis
mkdir -p /etc/titer /var/log/titer
R="redis-cli -h 10.0.0.5"
$R ACL SETUSER titer-src on '>Src-5ecret-7f3a' '~titer:*' '&titer:reload' +get +smembers +subscribe > /dev/null
$R ACL SETUSER titer-acct on '>Acct-5ecret-9b2e' '~titer:acct:*' +hincrby > /dev/null
for name in titer edge2; do
  port=$([ "$name" = titer ] && echo 3910 || echo 3912)
  cat > /etc/titer/$name.conf <<EOF
listen 192.168.1.1:$port proxy name=$name
rules redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:rules
list ads redis://titer-src:Src-5ecret-7f3a@10.0.0.5:6379/0/titer:ads format plain
redis_channel titer:reload
source_interval 60s
account_redis redis://titer-acct:Acct-5ecret-9b2e@10.0.0.5:6379/0/titer:acct
account_interval 1s
EOF
  chown root:titer /etc/titer/$name.conf
  chmod 640 /etc/titer/$name.conf
done
$R SET titer:rules "$(printf 'dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10 -> deny\nhostlist ads -> deny\n* -> allow\n')" > /dev/null
$R SADD titer:ads tracker.example > /dev/null
systemctl restart titer
systemctl enable --now titer@edge2
```

(Here titer.conf is the file of titer.service: `/etc/titer/titer.conf`; the loop writes it as `titer.conf`.)

| Value | Meaning |
|---|---|
| `rules redis://.../titer:rules` | the rules: a Redis string, the same for every titer |
| `list ads redis://.../titer:ads format plain` | a host list: a Redis set |
| `redis_channel titer:reload` | a PUBLISH on it reloads every titer at once; without it each one polls every `source_interval` |
| `account_redis redis://.../titer:acct` | every titer adds its totals to the same hashes: Redis holds the fleet's |
| `titer-src`, `titer-acct` | titer's two Redis users: reading the policy (`GET`, `SMEMBERS`, `SUBSCRIBE`), and `HINCRBY` on `titer:acct:*` alone; neither may change the rules |
| `titer-src@...?password_file=/etc/titer/redis.pw` | the same URLs with the passwords in files of titer's user (mode 0600) in place of titer.conf: titer.conf then holds no secret and can be deployed as it is; a new password is a new file and a reload (chapter 12, "The password from a file") |

titer.conf itself stays a file on each machine (it holds the addresses of that machine), deployed by the fleet's configuration management; `titer -t` checks it before the reload the deployment triggers.

## Client side

The clients of a container or a gateway use it as any proxy (chapter 4): `HTTPS_PROXY=http://app:PASSWORD@titer- gateway.default.svc.cluster.local:3910` in a pod of the cluster. A sidecar's application has `HTTPS_PROXY` and `HTTP_PROXY` set by the pod (above); programs that ignore them need the node gateway instead. Clients of a fleet use the titer of their site.

## Checks

**The fleet.** A client uses both titers; a name added to the shared list is denied by both after one PUBLISH, and the totals of both are in the same hash:

```sh lab client needs=redis
curl -s -o /dev/null -w 'titer: %{http_code}\n' -x http://192.168.1.1:3910 http://www.example.com/
curl -s -o /dev/null -w 'edge2: %{http_code}\n' -x http://192.168.1.1:3912 http://www.example.com/
curl -s -o /dev/null -w 'edge2, tracker.example: %{http_code}\n' -x http://192.168.1.1:3912 http://tracker.example/
```
```
titer: 200
edge2: 200
edge2, tracker.example: 403
```

```sh lab router needs=redis
redis-cli -h 10.0.0.5 SADD titer:ads news.example > /dev/null
redis-cli -h 10.0.0.5 PUBLISH titer:reload ads
for i in $(seq 50); do journalctl -u titer | grep -q 'rules reloaded' && journalctl -u titer@edge2 | grep -q 'rules reloaded' && break; sleep 0.1; done
for i in $(seq 50); do [ "$(redis-cli -h 10.0.0.5 HGET titer:acct:host:www.example.com conns)" = 2 ] && break; sleep 0.1; done
redis-cli -h 10.0.0.5 HGET titer:acct:host:www.example.com conns
```
```
2
2
```

`PUBLISH` answers with the number of titers that listen (2); the hash counts the connection of each.

```sh lab client needs=redis
curl -s -o /dev/null -w 'titer, news.example: %{http_code}\n' -x http://192.168.1.1:3910 http://news.example/
curl -s -o /dev/null -w 'edge2, news.example: %{http_code}\n' -x http://192.168.1.1:3912 http://news.example/
```
```
titer, news.example: 403
edge2, news.example: 403
```

**Kubernetes.** The manifests above applied (`kubectl apply -f`), the gateway answers a logged-in pod and refuses what its rules deny, the sidecar lets its application reach the web service only, and a pod that goes drains: a tunnel opened through one gateway pod before it is deleted still carries a request sent 8 s later, and the pod ends after it:

```sh kube
kubectl rollout status deployment/titer-gateway --timeout=120s > /dev/null && echo "gateway ready"
kubectl wait --for=condition=Ready pod/app --timeout=120s > /dev/null && echo "app ready"
kubectl exec app -c app -- curl -s -o /dev/null -w 'gateway, web: %{http_code}\n' \
    -x http://app:change-this-password-0123456789@titer-gateway:3910 http://web.default.svc.cluster.local/
kubectl exec app -c app -- curl -s -o /dev/null -w 'gateway, no login: %{http_code}\n' \
    -x http://titer-gateway:3910 http://web.default.svc.cluster.local/
kubectl exec app -c app -- curl -s -o /dev/null -w 'gateway, blocked: %{http_code}\n' \
    -x http://app:change-this-password-0123456789@titer-gateway:3910 http://www.blocked.example/
kubectl exec app -c app -- curl -s -o /dev/null -w 'sidecar, web: %{http_code}\n' http://web.default.svc.cluster.local/
kubectl exec app -c app -- curl -s -o /dev/null -w 'sidecar, elsewhere: %{http_code}\n' http://www.example.com/
kubectl logs app -c titer | grep -c ' web.default.svc.cluster.local http rule=2 ok '
```
```
gateway ready
app ready
gateway, web: 200
gateway, no login: 407
gateway, blocked: 403
sidecar, web: 200
sidecar, elsewhere: 403
1
```

The lowest port a pod's processes may bind without a capability, as the cluster's runtime sets it in the pod's network namespace (kind 0.29 with Kubernetes 1.33.1 and containerd):

```sh kube
kubectl exec app -c app -- cat /proc/sys/net/ipv4/ip_unprivileged_port_start
```
```
0
```

```sh kube
pod=$(kubectl get pods -l app=titer-gateway -o jsonpath='{.items[0].metadata.name}')
ip=$(kubectl get pod "$pod" -o jsonpath='{.status.podIP}')
login=$(printf %s app:change-this-password-0123456789 | base64)
web=web.default.svc.cluster.local
timeout 60 kubectl logs -f "$pod" -c titer > /tmp/gateway.log 2>&1 &
kubectl exec app -c app -- sh -c "(printf 'CONNECT $web:80 HTTP/1.1\r\nHost: $web:80\r\nProxy-Authorization: Basic $login\r\n\r\n'
    sleep 8; printf 'GET / HTTP/1.1\r\nHost: $web\r\nConnection: close\r\n\r\n') | nc $ip 3910" > /tmp/tunnel.out &
client=$!
for i in $(seq 50); do kubectl exec "$pod" -c titer -- titerctl conns | grep -q "$web" && break; sleep 0.1; done
kubectl delete pod "$pod" --wait=true > /dev/null
wait "$client"
grep -o 'HTTP/1.1 200 [A-Za-z ]*' /tmp/tunnel.out
grep -o 'drain 25s: done\|draining: no new connections.*\|SIGTERM during the drain: titer exits when the open connections have ended' /tmp/gateway.log
kubectl rollout status deployment/titer-gateway --timeout=120s > /dev/null && echo "gateway ready again"
```
```
HTTP/1.1 200 Connection established
HTTP/1.1 200 OK
draining: no new connections; titer exits when the open ones have ended or at the deadline
drain 25s: done
SIGTERM during the drain: titer exits when the open connections have ended
gateway ready again
```

tests/integ/test_kube.py (opt-in: `TITER_KUBE=1 make integ-kube`) makes a local cluster with kind, loads the image of `make container` and nginx into it, applies the `yaml kube` blocks of this chapter as written and runs its `sh kube` blocks, comparing their output with the text above.

## Logs and Grafana

A container's and a pod's titer writes its messages to stderr and the access log to stdout (`docker logs`, `kubectl logs POD -c titer`): one JSON line per connection, ready for the cluster's log collector. Prometheus scrapes each pod (an `admin` listener on the pod's address with `admin_users`, or a sidecar exporter that runs `titerctl metrics`), one target per titer: the `instance` label names each one, and the Grafana dashboard shows them side by side. A fleet's totals are in Redis (`HGETALL titer:acct:host:NAME`), its reloads in each titer's log:

```
titer[info]: rules reloaded (a source changed): 2 rule(s), 1 list(s) with 2 name(s)
titer[warn]: redis://10.0.0.5:6379/titer:rules: 10.0.0.5:6379: Connection refused; using the copy fetched last
```

| Metric | Shows |
|---|---|
| `titer_rules` | the rules in use: the same in every titer of a fleet after a change |
| `titer_account_pushes_total{result}` | pushes to `account_redis` per titer; `failed` means the fleet's totals fall behind |
| `titer_build_info{version}` | the version per pod or machine, during a rollout |

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| the container exits at once: `a proxy or socks listener on a public address (or all addresses) without proxy_users would be an open proxy; ...` | the image's titer.conf without a mounted logins file | the file mounted at /etc/titer/proxy_users |
| a SOCKS 4 client (`curl --socks4a`, Firefox with SOCKS v4) gets "request rejected" (reply 91) from the image; `auth-required` in `docker logs` | the image's `proxy_users`: SOCKS 4 has no password, so a listener with logins refuses it | SOCKS5 with the login (`-x socks5h://USER:PASSWORD@HOST:1080`), or the HTTP proxy |
| `bind: Permission denied` for port 80 or 443 in Kubernetes | no NET_BIND_SERVICE, and a runtime that leaves the unprivileged port start at 1024 (`cat /proc/sys/net/ipv4/ip_unprivileged_port_start` in the pod) | a port of 1024 or above, mapped by the Service |
| titer does not start: `titer: admin_socket /run/titer/titer.sock: Read-only file system` | no writable /run/titer under `readOnlyRootFilesystem` | the `emptyDir` at /run/titer |
| a pod is killed during a rollout with connections open | `terminationGracePeriodSeconds` shorter than the drain | the drain duration below the grace period |
| a changed ConfigMap is not used | the kubelet updates mounted ConfigMaps in its own time; titer.conf needs a reload | wait, or `kubectl exec ... -- titerctl reload`, or roll the pods |
| a sidecar's application goes around titer | the program ignores HTTPS_PROXY | the node gateway (transparent), or the program's own proxy setting |
| the clients of a gateway all have the load balancer's address | no PROXY protocol between them | `proxy_protocol` on a reverse or sni listener and the load balancer's option, or `externalTrafficPolicy: Local` |
| a titer of a fleet keeps old rules | it cannot reach Redis (it keeps the last copy), or it missed the PUBLISH | its log; `source_interval` brings it back at the next poll |
| a new machine of a fleet does not start | the source cannot be reached at the start (titer never runs without its policy) | Redis reachability; `source_timeout` |
| `/etc/init.d/titer start` on OpenWrt does nothing | `enabled 0` in /etc/config/titer, or the start refused (`logread -e titer` says why) | the option; the reason in the log |

## Undo

`docker rm -f titer`; `kubectl delete -f` of the manifests; on OpenWrt `opkg remove titer` (or `apk del titer`), which stops the service and removes the redirect. A titer leaves a fleet when its titer.conf names files instead of the Redis sources (a reload) or when it stops; its totals stay in Redis until the hashes are deleted. The fleet of this chapter's checks, taken apart on the titer machine and on Redis:

```sh lab router needs=redis os=linux
systemctl disable --now titer@edge2
rm /etc/titer/edge2.conf
R="redis-cli -h 10.0.0.5"
$R DEL titer:rules titer:ads > /dev/null
$R --scan --pattern 'titer:acct:*' | xargs -r $R DEL > /dev/null
$R ACL DELUSER titer-src titer-acct > /dev/null
$R --scan --pattern 'titer:*' | wc -l
$R ACL USERS
```
```
0
default
```

On OpenBSD, rcctl(8) and the instance titer_edge2 (a link /etc/rc.d/titer_edge2 to the rc.d script) in place of the systemd unit titer@edge2, and wc(1) pads its count to eight places:

```sh lab router needs=redis os=openbsd
rcctl stop titer_edge2
rcctl disable titer_edge2
rm /etc/titer/edge2.conf
R="redis-cli -h 10.0.0.5"
$R DEL titer:rules titer:ads > /dev/null
$R --scan --pattern 'titer:acct:*' | xargs -r $R DEL > /dev/null
$R ACL DELUSER titer-src titer-acct > /dev/null
$R --scan --pattern 'titer:*' | wc -l
$R ACL USERS
```
```
       0
default
```

On FreeBSD, service(8) and sysrc(8) for the profile edge2 (`titer_profiles` names the profiles the rc.d script starts) in place of the systemd unit titer@edge2, and wc(1) pads its count to eight places:

```sh lab router needs=redis os=freebsd
service titer stop edge2
sysrc titer_profiles-=edge2
rm /usr/local/etc/titer/edge2.conf
R="redis-cli -h 10.0.0.5"
$R DEL titer:rules titer:ads > /dev/null
$R --scan --pattern 'titer:acct:*' | xargs -r $R DEL > /dev/null
$R ACL DELUSER titer-src titer-acct > /dev/null
$R --scan --pattern 'titer:*' | wc -l
$R ACL USERS
```
```
       0
default
```

