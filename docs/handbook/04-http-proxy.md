# 4. HTTP proxy

<!-- handbook: part II, kind task -->

This chapter covers the explicit proxy: browsers, curl, a PAC file, programs that read HTTPS_PROXY.

## What it does and when to use it

Where traffic cannot be redirected (no control of the router, laptops that leave the office, containers, a server's outgoing calls), clients are set to use titer as their HTTP proxy. Browsers, curl, package managers and most libraries support it. Each client says where it wants to go: HTTPS goes through `CONNECT host:443`. titer decides it on the name asked for and connects to the server before it answers: a refused name gets 403 and a server that cannot be reached 502 or 504, instead of a tunnel that leads nowhere; otherwise it answers 200 and reads the TLS hello inside the tunnel, as on any other listener, so every rule applies (the name from the SNI, ALPN, JA4, TLS version, schedules, every action). Plain HTTP requests (`GET http://host/path`) are passed on as ordinary requests.

A proxy auto-config (PAC) file tells many browsers at once which proxy to use and which names go directly; logins (`proxy_users`) say who may use the proxy and name them in the logs. This chapter builds on the files of chapter 3: a proxy for the LAN, a PAC file for its browsers, the programs of its machines, logins, and the rules that keep the proxy from reaching what it must not.

## Diagram

![A browser fetches proxy.pac from a web server and asks it for each URL: names of the LAN go DIRECT, everything else to PROXY 192.168.1.1:3910 with DIRECT as a fallback when titer is down; programs read HTTPS_PROXY and NO_PROXY; titer answers 407 without a valid login, reads the TLS hello inside each CONNECT tunnel and applies the rules; dst rules keep its own loopback and internal networks out of reach](../img/proxy-pac.svg)

![The client asks titer to connect with CONNECT or an absolute URL](../img/mode-proxy.svg)

## What is needed

- titer with the build feature `httpproxy` (every package and the default build; `titer -V` lists it).
- A fixed LAN address on the titer machine (`192.168.1.1`), root on it.
- For the PAC file: any web server the browsers reach (nginx, Apache, or the small Python one below).
- For logins: nothing more; browsers ask for the login once per session.

## Files

The rules: the proxy must not become a way into the titer machine itself or into the internal networks, so the first rules deny those destinations; then a site is refused, a tunnel whose TLS name differs from the name it asked for is refused (domain fronting), and the rest is allowed. As root on the titer machine:

```sh lab router
mkdir -p /etc/titer /var/log/titer /var/www/titer /run/titer
cat > /etc/titer/rules.conf <<'EOF'
# 1-2. nothing on this machine, its link-local neighbours, a cloud metadata service or the internal networks
dst 127.0.0.0/8,::1/128,169.254.0.0/16,fe80::/10      -> deny
dst 10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7  -> deny
# 3. a site nobody gets
host .tiktok.com,.tiktokcdn.com                       -> deny
# 4. a CONNECT whose TLS name is not the name it asked for: domain fronting
connect_mismatch yes                                  -> deny
*                                                     -> allow
EOF
cat > /etc/titer/titer.conf <<'EOF'
# HTTP proxy for the LAN
listen 192.168.1.1:3910 proxy name=lan
rules rules.conf
default allow
proxy_name office-proxy
connect_timeout 10s
idle_timeout 15m
admin_socket /run/titer/titer.sock
admin 127.0.0.1:9180
admin_users none
access_log /var/log/titer/access.log
EOF
titer -t -c /etc/titer/titer.conf | grep valid
systemctl restart titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 5 rule(s) from 1 file(s)
```

For a name, titer looks the address up before deciding, and a name with several addresses is never tried at one the `dst` rules deny; an internal server stays reachable for the clients directly, not through the proxy.

The PAC file: a JavaScript function the browser calls for every URL. Names of the LAN and its addresses go directly, everything else through the proxy; `; DIRECT` after the proxy lets the browser go directly while titer is down (without it the proxy is mandatory). It decides without DNS lookups (`shExpMatch` on the name as typed), which keeps every page fast:

```sh lab router
cat > /var/www/titer/proxy.pac <<'EOF'
function FindProxyForURL(url, host) {
  if (isPlainHostName(host) || shExpMatch(host, "*.lan") ||
      shExpMatch(host, "10.*") || shExpMatch(host, "192.168.*"))
    return "DIRECT";
  return "PROXY 192.168.1.1:3910; DIRECT";
}
EOF
cd /var/www/titer
nohup python3 -m http.server 8081 --bind 192.168.1.1 > /dev/null 2>&1 < /dev/null &
echo $! > /run/titer-pac.pid
for i in $(seq 50); do curl -s -o /dev/null http://192.168.1.1:8081/proxy.pac && break; sleep 0.1; done
```

The file is served with the type `application/x-ns-proxy-autoconfig` by most web servers (nginx: `types { application/x-ns-proxy-autoconfig pac; }`); Chrome and Firefox take it under any type. As a service, the small web server runs under systemd as a user of its own (`DynamicUser=`):

```sh
cat > /etc/systemd/system/titer-pac.service <<'EOF'
[Unit]
Description=the PAC file of titer's proxy

[Service]
DynamicUser=yes
ExecStart=/usr/bin/python3 -m http.server 8081 --bind 192.168.1.1 --directory /var/www/titer
Restart=always

[Install]
WantedBy=multi-user.target
EOF
systemctl enable --now titer-pac
```

| Value | Meaning | Here |
|---|---|---|
| `192.168.1.1:3910` | the proxy's address and port, in titer.conf and in the PAC file | |
| `127.0.0.0/8,...`, `10.0.0.0/8,...` | destinations no client may reach through the proxy; the second line goes where internal services must be reachable through it | |
| `connect_mismatch yes` | a CONNECT tunnel whose TLS name is not the host it asked for; for a CONNECT to an address, an address that is none of the TLS name's (titer looks the name up; [chapter 11](11-rule-model.md)) | |
| `proxy_name office-proxy` | titer's name in the `Via` field it adds to plain HTTP (default: `titer-` and 8 random hex digits, new at each start; chapter 10) | |
| `*.lan`, `10.*`, `192.168.*` | what the browsers reach directly, as written in the address bar | the LAN's names and networks |
| `http://192.168.1.1:8081/proxy.pac` | where the PAC file is served | |

**Logins.** With `proxy_users FILE` every client of every proxy and socks listener must log in (HTTP Basic, `Proxy-Authorization`, unencrypted on the wire, Checks). The complete step is in Checks, after the browsers were checked without logins (a headless browser cannot answer the login prompt); on a real network it belongs here, before the clients are set up.

### Logins and features from Redis or Riak

Where many proxies share one set of logins, or logins change often, `proxy_users` names a Redis hash or a Riak object instead of a file (build feature netsrc), and `proxy_user_features` says what each login may use: `http` (plain requests through the proxy), `connect` (CONNECT tunnels), `socks` (SOCKS5 CONNECT), `udp` (SOCKS5 UDP ASSOCIATE), `all` or `none`. Without `proxy_user_features` every login has every feature; with it, a login has only what its line names. In titer.conf:

```text
proxy_users         redis://users:users-pw@10.0.0.5:6379/2/titer:users
proxy_user_features redis://users:users-pw@10.0.0.5:6379/2/titer:feat
```

The password of the URL may instead come from a file of titer's user, mode 0600: `redis://users@10.0.0.5:6379/2/titer:users?password_file=/etc/titer/redis.pw`, read at the start and at every reload (chapter 12, "The password from a file").

The hashes, with redis-cli on the Redis server (a field is a user; a password may hold `:`):

```text
HSET titer:users alice 'a:pw' bob b-pw
HSET titer:feat  alice connect,socks bob http
PUBLISH titer:reload users
```

Many logins with the same permissions share a role: `proxy_role office http,connect` in titer.conf names a group of features (at most 64 roles of at most six features, a name of 1 to 31 letters, digits, dots, underscores or hyphens, each name once; the directive needs `proxy_user_features`), and the line of a login says `alice:role=office` in a file or an object, `HSET titer:feat alice role=office` in Redis. A role is resolved when the permissions are loaded; a login that names a role that is not defined refuses the whole source and the previous permissions stay, and a login whose role loses a feature has the connections that use it ended, as with a feature taken away directly.

The PUBLISH on `redis_channel` (default `titer:reload`) makes titer fetch both at once; otherwise the next `source_interval` poll does. titer then logs `proxy_users reloaded (a network source changed): N user(s)`; titer.conf is not read again. The open connections of a login that is gone, whose password changed, or that lost the feature the connection uses, are ended at once (`user-revoked` in the access log, and `proxy_users: N open connection(s) ended` in titer's log); a login that arrives after the change is checked against the new logins. The Redis ACL user needs only `+select +hgetall +subscribe`. With Riak, each object holds the text of the file (`riak://10.0.0.6:8098/titer/users`, the lines `alice:a:pw`; `riak://10.0.0.6:8098/titer/feat`, the lines `alice:connect,socks`), fetched every `source_interval` (with If-None-Match). A login refused for a feature gets 403 (socks: reply 2) and the result `user-feature` with its user in the access log:

```text
grep -c '"result":"user-feature"' /var/log/titer/access.log
```

To take every login away, the hash is deleted (`DEL titer:users`) or emptied, or the Riak object is emptied (a PUT of nothing): titer then has no logins at all, refuses every client and warns `no users: every client of the proxy and socks listeners is refused`. A deleted Riak object is not enough: Riak's 404 also comes while nodes are down, so titer keeps the logins and logs `no such object; using the copy fetched last` at every poll. A fetch that fails (the server down, a key of another type, a command the ACL user may not run) and a features source with an unknown feature keep the logins in use; the log names the source without its password and the line, and the next `source_interval` tries again until it succeeds. A change of the logins reads nothing else again (titer.conf, admin_users and the pages stay as they are). At most 1024 users are used unless `proxy_users_max N` (1 to 1000000) says otherwise: with more, the first ones (a Redis hash in byte order of the names) log in, and the log says `no more users allowed: at most 1024, N more from line L on not used`. A login costs the same with a million users as with ten; each user takes about 220 bytes of memory (214 MB for a million), and only the logins in use are kept. `titer -t` fetches both sources and fails on the same mistakes. tests/integ/test_proxy_users_net.py runs all of this against Redis 7.4 and Riak KV 2.2.3.

With `redis://` and `riak://` the passwords cross the network in clear, and Riak's HTTP interface has no login: whoever can write to the hash or the object can give themselves a login, and neither has TLS here: the servers belong on the titer machine (a loopback address) or on a network only titer and the administrators reach; titer's Redis ACL user only reads.

## Client side

**Browsers, with the PAC file** (Firefox ESR 153, Chrome 158, Chromium 160 and Edge 158 ran these settings and WPAD through titer, the policies and the dialog's labels included, the GNOME and KDE Plasma settings each in a desktop session of its own):

| Browser | Setting |
|---|---|
| Firefox | its connection settings, "Automatic proxy configuration URL": `http://192.168.1.1:8081/proxy.pac`; for many machines the policy `"Proxy": {"Mode": "autoConfig", "AutoConfigURL": "http://192.168.1.1:8081/proxy.pac", "Locked": true}` in `policies.json` |
| Chrome, Chromium, Edge (Linux) | the desktop's setting (the next rows), or the policies `ProxyMode` `pac_script` and `ProxyPacUrl` in a JSON file of `/etc/opt/chrome/policies/managed` (Chrome), `/etc/chromium/policies/managed` (Chromium), `/etc/opt/edge/policies/managed` (Edge); for one start `--proxy-pac-url=http://192.168.1.1:8081/proxy.pac` |
| GNOME | Settings, Network, Proxy: "Network Proxy" on, Configuration "Automatic", "Configuration URL" `http://192.168.1.1:8081/proxy.pac`, Save; or `gsettings set org.gnome.system.proxy mode auto` and `gsettings set org.gnome.system.proxy autoconfig-url http://192.168.1.1:8081/proxy.pac`; read by Chrome, Chromium and Edge |
| KDE Plasma | System Settings, Network, Settings, Proxy: "Use proxy auto configuration URL:", the URL, Apply; it writes `~/.config/kioslaverc`, group `[Proxy Settings]`: `ProxyType=2` and `Proxy Config Script=http://192.168.1.1:8081/proxy.pac` (`kwriteconfig5 --file kioslaverc --group "Proxy Settings" --key ProxyType 2`, the same for `"Proxy Config Script"`), read by Chrome, Chromium and Edge |
| Windows (11) | Settings, Network & internet, Proxy, under "Automatic proxy setup" the row "Use setup script": the button "Set up"; the switch on, "Script address" `http://192.168.1.1:8081/proxy.pac`, Save (it writes `AutoConfigURL` of the user's Internet Settings); read by Edge, Chrome and Firefox (its default). For managed machines Edge's and Chrome's policies `ProxyMode` `pac_script` and `ProxyPacUrl` as registry values of `HKLM\SOFTWARE\Policies\Microsoft\Edge` and `HKLM\SOFTWARE\Policies\Google\Chrome` (where their group policy templates put them); for a domain the same values in a GPO of the domain, applied by `gpupdate` |
| Android (16) | Settings, Network & internet, Internet, the Wi-Fi network's gear, Modify, Advanced options, Proxy "Proxy Auto-Config", "PAC URL:" `http://192.168.1.1:8081/proxy.pac`, Save; read by Chrome (Chrome 133 on Android 16, also with a PAC URL answering 404, which took Chrome not through titer); Proxy "None" undoes it |

**Browsers, with the proxy written in:** Firefox: "Manual proxy configuration", HTTP Proxy `192.168.1.1` Port `3910`, "Also use this proxy for HTTPS"; Chrome, Chromium, Edge: `--proxy-server=http://192.168.1.1:3910`, GNOME's manual setting or Windows' "Manual proxy setup" (chapter 3), or on KDE Plasma System Settings, Network, Settings, Proxy: "Use manually specified proxy configuration:", "HTTP Proxy:" `192.168.1.1`, "Port:" `3910`, "Use this proxy server for all protocols" ticked, Apply, which writes `ProxyType=1` with `httpProxy` and `httpsProxy` `http://192.168.1.1 3910` in `kioslaverc`. On Android the Wi-Fi network's dialog above with Proxy "Manual": "Proxy hostname (optional)" `192.168.1.1`, "Proxy port (optional)" `3910`, Save; Android notes there "The HTTP proxy is used by the browser but may not be used by the other apps." Chrome on Android went through titer with it, and not with the port typed wrong (3911). The desktops' dialogs were clicked through in GNOME Settings 48.4 (Debian 13) and in the System Settings of KDE Plasma 5.27 (systemsettings 5.27.11 and KIO 5.115 of Ubuntu 24.04; the same page opens alone with `kcmshell5 kcm_proxy`), and the settings they wrote took Chrome, Chromium and Edge through titer. On Windows 11 the setup script's dialog was clicked through as well, and Edge, Chrome and Firefox fetched the PAC file and went through titer; a script URL that answered 404 took Edge not through titer, and the registry policies took Edge and Chrome through titer and, removed, no more. Firefox ESR 153 with its default, the system's settings, took GNOME's Automatic and Manual settings as well. GNOME's "Network Proxy" switch takes effect at once: Cancel takes back what was typed, not the switch, so that Configuration "Automatic" without a URL stays, with which Chrome looked for WPAD (below) and found the proxy through it. Plasma's page says that Firefox and Chromium do not use its settings: Chrome, Chromium and Edge used them, in a session with `XDG_CURRENT_DESKTOP=KDE`; Plasma's settings Firefox did not read (it loaded the page directly). With logins, Firefox asks for the user and password (a prompt that names the proxy); Chrome headless, which cannot ask, shows `ERR_INVALID_AUTH_CREDENTIALS`.

**WPAD**: browsers set to auto-detect (Firefox `network.proxy.type` 4, "Auto-detect proxy settings for this network"; Chrome `--proxy-auto-detect`) fetch `http://wpad/wpad.dat`, the name `wpad` completed by the resolver's search domain: a DNS name `wpad` in the LAN's domain pointing at the web server, and the PAC file also served as `/wpad.dat`, give them the proxy without any setting. Firefox's default is the system's settings (`network.proxy.type` 5), not auto-detection.

**Programs** read the proxy from the environment; `NO_PROXY` lists what they reach directly:

```sh
export http_proxy=http://alice:Ohz7ieWa3c@192.168.1.1:3910 https_proxy=http://alice:Ohz7ieWa3c@192.168.1.1:3910
export HTTP_PROXY=$http_proxy HTTPS_PROXY=$https_proxy
export no_proxy=localhost,127.0.0.1,.lan,10.0.0.0/8,192.168.0.0/16 NO_PROXY=$no_proxy
```

Each row was run through titer, in a container of the program's image or on the host.

| Program | Reads | Note |
|---|---|---|
| curl, wget | `https_proxy`, `http_proxy`, `no_proxy` (curl: also `-x URL`, `--proxy-user`) | curl takes the upper-case `HTTPS_PROXY` too, never upper-case `HTTP_PROXY` |
| Python requests, httpx, pip | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` (either case) | pip: also `--proxy URL` |
| Node.js 22.21 and later, 24.0 and later | the variables with `NODE_USE_ENV_PROXY=1` (or `--use-env-proxy`: 22.21, 24.5 and later); older ones only through a proxy package of the program's own | npm: `npm config set proxy URL` and `https-proxy URL` |
| Go programs (net/http) | `HTTPS_PROXY`, `HTTP_PROXY`, `NO_PROXY` | read once at start |
| git | `https_proxy`, or `git config --global http.proxy URL` | |
| apt | `Acquire::http::Proxy "URL";` and `Acquire::https::Proxy "URL";` in `/etc/apt/apt.conf.d/80proxy` | not the environment under sudo |
| dnf | `proxy=URL`, `proxy_username=`, `proxy_password=` in `/etc/dnf/dnf.conf` | |
| Docker daemon | `HTTPS_PROXY` in its environment: `Environment="HTTPS_PROXY=URL"` in a drop-in of docker.service | the containers need their own variables |
| Java | `-Dhttps.proxyHost=192.168.1.1 -Dhttps.proxyPort=3910` (and `http.`), or `-Djava.net.useSystemProxies=true` (on Linux without desktop settings: the variables) | logins need an `Authenticator` and `-Djdk.http.auth.tunneling.disabledSchemes=`: Java turns Basic logins off for CONNECT tunnels, and without it an HTTPS request gets 407 |

A password in a variable is visible to the user's other processes (`/proc/PID/environ` of the same user); for shared machines the logins of a proxy are their own, not an account's.

## Checks

From a client, the proxy written in: an allowed site, the refused one, and the proxy's way into internal networks (the `dst` rules; titer answers a refused plain HTTP request with its 403 page). These run before the logins were added; with logins each command gets `-U alice:Ohz7ieWa3c`:

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.tiktok.com/ || true
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://127.0.0.1:9180/metrics
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 http://192.168.1.1:8081/proxy.pac
```
```
200
000
403
403
```

Domain fronting: a tunnel asked for `www.example.com` whose TLS hello names another host. `openssl s_client` sends exactly that; titer ends it with an alert:

```sh lab client
openssl s_client -proxy 192.168.1.1:3910 -connect www.example.com:443 -servername other.example \
    < /dev/null > /dev/null 2>&1 || echo refused
```
```
refused
```

The PAC file, with Chrome: a site through the proxy, an internal server directly (the server answers with its address):

```sh lab client needs=chrome
google-chrome --headless=new --proxy-pac-url=http://192.168.1.1:8081/proxy.pac \
    --dump-dom https://www.example.com/ 2> /dev/null | grep -o 'hello from'
google-chrome --headless=new --proxy-pac-url=http://192.168.1.1:8081/proxy.pac \
    --dump-dom http://10.0.0.12/ 2> /dev/null | grep -o 'hello from [0-9.]*'
```
```
hello from
hello from 10.0.0.12
```

With Firefox, a profile of its own whose `user.js` holds the settings of the dialog (`network.proxy.type` 2 is "Automatic proxy configuration URL", 1 "Manual proxy configuration"); `--screenshot` loads the page and ends:

```sh lab client needs=firefox os=linux
p=$(mktemp -d)
cat > "$p/user.js" <<'EOF'
user_pref("network.proxy.type", 2);
user_pref("network.proxy.autoconfig_url", "http://192.168.1.1:8081/proxy.pac");
EOF
firefox --headless --profile "$p" --screenshot "$p/page.png" https://www.example.com/ > /dev/null 2>&1
q=$(mktemp -d)
cat > "$q/user.js" <<'EOF'
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "192.168.1.1");
user_pref("network.proxy.http_port", 3910);
user_pref("network.proxy.ssl", "192.168.1.1");
user_pref("network.proxy.ssl_port", 3910);
EOF
firefox --headless --profile "$q" --screenshot "$q/page.png" https://www.example.com/ > /dev/null 2>&1
ls "$p/page.png" "$q/page.png" | wc -l
```
```
2
```

On OpenBSD, wc(1) pads its count to eight places:

```sh lab client needs=firefox os=openbsd
p=$(mktemp -d)
cat > "$p/user.js" <<'EOF'
user_pref("network.proxy.type", 2);
user_pref("network.proxy.autoconfig_url", "http://192.168.1.1:8081/proxy.pac");
EOF
firefox --headless --profile "$p" --screenshot "$p/page.png" https://www.example.com/ > /dev/null 2>&1
q=$(mktemp -d)
cat > "$q/user.js" <<'EOF'
user_pref("network.proxy.type", 1);
user_pref("network.proxy.http", "192.168.1.1");
user_pref("network.proxy.http_port", 3910);
user_pref("network.proxy.ssl", "192.168.1.1");
user_pref("network.proxy.ssl_port", 3910);
EOF
firefox --headless --profile "$q" --screenshot "$q/page.png" https://www.example.com/ > /dev/null 2>&1
ls "$p/page.png" "$q/page.png" | wc -l
```
```
       2
```

On the titer machine, the browsers' tunnels in the access log (Firefox also opens connections of its own to Mozilla's services, which the lab cannot resolve):

```sh lab router
grep -o 'www.example.com [a-z]* rule=5 ok' /var/log/titer/access.log | sort | uniq -c | awk '{ print ($1 >= 1 ? "seen" : "not seen"), $2, $3, $4, $5 }' | sort -u
```
```
seen www.example.com tls rule=5 ok
```

Programs: curl from the environment, and Python requests (`NO_PROXY` takes the internal server out):

```sh lab client needs=py:requests
export https_proxy=http://192.168.1.1:3910 http_proxy=http://192.168.1.1:3910 no_proxy=.lan,10.0.0.12
curl -sS -o /dev/null -w '%{http_code}\n' https://www.example.com/
python3 -c 'import requests; print(requests.get("https://www.example.com/").status_code)'
python3 -c 'import requests; print(requests.get("http://10.0.0.12/").text, end="")'
```
```
200
200
hello from 10.0.0.12
```

**Logins.** The file of `proxy_users` has `user:password` lines: proxy_users holds at most 1024 logins (users of 1 to 63, passwords of 1 to 127 characters; from the 1025th on they cannot log in, and the log says no more users are allowed). The passwords are in clear text: the file belongs to titer's user with mode 0600 (made empty with that mode first, so that the passwords are never readable by others), and the start and every reload warn when others can read it. A separate password for the proxy is used, not an account's; the two below are examples, real ones are random (`openssl rand -base64 12`). The login itself crosses the network unencrypted: HTTP Basic is only base64, and anyone who sees the LAN's traffic (a shared Wi-Fi, a mirrored switch port) reads it. Logins make a listener on a public address acceptable to titer (without them it refuses one unless `open_proxy yes` says so), but a road warrior's laptop reaches such a proxy through a VPN or an SSH tunnel (`ssh -L 3910:...`), not in clear across the internet. Logins are added with a reload, which keeps open connections:

```sh lab router
install -m 600 -o titer -g titer /dev/null /etc/titer/users
cat > /etc/titer/users <<'EOF'
alice:Ohz7ieWa3c
bob:ieb6Shoo9u
EOF
grep -q '^proxy_users' /etc/titer/titer.conf || echo 'proxy_users users' >> /etc/titer/titer.conf
titer -t -c /etc/titer/titer.conf | grep valid
systemctl reload titer
```
```
titer: configuration /etc/titer/titer.conf is valid: 1 listener(s), 5 rule(s) from 1 file(s)
```

Each login's connections and bytes are counted apart (Logs and Grafana); the rules have no condition on the login name (chapter 22 lists the conditions).

With the logins in place: no login, a wrong one, then alice's (`%{http_connect}` is the proxy's answer to CONNECT, 407 asks for a login):

```sh lab client
curl -s -o /dev/null -w '%{http_connect}\n' -x http://192.168.1.1:3910 https://www.example.com/ || true
curl -s -o /dev/null -w '%{http_connect}\n' -x http://192.168.1.1:3910 -U alice:wrong https://www.example.com/ || true
curl -sS -o /dev/null -w '%{http_connect} %{http_code}\n' -x http://192.168.1.1:3910 -U alice:Ohz7ieWa3c https://www.example.com/
curl -sS -o /dev/null -w '%{http_connect} %{http_code}\n' -x http://bob:ieb6Shoo9u@192.168.1.1:3910 https://www.example.com/
```
```
407
407
200 200
200 200
```

The 407 carries a page: a browser shows it when its login dialog is cancelled, other programs get one line of text. The page names the host asked for, the client, the time and the connection's number, never the login; `auth_page FILE` replaces it with a template (the placeholders of `error_page`, chapter 11), examples/pages/auth.html is one to start from:

```sh lab client os=linux,freebsd
curl -s -x http://192.168.1.1:3910 http://www.example.com/
curl -s -H 'Accept: text/html' -x http://192.168.1.1:3910 http://www.example.com/ | grep -o '<h1>[^<]*</h1>\|<code>[^<]*</code>'
```
```
Proxy Authentication Required: This proxy needs a user name and password (Proxy-Authorization: Basic).
<h1>Sign-in required</h1>
<code>www.example.com</code>
```

On OpenBSD, grep(1) takes the two patterns as two -e options (its basic expressions have no `\|`):

```sh lab client os=openbsd
curl -s -x http://192.168.1.1:3910 http://www.example.com/
curl -s -H 'Accept: text/html' -x http://192.168.1.1:3910 http://www.example.com/ | grep -o -e '<h1>[^<]*</h1>' -e '<code>[^<]*</code>'
```
```
Proxy Authentication Required: This proxy needs a user name and password (Proxy-Authorization: Basic).
<h1>Sign-in required</h1>
<code>www.example.com</code>
```

## Logs and Grafana

With logins, each access-log line names its login (`user=`), a wrong login never:

```sh lab router os=linux
grep -o 'www.example.com tls rule=5 [a-z-]* .*user=[a-z]*' /var/log/titer/access.log | awk '{ print $4, $NF }' | sort | uniq -c
grep -c 'auth-required' /var/log/titer/access.log
```
```
      1 ok user=alice
      1 ok user=bob
4
```

On OpenBSD and FreeBSD, uniq(1) pads its counts to four places:

```sh lab router os=openbsd,freebsd
grep -o 'www.example.com tls rule=5 [a-z-]* .*user=[a-z]*' /var/log/titer/access.log | awk '{ print $4, $NF }' | sort | uniq -c
grep -c 'auth-required' /var/log/titer/access.log
```
```
   1 ok user=alice
   1 ok user=bob
4
```

`log_user hash` writes a keyed hash instead of the name (`h:` and 16 hex digits), `log_user none` no login at all (docs/MONITORING.md "Access log"). The metrics per login:

```sh lab router
curl -s http://127.0.0.1:9180/metrics | grep '^titer_user_connections_total' | sort
```
```
titer_user_connections_total{user="alice"} 1
titer_user_connections_total{user="bob"} 1
```

| Metric | Shows |
|---|---|
| `titer_user_connections_total{user}` | finished connections per login (the first 4096 logins, the rest as `(other)`) |
| `titer_user_bytes_total{user,direction}` | their bytes, `up` and `down` |
| `titer_connections_ended_total{result}` | `auth-required` counts the clients without a valid login |

The busiest logins of the last hour, for a Grafana table:

```promql
topk(10, sum by (user) (increase(titer_user_bytes_total[1h])))
```

Answers a client gets from titer itself on a proxy listener: 403 for a refused plain HTTP request or `CONNECT`, 407 without a valid login, 502 when the server cannot be reached (504 after `connect_timeout`), 400 for a request that is no proxy request (431 when its head is longer than `hello_max`, 16704 bytes; 408 when it is not complete within `hello_timeout`, 5 s by default), 508 for a request that passed this titer before (chapter 10). The 403, 502, 504 and 508 carry the block page or the error page (chapter 11, "Deny and error answers") and a `Proxy-Status` field that names the cause (`error=dns_error`, `connection_refused`, `connection_timeout`, `http_request_denied`, ...). A `CONNECT` gets them before any tunnel: a browser shows a proxy error (Chrome `ERR_TUNNEL_CONNECTION_FAILED`), curl "CONNECT tunnel failed, response 403". A rule that needs the tunnel's first bytes (`proto`, `alpn`, `ja4`, ...) is decided after the 200: a refusal then ends the tunnel as on the other listeners (the TLS alert, a close or a reset), a server that cannot be reached gets a TLS alert (`internal_error`, `unrecognized_name` for a name that does not resolve), and a plain HTTP request inside the tunnel the 502 or 504. With its last answer (403, alert, 407, SOCKS refusal) titer reads and drops up to 256 KiB for at most 1 s, so that the client reads the answer before the close; a client that keeps sending is cut off.

A plain HTTP request through the proxy gets a connection of its own: its body is framed by its `Content-Length` or chunked coding, both heads say `Connection: close`, and what the client sends after the request on that connection is dropped, so a server that keeps its connection open never gets a request titer did not rewrite. The `Host` field becomes the URL's host, the proxy's own fields go, titer's `Via` is added (RFC 9110 asks it of a proxy). A request whose length is not clear (`Content-Length` and `Transfer-Encoding`, two lengths) gets 400. Names are resolved by titer (8 resolver threads, 1024 lookups queued, 4 addresses kept per name); the next address is tried when one does not answer. A name that resolves to `0.0.0.0` or `::` (a DNS blocklist's answer) ends as `no-destination`.

## Troubleshooting

| Symptom | Cause | Fix |
|---|---|---|
| `titer -t`: "a proxy or socks listener on a public address (or all addresses) without proxy_users would be an open proxy" | a public address, or `0.0.0.0`, without logins | `proxy_users`, or a LAN address; `open_proxy yes` only where meant |
| the browser asks for the login again and again | a wrong password, or the file is not readable by titer | `grep auth-required /var/log/titer/access.log`; `ls -l /etc/titer/users` (owner titer, 0600) |
| `titer[warn]: proxy_users ...: the logins are readable by group and others` | the file's mode | `chmod 600 /etc/titer/users` |
| curl: `(56) CONNECT tunnel failed, response 407` (a newer curl, such as 8.24: `(7) CONNECT tunnel failed, response 407`) | no login, or a wrong one | `-U user:password`, or `user:password@` in the proxy URL |
| a login that works gets 403 (curl: `CONNECT tunnel failed, response 403`), access log `user-feature` | `proxy_user_features` has no `connect` (or `http`) for that user, or no line for it | the user's line in the features file, hash or object (`HSET titer:feat alice connect,http`) |
| `proxy_users not reloaded (a network source changed), the logins in use stay until it succeeds ...: unknown feature, word N of the line` | a feature name that does not exist in `proxy_user_features` (the word is not shown: it could be a password) | http, connect, socks, udp, all or none at that place of the line; the next `source_interval` builds again |
| `no more users allowed: at most 1024, N more from line L on not used` | proxy_users has more users than `proxy_users_max` (1024 by default) | `proxy_users_max N` in titer.conf, then `titerctl reload` |
| a tunnel ends while in use, access log `user-revoked` | the login was removed from `proxy_users`, or lost the feature in `proxy_user_features` | as meant; the user's line again if not |
| `proxy_users ...: no users: every client of the proxy and socks listeners is refused` | the users hash is empty or gone, or the Riak object is empty (a wrong key or database in the URL as well) | `HGETALL` the key in that database; the URL's `/DB/KEY` |
| `riak://...: no such object; using the copy fetched last` at every poll | the Riak object was deleted, or Riak's nodes are down | a PUT of the logins, or of nothing to take them all away |
| `...:N: the user of line M again (each user once)` | a name twice in proxy_users | one line per user |
| `WRONGTYPE` or `NOPERM` in the log after `redis://` for `proxy_users` | the key is no hash, or the ACL user lacks HGETALL | `HSET` the logins into a hash; `ACL SETUSER users +hgetall` |
| a PAC file is ignored | the browser could not fetch it, or the function has a syntax error | the URL in a browser tab; Chrome: `chrome://net-internals/#proxy`; Firefox: the Browser Console |
| everything goes directly with a PAC file | titer was down when the browser asked (`; DIRECT`), or the name matched a DIRECT case | `curl http://192.168.1.1:8081/proxy.pac`; the browser keeps the answer until it restarts |
| an internal service is not reachable through the proxy | the `dst` rules deny it, as meant | the PAC file and `NO_PROXY` send it directly; or a rule `host intranet.lan -> allow` before them |
| a program ignores `https_proxy` | it reads only the upper-case name, or only its own setting | the program's row above |
| HTTP 508 Loop Detected | a chain of proxies comes back to this titer | chapter 10 |
| the access log says `loop` and "the client sent a proxy request to a transparent listener" | the browser points at a `transparent` port | the `proxy` port |

## Undo

As root on the titer machine; afterwards the proxy setting and the PAC URL are removed from the browsers and the variables from the programs:

```sh lab router
systemctl disable --now titer
kill "$(cat /run/titer-pac.pid)"
rm -f /run/titer-pac.pid /etc/titer/users /var/www/titer/proxy.pac
```

With the PAC file's service: `systemctl disable --now titer-pac`, then `rm /etc/systemd/system/titer-pac.service`.
