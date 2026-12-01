# A chapter for the lab runner's own test

tests/integ/test_handbook.py runs this file before the handbook, once as written and once with its documented output changed, to prove that a check whose output differs fails.

## Files

```sh lab router
cat > /etc/titer/rules.conf <<'EOF2'
host .tiktok.com -> deny
* -> allow
EOF2
cat > /etc/titer/titer.conf <<'EOF2'
listen 192.168.1.1:3910 proxy name=http
rules rules.conf
admin_socket /run/titer/titer.sock
access_log /var/log/titer/access.log
EOF2
systemctl restart titer
```

## Checks

```sh lab client
curl -sS -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.example.com/
curl -s -o /dev/null -w '%{http_code}\n' -x http://192.168.1.1:3910 https://www.tiktok.com/ || true
```
```
200
000
```
