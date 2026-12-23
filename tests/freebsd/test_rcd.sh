#!/bin/sh
# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 Arthur Tumanyan
# The rc(8) script of the FreeBSD package (packaging/freebsd/titer.rc), live, as root, with the installed package:
# the profile rctest (/usr/local/etc/titer/rctest.conf, an HTTP proxy listener on 127.0.0.1:23129 and a local
# python3 http.server as the upstream) is started, reloaded, upgraded, killed and stopped through service(8); the
# service titer itself is only looked at. Checked: the pid file is daemon(8)'s, root's, mode 600, in /var/run; the
# supervisor runs as titer_user under it, in capability mode; reload reaches titer (a changed rule takes effect, the same titer serves);
# a pid file planted by titer_user in /var/run/titer is not used; upgrade starts a new titer under the same
# supervisor, which serves, and says so, and reports one that does not take over; the package's post-install
# script hands a running titer the new binary at a pkg upgrade (PKG_UPGRADE=true; POSTINSTALL=PATH names the
# script, by default the tree's); kill -9 of titer is followed by a new one; configtest refuses a broken titer.conf and
# start then leaves nothing running, with titer's message on the terminal and in syslog; a start that fails later
# leaves titer's message in syslog; the run directory is given back its owner and mode; status as titer_user answers
# as for root and does not take a daemon(8) of titer_user's for the service; enable and disable; stop ends daemon(8), the supervisor and titer and removes the pid file;
# titer_profiles has service titer run the command for each profile. Its files are removed at the end.
# usage: doas sh tests/freebsd/test_rcd.sh
E=/usr/local/etc/titer
C=$E/rctest.conf
R=$E/rctest.rules
P=/var/run/titer-rctest.pid
W=/var/tmp/titer-rctest
pass=0 fail=0
ok()  { pass=$((pass+1)); echo "ok   $*"; }
bad() { fail=$((fail+1)); echo "FAIL $*"; }
chk() { d=$1; shift; if "$@"; then ok "$d"; else bad "$d"; fi; }
[ "$(id -u)" = 0 ] || { echo "test_rcd.sh: run as root"; exit 2; }
[ -x /usr/local/etc/rc.d/titer ] || { echo "test_rcd.sh: the package is not installed"; exit 2; }
U=$(sysrc -n titer_user 2>/dev/null); U=${U:-titer}

daemonpid() { [ -f $P ] && cat $P; }
spid() { d=$(daemonpid); [ -n "$d" ] && pgrep -P "$d" -x titer-supervise; }
# titer: a child of the supervisor's launcher (titer-supervise in capability mode starts no process itself), or of
# the supervisor (a package before the launcher)
tpid() { s=$(spid); [ -n "$s" ] || return 1; l=$(pgrep -d, -P "$s" -x titer-supervise); pgrep -P "$s${l:+,$l}" -f "^/usr/local/sbin/titer -c $C\$"; }
served() { curl -s -m 3 -x http://127.0.0.1:23129 http://127.0.0.1:28081/hello.txt 2>/dev/null | grep -q rctest-ok; }
refused() { c=$(curl -s -m 3 -o /dev/null -w '%{http_code}' -x http://127.0.0.1:23129 http://127.0.0.1:28081/hello.txt); [ "$c" = 403 ]; }
within() { n=$1; shift; while [ "$n" -gt 0 ]; do "$@" && return 0; sleep 0.1; n=$((n-1)); done; "$@"; }
nothing() { [ ! -f $P ] && [ -z "$(pgrep -f "titer-supervise .*-c $C\$")" ] && [ -z "$(pgrep -f "/usr/local/sbin/titer -c $C\$")" ]; }

cleanup() {
	service titer stop rctest >/dev/null 2>&1
	[ -n "$httpd" ] && kill $httpd 2>/dev/null
	rm -f $C $R /var/run/titer/rctest.* /var/run/titer/evil.pid; rm -rf $W
}
cleanup
mkdir -p $W && echo rctest-ok > $W/hello.txt && chmod -R a+rX $W
(cd $W && exec python3 -m http.server 28081 --bind 127.0.0.1 >/dev/null 2>&1) & httpd=$!
cat > $C <<EOF
listen 127.0.0.1:23129 proxy name=http
rules rctest.rules
default deny
admin_socket /var/run/titer/rctest.sock
pid_file /var/run/titer/rctest.pid
error_log syslog
access_log off
EOF
echo 'client 127.0.0.0/8 -> allow' > $R
chown $U:$U $C $R; chmod 640 $C $R
sleep 1

service titer start rctest >/dev/null 2>&1
chk "start: daemon(8), titer-supervise and titer run" within 50 eval '[ -n "$(tpid)" ]'
chk "start: served through the listener" within 30 served
chk "the pid file is daemon(8)'s, root's, mode 600, in /var/run" \
	eval '[ "$(stat -f "%Su %Lp" $P)" = "root 600" ] && [ "$(ps -o comm= -p $(daemonpid))" = daemon ]'
chk "titer-supervise and titer run as $U" eval '[ "$(ps -o user= -p $(spid))" = "$U" ] && [ "$(ps -o user= -p $(tpid))" = "$U" ]'
# capability mode: procstat -s FLAGS (the 10th field) has C
capm() { procstat -h -s "$1" | awk '{ print $10 }' | grep -q C; }
chk "titer-supervise runs in capability mode, its launcher does not" \
	eval 'capm $(spid) && l=$(pgrep -P $(spid) -x titer-supervise) && [ -n "$l" ] && ! capm $l'
chk "service titer status rctest: running" eval 'service titer status rctest | grep -q "is running as pid $(daemonpid)"'

t0=$(tpid)
echo 'client 127.0.0.0/8 -> deny' > $R
service titer reload rctest >/dev/null 2>&1
chk "reload: the changed rule refuses, the same titer serves" eval 'within 30 refused && [ "$(tpid)" = "$t0" ]'
echo 'client 127.0.0.0/8 -> allow' > $R
# a pid file that titer_user writes names another process; reload signals only the supervisor of daemon(8)
sleep 300 & victim=$!
su -m $U -c "echo $victim > /var/run/titer/evil.pid; echo -1 >> /var/run/titer/evil.pid" 2>/dev/null
service titer reload rctest >/dev/null 2>&1
chk "reload with a planted pid file: served again, no other process signalled" \
	eval 'within 30 served && kill -0 $victim 2>/dev/null && [ "$(tpid)" = "$t0" ]'
kill $victim 2>/dev/null
chk "titer_user cannot write the pid file" eval '! su -m $U -c "echo 1 >> $P" 2>/dev/null'

s0=$(spid)
up=$(service titer upgrade rctest 2>&1); urc=$?
chk "upgrade: service titer upgrade waits for the hand-over and says the new titer serves (exit 0)" \
	eval '[ $urc = 0 ] && echo "$up" | grep -q "the new titer (pid [0-9]*) serves"'
chk "upgrade: a new titer under the same supervisor serves, the old one is gone" \
	eval 'within 100 eval "[ -n \"\$(tpid)\" ] && [ \"\$(tpid)\" != \"$t0\" ] && ! kill -0 $t0 2>/dev/null" && [ "$(spid)" = "$s0" ] && served'

# a new titer that cannot start (a new listener on the upstream's port, which titer -t does not bind): the upgrade
# reports it, the titer before serves on
t2=$(tpid)
echo 'listen 127.0.0.1:28081 proxy name=busy' >> $C
up=$(service titer upgrade rctest 2>&1); urc=$?
chk "upgrade to a titer that does not start: exit 1, the titer before named and still serving" \
	eval '[ $urc != 0 ] && echo "$up" | grep -q "did not take over within 30 s; titer (pid $t2) goes on" && [ "$(tpid)" = "$t2" ] && served'
sed -i '' '/name=busy/d' $C

t1=$(tpid)
kill -9 $t1
chk "kill -9 of titer: a new one within 3 s, which serves" \
	eval 'within 30 eval "[ -n \"\$(tpid)\" ] && [ \"\$(tpid)\" != \"$t1\" ]" && within 30 served'

service titer stop rctest >/dev/null 2>&1
chk "stop: daemon(8), the supervisor and titer end, the pid file is removed" within 50 nothing
chk "stop: nothing listens on 127.0.0.1:23129" eval '! sockstat -4l -p 23129 | grep -q 23129'

echo "no_such_directive_$$ 1" >> $C
chk "configtest refuses a broken titer.conf" eval '! service titer configtest rctest >/dev/null 2>&1'
out=$(service titer start rctest 2>&1)
sleep 1
chk "start with a broken titer.conf: refused, nothing runs" nothing
chk "start with a broken titer.conf: titer's own message on the terminal" eval 'echo "$out" | grep -q "no_such_directive_$$"'
chk "start with a broken titer.conf: titer's own message in syslog (/var/log/messages, tag titer-rctest)" \
	within 50 eval 'grep -q "titer-rctest.*no_such_directive_$$" /var/log/messages'
sed -i '' '/no_such_directive/d' $C
# a titer.conf that titer -t accepts and the start refuses (a listener on the upstream's port): titer's own message
# reaches syslog, and the supervisor's report that the start was refused (final, not started again)
# (ten starts: the system's own path through daemon(8) lost the line about one start in three)
echo 'listen 127.0.0.1:28081 proxy name=busy' >> $C
seen=0 r0=$(grep -c 'titer-rctest.*at its start; not started again' /var/log/messages)
for i in 1 2 3 4 5 6 7 8 9 10; do
	n0=$(grep -c 'titer-rctest.*127.0.0.1:28081: bind' /var/log/messages)
	service titer start rctest >/dev/null 2>&1
	within 50 eval '[ "$(grep -c "titer-rctest.*127.0.0.1:28081: bind" /var/log/messages)" -gt "$n0" ]' && seen=$((seen+1))
	within 50 nothing || service titer stop rctest >/dev/null 2>&1
done
chk "a start that fails at the listener, ten times: titer's own message in syslog each time (tag titer-rctest; $seen of 10)" \
	[ $seen = 10 ]
chk "... and the supervisor's report of each" \
	eval '[ $(($(grep -c "titer-rctest.*titer-supervise: titer (pid [0-9]*) exited with status [0-9]* at its start; not started again" /var/log/messages) - r0)) = 10 ]'
sed -i '' '/name=busy/d' $C
chk "a titer that fails at its start: nothing left running" within 50 nothing

# the run directory: made again with its owner and mode when it is wrong (/var/run is emptied at boot: test_boot.sh)
chown root:wheel /var/run/titer; chmod 700 /var/run/titer
service titer start rctest >/dev/null 2>&1
chk "start: /var/run/titer made $U's again, mode 750" \
	eval '[ "$(stat -f "%Su %Sg %Lp" /var/run/titer)" = "$U $U 750" ] && within 50 served'
# status as another user, who cannot read root's pid file: the same answer, without an error
st=$(su -m $U -c "service titer status rctest" 2>&1); src=$?
chk "service titer status rctest as $U: running, the pid of daemon(8), no error" \
	eval '[ $src = 0 ] && [ "$st" = "titer is running as pid $(daemonpid)." ]'
service titer stop rctest >/dev/null 2>&1
within 50 nothing
# a daemon(8) of titer_user's with the service's title is not taken for the service
su -m $U -c "daemon -t titer-rctest-daemon sleep 60"
st=$(su -m $U -c "service titer status rctest" 2>&1); src=$?
chk "status as $U, stopped, a daemon(8) of $U's titled titer-rctest-daemon: not running, exit 1" \
	eval '[ $src = 1 ] && [ "$st" = "titer is not running." ]'
st=$(service titer status rctest 2>&1); src=$?
chk "status as root, stopped: not running, exit 1" eval '[ $src = 1 ] && echo "$st" | grep -q "titer is not running"'
pkill -U $U -f '^daemon: titer-rctest-daemon' 2>/dev/null
# enable and disable: service(8) sets titer_enable; a disabled service does not start (onestart does)
en=$(sysrc -n titer_enable 2>/dev/null)
service titer disable >/dev/null 2>&1
service titer start rctest >/dev/null 2>&1; sleep 1
chk "service titer disable: titer_enable NO, start refused, nothing runs" \
	eval '[ "$(sysrc -n titer_enable)" = NO ] && nothing'
service titer onestart rctest >/dev/null 2>&1
chk "disabled: onestart starts it" within 50 eval '[ -n "$(tpid)" ] && within 30 served'
service titer onestop rctest >/dev/null 2>&1
within 50 nothing
service titer enable >/dev/null 2>&1
service titer start rctest >/dev/null 2>&1
chk "service titer enable: titer_enable YES, start runs it" \
	eval '[ "$(sysrc -n titer_enable)" = YES ] && within 50 eval "[ -n \"\$(tpid)\" ]"'
service titer stop rctest >/dev/null 2>&1
within 50 nothing
[ -n "$en" ] && sysrc titer_enable="$en" >/dev/null

old=$(sysrc -n titer_profiles 2>/dev/null)
sysrc titer_profiles="rctest" >/dev/null
service titer start >/dev/null 2>&1
chk "titer_profiles: service titer start starts the profile" within 50 eval '[ -n "$(tpid)" ]'
chk "titer_profiles: service titer status names it" eval 'service titer status | grep -q "is running as pid $(daemonpid)"'
# the package's post-install script at a pkg upgrade (PKG_UPGRADE=true), as pkg(8) runs it: each running titer
# of the script is handed the new binary
t3=$(tpid)
PI=${POSTINSTALL:-$(dirname "$0")/../../packaging/freebsd/pkg/post-install}
env PKG_UPGRADE=true PKG_PREFIX=/usr/local sh "$PI" >/dev/null 2>&1
chk "pkg upgrade: the post-install script hands the running titer the new binary (a new titer serves)" \
	eval 'within 100 eval "[ -n \"\$(tpid)\" ] && [ \"\$(tpid)\" != \"$t3\" ]" && within 30 served'
service titer stop >/dev/null 2>&1
chk "titer_profiles: service titer stop stops it" within 50 nothing
# nothing runs, and a process named titer-supervise of titer_user's (any user may start one): neither an upgrade
# nor the post-install script of a pkg upgrade checks titer.conf or applies anything as root for the service
mkdir -p $W/fake && cp /bin/sleep $W/fake/titer-supervise && chmod 755 $W/fake/titer-supervise
su -m $U -c "exec $W/fake/titer-supervise 60" &
echo 'no_such_directive 1' >> $C
up=$(service titer upgrade rctest 2>&1); urc=$?
chk "upgrade of a profile that is not running: 'not running', exit 1, titer.conf not checked" \
	eval '[ $urc != 0 ] && echo "$up" | grep -q "not running" && ! echo "$up" | grep -q no_such_directive'
up=$(env PKG_UPGRADE=true PKG_PREFIX=/usr/local sh "$PI" 2>&1)
chk "pkg upgrade with a process named titer-supervise and no titer of the script: nothing checked or applied" \
	eval '! echo "$up" | grep -q no_such_directive && nothing'
pkill -f "^$W/fake/titer-supervise" 2>/dev/null
sed -i '' '/no_such_directive/d' $C
if [ -n "$old" ]; then sysrc titer_profiles="$old" >/dev/null; else sysrc -x titer_profiles; fi
chk "the service titer itself runs on, untouched" eval 'service titer status >/dev/null'

cleanup
echo "test_rcd.sh: $pass passed, $fail failed"
[ $fail = 0 ]
