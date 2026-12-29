#!/system/bin/sh
echo "$$: exe=$(readlink -f /proc/$$/exe 2>&1) argv0=$0"
echo "$$: ulimit -n=$(ulimit -n)"
L=/data/adb/altdb/service.lock
exec 9>>"$L" 2>/tmp/open9.err
echo "$$: open rc=$? err=$(cat /tmp/open9.err 2>/dev/null; rm -f /tmp/open9.err)"
echo "$$: fd9=$(readlink /proc/self/fd/9 2>&1)"
flock -n 9
echo "$$: flock rc=$?"
exec 8<>"$L" 2>/tmp/open8.err
echo "$$: open8 rc=$? err=$(cat /tmp/open8.err 2>/dev/null; rm -f /tmp/open8.err)"
echo "$$: fd8=$(readlink /proc/self/fd/8 2>&1)"
flock -n 8
echo "$$: flock8 rc=$?"
# control: a normal fd write
exec 7>/data/local/tmp/t7.txt 2>/tmp/open7.err
echo "$$: open7 rc=$? err=$(cat /tmp/open7.err 2>/dev/null; rm -f /tmp/open7.err)"
echo "$$: fd7=$(readlink /proc/self/fd/7 2>&1)"
echo hello >&7
echo "$$: wrote rc=$?"