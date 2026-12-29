#!/system/bin/sh
L=/data/adb/altdb/service.lock
echo "== shell: $0 (pid $$) =="
echo "9>> test"
exec 9>>"$L"
echo "fd9 path: $(ls -la /proc/self/fd/9 2>&1)"
flock -n 9
echo "flock rc=$?"
echo ""
echo "9<> test"
exec 8<>"$L"
echo "fd8 path: $(ls -la /proc/self/fd/8 2>&1)"
flock -n 8
echo "flock rc=$?"