#!/system/bin/sh
SH=$(readlink -f /proc/$$/exe 2>&1)
echo "$$: shell=$SH argv0=$0"
L=${1:-/data/local/tmp/locktest.lock}
exec 9>>"$L"
echo "$$: exec9 rc=$? fd9=$(readlink /proc/self/fd/9 2>&1)"
flock -n 9
echo "$$: flock9 rc=$? (0=locked,1=busy/fail)"
exec 8<>"$L"
echo "$$: exec8 rc=$? fd8=$(readlink /proc/self/fd/8 2>&1)"
flock -n 8
echo "$$: flock8 rc=$?"