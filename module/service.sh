#!/system/bin/sh
MODDIR=${0%/*}
# Magisk's late_start service stage is non-blocking. The persistent flock in
# watchdog.sh guarantees a single watchdog even when post-fs-data.sh already
# started it. KernelSU removes this script at install time.
[ "$KSU" = true ] && exit 0
BUSYBOX=/data/adb/magisk/busybox
export ASH_STANDALONE=1
"$BUSYBOX" nohup "$BUSYBOX" sh "$MODDIR/watchdog.sh" </dev/null >/dev/null 2>&1 &
