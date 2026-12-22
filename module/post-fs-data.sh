#!/system/bin/sh
MODDIR=${0%/*}
if [ "$KSU" = true ]; then
  BUSYBOX=/data/adb/ksu/bin/busybox
else
  BUSYBOX=/data/adb/magisk/busybox
fi
export ASH_STANDALONE=1
# post-fs-data is blocking on both managers: detach the watchdog and all inherited stdio.
"$BUSYBOX" nohup "$BUSYBOX" sh "$MODDIR/watchdog.sh" </dev/null >/dev/null 2>&1 &
