#!/system/bin/sh
MODDIR=/data/adb/modules/altdb
STATE=/data/adb/altdb
BUSYBOX=/data/adb/magisk/busybox
LOG="$STATE/wd.log"
exec 2>>"$LOG"
echo "[swap] begin $(date +%s)" >>"$LOG"
touch "$STATE/service.stop"
i=0
while [ "$i" -lt 90 ]; do
  if ! "$BUSYBOX" pgrep -f 'altdb daemon' >/dev/null 2>&1; then
    echo "[swap] daemon gone after ${i}x0.2s" >>"$LOG"
    break
  fi
  sleep 0.2; i=$((i+1))
done
if "$BUSYBOX" pgrep -f 'watchdog.sh' >/dev/null 2>&1; then
  sleep 3
fi
if [ -f "$MODDIR/bin/altdb" ]; then
  mv -f "$MODDIR/bin/altdb" "$MODDIR/bin/altdb.old"
fi
if cp /data/local/tmp/altdb.new "$MODDIR/bin/altdb" && chmod 0755 "$MODDIR/bin/altdb"; then
  echo "[swap] binary replaced $(md5sum "$MODDIR/bin/altdb" | cut -c1-16)" >>"$LOG"
  "$BUSYBOX" restorecon "$MODDIR/bin/altdb" 2>/dev/null || true
else
  echo "[swap] FATAL: copy failed" >>"$LOG"
  exit 1
fi
rm -f "$STATE/service.stop"
"$BUSYBOX" nohup "$BUSYBOX" sh "$MODDIR/watchdog.sh" </dev/null >>"$LOG" 2>&1 &
echo "[swap] watchdog relaunched" >>"$LOG"