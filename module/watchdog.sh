#!/system/bin/sh
MODDIR=${0%/*}

# Both KernelSU and Magisk run boot scripts in a standalone BusyBox shell. Keep the lock
# outside the module directory so an upgrade cannot create a second watchdog.
umask 077
STATE=/data/adb/altdb
[ ! -L "$STATE" ] || exit 1
mkdir -p "$STATE" || exit 1
chmod 0700 "$STATE" || exit 1
[ ! -L "$STATE/service.log" ] || exit 1
[ ! -L "$STATE/service.lock" ] || exit 1
exec 9>>"$STATE/service.lock" || exit 1
flock -n 9 || exit 0
rm -f "$STATE/service.stop" || exit 1
# Drop any stale response from a previous watchdog/daemon lifetime.
rm -f "$STATE/native.ack" "$STATE/native.ack.tmp" || exit 1
BUSYBOX=/data/adb/magisk/busybox
TIMEOUT=/system/bin/timeout
if "$BUSYBOX" --list 2>/dev/null | grep -qx timeout; then
  TIMEOUT="$BUSYBOX timeout"
fi

PID=
stopping() {
  [ -n "$PID" ] && kill -TERM "$PID" 2>/dev/null
  [ -n "$PID" ] && wait "$PID" 2>/dev/null
  exit 0
}
trap stopping TERM INT
trap '' HUP
check_stop() {
  if [ -f "$STATE/service.stop" ] || [ -f "$MODDIR/disable" ] || [ -f "$MODDIR/remove" ]; then
    stopping
  fi
}

# The daemon's SELinux domain (and any process tree descended from it) cannot
# complete binder transactions on some devices (vivo): every settings/am call
# fails with BR_FAILED_REPLY regardless of injected policy rules. The watchdog
# runs in the magisk domain, so it executes binder-backed settings commands on
# request. Protocol: native.req ("<id> put 0"|"<id> put 1"|"<id> list") ->
# native.ack ("<id>\nok\n<payload>" or "<id>\nERR\n<message>"), published with
# mv for atomicity. Every settings call is bounded so a stalled binder cannot
# freeze the watchdog loop.
do_native_req() {
  [ -f "$STATE/native.req" ] || return 0
  REQ=$(cat "$STATE/native.req" 2>/dev/null)
  rm -f "$STATE/native.req"
  ID=${REQ%% *}
  CMD=${REQ#* }
  [ -n "$ID" ] && [ "$ID" != "$REQ" ] || return 0
  case "$CMD" in
    "put 0"|"put 1")
      ERR=$($TIMEOUT 6 /system/bin/settings put global adb_enabled "${CMD#put }" 2>&1)
      if [ $? -eq 0 ]; then
        printf '%s\nok\n' "$ID" > "$STATE/native.ack.tmp" &&
          mv "$STATE/native.ack.tmp" "$STATE/native.ack"
      else
        printf '%s\nERR\n%s\n' "$ID" "${ERR:-settings put failed}" > "$STATE/native.ack.tmp" &&
          mv "$STATE/native.ack.tmp" "$STATE/native.ack"
      fi
      ;;
    list)
      OUT=$($TIMEOUT 6 /system/bin/settings list global 2>&1)
      if [ $? -eq 0 ]; then
        printf '%s\nok\n%s\n' "$ID" "$OUT" > "$STATE/native.ack.tmp" &&
          mv "$STATE/native.ack.tmp" "$STATE/native.ack"
      else
        printf '%s\nERR\n%s\n' "$ID" "${OUT:-settings list failed}" > "$STATE/native.ack.tmp" &&
          mv "$STATE/native.ack.tmp" "$STATE/native.ack"
      fi
      ;;
    *)
      ;;
  esac
}

DELAY=1
while [ ! -f "$MODDIR/disable" ] && [ ! -f "$MODDIR/remove" ]; do
  check_stop
  START=$(date +%s)
  "$MODDIR/bin/altdb" daemon 9>&- >"$STATE/service.log" 2>&1 &
  PID=$!
  while kill -0 "$PID" 2>/dev/null; do
    check_stop
    do_native_req
    sleep 1
  done
  wait "$PID"
  RESULT=$?
  PID=
  # The daemon also locks independently to cover manual CLI starts.
  case "$RESULT" in
    0|73) exit 0 ;;
  esac
  NOW=$(date +%s)
  do_native_req
  [ $((NOW - START)) -ge 60 ] && DELAY=1
  REMAINING=$DELAY
  while [ "$REMAINING" -gt 0 ]; do
    check_stop
    sleep 1
    REMAINING=$((REMAINING - 1))
  done
  DELAY=$((DELAY * 2))
  [ "$DELAY" -gt 60 ] && DELAY=60
done
