#!/system/bin/sh
ui_print "- altdb: Android 11+ / ARM64 / KernelSU 3.2.5+ or Magisk 28.0+"
if [ "$KSU" = true ]; then
  ALTDB_PLATFORM=ksu
  case "$KSU_VER_CODE" in
    ''|*[!0-9]*) abort "Cannot determine KernelSU Manager version" ;;
  esac
  [ "$KSU_VER_CODE" -ge 32525 ] || abort "Update KernelSU Manager to v3.2.5 / 32525 or later"
else
  ALTDB_PLATFORM=magisk
  case "$MAGISK_VER_CODE" in
    ''|*[!0-9]*) abort "Cannot determine Magisk version" ;;
  esac
  [ "$MAGISK_VER_CODE" -ge 28000 ] || abort "Update Magisk to v28.0 / 28000 or later"
fi
[ "$(getprop ro.product.cpu.abi)" = arm64-v8a ] || abort "ARM64 is required"
[ "$(getprop ro.build.version.sdk)" -ge 30 ] || abort "Android 11+ is required"

set_perm "$MODPATH/bin/altdb" 0 0 0755
"$MODPATH/bin/altdb" doctor || abort "Root environment / escalation isolation check failed"
set_perm "$MODPATH/post-fs-data.sh" 0 0 0755
set_perm "$MODPATH/watchdog.sh" 0 0 0755
set_perm "$MODPATH/action.sh" 0 0 0755
set_perm "$MODPATH/uninstall.sh" 0 0 0755

if [ "$ALTDB_PLATFORM" = magisk ]; then
  cp "$MODPATH/sepolicy.magisk.rule" "$MODPATH/sepolicy.rule" || abort "Cannot install Magisk SELinux rules"
  set_perm "$MODPATH/sepolicy.rule" 0 0 0644
  set_perm "$MODPATH/service.sh" 0 0 0755
  rm -f "$MODPATH/sepolicy.magisk.rule" "$MODPATH/hotinstall.sh" \
    "$MODPATH/emulated-soft-reboot.sh"
  ui_print "- Platform: Magisk (SELinux + seccomp isolation)"
else
  set_perm "$MODPATH/emulated-soft-reboot.sh" 0 0 0755
  set_perm "$MODPATH/hotinstall.sh" 0 0 0755
  rm -f "$MODPATH/sepolicy.magisk.rule" "$MODPATH/service.sh"
  ui_print "- Platform: KernelSU (KSU_NO_NEW_PRIVS isolation)"
  if [ "$KSU_HAS_HOT_INSTALL" = true ]; then
    export MODULE_HOT_INSTALL_REQUEST=true
    export MODULE_HOT_RUN_SCRIPT=hotinstall.sh
    ui_print "- Requesting hot installation; altdb will restart after installation"
  fi
  # KernelSU assigns the WebUI directory's permissions and context.
fi
ui_print "- Defaults: TCP; random port; adb root disabled"
ui_print "- Open the module WebUI (KernelSU) or use altdb ctl (Magisk) to pair a computer"
