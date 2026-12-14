# Sourced by Magisk's module installer.
[ "$BOOTMODE" = true ] || abort "Install this archive in the Magisk app."
[ "$API" -ge 28 ] || abort "Android 9 or later is required."
[ "$ARCH" = "@ARCH@" ] || abort "Wrong architecture. This package is for @ARCH@, device reports $ARCH."
ui_print "- sb-easy Lite v@VERSION@ for @ARCH@"
set_perm_recursive "$MODPATH" 0 0 0755 0644
for file in bin/sb-easy-lite bin/sing-box bin/network.sh service.sh ctl.sh uninstall.sh; do
    [ -s "$MODPATH/$file" ] || abort "Missing $file"
    set_perm "$MODPATH/$file" 0 0 0755
done
"$MODPATH/bin/sb-easy-lite" version >/dev/null || abort "Lite cannot run on this Android build."
"$MODPATH/bin/sing-box" version >/dev/null || abort "The bundled engine cannot run on this Android build."
ui_print "- Reboot once, then use device.py to enroll the gateway."
ui_print "- State stays in /data/adb/sb-easy-lite. Uninstall preserves it."
