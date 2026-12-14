#!/system/bin/sh
# Magisk late_start service. Never hold up boot while waiting for networking.
MODDIR=${0%/*}
(
    until [ "$(getprop sys.boot_completed)" = 1 ]; do sleep 3; done
    /system/bin/sh "$MODDIR/ctl.sh" auto
) </dev/null >/dev/null 2>&1 &
