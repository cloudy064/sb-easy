#!/system/bin/sh
# Keep credentials, offline snapshots and rollback slots in their private
# directory. Do not mark the next installation as paused.
MODDIR=${0%/*}
if [ -f "$MODDIR/ctl.sh" ]; then
    /system/bin/sh "$MODDIR/ctl.sh" uninstall
fi
