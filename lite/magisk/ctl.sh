#!/system/bin/sh
# No shell evaluation of options, registration data or center responses.
set -eu
umask 077
MODDIR=$(cd "${0%/*}" && pwd)
STATE=/data/adb/sb-easy-lite
BIN=$MODDIR/bin/sb-easy-lite
[ "$(id -u)" = 0 ] || { echo 'Run as root' >&2; exit 1; }
[ ! -L "$STATE" ] || exit 1
mkdir -p "$STATE"
chmod 0700 "$STATE"
lite() { "$BIN" "$1" --state "$STATE"; }
enabled() { [ ! -e "$MODDIR/disable" ] && [ ! -e "$MODDIR/remove" ] && [ ! -f "$STATE/paused" ]; }
watch_service() {
    # The C launcher supervises engine/worker restarts itself. This shell
    # only wakes up if Android kills the launcher or it exits unexpectedly.
    attempts=0
    while enabled; do
        start_time=$(date +%s)
        rc=0
        lite run || rc=$?
        [ "$rc" != 0 ] && [ "$rc" != 64 ] || break
        if ! enabled || lite status >/dev/null 2>&1; then break; fi
        if [ $(($(date +%s)-start_time)) -gt 60 ]; then attempts=0; fi
        attempts=$((attempts+1))
        [ "$attempts" -le 4 ] || break
        sleep 3
    done
}
start_service() {
    enabled || { echo "Module is disabled or paused" >&2; return 1; }
    if lite status >/dev/null 2>&1; then return 0; fi
    nohup /system/bin/sh "$MODDIR/ctl.sh" watch </dev/null >/dev/null 2>&1 &
    child=$!
    for attempt in 1 2 3 4 5; do
        sleep 1
        if lite status >/dev/null 2>&1; then return 0; fi
        kill -0 "$child" 2>/dev/null || break
    done
    echo "Cannot start Lite. Check events.log in the private state directory." >&2
    return 1
}
stop_service() {
    : >"$STATE/paused"
    lite stop
    lite cleanup
}
case "${1:-status}" in
    auto) if enabled; then start_service; fi ;;
    watch) watch_service ;;
    start) rm -f "$STATE/paused"; start_service ;;
    stop) stop_service ;;
    uninstall) stop_service; rm -f "$STATE/paused" ;;
    restart) stop_service; rm -f "$STATE/paused"; start_service ;;
    rollback)
        stop_service
        rc=0
        lite rollback || rc=$?
        rm -f "$STATE/paused"
        start_service
        if [ "$rc" != 0 ]; then echo "No usable previous release." >&2; exit "$rc"; fi ;;
    refresh|check|status) lite "$1" ;;
    version) "$BIN" version ;;
    *) echo 'Usage: ctl.sh start|stop|restart|status|refresh|check|rollback|version' >&2; exit 2 ;;
esac
