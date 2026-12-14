#!/system/bin/sh
# The C launcher calls this script from the private state directory. No
# OUTPUT hooks, global flushes, netd, tethering restarts or sysctl writes.
set -eu
set -f
umask 077
action=${1:?}; mode=${2:?}; failure=${3:?}
shift 3
interfaces="$*"
table=20952
pref=9052
mark=0x20000000/0x20000000
tun=sblite0
boot=$(cat /proc/sys/kernel/random/boot_id 2>/dev/null || true)
if [ -n "$boot" ] && [ -f network.boot ] && [ "$(cat network.boot)" != "$boot" ]; then
    # Rules from an earlier kernel cannot be ours on this boot.
    rm -f network.active network.tun network.boot
fi
validate() {
    case "$mode" in tun|tproxy) ;; *) return 1 ;; esac
    case "$failure" in open|closed) ;; *) return 1 ;; esac
    [ -n "$interfaces" ] || return 1
    for dev in $interfaces; do
        case "$dev" in lo|sblite0|[!a-zA-Z]*|*[!a-zA-Z0-9_.-]*) return 1 ;; esac
        [ "${#dev}" -le 15 ] || return 1
    done
}
family() {
    af="$1"
    if [ "$af" = -4 ]; then
        xt=iptables; dns=198.18.122.2; local_ip=127.0.0.1
        special="0.0.0.0/8 127.0.0.0/8 169.254.0.0/16 224.0.0.0/4 255.255.255.255/32"
    else
        xt=ip6tables; dns=fd73:6265:6173:7900::2; local_ip=::1
        special="::1/128 fe80::/10 ff00::/8"
    fi
}
ipt() { "$xt" -w 2 -t "$@"; }
exists() { ipt "$1" -S "$2" >/dev/null 2>&1; }
remove() {
    tab="$1"; chain="$2"; shift 2
    if ipt "$tab" -C "$chain" "$@" 2>/dev/null; then
        ipt "$tab" -D "$chain" "$@" || failed=1
    fi
}
drop_chain() {
    if exists "$1" "$2"; then
        ipt "$1" -F "$2" || failed=1
        ipt "$1" -X "$2" || failed=1
    fi
}
policy() {
    if [ "$mode" = tun ]; then
        ip "$af" rule "$1" pref "$pref" iif "$dev" lookup "$table"
    else
        ip "$af" rule "$1" pref "$pref" iif "$dev" fwmark "$mark" lookup "$table"
    fi
}
has_policy() {
    lines=$(ip "$af" rule show | grep -F "iif $dev " | grep "^$pref:" | grep -E "lookup $table( |$)") || return 1
    if [ "$mode" = tun ]; then
        case "$lines" in *fwmark*) return 1 ;; esac
    else
        case "$lines" in *"fwmark $mark "*) ;; *) return 1 ;; esac
    fi
}
route_present() {
    if [ "$mode" = tun ]; then
        ip "$af" route show table "$table" 2>/dev/null | grep -q "^default dev $tun"
    else
        ip "$af" route show table "$table" 2>/dev/null | grep -q '^local default dev lo'
    fi
}
# sing-tun 0.9 installs an IPv6 oif rule even when auto_route is disabled.
# A SIGKILL leaves it detached. Only clean up our own recorded instance.
clean_detached() {
    if [ -f network.tun ]; then
        if ip -6 rule show | grep -q 'oif sblite0 .*detached.*lookup 20953'; then
            ip -6 rule del oif sblite0 lookup 20953 || return 1
        fi
        rm -f network.tun
    fi
}
clear_one() {
    ipt filter -S >/dev/null || return 1
    if [ "$mode" = tun ]; then ipt nat -S >/dev/null; else ipt mangle -S >/dev/null; fi
    for dev in $interfaces; do
        if [ "$mode" = tun ]; then
            remove nat PREROUTING -i "$dev" -j SBL_DNS
            remove filter FORWARD -i "$tun" -o "$dev" -j ACCEPT
        else
            remove mangle PREROUTING -i "$dev" -j SBL_TPROXY
            remove filter INPUT -i "$dev" -m mark --mark "$mark" -j ACCEPT
        fi
        if has_policy; then policy del || failed=1; fi
    done
    if [ "$mode" = tun ]; then
        remove nat POSTROUTING -o "$tun" -j ACCEPT
        drop_chain nat SBL_DNS
        if route_present; then ip "$af" route del default dev "$tun" table "$table" || failed=1; fi
    else
        drop_chain mangle SBL_TPROXY
        if route_present; then ip "$af" route del local default dev lo table "$table" || failed=1; fi
    fi
    for dev in $interfaces; do remove filter FORWARD -i "$dev" -j SBL_GUARD; done
    drop_chain filter SBL_GUARD
}
down() {
    clean_detached || return 1
    [ -f network.active ] || return 0
    read -r mode failure interfaces < network.active
    validate || return 1
    failed=0
    for family_arg in -4 -6; do family "$family_arg"; clear_one; done
    [ "$failed" = 0 ] || return 1
    rm -f network.active network.boot
}
case "$action" in
    prepare)
        validate
        if ip link show "$tun" >/dev/null 2>&1; then exit 1; fi
        clean_detached
        if ip -6 rule show | grep -q 'lookup 20953'; then exit 1; fi
        printf '%s\n' "$boot" >network.boot
        : >network.tun
        exit ;;
    down) down; exit ;;
    check|up) ;;
    *) exit 2 ;;
esac
if [ "$mode" = mixed ]; then down; exit; fi
validate
if [ "$mode" = tun ]; then
    ip link show "$tun" >/dev/null
    [ "$(cat /proc/sys/net/ipv4/ip_forward)" = 1 ] || exit 1
    [ "$(cat /proc/sys/net/ipv6/conf/all/forwarding)" = 1 ] || exit 1
fi
preflight() {
    ipt filter -S >/dev/null
    if [ "$mode" = tun ]; then ipt nat -S >/dev/null; else ipt mangle -S >/dev/null; fi
    if exists filter SBL_GUARD || exists mangle SBL_TPROXY || exists nat SBL_DNS ||
       ip "$af" rule show | grep -q "^$pref:" ||
       [ -n "$(ip "$af" route show table "$table" 2>/dev/null || true)" ]; then
        echo "Lite policy number, route table or chain already in use" >&2
        return 1
    fi
    if [ "$mode" = tun ] && ipt nat -C POSTROUTING -o "$tun" -j ACCEPT 2>/dev/null; then return 1; fi
    for dev in $interfaces; do
        if [ "$mode" = tun ]; then
            if ipt filter -C FORWARD -i "$tun" -o "$dev" -j ACCEPT 2>/dev/null; then return 1; fi
        elif ipt filter -C INPUT -i "$dev" -m mark --mark "$mark" -j ACCEPT 2>/dev/null; then return 1
        fi
    done
}
# Repair a missing entry in place. Never tear down a working guard to repair
# an unrelated route after an Android netd or tethering restart.
chain_start() {
    tab="$1"; chain="$2"; position=0
    if ! exists "$tab" "$chain"; then
        [ "$action" = up ] || exit 1
        ipt "$tab" -N "$chain"
    fi
}
entry() {
    position=$((position+1))
    if ! ipt "$tab" -C "$chain" "$@" 2>/dev/null; then
        [ "$action" = up ] || exit 1
        ipt "$tab" -I "$chain" "$position" "$@"
    fi
}
hook() {
    tab="$1"; chain="$2"; position=0; shift 2
    entry "$@"
}
sync_one() {
    chain_start filter SBL_GUARD
    for net in $special; do entry -d "$net" -j RETURN; done
    if [ "$mode" = tun ]; then entry -o "$tun" -j ACCEPT; fi
    if [ "$failure" = closed ]; then entry -j DROP; fi
    for dev in $interfaces; do hook filter FORWARD -i "$dev" -j SBL_GUARD; done
    if ! route_present; then
        [ "$action" = up ] || exit 1
        if [ "$mode" = tun ]; then
            ip "$af" route add default dev "$tun" table "$table"
        else
            ip "$af" route add local default dev lo table "$table"
        fi
    fi
    if [ "$mode" = tun ]; then
        chain_start nat SBL_DNS
        for proto in tcp udp; do entry -p "$proto" --dport 53 -j DNAT --to-destination "$dns"; done
        hook nat POSTROUTING -o "$tun" -j ACCEPT
    else
        chain_start mangle SBL_TPROXY
        for net in $special; do entry -d "$net" -j RETURN; done
        entry -p udp --dport 67:68 -j RETURN
        entry -p udp --dport 546:547 -j RETURN
        for proto in tcp udp; do
            entry -p "$proto" --dport 53 -j TPROXY --on-ip "$local_ip" --on-port 17891 --tproxy-mark "$mark"
        done
        entry -m addrtype --dst-type LOCAL -j RETURN
        for proto in tcp udp; do
            entry -p "$proto" -j TPROXY --on-ip "$local_ip" --on-port 17891 --tproxy-mark "$mark"
        done
    fi
    for dev in $interfaces; do
        if ! has_policy; then
            [ "$action" = up ] || exit 1
            policy add
        fi
        if [ "$mode" = tun ]; then
            hook filter FORWARD -i "$tun" -o "$dev" -j ACCEPT
            hook nat PREROUTING -i "$dev" -j SBL_DNS
        else
            hook filter INPUT -i "$dev" -m mark --mark "$mark" -j ACCEPT
            hook mangle PREROUTING -i "$dev" -j SBL_TPROXY
        fi
    done
}
wanted="$mode $failure $interfaces"
if [ -f network.active ] && [ "$(cat network.active)" != "$wanted" ]; then
    [ "$action" = up ] || exit 1
    (down)
    if [ "$mode" = tun ]; then : >network.tun; fi
fi
if [ ! -f network.active ]; then
    [ "$action" = up ] || exit 1
    for family_arg in -4 -6; do family "$family_arg"; preflight; done
    printf '%s\n' "$boot" >network.boot
    printf '%s\n' "$wanted" >network.pending
    mv network.pending network.active
    trap 'down' EXIT
    trap 'exit 1' HUP INT TERM
fi
for family_arg in -4 -6; do family "$family_arg"; sync_one; done
trap - EXIT HUP INT TERM
