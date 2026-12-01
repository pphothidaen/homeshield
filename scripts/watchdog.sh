#!/bin/sh
# HomeShield Resident Watchdog & Transparent DNS Interceptor

# Ignore SIGHUP before exec so the Rust daemon inherits SIG_IGN when launched without nohup
trap '' HUP
# Delegate to Rust embedded daemon if installed (unless explicitly disabled)
if [ -x /userconfig/homeshield-daemon ] && [ "${HS_FORCE_SHELL:-0}" != "1" ]; then
    exec /userconfig/homeshield-daemon daemon
fi

trap '' HUP TERM

load_conf() {
    conf_file="$1"
    [ -f "$conf_file" ] || return 0
    cr=$(printf '\r')
    tab=$(printf '\t')
    sp_hash=" #"
    tab_hash="${tab}#"
    while IFS= read -r line || [ -n "$line" ]; do
        line="${line%"$cr"}"
        while :; do
            case "$line" in
                " "*|"$tab"*) line="${line#?}" ;;
                *) break ;;
            esac
        done
        while :; do
            case "$line" in
                *" "|*"$tab") line="${line%?}" ;;
                *) break ;;
            esac
        done
        case "$line" in
            ""|\#*) continue ;;
            *=*) ;;
            *) continue ;;
        esac
        key="${line%%=*}"
        val="${line#*=}"
        while :; do
            case "$key" in
                *" "|*"$tab") key="${key%?}" ;;
                *) break ;;
            esac
        done
        tval="$val"
        while :; do
            case "$tval" in
                " "*|"$tab"*) tval="${tval#?}" ;;
                *) break ;;
            esac
        done
        case "$tval" in
            \"*)
                rest="${tval#\"}"
                case "$rest" in
                    *\"*)
                        after="${rest#*\"}"
                        while :; do
                            case "$after" in
                                " "*|"$tab"*) after="${after#?}" ;;
                                *) break ;;
                            esac
                        done
                        case "$after" in
                            ""|\#*) val="${rest%%\"*}" ;;
                            *) val="$tval" ;;
                        esac
                        ;;
                    *) val="$tval" ;;
                esac
                ;;
            \'*)
                rest="${tval#\'}"
                case "$rest" in
                    *\'*)
                        after="${rest#*\'}"
                        while :; do
                            case "$after" in
                                " "*|"$tab"*) after="${after#?}" ;;
                                *) break ;;
                            esac
                        done
                        case "$after" in
                            ""|\#*) val="${rest%%\'*}" ;;
                            *) val="$tval" ;;
                        esac
                        ;;
                    *) val="$tval" ;;
                esac
                ;;
            *)
                while :; do
                    case "$val" in
                        *"$sp_hash"*) val="${val%%"$sp_hash"*}" ;;
                        *"$tab_hash"*) val="${val%%"$tab_hash"*}" ;;
                        *) break ;;
                    esac
                done
                while :; do
                    case "$val" in
                        " "*|"$tab"*) val="${val#?}" ;;
                        *) break ;;
                    esac
                done
                while :; do
                    case "$val" in
                        *" "|*"$tab") val="${val%?}" ;;
                        *) break ;;
                    esac
                done
                ;;
        esac
        # Allowlist all documented adblock.conf keys (some are consumed by adblock.sh)
        # shellcheck disable=SC2034
        case "$key" in
            PRIMARY_CDN_URL) PRIMARY_CDN_URL="$val" ;;
            BLOCKLIST_URLS) BLOCKLIST_URLS="$val" ;;
            BLOCKLIST_URL) BLOCKLIST_URL="$val" ;;
            UPDATE_INTERVAL_SECONDS) UPDATE_INTERVAL_SECONDS="$val" ;;
            WHITELIST_FILE) WHITELIST_FILE="$val" ;;
            BACKUP_FILE) BACKUP_FILE="$val" ;;
            LAST_UPDATE_FILE) LAST_UPDATE_FILE="$val" ;;
            LAST_EPOCH_FILE) LAST_EPOCH_FILE="$val" ;;
            PAUSED_FILE) PAUSED_FILE="$val" ;;
            BLOCK_DOT) BLOCK_DOT="$val" ;;
            BLOCK_CANARY_DOH) BLOCK_CANARY_DOH="$val" ;;
            BLOCK_APPLE_PRIVATE_RELAY) BLOCK_APPLE_PRIVATE_RELAY="$val" ;;
            LAN_BRIDGE_IFACE) LAN_BRIDGE_IFACE="$val" ;;
            TLS_VERIFY) TLS_VERIFY="$val" ;;
            ENABLE_TTY_DISPLAY_HOOK) ENABLE_TTY_DISPLAY_HOOK="$val" ;;
            ENABLE_LEGACY_SUBNET_BRIDGE) ENABLE_LEGACY_SUBNET_BRIDGE="$val" ;;
        esac
    done < "$conf_file"
}

CONF="${CONF:-/userconfig/adblock.conf}"
load_conf "$CONF"
BACKUP_FILE="${BACKUP_FILE:-/userconfig/adblock.hosts}"
PAUSED_FILE="${PAUSED_FILE:-/var/tmp/adblock.paused}"
LAN_BRIDGE_IFACE="${LAN_BRIDGE_IFACE:-br0}"
case "$LAN_BRIDGE_IFACE" in
    ""|"."|".."|-*|*[!A-Za-z0-9_.:-]*)
        LAN_BRIDGE_IFACE="br0"
        ;;
    *)
        if [ "${#LAN_BRIDGE_IFACE}" -gt 15 ]; then
            LAN_BRIDGE_IFACE="br0"
        fi
        ;;
esac
BLOCK_DOT="${BLOCK_DOT:-1}"
ENABLE_TTY_DISPLAY_HOOK="${ENABLE_TTY_DISPLAY_HOOK:-0}"
ENABLE_LEGACY_SUBNET_BRIDGE="${ENABLE_LEGACY_SUBNET_BRIDGE:-0}"

while true; do
    # Opt-in display power management hook (only if enabled and char device /dev/ttyACM0 exists)
    if [ "$ENABLE_TTY_DISPLAY_HOOK" = "1" ] && [ -c /dev/ttyACM0 ] && ! grep -q -E ":1D97 [0-9A-Fa-f]+:[0-9A-Fa-f]+ 01 " /proc/net/tcp 2>/dev/null; then
        (printf '\0\0\0\0\0\154' > /dev/ttyACM0) 2>/dev/null
    fi

    # Opt-in legacy subnet bridge & NAT masquerade rules
    if [ "$ENABLE_LEGACY_SUBNET_BRIDGE" = "1" ]; then
        if ! ip addr show dev "$LAN_BRIDGE_IFACE" 2>/dev/null | grep -q "192.168.168.1"; then
            ip addr add 192.168.168.1/24 dev "$LAN_BRIDGE_IFACE" 2>/dev/null
        fi
        if ! ip route show table 250 2>/dev/null | grep -q "192.168.168.0"; then
            ip route add 192.168.168.0/24 dev "$LAN_BRIDGE_IFACE" table 250 2>/dev/null
        fi
        if [ "$(cat /proc/sys/net/ipv4/ip_forward 2>/dev/null)" != "1" ]; then
            echo 1 > /proc/sys/net/ipv4/ip_forward 2>/dev/null
        fi
        if [ "$(cat "/sys/class/net/${LAN_BRIDGE_IFACE}/brif/wlan0/hairpin_mode" 2>/dev/null)" != "1" ]; then
            echo 1 > "/sys/class/net/${LAN_BRIDGE_IFACE}/brif/wlan0/hairpin_mode" 2>/dev/null
        fi
        if ! iptables -t nat -C POSTROUTING -o "$LAN_BRIDGE_IFACE" -s 192.168.1.0/24 -d 192.168.168.0/24 -j MASQUERADE 2>/dev/null; then
            iptables -t nat -I POSTROUTING 1 -o "$LAN_BRIDGE_IFACE" -s 192.168.1.0/24 -d 192.168.168.0/24 -j MASQUERADE 2>/dev/null
        fi
        if ! iptables -t nat -C POSTROUTING -o "$LAN_BRIDGE_IFACE" -s 192.168.168.0/24 -d 192.168.1.0/24 -j MASQUERADE 2>/dev/null; then
            iptables -t nat -I POSTROUTING 1 -o "$LAN_BRIDGE_IFACE" -s 192.168.168.0/24 -d 192.168.1.0/24 -j MASQUERADE 2>/dev/null
        fi
    fi

    # Transparent DNS Interception (Capture LAN DNS port 53 only when dnsmasq is alive; fail open otherwise)
    # shellcheck disable=SC2009
    if pidof dnsmasq >/dev/null 2>&1 || ps | grep '[d]nsmasq' >/dev/null 2>&1; then
        if ! iptables -t nat -C PREROUTING -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; then
            iptables -t nat -I PREROUTING 1 -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null
        fi
        if ! iptables -t nat -C PREROUTING -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; then
            iptables -t nat -I PREROUTING 1 -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null
        fi

        # Anti-Bypass: Reject external IPv6 DNS (ISP RDNSS/external port 53) & DoT/DoQ (port 853 TCP+UDP IPv4+IPv6)
        if ! ip6tables -C FORWARD -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REJECT 2>/dev/null; then
            ip6tables -I FORWARD 1 -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REJECT 2>/dev/null
        fi
        if ! ip6tables -C FORWARD -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REJECT 2>/dev/null; then
            ip6tables -I FORWARD 1 -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REJECT 2>/dev/null
        fi
        if [ "$BLOCK_DOT" = "1" ]; then
            if ! iptables -C FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; then
                iptables -I FORWARD 1 -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null
            fi
            if ! ip6tables -C FORWARD -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null; then
                ip6tables -I FORWARD 1 -p tcp --dport 853 -j REJECT --reject-with tcp-reset 2>/dev/null
            fi
            if ! iptables -C FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; then
                iptables -I FORWARD 1 -p udp --dport 853 -j REJECT 2>/dev/null
            fi
            if ! ip6tables -C FORWARD -p udp --dport 853 -j REJECT 2>/dev/null; then
                ip6tables -I FORWARD 1 -p udp --dport 853 -j REJECT 2>/dev/null
            fi
        fi
    else
        while iptables -t nat -D PREROUTING -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done
        while iptables -t nat -D PREROUTING -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REDIRECT --to-ports 53 2>/dev/null; do :; done
        while ip6tables -D FORWARD -i "$LAN_BRIDGE_IFACE" -p udp --dport 53 -j REJECT 2>/dev/null; do :; done
        while ip6tables -D FORWARD -i "$LAN_BRIDGE_IFACE" -p tcp --dport 53 -j REJECT 2>/dev/null; do :; done
    fi

    # Ensure Adblock is loaded into RAM and /var/tmp/hosts is not wiped by firmware
    if [ ! -f "$PAUSED_FILE" ] && [ -s "$BACKUP_FILE" ]; then
        if [ ! -s /var/tmp/adblock.hosts ] || ! grep -q "^0\.0\.0\.0 " /var/tmp/hosts 2>/dev/null; then
            /userconfig/adblock.sh start >/dev/null 2>&1
        fi
    fi

    # Ensure Autonomous Adblock ticker loop is running in background
    # BusyBox ash lacks pgrep on some embedded routers
    # shellcheck disable=SC2009
    if ! ps | grep "adblock.sh loop" | grep -v grep >/dev/null 2>&1; then
        if [ -f /userconfig/adblock.sh ] && [ ! -f "$PAUSED_FILE" ]; then
            /userconfig/adblock.sh loop </dev/null >/dev/null 2>&1 &
        fi
    fi

    sleep 5
done
