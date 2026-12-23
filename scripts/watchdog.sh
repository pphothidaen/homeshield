#!/bin/sh
# HomeShield Resident Watchdog & Transparent DNS Interceptor

# Ignore SIGHUP before launching the Rust daemon so it inherits SIG_IGN when started without nohup
trap '' HUP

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
            AUTO_REBOOT) AUTO_REBOOT="$val" ;;
            DRY_RUN) DRY_RUN="$val" ;;
            MEM_GUARD_LOW_KB) MEM_GUARD_LOW_KB="$val" ;;
            MEM_GUARD_RECOVER_KB) MEM_GUARD_RECOVER_KB="$val" ;;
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
AUTO_REBOOT="${AUTO_REBOOT:-0}"
DRY_RUN="${DRY_RUN:-0}"
MEM_GUARD_LOW_KB="${MEM_GUARD_LOW_KB:-20000}"
case "$MEM_GUARD_LOW_KB" in
    ''|*[!0-9]*) MEM_GUARD_LOW_KB=20000 ;;
esac
MEM_GUARD_RECOVER_KB="${MEM_GUARD_RECOVER_KB:-30000}"
case "$MEM_GUARD_RECOVER_KB" in
    ''|*[!0-9]*) MEM_GUARD_RECOVER_KB=30000 ;;
esac
if [ "$MEM_GUARD_RECOVER_KB" -lt "$MEM_GUARD_LOW_KB" ]; then
    MEM_GUARD_RECOVER_KB="$MEM_GUARD_LOW_KB"
fi
KILL_SWITCH_FILE="${KILL_SWITCH_FILE:-/userconfig/homeshield.disable}"
FORENSICS_DIR="${FORENSICS_DIR:-/var/tmp/hs-forensics}"
SYSTEM_HOSTS_FILE="${SYSTEM_HOSTS_FILE:-/var/tmp/hosts}"
BASE_HOSTS_FILE="${BASE_HOSTS_FILE:-/var/tmp/hosts.base}"
RAM_HOSTS_FILE="${RAM_HOSTS_FILE:-/var/tmp/adblock.hosts}"
ADBLOCK_SH="${ADBLOCK_SH:-/userconfig/adblock.sh}"

DECEIVE_CONF="${DECEIVE_CONF:-/var/tmp/deceive.conf}"
HEAL_LOG_FILE="${HEAL_LOG_FILE:-/var/tmp/homeshield-heal.log}"
HEAL_DETECT_COUNT_FILE="${HEAL_DETECT_COUNT_FILE:-/var/tmp/homeshield-deceive.count}"
HEAL_FAIL_COUNT_FILE="${HEAL_FAIL_COUNT_FILE:-/var/tmp/homeshield-heal-fail.count}"
LAST_AUTOREBOOT_FILE="${LAST_AUTOREBOOT_FILE:-/userconfig/homeshield.last_autoreboot}"
HEAL_SETTLE_SECONDS="${HEAL_SETTLE_SECONDS:-1}"
HEAL_TICK="${HEAL_TICK:-0}"

MEM_LOG_FILE="${MEM_LOG_FILE:-/var/tmp/hs-mem.log}"
MEM_GUARD_FLAG="${MEM_GUARD_FLAG:-/var/tmp/hs-mem-guard.active}"
PROC_MEMINFO_FILE="${PROC_MEMINFO_FILE:-/proc/meminfo}"
PROC_IP_FORWARD_FILE="${PROC_IP_FORWARD_FILE:-/proc/sys/net/ipv4/ip_forward}"
PROC_LAN_IP_FORWARD_FILE="${PROC_LAN_IP_FORWARD_FILE:-/proc/sys/net/ipv4/conf/${LAN_BRIDGE_IFACE}/forwarding}"
TMPFS_CHECK_PATH="${TMPFS_CHECK_PATH:-/var/tmp}"
LAST_EPOCH_FILE="${LAST_EPOCH_FILE:-/userconfig/adblock.last_update_epoch}"
STALE_WARN_EPOCH_FILE="${STALE_WARN_EPOCH_FILE:-/var/tmp/hs-stale-warn.epoch}"
MEM_TICK="${MEM_TICK:-0}"

_trim_log_file() {
    _log_file="$1"
    _max_lines="$2"
    _line_cnt=$(awk 'END { print NR+0 }' "$_log_file" 2>/dev/null)
    if [ "${_line_cnt:-0}" -gt "$_max_lines" ]; then
        _log_tmp="${_log_file}.tmp.$$"
        if awk -v total="$_line_cnt" -v keep="$_max_lines" 'NR > (total - keep)' "$_log_file" > "$_log_tmp" 2>/dev/null; then
            mv -f "$_log_tmp" "$_log_file" 2>/dev/null || rm -f "$_log_tmp"
        else
            rm -f "$_log_tmp"
        fi
    fi
}

_add() {
    awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN{printf "%d\n", a + b}'
}

_sub() {
    awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN{printf "%d\n", a - b}'
}

heal_log() {
    _msg="$1"
    _ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date 2>/dev/null || echo "unknown")
    printf '%s %s\n' "$_ts" "$_msg" >> "$HEAL_LOG_FILE" 2>/dev/null
    _trim_log_file "$HEAL_LOG_FILE" 200
}

# G1: Delegate to Rust embedded daemon with crash rate-limited respawn (3 crashes in 60s -> shell fallback)
HOMESHIELD_DAEMON_BIN="${HOMESHIELD_DAEMON_BIN:-/userconfig/homeshield-daemon}"
DAEMON_RESPAWN_SLEEP="${DAEMON_RESPAWN_SLEEP:-1}"
if [ -x "$HOMESHIELD_DAEMON_BIN" ] && [ "${HS_FORCE_SHELL:-0}" != "1" ] && [ ! -e "$KILL_SWITCH_FILE" ]; then
    _crash_t1=""
    _crash_t2=""
    while :; do
        if [ -e "$KILL_SWITCH_FILE" ]; then
            heal_log "Kill switch detected ($KILL_SWITCH_FILE); stopping daemon supervisor"
            break
        fi
        "$HOMESHIELD_DAEMON_BIN" daemon
        _daemon_rc=$?
        if [ "$_daemon_rc" -eq 0 ]; then
            exit 0
        fi
        if [ -e "$KILL_SWITCH_FILE" ]; then
            heal_log "Kill switch detected ($KILL_SWITCH_FILE) after daemon exit (${_daemon_rc}); stopping daemon supervisor"
            break
        fi
        _crash_now=$(date +%s 2>/dev/null)
        case "$_crash_now" in
            ''|*[!0-9]*) _crash_now=0 ;;
        esac
        heal_log "homeshield-daemon exited with status ${_daemon_rc}"
        if [ -n "$_crash_t2" ] && [ "$_crash_now" -lt "$_crash_t2" ]; then
            _crash_t1=""
        fi
        if [ -n "$_crash_t1" ] && [ "$_crash_now" -ge "$_crash_t1" ] && [ "$(_sub "$_crash_now" "$_crash_t1")" -le 60 ]; then
            heal_log "homeshield-daemon crashed 3 times within 60s; falling back to shell watchdog loop"
            break
        fi
        _crash_t1="$_crash_t2"
        _crash_t2="$_crash_now"
        if [ "$DAEMON_RESPAWN_SLEEP" -gt 0 ] 2>/dev/null; then
            sleep "$DAEMON_RESPAWN_SLEEP"
        fi
    done
fi

trap '' HUP TERM

_read_uint_file() {
    _f="$1"
    _v=0
    if [ -f "$_f" ] && IFS= read -r _v < "$_f" 2>/dev/null; then
        case "$_v" in
            ''|*[!0-9]*) _v=0 ;;
        esac
    else
        _v=0
    fi
    printf '%s' "$_v"
}

_write_uint_file() {
    _f="$1"
    _v="$2"
    if [ "$_v" -le 0 ] 2>/dev/null; then
        rm -f "$_f" 2>/dev/null
        return 0
    fi
    _t="${_f}.tmp.$$"
    if printf '%s\n' "$_v" > "$_t" 2>/dev/null; then
        mv -f "$_t" "$_f" 2>/dev/null || rm -f "$_t"
    else
        rm -f "$_t"
    fi
}

is_wan_up() {
    _wan_route=0
    if ip route 2>/dev/null | grep -q "^default .*ppp0"; then
        _wan_route=1
    elif route -n 2>/dev/null | grep -q "^0\.0\.0\.0 .*ppp0"; then
        _wan_route=1
    fi
    [ "$_wan_route" -eq 1 ] || return 1
    ping -c 1 -T 2 8.8.8.8 >/dev/null 2>&1
}

is_ip_forward_disabled() {
    if [ -r "$PROC_IP_FORWARD_FILE" ] && awk '
        { gsub(/^[ \t]+|[ \t\r]+$/, "", $0); val = $0; exit }
        END { exit !(val == "0") }
    ' "$PROC_IP_FORWARD_FILE" 2>/dev/null; then
        return 0
    fi
    [ -r "$PROC_LAN_IP_FORWARD_FILE" ] && awk '
        { gsub(/^[ \t]+|[ \t\r]+$/, "", $0); val = $0; exit }
        END { exit !(val == "0") }
    ' "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null
}

_extract_deceive_dnat_line_numbers() {
    awk '
        {
            sub(/\r$/, "");
            if ($0 ~ /^[ \t]+/ && prev != "") {
                sub(/^[ \t]+/, "");
                prev = prev " " $0;
                next;
            }
            if (prev != "") print prev;
            prev = $0;
        }
        END { if (prev != "") print prev; }
    ' | awk '
        BEGIN { n = 0 }
        /^[0-9]+[ \t]+DNAT[ \t]/ && (/(to:192\.168\.1\.1([: \t]|$)|--to-destination[= ]192\.168\.1\.1([: \t]|$))/) && (/(dpt:|--dport )(53|80|443)([ \t]|$)/) {
            nums[++n] = $1;
        }
        END { for (i = n; i >= 1; i--) print nums[i]; }
    '
}

has_deceive_dnat_rules() {
    _nat_s=$(iptables -t nat -S PREROUTING 2>/dev/null)
    if [ -n "$_nat_s" ]; then
        printf '%s\n' "$_nat_s" | awk '
            /^-A PREROUTING / && /(^| )-j DNAT( |$)/ && /(^| )--to-destination[= ]192\.168\.1\.1([: ]|$)/ && /(^| )--dport (53|80|443)( |$)/ {
                found=1; exit;
            }
            END { exit !found }
        ' 2>/dev/null
        return $?
    fi

    _nat_l=$(iptables -t nat -L PREROUTING -n --line-numbers 2>/dev/null)
    if [ -n "$_nat_l" ]; then
        [ -n "$(printf '%s\n' "$_nat_l" | _extract_deceive_dnat_line_numbers 2>/dev/null)" ]
        return $?
    fi

    return 1
}

has_deceive_icmp_drop_rules() {
    _in_s=$(iptables -S INPUT 2>/dev/null)
    if [ -n "$_in_s" ] && printf '%s\n' "$_in_s" | awk -v iface="$LAN_BRIDGE_IFACE" '
        /^-A INPUT / && index($0, "-i " iface " ") && /(^| )-p icmp( |$)/ && /(^| )--icmp-type (8|echo-request)( |$)/ && /(^| )-j DROP( |$)/ {
            found=1; exit;
        }
        END { exit !found }
    ' 2>/dev/null; then
        return 0
    fi

    _in_l=$(iptables -L INPUT -v -n --line-numbers 2>/dev/null)
    [ -n "$_in_l" ] || return 1
    printf '%s\n' "$_in_l" | awk -v iface="$LAN_BRIDGE_IFACE" '
        /^[0-9]+[ \t]+([0-9]+[KMG]?[ \t]+[0-9]+[KMG]?[ \t]+)?DROP[ \t]+icmp[ \t]/ && index($0, iface) && /(icmptype 8|echo-request|type 8)/ {
            found=1; exit;
        }
        END { exit !found }
    ' 2>/dev/null
}

delete_deceive_dnat_by_line_numbers() {
    _nat_l=$(iptables -t nat -L PREROUTING -n --line-numbers 2>/dev/null)
    [ -n "$_nat_l" ] || return 0
    printf '%s\n' "$_nat_l" | _extract_deceive_dnat_line_numbers | while IFS= read -r _num; do
        [ -n "$_num" ] && iptables -t nat -D PREROUTING "$_num" 2>/dev/null
    done
}

delete_deceive_icmp_by_line_numbers() {
    _in_l=$(iptables -L INPUT -v -n --line-numbers 2>/dev/null)
    [ -n "$_in_l" ] || return 0
    printf '%s\n' "$_in_l" | awk -v iface="$LAN_BRIDGE_IFACE" '
        BEGIN { n = 0 }
        /^[0-9]+[ \t]+([0-9]+[KMG]?[ \t]+[0-9]+[KMG]?[ \t]+)?DROP[ \t]+icmp[ \t]/ && index($0, iface) && /(icmptype 8|echo-request|type 8)/ {
            nums[++n] = $1;
        }
        END { for (i = n; i >= 1; i--) print nums[i]; }
    ' | while IFS= read -r _in_num; do
        [ -n "$_in_num" ] && iptables -D INPUT "$_in_num" 2>/dev/null
    done
}

is_deceive_active() {
    if [ -f "$DECEIVE_CONF" ] && awk '{ sub(/\r$/, ""); if ($1 == "Enable" && $2 == "1") { found=1; exit } } END { exit !found }' "$DECEIVE_CONF" 2>/dev/null; then
        return 0
    fi

    if has_deceive_dnat_rules; then
        return 0
    fi

    if has_deceive_icmp_drop_rules; then
        return 0
    fi

    if is_ip_forward_disabled; then
        return 0
    fi

    return 1
}

capture_forensics() {
    _reason="${1:-heal}"
    case "$FORENSICS_DIR" in
        ""|/userconfig|/userconfig/*) return 0 ;;
    esac
    mkdir -p "$FORENSICS_DIR" 2>/dev/null || return 0

    _tmp_snap="${FORENSICS_DIR}/.snap.tmp.$$"
    {
        _ts=$(date -u '+%Y-%m-%d %H:%M:%S UTC' 2>/dev/null || date '+%Y-%m-%d %H:%M:%S (router clock)' 2>/dev/null || echo "unknown")
        printf 'timestamp: %s\nreason: %s\n' "$_ts" "$_reason"
        printf '=== dnsmasq process ===\n'
        # shellcheck disable=SC2009
        ps 2>/dev/null | grep '[d]nsmasq' || true
        printf '=== DNS UDP sockets (:53) ===\n'
        awk '$2 ~ /:0035$/ { print FILENAME ": " $0 }' /proc/net/udp /proc/net/udp6 2>/dev/null || true
        printf '=== recent system logs (filtered) ===\n'
        if type logread >/dev/null 2>&1; then
            _system_logs=$(logread -l 80 2>/dev/null)
            if [ -n "$_system_logs" ]; then
                printf '%s\n' "$_system_logs" | awk '
                    /[Cc][Ss][Pp][Dd]|[Dd]eceive|ip_forward|iptables|ppp0|[Ww][Aa][Nn]|dnsmasq|[Ff]irewall/ {
                        n++;
                        lines[n % 40] = substr($0, 1, 256);
                    }
                    END {
                        start = n > 40 ? n - 39 : 1;
                        for (i = start; i <= n; i++) print lines[i % 40];
                    }
                '
            else
                printf '(logread unavailable or empty)\n'
            fi
        else
            printf '(logread unavailable)\n'
        fi
        printf '=== deceive.conf (%s) ===\n' "$DECEIVE_CONF"
        if [ -f "$DECEIVE_CONF" ]; then
            cat "$DECEIVE_CONF" 2>/dev/null
        else
            printf '(missing)\n'
        fi
        printf '=== iptables -t nat -S PREROUTING ===\n'
        iptables -t nat -S PREROUTING 2>/dev/null || true
        printf '=== iptables -S INPUT ===\n'
        iptables -S INPUT 2>/dev/null || true
        printf '=== ip route ===\n'
        ip route 2>/dev/null || true
        printf '=== iptables -L FORWARD -n -v ===\n'
        iptables -L FORWARD -n -v 2>/dev/null || true
        printf '=== iptables -t nat -L POSTROUTING -n -v ===\n'
        iptables -t nat -L POSTROUTING -n -v 2>/dev/null || true
        printf '=== iptables -t nat -L nat_for_if -n -v ===\n'
        iptables -t nat -L nat_for_if -n -v 2>/dev/null || true
        printf '=== ip_forward (%s) ===\n' "$PROC_IP_FORWARD_FILE"
        if [ -r "$PROC_IP_FORWARD_FILE" ]; then
            cat "$PROC_IP_FORWARD_FILE" 2>/dev/null
        else
            printf '(missing)\n'
        fi
        printf '=== hosts (%s) ===\n' "$SYSTEM_HOSTS_FILE"
        ls -l "$SYSTEM_HOSTS_FILE" 2>/dev/null || true
        md5sum "$SYSTEM_HOSTS_FILE" 2>/dev/null || true
    } > "$_tmp_snap" 2>/dev/null || { rm -f "$_tmp_snap" 2>/dev/null; return 0; }

    rm -f "${FORENSICS_DIR}/snap-3" 2>/dev/null
    if [ -f "${FORENSICS_DIR}/snap-2" ]; then
        mv -f "${FORENSICS_DIR}/snap-2" "${FORENSICS_DIR}/snap-3" 2>/dev/null
    fi
    if [ -f "${FORENSICS_DIR}/snap-1" ]; then
        mv -f "${FORENSICS_DIR}/snap-1" "${FORENSICS_DIR}/snap-2" 2>/dev/null
    fi
    mv -f "$_tmp_snap" "${FORENSICS_DIR}/snap-1" 2>/dev/null || rm -f "$_tmp_snap" 2>/dev/null
}

heal_deceive_mode() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi

    if [ "$DRY_RUN" = "1" ]; then
        capture_forensics "dry_run_heal_deceive_mode"
        heal_log "[DRY_RUN] Would heal stuck Deceive Mode (deceive.conf/PREROUTING DNAT/INPUT ICMP/ip_forward) and send SIGHUP to dnsmasq"
        return 0
    fi

    capture_forensics "heal_deceive_mode"

    if [ -f "$DECEIVE_CONF" ]; then
        _dc_tmp="${DECEIVE_CONF}.tmp.$$"
        if awk '{
            cr = "";
            if (sub(/\r$/, "")) cr = "\r";
            if ($1 == "Enable") {
                print "Enable  0" cr;
            } else {
                print $0 cr;
            }
        }' "$DECEIVE_CONF" > "$_dc_tmp" 2>/dev/null && [ -s "$_dc_tmp" ]; then
            mv -f "$_dc_tmp" "$DECEIVE_CONF" 2>/dev/null || rm -f "$_dc_tmp"
        else
            rm -f "$_dc_tmp"
        fi
    fi

    _nat_s=$(iptables -t nat -S PREROUTING 2>/dev/null)
    if [ -n "$_nat_s" ]; then
        printf '%s\n' "$_nat_s" | awk '
            /^-A PREROUTING / && /(^| )-j DNAT( |$)/ && /(^| )--to-destination[= ]192\.168\.1\.1([: ]|$)/ && /(^| )--dport (53|80|443)( |$)/ {
                sub(/^-A /, "-D ");
                print;
            }
        ' | while IFS= read -r _del_rule; do
            # shellcheck disable=SC2086
            iptables -t nat $_del_rule 2>/dev/null
        done
        # Fallback to --line-numbers if rule-spec deletion failed (e.g. ZTE -m devwl / ! -d syntax)
        if has_deceive_dnat_rules; then
            delete_deceive_dnat_by_line_numbers
        fi
    else
        delete_deceive_dnat_by_line_numbers
    fi

    if iptables -C INPUT -i "$LAN_BRIDGE_IFACE" -p icmp --icmp-type 8 -j DROP 2>/dev/null; then
        _del_i=0
        while [ "$_del_i" -lt 8 ] && iptables -D INPUT -i "$LAN_BRIDGE_IFACE" -p icmp --icmp-type 8 -j DROP 2>/dev/null; do
            _del_i=$(_add "$_del_i" 1)
        done
    else
        _in_s=$(iptables -S INPUT 2>/dev/null)
        if [ -n "$_in_s" ]; then
            printf '%s\n' "$_in_s" | awk -v iface="$LAN_BRIDGE_IFACE" '
                /^-A INPUT / && index($0, "-i " iface " ") && /(^| )-p icmp( |$)/ && /(^| )--icmp-type (8|echo-request)( |$)/ && /(^| )-j DROP( |$)/ {
                    sub(/^-A /, "-D ");
                    print;
                }
            ' | while IFS= read -r _del_in; do
                # shellcheck disable=SC2086
                iptables $_del_in 2>/dev/null
            done
            if printf '%s\n' "$(iptables -S INPUT 2>/dev/null)" | awk -v iface="$LAN_BRIDGE_IFACE" '
                /^-A INPUT / && index($0, "-i " iface " ") && /(^| )-p icmp( |$)/ && /(^| )--icmp-type (8|echo-request)( |$)/ && /(^| )-j DROP( |$)/ {
                    found=1; exit;
                }
                END { exit !found }
            ' 2>/dev/null; then
                delete_deceive_icmp_by_line_numbers
            fi
        else
            delete_deceive_icmp_by_line_numbers
        fi
    fi

    if [ -r "$PROC_IP_FORWARD_FILE" ] && awk '{ gsub(/^[ \t]+|[ \t\r]+$/, "", $0); val = $0; exit } END { exit !(val == "0") }' "$PROC_IP_FORWARD_FILE" 2>/dev/null; then
        printf '1\n' > "$PROC_IP_FORWARD_FILE" 2>/dev/null
    fi
    if [ -r "$PROC_LAN_IP_FORWARD_FILE" ] && awk '{ gsub(/^[ \t]+|[ \t\r]+$/, "", $0); val = $0; exit } END { exit !(val == "0") }' "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null; then
        printf '1\n' > "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null
    fi

    killall -HUP dnsmasq 2>/dev/null
    heal_log "Healed stuck Deceive Mode (deceive.conf/PREROUTING DNAT/INPUT ICMP/ip_forward); sent SIGHUP to dnsmasq"
}

is_dns_broken() {
    type nslookup >/dev/null 2>&1 || return 1
    ns_out=$(nslookup google.com 127.0.0.1 2>&1)
    ns_rc=$?
    if [ -z "$ns_out" ] && [ "$ns_rc" -eq 255 ]; then
        return 1
    fi
    case "$ns_out" in
        *10.10.10.10*|*"timed out"*|*"Timed out"*|*"can't resolve"*|*"Can't resolve"*|*SERVFAIL*|*servfail*|*"connection refused"*|*"Connection refused"*)
            return 0
            ;;
    esac
    if [ -n "$ns_out" ] && [ "$ns_rc" -ne 0 ]; then
        return 0
    fi
    return 1
}

maybe_auto_reboot() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi
    _fail_count="${1:-0}"
    [ "$_fail_count" -ge 3 ] || return 0
    if [ "$AUTO_REBOOT" != "1" ]; then
        if [ "$_fail_count" -eq 3 ]; then
            heal_log "recovery failed after 3 consecutive heal cycles; auto-reboot is disabled, manual approval is required"
        fi
        return 0
    fi
    is_wan_up || return 0

    _now=$(date +%s 2>/dev/null)
    case "$_now" in
        ''|*[!0-9]*) return 0 ;;
    esac

    _allow_reboot=0
    if [ ! -f "$LAST_AUTOREBOOT_FILE" ]; then
        _allow_reboot=1
    else
        _last_rb=""
        if IFS= read -r _last_rb < "$LAST_AUTOREBOOT_FILE" 2>/dev/null; then
            case "$_last_rb" in
                ''|*[!0-9]*)
                    _allow_reboot=1
                    ;;
                *)
                    _elapsed=$(_sub "$_now" "$_last_rb")
                    if [ "$_elapsed" -ge 21600 ]; then
                        _allow_reboot=1
                    fi
                    ;;
            esac
        else
            _allow_reboot=1
        fi
    fi

    if [ "$_allow_reboot" -eq 1 ]; then
        if [ "$DRY_RUN" = "1" ]; then
            heal_log "[DRY_RUN] AUTO_REBOOT would trigger after ${_fail_count} consecutive failed heal cycles (skipping ${LAST_AUTOREBOOT_FILE} write and reboot)"
            return 0
        fi
        _rb_tmp="${LAST_AUTOREBOOT_FILE}.tmp.$$"
        if printf '%s\n' "$_now" > "$_rb_tmp" 2>/dev/null; then
            mv -f "$_rb_tmp" "$LAST_AUTOREBOOT_FILE" 2>/dev/null || printf '%s\n' "$_now" > "$LAST_AUTOREBOOT_FILE" 2>/dev/null
            rm -f "$_rb_tmp" 2>/dev/null
        else
            printf '%s\n' "$_now" > "$LAST_AUTOREBOOT_FILE" 2>/dev/null
        fi
        heal_log "AUTO_REBOOT triggered after ${_fail_count} consecutive failed heal cycles"
        reboot || /sbin/reboot
    fi
}

ensure_ip_forward_enabled() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi
    if [ -r "$PROC_IP_FORWARD_FILE" ]; then
        _ip_forward=$(cat "$PROC_IP_FORWARD_FILE" 2>/dev/null) || {
            heal_log "[warn] unable to inspect ip_forward: read failed"
            _ip_forward=""
        }
        if [ "$_ip_forward" = "0" ]; then
            if [ "$DRY_RUN" = "1" ]; then
                heal_log "[DRY_RUN] ip_forward=0; would restore ip_forward=1"
            elif ! printf '1\n' > "$PROC_IP_FORWARD_FILE" 2>/dev/null; then
                heal_log "[warn] unable to restore ip_forward=1"
            else
                _ip_forward_after=$(cat "$PROC_IP_FORWARD_FILE" 2>/dev/null) || _ip_forward_after=""
                if [ "$_ip_forward_after" = "1" ]; then
                    heal_log "ip_forward self-heal verified: 0 -> 1"
                else
                    heal_log "[warn] ip_forward verification failed after write (observed $_ip_forward_after)"
                fi
            fi
        fi
    else
        heal_log "[warn] unable to inspect ip_forward: $PROC_IP_FORWARD_FILE is not readable"
    fi

    if [ -r "$PROC_LAN_IP_FORWARD_FILE" ]; then
        _lan_ip_forward=$(cat "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null) || _lan_ip_forward=""
        if [ "$_lan_ip_forward" = "0" ]; then
            if [ "$DRY_RUN" = "1" ]; then
                heal_log "[DRY_RUN] lan_ip_forward (${LAN_BRIDGE_IFACE})=0; would restore 1"
            elif ! printf '1\n' > "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null; then
                heal_log "[warn] unable to restore lan_ip_forward (${LAN_BRIDGE_IFACE})=1"
            else
                _lan_ip_forward_after=$(cat "$PROC_LAN_IP_FORWARD_FILE" 2>/dev/null) || _lan_ip_forward_after=""
                if [ "$_lan_ip_forward_after" = "1" ]; then
                    heal_log "lan_ip_forward (${LAN_BRIDGE_IFACE}) self-heal verified: 0 -> 1"
                else
                    heal_log "[warn] lan_ip_forward (${LAN_BRIDGE_IFACE}) verification failed after write (observed $_lan_ip_forward_after)"
                fi
            fi
        fi
    fi
}

run_auto_heal() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi

    ensure_ip_forward_enabled

    if ! is_wan_up; then
        _write_uint_file "$HEAL_DETECT_COUNT_FILE" 0
        _write_uint_file "$HEAL_FAIL_COUNT_FILE" 0
        return 0
    fi

    _deceive_now=0
    _heal_ran=0
    _detect_cnt=$(_read_uint_file "$HEAL_DETECT_COUNT_FILE")

    if is_deceive_active; then
        _deceive_now=1
        _detect_cnt=$(_add "$_detect_cnt" 1)
        _write_uint_file "$HEAL_DETECT_COUNT_FILE" "$_detect_cnt"
        if [ "$_detect_cnt" -ge 2 ]; then
            heal_deceive_mode
            _heal_ran=1
        fi
    else
        _write_uint_file "$HEAL_DETECT_COUNT_FILE" 0
        _write_uint_file "$HEAL_FAIL_COUNT_FILE" 0
    fi

    if [ "$_heal_ran" -eq 0 ] && [ "$_deceive_now" -eq 0 ]; then
        if is_dns_broken; then
            if [ "$DRY_RUN" = "1" ]; then
                heal_log "[DRY_RUN] Secondary DNS failure/poisoning detected while WAN up; would send SIGHUP to dnsmasq"
            else
                killall -HUP dnsmasq 2>/dev/null
                heal_log "DNS failure/poisoning detected while WAN up; sent SIGHUP to dnsmasq"
            fi
        fi
    fi

    if [ "$_heal_ran" -eq 1 ]; then
        if [ "$HEAL_SETTLE_SECONDS" -gt 0 ] 2>/dev/null; then
            sleep "$HEAL_SETTLE_SECONDS"
        fi
        if is_deceive_active; then
            _fail_cnt=$(_read_uint_file "$HEAL_FAIL_COUNT_FILE")
            _fail_cnt=$(_add "$_fail_cnt" 1)
            _write_uint_file "$HEAL_FAIL_COUNT_FILE" "$_fail_cnt"
            heal_log "post-heal verification failed: Deceive/forwarding signals remain"
            maybe_auto_reboot "$_fail_cnt"
        else
            if is_dns_broken; then
                heal_log "[warn] post-heal S4 loopback DNS probe failed; primary Deceive repair succeeded, not counted as a heal failure"
            fi
            _write_uint_file "$HEAL_DETECT_COUNT_FILE" 0
            _write_uint_file "$HEAL_FAIL_COUNT_FILE" 0
        fi
    fi
}

get_available_mem_kb() {
    [ -r "$PROC_MEMINFO_FILE" ] || return 1
    awk '
        $1 == "MemAvailable:" && $2 ~ /^[0-9]+$/ { avail = $2 + 0; has_avail = 1 }
        $1 == "MemFree:"      && $2 ~ /^[0-9]+$/ { mfree = $2 + 0; has_free = 1 }
        END {
            if (has_avail) {
                printf "%d\n", avail
            } else if (has_free) {
                printf "%d\n", mfree
            } else {
                exit 1
            }
        }
    ' "$PROC_MEMINFO_FILE" 2>/dev/null
}

get_tmpfs_use_pct() {
    df -k "$TMPFS_CHECK_PATH" 2>/dev/null | awk '
        NR > 1 {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^[0-9]+%$/) {
                    gsub(/%/, "", $i)
                    print $i
                    exit
                }
            }
        }
    '
}

check_tmpfs_guard() {
    _tmpfs_pct=$(get_tmpfs_use_pct)
    case "$_tmpfs_pct" in
        ''|*[!0-9]*) return 0 ;;
    esac
    if [ "$_tmpfs_pct" -gt 85 ]; then
        case "$FORENSICS_DIR" in
            ""|/userconfig|/userconfig/*) ;;
            *) rm -rf "${FORENSICS_DIR}"/snap-* 2>/dev/null ;;
        esac
        heal_log "[warn] tmpfs usage at ${_tmpfs_pct}% (>85%); pruned old forensics in ${FORENSICS_DIR}"
    fi
    if [ "$_tmpfs_pct" -gt 95 ]; then
        # R-NEW6 / C4: Clean stale tmpfs candidates ONLY when adblock.sh does not hold homeshield.lock; NEVER touch SYSTEM_HOSTS_FILE (/var/tmp/hosts)
        _lock_parent="${PAUSED_FILE%/*}"
        if [ "$_lock_parent" = "$PAUSED_FILE" ]; then
            _lock_parent="."
        fi
        _lock_dir="${_lock_parent}/homeshield.lock"
        if [ ! -d "$_lock_dir" ] && [ -n "$RAM_HOSTS_FILE" ] && [ "$RAM_HOSTS_FILE" != "$BACKUP_FILE" ] && [ "$RAM_HOSTS_FILE" != "$SYSTEM_HOSTS_FILE" ] && [ -s "$BACKUP_FILE" ]; then
            rm -f "$RAM_HOSTS_FILE" 2>/dev/null
        fi
        rm -f /var/tmp/*.log.1 2>/dev/null
        heal_log "[warn] tmpfs usage critical (${_tmpfs_pct}% >95%); pruned stale candidates (kept ${SYSTEM_HOSTS_FILE}) and paused telemetry"
        return 1
    fi
    return 0
}

log_mem_telemetry() {
    _mem_free="na"
    _mem_avail="na"
    if [ -r "$PROC_MEMINFO_FILE" ]; then
        _mem_vals=$(awk '
            $1 == "MemFree:"      && $2 ~ /^[0-9]+$/ { mf = $2 + 0; hf = 1 }
            $1 == "MemAvailable:" && $2 ~ /^[0-9]+$/ { ma = $2 + 0; ha = 1 }
            END {
                printf "%s %s\n", (hf ? mf : "na"), (ha ? ma : "na")
            }
        ' "$PROC_MEMINFO_FILE" 2>/dev/null)
        if [ -n "$_mem_vals" ]; then
            _mem_free="${_mem_vals%% *}"
            _mem_avail="${_mem_vals#* }"
        fi
    fi

    _dnsmasq_rss="0"
    _ps_out=$(ps 2>/dev/null)
    if [ -n "$_ps_out" ]; then
        _pids=$(printf '%s\n' "$_ps_out" | awk '$0 ~ /[d]nsmasq/ && $1 ~ /^[0-9]+$/ { print $1 }')
        if [ -n "$_pids" ]; then
            _rss_sum=0
            _rss_from_proc=0
            for _p in $_pids; do
                if [ -r "/proc/${_p}/status" ]; then
                    _prss=$(awk '$1 == "VmRSS:" && $2 ~ /^[0-9]+$/ { print $2 + 0; exit }' "/proc/${_p}/status" 2>/dev/null)
                    if [ -n "$_prss" ]; then
                        _rss_sum=$(_add "$_rss_sum" "$_prss")
                        _rss_from_proc=1
                    fi
                fi
            done
            if [ "$_rss_from_proc" -eq 1 ]; then
                _dnsmasq_rss="$_rss_sum"
            else
                _dnsmasq_rss=$(printf '%s\n' "$_ps_out" | awk '
                    NR == 1 && ($1 == "PID" || $0 ~ /(RSS|VSZ|COMMAND|CMD)/) {
                        for (i = 1; i <= NF; i++) {
                            if ($i == "RSS") rcol = i
                            else if ($i == "VSZ" && !vcol) vcol = i
                        }
                        next
                    }
                    /[d]nsmasq/ {
                        col = rcol ? rcol : (vcol ? vcol : 3)
                        v = (col <= NF) ? $col : ""
                        if (v ~ /^[0-9]+$/) { sum += v + 0; found = 1 }
                        else if (v ~ /^[0-9]+[kK]$/) { sum += substr(v, 1, length(v)-1) + 0; found = 1 }
                        else if (v ~ /^[0-9]+[mM]$/) { sum += (substr(v, 1, length(v)-1) + 0) * 1024; found = 1 }
                        else if (v ~ /^[0-9]+[gG]$/) { sum += (substr(v, 1, length(v)-1) + 0) * 1048576; found = 1 }
                    }
                    END { print (found ? sum : "na") }
                ' 2>/dev/null)
                [ -z "$_dnsmasq_rss" ] && _dnsmasq_rss="na"
            fi
        fi
    else
        _dnsmasq_rss="na"
    fi

    _tmp_dir="${MEM_LOG_FILE%/*}"
    [ "$_tmp_dir" = "$MEM_LOG_FILE" ] && _tmp_dir="/var/tmp"
    [ -d "$_tmp_dir" ] || mkdir -p "$_tmp_dir" 2>/dev/null
    _tmpfs_used=$(df -k "$_tmp_dir" 2>/dev/null | awk '
        NR == 1 { next }
        NF >= 4 && $3 ~ /^[0-9]+$/ { used = $3; found = 1 }
        NF >= 3 && $1 ~ /^[0-9]+$/ && $2 ~ /^[0-9]+$/ { used = $2; found = 1 }
        END { if (found) print used }
    ' 2>/dev/null)
    [ -z "$_tmpfs_used" ] && _tmpfs_used="na"

    _ts=$(date '+%Y-%m-%d %H:%M:%S' 2>/dev/null || date 2>/dev/null || echo "unknown")
    printf '%s MemFree=%s MemAvailable=%s dnsmasq_rss=%s tmpfs_used=%s\n' \
        "$_ts" "$_mem_free" "$_mem_avail" "$_dnsmasq_rss" "$_tmpfs_used" >> "$MEM_LOG_FILE" 2>/dev/null
    _trim_log_file "$MEM_LOG_FILE" 288
}

_run_adblock_cmd() {
    [ -f "$ADBLOCK_SH" ] || return 1
    if [ -x "$ADBLOCK_SH" ]; then
        "$ADBLOCK_SH" "$1" >/dev/null 2>&1
    else
        sh "$ADBLOCK_SH" "$1" >/dev/null 2>&1
    fi
}

check_mem_guard() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi

    _avail_kb=$(get_available_mem_kb) || return 0
    case "$_avail_kb" in
        ''|*[!0-9]*) return 0 ;;
    esac

    if [ ! -f "$MEM_GUARD_FLAG" ] && [ "$_avail_kb" -lt "$MEM_GUARD_LOW_KB" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            heal_log "[DRY_RUN] Memory Guard triggered (avail=${_avail_kb}kB < ${MEM_GUARD_LOW_KB}kB); would pause sinkhole and send SIGHUP to dnsmasq"
            return 0
        fi
        : > "$MEM_GUARD_FLAG" 2>/dev/null
        if ! _run_adblock_cmd stop && [ -f "$BASE_HOSTS_FILE" ]; then
            cp -f "$BASE_HOSTS_FILE" "$SYSTEM_HOSTS_FILE" 2>/dev/null
        fi
        killall -HUP dnsmasq 2>/dev/null
        heal_log "Memory Guard triggered (avail=${_avail_kb}kB < ${MEM_GUARD_LOW_KB}kB); paused sinkhole and sent SIGHUP to dnsmasq"
    elif [ -f "$MEM_GUARD_FLAG" ] && [ "$_avail_kb" -ge "$MEM_GUARD_RECOVER_KB" ]; then
        if [ "$DRY_RUN" = "1" ]; then
            heal_log "[DRY_RUN] Memory Guard recovered (avail=${_avail_kb}kB >= ${MEM_GUARD_RECOVER_KB}kB); would resume sinkhole and send SIGHUP to dnsmasq"
            return 0
        fi
        rm -f "$MEM_GUARD_FLAG" 2>/dev/null
        _run_adblock_cmd start
        killall -HUP dnsmasq 2>/dev/null
        heal_log "Memory Guard recovered (avail=${_avail_kb}kB >= ${MEM_GUARD_RECOVER_KB}kB); resumed sinkhole and sent SIGHUP to dnsmasq"
    fi
}

check_stale_blocklist() {
    if [ -e "$KILL_SWITCH_FILE" ]; then
        return 0
    fi
    _now=$(date +%s 2>/dev/null)
    case "$_now" in
        ''|*[!0-9]*) return 0 ;;
    esac
    [ "$_now" -ge 1700000000 ] || return 0

    _last_ep=$(_read_uint_file "$LAST_EPOCH_FILE")
    [ "$_last_ep" -ge 1700000000 ] || return 0

    _age=$(_sub "$_now" "$_last_ep")
    if [ "$_age" -gt 172800 ]; then
        _last_warn=$(_read_uint_file "$STALE_WARN_EPOCH_FILE")
        _warn_age=$(_sub "$_now" "$_last_warn")
        if [ "$_last_warn" -eq 0 ] || [ "$_warn_age" -ge 3600 ]; then
            _write_uint_file "$STALE_WARN_EPOCH_FILE" "$_now"
            heal_log "[warn] Stale blocklist detected: last_epoch=${_last_ep} age=${_age}s (> 172800s)"
        fi
    fi
}

while true; do
    if [ -e "$KILL_SWITCH_FILE" ]; then
        HEAL_TICK=0
        MEM_TICK=0
        sleep 5
        continue
    fi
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
        if [ "$(cat "$PROC_IP_FORWARD_FILE" 2>/dev/null)" != "1" ]; then
            echo 1 > "$PROC_IP_FORWARD_FILE" 2>/dev/null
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

    # Ensure Adblock is loaded into RAM and /var/tmp/hosts is not wiped by firmware (unless paused or Memory Guard is active)
    # C2: Check BACKUP_FILE too so watchdog never triggers copy-remove-copy loop when streaming from Flash
    if [ ! -f "$MEM_GUARD_FLAG" ] && [ ! -f "$PAUSED_FILE" ] && [ -s "$BACKUP_FILE" ]; then
        if { [ ! -s "$RAM_HOSTS_FILE" ] && [ ! -s "$BACKUP_FILE" ]; } || ! grep -q "^0\.0\.0\.0 " "$SYSTEM_HOSTS_FILE" 2>/dev/null; then
            _run_adblock_cmd start
        fi
    fi

    # Ensure Autonomous Adblock ticker loop is running in background
    # BusyBox ash lacks pgrep on some embedded routers
    # shellcheck disable=SC2009
    if ! ps | grep "adblock.sh loop" | grep -v grep >/dev/null 2>&1; then
        if [ -f "$ADBLOCK_SH" ] && [ ! -f "$PAUSED_FILE" ] && [ ! -f "$MEM_GUARD_FLAG" ]; then
            if [ -x "$ADBLOCK_SH" ]; then
                "$ADBLOCK_SH" loop </dev/null >/dev/null 2>&1 &
            else
                sh "$ADBLOCK_SH" loop </dev/null >/dev/null 2>&1 &
            fi
        fi
    fi

    # Periodic root-cause auto-heal check (every 12 loop iterations * 5s = 60s)
    HEAL_TICK=$(_add "$HEAL_TICK" 1)
    if [ "$HEAL_TICK" -ge 12 ]; then
        HEAL_TICK=0
        run_auto_heal
    fi

    # Periodic memory telemetry & guard check (every 60 loop iterations * 5s = 300s)
    MEM_TICK=$(_add "$MEM_TICK" 1)
    if [ "$MEM_TICK" -ge 60 ]; then
        MEM_TICK=0
        if check_tmpfs_guard; then
            log_mem_telemetry
        fi
        check_mem_guard
        check_stale_blocklist
    fi

    sleep 5
done
