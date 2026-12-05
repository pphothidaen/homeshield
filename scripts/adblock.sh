#!/bin/sh
# HomeShield Engine (dnsmasq sinkhole) for Embedded Linux & Broadband Routers
# Operates fully autonomously on the router with secondary support from MacBook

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
        # Allowlist all documented adblock.conf keys (some are consumed by watchdog.sh)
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

[ -z "$BLOCKLIST_URLS" ] && BLOCKLIST_URLS="${BLOCKLIST_URL:-https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/multi.txt https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling/hosts https://raw.githubusercontent.com/froggeric/DNS-blocklists/main/NoYouTubeAdsDNS https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.txt https://raw.githubusercontent.com/Turtlecute33/adblocktest/master/src/d3host.adblock}"
[ -z "$UPDATE_INTERVAL_SECONDS" ] && UPDATE_INTERVAL_SECONDS=86400
case "$UPDATE_INTERVAL_SECONDS" in
    ''|*[!0-9]*) UPDATE_INTERVAL_SECONDS=86400 ;;
esac
[ -z "$WHITELIST_FILE" ] && WHITELIST_FILE="/userconfig/whitelist.txt"
[ -z "$BACKUP_FILE" ] && BACKUP_FILE="/userconfig/adblock.hosts"
[ -z "$LAST_UPDATE_FILE" ] && LAST_UPDATE_FILE="/userconfig/adblock.last_update"
[ -z "$LAST_EPOCH_FILE" ] && LAST_EPOCH_FILE="/userconfig/adblock.last_update_epoch"
[ -z "$PAUSED_FILE" ] && PAUSED_FILE="/var/tmp/adblock.paused"
[ -z "$TLS_VERIFY" ] && TLS_VERIFY="auto"
[ -z "$BLOCK_CANARY_DOH" ] && BLOCK_CANARY_DOH=1
[ -z "$BLOCK_APPLE_PRIVATE_RELAY" ] && BLOCK_APPLE_PRIVATE_RELAY=1

SYSTEM_HOSTS_FILE="${SYSTEM_HOSTS_FILE:-/var/tmp/hosts}"
BASE_HOSTS_FILE="${BASE_HOSTS_FILE:-/var/tmp/hosts.base}"
RAM_HOSTS_FILE="${RAM_HOSTS_FILE:-/var/tmp/adblock.hosts}"
TMP_DIR="${RAM_HOSTS_FILE%/*}"
[ "$TMP_DIR" = "$RAM_HOSTS_FILE" ] && TMP_DIR="."
LAST_CHECK_EPOCH_FILE="${TMP_DIR}/adblock.last_check_epoch"

LOCK_DIR=""
LOCK_HELD=0

release_lock() {
    rm -f "${TMP_DIR}/adblock_merged.$$.tmp" \
          "${TMP_DIR}/adblock_cdn.$$.tmp" \
          "${TMP_DIR}/adblock_dl.$$.tmp" \
          "${RAM_HOSTS_FILE}.new.$$" \
          "${SYSTEM_HOSTS_FILE}.new.$$" \
          "${BACKUP_FILE}.new.$$" \
          "${LAST_CHECK_EPOCH_FILE}.new.$$" 2>/dev/null
    if [ "$LOCK_HELD" -eq 1 ] && [ -n "$LOCK_DIR" ]; then
        lock_pid=$(cat "${LOCK_DIR}/pid" 2>/dev/null)
        if [ -z "$lock_pid" ] || [ "$lock_pid" = "$$" ]; then
            rm -rf "$LOCK_DIR" 2>/dev/null
        fi
        LOCK_HELD=0
    fi
}

_add() {
    awk -v a="${1:-0}" -v b="${2:-0}" 'BEGIN{printf "%d\n", a + b}'
}

acquire_lock() {
    [ "$LOCK_HELD" -eq 1 ] && return 0
    lock_parent="${PAUSED_FILE%/*}"
    [ "$lock_parent" = "$PAUSED_FILE" ] && lock_parent="."
    mkdir -p "$lock_parent" 2>/dev/null || return 1
    LOCK_DIR="${lock_parent}/homeshield.lock"
    tries=0
    stale_breaks=0
    while ! mkdir "$LOCK_DIR" 2>/dev/null; do
        [ ! -e "$LOCK_DIR" ] && return 1
        pid=$(cat "${LOCK_DIR}/pid" 2>/dev/null)
        case "$pid" in
            ''|*[!0-9]*)
                if [ "$tries" -ge 5 ] && [ "$stale_breaks" -lt 3 ]; then
                    stale_breaks=$(_add "$stale_breaks" 1)
                    rm -rf "$LOCK_DIR" 2>/dev/null
                    tries=$(_add "$tries" 1)
                    [ "$tries" -ge 30 ] && return 1
                    [ ! -e "$LOCK_DIR" ] && continue
                    sleep 1
                    continue
                fi
                ;;
            *)
                if ! kill -0 "$pid" 2>/dev/null && [ "$stale_breaks" -lt 3 ]; then
                    stale_breaks=$(_add "$stale_breaks" 1)
                    rm -rf "$LOCK_DIR" 2>/dev/null
                    tries=$(_add "$tries" 1)
                    [ "$tries" -ge 30 ] && return 1
                    [ ! -e "$LOCK_DIR" ] && continue
                    sleep 1
                    continue
                fi
                ;;
        esac
        tries=$(_add "$tries" 1)
        if [ "$tries" -ge 30 ]; then
            return 1
        fi
        sleep 1
    done
    printf '%s\n' "$$" > "${LOCK_DIR}/pid" 2>/dev/null
    LOCK_HELD=1
    trap 'release_lock' EXIT
    trap 'release_lock; exit 129' HUP
    trap 'release_lock; exit 130' INT
    trap 'release_lock; exit 143' TERM
    return 0
}

_file_size_bytes() {
    [ -f "$1" ] || { echo 0; return 0; }
    if type wc >/dev/null 2>&1; then
        _fs_b=$(wc -c < "$1" 2>/dev/null | tr -d ' \t\r\n')
        case "$_fs_b" in ''|*[!0-9]*) _fs_b="" ;; esac
        if [ -n "$_fs_b" ]; then
            echo "$_fs_b"
            return 0
        fi
    fi
    # shellcheck disable=SC2012
    ls -l "$1" 2>/dev/null | awk 'NR==1 && $5 ~ /^[0-9]+$/ { print $5; found=1 } END { if (!found) print 0 }'
}

fetch_url() {
    target_url="$1"
    out_file="$2"
    max_time="$3"
    case "$target_url" in
        https://*|http://*) ;;
        *) return 1 ;;
    esac

    tls_opt=""
    tls_arg=""
    case "${TLS_VERIFY:-auto}" in
        1) ;;
        0) tls_opt="-k" ;;
        *)
            if [ -s /etc/ssl/certs/ca-certificates.crt ]; then
                tls_opt="--cacert"
                tls_arg="/etc/ssl/certs/ca-certificates.crt"
            elif [ -s /etc/ssl/cert.pem ]; then
                tls_opt="--cacert"
                tls_arg="/etc/ssl/cert.pem"
            else
                tls_opt="-k"
            fi
            ;;
    esac

    set -- -sfL
    if [ -n "$tls_opt" ]; then
        set -- "$@" "$tls_opt"
        [ -n "$tls_arg" ] && set -- "$@" "$tls_arg"
    fi

    (trap '' TERM; exec curl "$@" --proto =https,http --proto-redir =https,http --max-filesize 33554432 --connect-timeout 10 --max-time "$max_time" -- "$target_url") > "$out_file" 2>/dev/null
    rc=$?
    if [ "$rc" -eq 2 ] || [ "$rc" -eq 143 ]; then
        rm -f "$out_file"
        (trap '' TERM; exec curl "$@" --connect-timeout 10 --max-time "$max_time" -- "$target_url") > "$out_file" 2>/dev/null
        rc=$?
    fi
    if [ "$rc" -ne 0 ]; then
        rm -f "$out_file"
        return "$rc"
    fi

    bytes=$(_file_size_bytes "$out_file")
    case "$bytes" in
        ''|*[!0-9]*)
            rm -f "$out_file"
            return 1
            ;;
    esac
    if [ "$bytes" -gt 33554432 ]; then
        rm -f "$out_file"
        return 1
    fi
    return 0
}

is_whitelisted() {
    target_dom="$1"
    [ -n "$wl_arg" ] || return 1
    awk -v target="$target_dom" '
        BEGIN { target = tolower(target); found = 0 }
        {
            sub(/\r$/, "");
            sub(/#.*$/, "");
            sub(/^[ \t]+/, "");
            sub(/[ \t]+$/, "");
            if ($0 == "") next;
            split($0, a, /[ \t]+/);
            if (tolower(a[1]) == target) { found = 1; exit 0 }
        }
        END { exit (found ? 0 : 1) }
    ' "$wl_arg" 2>/dev/null
}

ensure_base_hosts() {
    if [ ! -f "$BASE_HOSTS_FILE" ]; then
        if [ -f "$SYSTEM_HOSTS_FILE" ]; then
            awk '!/^(0\.0\.0\.0|::)[[:space:]]/' "$SYSTEM_HOSTS_FILE" > "$BASE_HOSTS_FILE" 2>/dev/null
        fi
        if [ ! -s "$BASE_HOSTS_FILE" ]; then
            echo "127.0.0.1 localhost.localdomain localhost" > "$BASE_HOSTS_FILE"
        fi
    fi
}

_get_avail_kb() {
    _dir="$1"
    df -k "$_dir" 2>/dev/null | awk '
        NR == 1 {
            for (i = 1; i <= NF; i++) {
                if ($i ~ /^(Available|Avail)$/) acol = i
            }
            next
        }
        NR > 1 {
            if (acol && acol <= NF && $acol ~ /^[0-9]+$/) {
                print $acol
                exit
            }
            if (NF >= 4 && $(NF-2) ~ /^[0-9]+$/) {
                print $(NF-2)
                exit
            }
        }
    '
}

_file_size_kb() {
    [ -f "$1" ] || { echo 0; return 0; }
    _fs_kb_b=$(_file_size_bytes "$1")
    awk -v b="$_fs_kb_b" 'BEGIN { printf "%d\n", int((b + 1023) / 1024) }'
}

apply_hosts() {
    ensure_base_hosts
    if [ -f "$PAUSED_FILE" ]; then
        cp "$BASE_HOSTS_FILE" "$SYSTEM_HOSTS_FILE"
        killall -HUP dnsmasq 2>/dev/null
        return 0
    fi

    # C1: Stream directly from persistent BACKUP_FILE when present (avoids duplicating 15.6 MiB into RAM_HOSTS_FILE)
    src=""
    if [ -s "$BACKUP_FILE" ]; then
        src="$BACKUP_FILE"
    elif [ -s "$RAM_HOSTS_FILE" ]; then
        src="$RAM_HOSTS_FILE"
    fi

    if [ -n "$src" ]; then
        sys_dir="${SYSTEM_HOSTS_FILE%/*}"
        [ "$sys_dir" = "$SYSTEM_HOSTS_FILE" ] && sys_dir="."
        avail_kb=$(_get_avail_kb "$sys_dir")
        src_kb=$(_file_size_kb "$src")
        cur_kb=$(_file_size_kb "$SYSTEM_HOSTS_FILE")
        expected_kb=$(awk -v s="$src_kb" 'BEGIN { printf "%d\n", (s * 2) + 5120 }')

        # R-NEW4 / C3: Pre-write space check (atomic rename only; abort if insufficient)
        if [ -z "$avail_kb" ] || [ "$avail_kb" -ge "$expected_kb" ]; then
            hosts_new="${SYSTEM_HOSTS_FILE}.new.$$"
            if awk 'NR==FNR { print; next } /^0\.0\.0\.0 / { print; sub(/^0\.0\.0\.0/, "::"); print }' "$BASE_HOSTS_FILE" "$src" > "$hosts_new" 2>/dev/null \
                && [ -s "$hosts_new" ] \
                && mv "$hosts_new" "$SYSTEM_HOSTS_FILE"; then
                killall -HUP dnsmasq 2>/dev/null
                return 0
            fi
            rm -f "$hosts_new"
            return 1
        else
            echo "[warn] Insufficient space in ${sys_dir} (avail=${avail_kb}KB, cur=${cur_kb}KB, need=${expected_kb}KB); keeping existing ${SYSTEM_HOSTS_FILE}" >&2
            return 1
        fi
    fi
    return 1
}

reclaim_ram_hosts() {
    if [ -f "$RAM_HOSTS_FILE" ] && [ "$RAM_HOSTS_FILE" != "$BACKUP_FILE" ] && [ -s "$BACKUP_FILE" ]; then
        ram_bytes=$(_file_size_bytes "$RAM_HOSTS_FILE")
        case "$ram_bytes" in ''|*[!0-9]*) ram_bytes=0 ;; esac
        if [ "$ram_bytes" -ge 1048576 ]; then
            rm -f "$RAM_HOSTS_FILE" 2>/dev/null
        fi
    fi
}

do_update() {
    ensure_base_hosts
    tmp_merged="${TMP_DIR}/adblock_merged.$$.tmp"
    rm -f "$tmp_merged"
    : > "$tmp_merged"

    # 1. Tier 0 CDN Primary (if configured) with automatic fallback to multi-source feeds
    cdn_ok=0
    if [ -n "$PRIMARY_CDN_URL" ]; then
        tmp_cdn="${TMP_DIR}/adblock_cdn.$$.tmp"
        rm -f "$tmp_cdn"
        if fetch_url "$PRIMARY_CDN_URL" "$tmp_cdn" 45; then
            cdn_cnt=$(awk 'END {print NR}' "$tmp_cdn" 2>/dev/null || echo 0)
            [ -z "$cdn_cnt" ] && cdn_cnt=0
            if [ "$cdn_cnt" -gt 1000 ]; then
                mv -f "$tmp_cdn" "$tmp_merged"
                cdn_ok=1
            fi
        fi
        rm -f "$tmp_cdn"
    fi

    if [ "$cdn_ok" -eq 0 ]; then
        set -f
        for url in $BLOCKLIST_URLS; do
            tmp_one="${TMP_DIR}/adblock_dl.$$.tmp"
            rm -f "$tmp_one"
            if fetch_url "$url" "$tmp_one" 90; then
                cnt=$(awk 'END {print NR}' "$tmp_one" 2>/dev/null || echo 0)
                [ -z "$cnt" ] && cnt=0
                if [ "$cnt" -gt 50 ]; then
                    cat "$tmp_one" >> "$tmp_merged"
                fi
            fi
            rm -f "$tmp_one"
        done
        set +f
    fi

    tmp_parsed="${RAM_HOSTS_FILE}.new.$$"
    rm -f "$tmp_parsed"
    wl_arg=""
    [ -s "$WHITELIST_FILE" ] && wl_arg="$WHITELIST_FILE"

    # 2. Universal parser into staging file (strips CRLF, lowercases, filters reserved/cosmetic/path/IP rules)
    awk -v has_wl="$([ -n "$wl_arg" ] && echo 1 || echo 0)" '
        BEGIN {
            res["localhost"]=1; res["localhost.localdomain"]=1; res["local"]=1;
            res["broadcasthost"]=1; res["0.0.0.0"]=1;
            res["ip6-localhost"]=1; res["ip6-loopback"]=1; res["ip6-localnet"]=1;
            res["ip6-mcastprefix"]=1; res["ip6-allnodes"]=1; res["ip6-allrouters"]=1; res["ip6-allhosts"]=1;
        }
        has_wl && NR==FNR {
            sub(/\r$/, "");
            sub(/#.*$/, "");
            sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "");
            if ($0 == "") next;
            split($0, a, /[ \t]+/);
            if (a[1] != "") wl[tolower(a[1])] = 1;
            next;
        }
        {
            sub(/\r$/, "");
            sub(/^[ \t]+/, ""); sub(/[ \t]+$/, "");
            if ($0 == "" || $0 ~ /^(#|!|\[|@@)/) next;
            if ($0 ~ /(##|#@#|#\?#|#\$#|#%#)/) next;
            d = "";
            if ($0 ~ /^(0\.0\.0\.0|127\.0\.0\.1)[ \t]+/) {
                sub(/#.*$/, "");
                split($0, f, /[ \t]+/);
                d = f[2];
            } else if ($0 ~ /^\|\|/) {
                rest = substr($0, 3);
                if (rest ~ /^[^$]*\//) next;
                lo = tolower(rest);
                if (lo ~ /\$(.*)(badfilter|domain=|removeparam|csp|redirect|header|rewrite|denyallow|dnsrewrite)/ || lo ~ /(\$|,)app(=|,|$)/) next;
                sub(/[\^$\/# \t].*$/, "", rest);
                if (index(rest, "*") > 0) next;
                d = rest;
            } else {
                sub(/#.*$/, "");
                sub(/[ \t]+$/, "");
                if ($0 !~ /[ \t]/) d = $0;
            }
            d = tolower(d);
            if (d == "" || length(d) > 253 || (d in res) || (d in wl)) next;
            if (d ~ /^[a-z0-9_][-a-z0-9_.]*\.[a-z0-9-]*[a-z][a-z0-9-]*$/ && d !~ /\.\./ && d !~ /(^-|-$|\.-|-\.)/) {
                n_lbl = split(d, lbls, ".");
                bad_lbl = 0;
                for (i = 1; i <= n_lbl; i++) {
                    if (length(lbls[i]) < 1 || length(lbls[i]) > 63) {
                        bad_lbl = 1;
                        break;
                    }
                }
                if (!bad_lbl && !seen[d]++) {
                    print "0.0.0.0", d;
                }
            }
        }' ${wl_arg:+"$wl_arg"} "$tmp_merged" > "$tmp_parsed" 2>/dev/null
    rm -f "$tmp_merged"

    parsed_lines=$(awk 'END {print NR}' "$tmp_parsed" 2>/dev/null || echo 0)
    [ -z "$parsed_lines" ] && parsed_lines=0

    # 3. Strict fail-closed validation on parsed domains (> 1000) before replacing RAM/Flash
    if [ "$parsed_lines" -gt 1000 ]; then
        # 4. Anti-Bypass: Append Canary Domains if enabled (respecting whitelist & avoiding duplicates)
        add_canary() {
            cdom="$1"
            if is_whitelisted "$cdom"; then
                return 0
            fi
            if ! grep -Fqx "0.0.0.0 ${cdom}" "$tmp_parsed" 2>/dev/null; then
                echo "0.0.0.0 ${cdom}" >> "$tmp_parsed"
            fi
        }

        if [ "$BLOCK_CANARY_DOH" = "1" ]; then
            add_canary "use-application-dns.net"
        fi
        if [ "$BLOCK_APPLE_PRIVATE_RELAY" = "1" ]; then
            add_canary "mask.icloud.com"
            add_canary "mask-h2.icloud.com"
            add_canary "mask-api.fe.apple-dns.net"
        fi

        mv -f "$tmp_parsed" "$RAM_HOSTS_FILE"

        # 5. Save persistent flash backup atomically only if changed (zero Flash wear)
        flash_changed=0
        if [ ! -f "$BACKUP_FILE" ] || ! cmp -s "$RAM_HOSTS_FILE" "$BACKUP_FILE" 2>/dev/null; then
            backup_tmp="${BACKUP_FILE}.new.$$"
            if cp "$RAM_HOSTS_FILE" "$backup_tmp" 2>/dev/null && mv -f "$backup_tmp" "$BACKUP_FILE" 2>/dev/null; then
                flash_changed=1
            else
                rm -f "$backup_tmp"
            fi
        fi
        now_ep=$(date +%s 2>/dev/null || echo 0)
        case "$now_ep" in ''|*[!0-9]*) now_ep=0;; esac
        if [ "$now_ep" -gt 0 ]; then
            check_tmp="${LAST_CHECK_EPOCH_FILE}.new.$$"
            if printf '%s\n' "$now_ep" > "$check_tmp" 2>/dev/null && mv -f "$check_tmp" "$LAST_CHECK_EPOCH_FILE" 2>/dev/null; then
                :
            else
                rm -f "$check_tmp"
            fi
        fi
        if [ "$flash_changed" -eq 1 ] || [ ! -s "$LAST_UPDATE_FILE" ] || [ ! -s "$LAST_EPOCH_FILE" ]; then
            date +"%Y-%m-%d %H:%M:%S" > "$LAST_UPDATE_FILE"
            if [ "$now_ep" -gt 0 ]; then
                printf '%s\n' "$now_ep" > "$LAST_EPOCH_FILE"
            else
                date +%s > "$LAST_EPOCH_FILE"
            fi
        fi

        if [ "$flash_changed" -eq 0 ] && grep -q "^0\.0\.0\.0 " "$SYSTEM_HOSTS_FILE" 2>/dev/null; then
            reclaim_ram_hosts
            return 0
        fi
        apply_hosts
        rc_apply=$?
        if [ "$rc_apply" -eq 0 ]; then
            reclaim_ram_hosts
        fi
        return "$rc_apply"
    fi

    # Fail-closed: clean up corrupted temp files, keep existing blocklist intact
    rm -f "$tmp_parsed"
    return 1
}

get_effective_last_epoch() {
    flash_ep=$(cat "$LAST_EPOCH_FILE" 2>/dev/null)
    case "$flash_ep" in ''|*[!0-9]*) flash_ep=0;; esac
    ram_ep=$(cat "$LAST_CHECK_EPOCH_FILE" 2>/dev/null)
    case "$ram_ep" in ''|*[!0-9]*) ram_ep=0;; esac
    if [ "$ram_ep" -gt "$flash_ep" ]; then
        echo "$ram_ep"
    else
        echo "$flash_ep"
    fi
}

do_check_inner() {
    ensure_base_hosts

    now=$(date +%s 2>/dev/null || echo 0)
    case "$now" in ''|*[!0-9]*) now=0;; esac
    # Check if router NTP time has synchronized (valid epoch > 1700000000)
    if [ "$now" -lt 1700000000 ]; then
        if [ -s "$BACKUP_FILE" ] || [ -s "$RAM_HOSTS_FILE" ]; then
            if ! grep -q "^0\.0\.0\.0 " "$SYSTEM_HOSTS_FILE" 2>/dev/null; then
                apply_hosts
            fi
        fi
        return 0
    fi

    last=$(get_effective_last_epoch)
    elapsed=$(awk -v n="$now" -v l="$last" 'BEGIN { print n - l }')

    # Trigger update if past interval (24h) or never updated
    if [ "$last" -eq 0 ] || [ "$elapsed" -ge "$UPDATE_INTERVAL_SECONDS" ]; then
        if ping -c 1 -W 3 8.8.8.8 >/dev/null 2>&1 || ping -c 1 -W 3 1.1.1.1 >/dev/null 2>&1; then
            do_update && return 0
        fi
    fi

    # Restore from persistent flash or RAM cache if system hosts lacks blocklist
    if [ -s "$BACKUP_FILE" ] || [ -s "$RAM_HOSTS_FILE" ]; then
        if ! grep -q "^0\.0\.0\.0 " "$SYSTEM_HOSTS_FILE" 2>/dev/null; then
            apply_hosts
        fi
    fi
    return 0
}

do_check() {
    [ -f "$PAUSED_FILE" ] && return 0
    acquire_lock || return 1
    do_check_inner
    rc=$?
    release_lock
    trap - EXIT HUP INT TERM
    return "$rc"
}

do_start() {
    rm -f "$PAUSED_FILE"
    if [ ! -s "$BACKUP_FILE" ] && [ ! -s "$RAM_HOSTS_FILE" ]; then
        do_update
    fi
    apply_hosts
}

do_stop() {
    echo "" > "$PAUSED_FILE"
    ensure_base_hosts
    cp "$BASE_HOSTS_FILE" "$SYSTEM_HOSTS_FILE"
    killall -HUP dnsmasq 2>/dev/null
}

do_toggle() {
    if [ -f "$PAUSED_FILE" ]; then
        do_start
    else
        do_stop
    fi
    do_status
}

do_status() {
    if [ -f "$PAUSED_FILE" ]; then
        echo "STATUS: PAUSED"
    else
        echo "STATUS: ACTIVE"
    fi
    cnt=$(grep -c "^0\.0\.0\.0 " "$SYSTEM_HOSTS_FILE" 2>/dev/null)
    echo "BLOCKED_DOMAINS: ${cnt:-0}"
    if [ -f "$LAST_UPDATE_FILE" ]; then
        echo "LAST_UPDATE: $(cat "$LAST_UPDATE_FILE" 2>/dev/null)"
    else
        echo "LAST_UPDATE: NEVER"
    fi

    last_ep=$(get_effective_last_epoch)
    now_ep=$(date +%s 2>/dev/null || echo 0)
    case "$now_ep" in ''|*[!0-9]*) now_ep=0;; esac
    if [ "$last_ep" -gt 0 ] && [ "$now_ep" -ge "$last_ep" ]; then
        awk_calc=$(awk -v n="$now_ep" -v l="$last_ep" -v intv="$UPDATE_INTERVAL_SECONDS" 'BEGIN {
            diff = n - l;
            rem = intv - diff;
            if (rem <= 0) {
                printf "DUE_NOW";
            } else {
                days = int(rem / 86400);
                hours = int((rem % 86400) / 3600);
                printf "IN %dd %dh (autonomous)", days, hours;
            }
        }')
        echo "NEXT_UPDATE: $awk_calc"
    else
        echo "NEXT_UPDATE: PENDING"
    fi

    # BusyBox ash lacks pgrep on some embedded routers
    # shellcheck disable=SC2009
    loop_pid=$(ps | grep "adblock.sh loop" | grep -v grep | awk '{print $1; exit}')
    # shellcheck disable=SC2009
    w_pid=$(ps | grep "watchdog.sh" | grep -v grep | awk '{print $1; exit}')
    if [ -n "$loop_pid" ]; then
        echo "ROUTER_AUTONOMY: FULLY_AUTONOMOUS (Loop PID $loop_pid, Watchdog PID ${w_pid:-none})"
    elif [ -n "$w_pid" ]; then
        echo "ROUTER_AUTONOMY: SUPERVISED (Watchdog PID $w_pid active, Loop starting)"
    else
        echo "ROUTER_AUTONOMY: UNMANAGED (No background supervisor running)"
    fi
}

do_loop() {
    while true; do
        sleep 1800
        do_check >/dev/null 2>&1
    done
}

ACTION="$1"
case "$ACTION" in
    start|resume)
        acquire_lock || exit 1
        do_start
        ;;
    stop|pause)
        acquire_lock || exit 1
        do_stop
        ;;
    toggle)
        acquire_lock || exit 1
        do_toggle
        ;;
    restart)
        acquire_lock || exit 1
        do_start
        ;;
    update)
        acquire_lock || exit 1
        do_update
        ;;
    check)
        do_check
        ;;
    loop)
        do_loop
        ;;
    status)
        do_status
        ;;
    *)
        echo "Usage: $0 {start|stop|pause|resume|toggle|restart|update|check|loop|status}"
        exit 1
        ;;
esac
rc=$?
release_lock
exit "$rc"
