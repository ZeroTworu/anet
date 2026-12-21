#!/usr/bin/env bash
# ==============================================================================
# Селективная маршрутизация инфраструктуры Контур.Толк (KTalk / JVB / STUN / TURN)
# через Cloudflare WARP (wgcf-profile) для сервера ANet (WRTC).
#
# Возможности:
#   - Идемпотентная пересборка правил table 100 и main (без дублей и без лишнего
#     обрыва живого WireGuard-интерфейса).
#   - Полный набор актуальных подсетей KTalk/JVB/STUN/TURN, включая:
#       * 213.189.204.0/24 (REG.RU AS197695 — *-talk-media*.ktalk.host)
#       * 45.90.244.0/24   (sts-talk-stun*.ktalk.host)
#       * 45.130.11.0/24   (stm-talk-stun*.ktalk.host)
#       * 89.169.16.0/20   (Yandex Cloud — *.ktalk.ru, stun*, bst-*, sd2-*)
#   - Автоматический резолв известных доменов KTalk (dig/getent) с добавлением
#     недостающих /24 в table 100 и main, если хостер выделит новые IP.
#   - Жёсткая самопроверка в конце: скрипт завершится с ошибкой, если хотя бы
#     один из проверенных хостов *.ktalk.host / *.ktalk.ru уходит мимо WARP.
#   - Режим --check: только проверка текущих маршрутов и TLS-доступности.
#
# Использование:
#   sudo ./contrib/scripts/setup_warp_ktalk.sh --on     # включить (по умолчанию)
#   sudo ./contrib/scripts/setup_warp_ktalk.sh --off    # отключить WARP (KTalk пойдёт через EXT_IF)
#   sudo ./contrib/scripts/setup_warp_ktalk.sh --check  # проверить маршруты и TLS
#   sudo EXTRA_KTALK_HOSTS="room.ktalk.ru" ./contrib/scripts/setup_warp_ktalk.sh --on
# ==============================================================================
set -euo pipefail

MODE="on"
case "${1:-}" in
    ""|--on)
        MODE="on"
        ;;
    --off)
        MODE="off"
        ;;
    --check)
        MODE="check"
        ;;
    -h|--help)
        sed -n '2,27p' "$0"
        exit 0
        ;;
    *)
        echo "[-] Неизвестный аргумент: $1 (поддерживаются: --on, --off, --check, --help)" >&2
        exit 1
        ;;
esac

WG_IF="${WG_IF:-wgcf-profile}"
WG_CONF="${WG_CONF:-/etc/wireguard/${WG_IF}.conf}"
ANET_SUBNET="${ANET_SUBNET:-172.112.0.0/16}"
WARP_ENDPOINT="${WARP_ENDPOINT:-162.159.192.1:2408}"
WG_MTU="${WG_MTU:-1280}"
WG_TXQLEN="${WG_TXQLEN:-2000}"
ROUTE_MTU="${ROUTE_MTU:-1240}"
ROUTE_ADVMSS="${ROUTE_ADVMSS:-1160}"
ANET_TCP_MSS="${ANET_TCP_MSS:-1040}"
TABLE_ID="${TABLE_ID:-100}"
RULE_PRIORITY="${RULE_PRIORITY:-100}"
KTALK_RESOLVE_HOSTS="${KTALK_RESOLVE_HOSTS:-1}"
FORCE_WG_RESTART="${FORCE_WG_RESTART:-0}"
BLOCK_FORWARD_QUIC_UDP_443="${BLOCK_FORWARD_QUIC_UDP_443:-0}"
EXTRA_KTALK_HOSTS="${EXTRA_KTALK_HOSTS:-}"
EXTRA_KTALK_CIDRS="${EXTRA_KTALK_CIDRS:-}"

EXT_IF="${EXT_IF:-$(ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev") {print $(i+1); exit}}')}"
EXT_IF="${EXT_IF:-net0}"

# Актуальные статические подсети KTalk (AS49675), медиамостов JVB (REG.RU)
# и релеев STUN/TURN (включая sts-/stm- и облачные подсети Yandex Cloud).
# Дубликаты вроде 89.169.16.0/24 убраны, т.к. входят в 89.169.16.0/20.
KTALK_CIDRS=(
    # Медиамосты JVB (REG.RU AS197695: 0-raz-talk-media04, 1-raz-talk-media07/08, raz-talk-media08)
    "213.189.204.0/24"
    # TURN/STUN релеи KTalk (sts-talk-stun*, stm-talk-stun*)
    "45.90.244.0/24"
    "45.130.11.0/24"
    # Основные подсети Контур.Толк и смежные медиа-кластеры
    "46.17.200.0/21"
    "91.197.180.0/23"
    "91.209.56.0/22"
    "91.221.60.0/23"
    "95.215.255.0/24"
    "193.17.92.0/23"
    "193.160.208.0/22"
    "193.232.166.0/24"
    "195.88.208.0/23"
    "195.208.159.0/24"
    "213.59.255.0/24"
    # Yandex Cloud (сигналинг *.ktalk.ru, stun1-4, bst-talk-stun*, sd2-talk-stun*)
    "89.169.16.0/20"
    "84.201.128.0/18"
    "51.250.0.0/17"
    "158.160.0.0/16"
    "130.193.32.0/19"
    "178.154.128.0/17"
)

# Хосты для автоматического дообнаружения подсетей и финальной проверки маршрутов
KTALK_HOSTS=(
    "ktalk.ru"
    "ycs3y048.ktalk.ru"
    "0-raz-talk-media04.ktalk.host"
    "1-raz-talk-media07.ktalk.host"
    "1-raz-talk-media08.ktalk.host"
    "raz-talk-media08.ktalk.host"
    "stun1.ktalk.host"
    "stun2.ktalk.host"
    "stun3.ktalk.host"
    "stun4.ktalk.host"
    "sts-talk-stun1.ktalk.host"
    "sts-talk-stun2.ktalk.host"
    "stm-talk-stun2.ktalk.host"
    "stm-talk-stun3.ktalk.host"
    "bst-talk-stun1.ktalk.host"
    "bst-talk-stun2.ktalk.host"
    "sd2-talk-stun3.ktalk.host"
    "sd2-talk-stun4.ktalk.host"
)

if [ -n "$EXTRA_KTALK_CIDRS" ]; then
    # shellcheck disable=SC2206
    EXTRA_C_ARR=($EXTRA_KTALK_CIDRS)
    KTALK_CIDRS+=("${EXTRA_C_ARR[@]}")
fi

if [ -n "$EXTRA_KTALK_HOSTS" ]; then
    # shellcheck disable=SC2206
    EXTRA_H_ARR=($EXTRA_KTALK_HOSTS)
    KTALK_HOSTS+=("${EXTRA_H_ARR[@]}")
fi

is_valid_public_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]] || return 1
    local a b c d
    IFS='.' read -r a b c d <<<"$ip"
    for o in "$a" "$b" "$c" "$d"; do
        [ "$o" -le 255 ] || return 1
    done
    # Исключаем loopback, RFC1918, link-local, CGNAT и multicast
    if [ "$a" -eq 0 ] || [ "$a" -eq 10 ] || [ "$a" -eq 127 ] || [ "$a" -ge 224 ]; then
        return 1
    fi
    if [ "$a" -eq 172 ] && [ "$b" -ge 16 ] && [ "$b" -le 31 ]; then
        return 1
    fi
    if [ "$a" -eq 192 ] && [ "$b" -eq 168 ]; then
        return 1
    fi
    if [ "$a" -eq 169 ] && [ "$b" -eq 254 ]; then
        return 1
    fi
    if [ "$a" -eq 100 ] && [ "$b" -ge 64 ] && [ "$b" -le 127 ]; then
        return 1
    fi
    return 0
}

resolve_ipv4_list() {
    local host="$1"
    if command -v dig >/dev/null 2>&1; then
        dig +short +time=2 +tries=1 A "$host" 2>/dev/null \
            | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' || true
    elif command -v getent >/dev/null 2>&1; then
        getent ahostsv4 "$host" 2>/dev/null \
            | awk '{print $1}' \
            | grep -E '^[0-9]{1,3}(\.[0-9]{1,3}){3}$' \
            | sort -u || true
    fi
}

cidr_in_list() {
    local needle="$1"
    shift
    local item
    for item in "$@"; do
        [ "$item" = "$needle" ] && return 0
    done
    return 1
}

cleanup_warp_routing() {
    # Удаляем catch-all правила wg-quick (если остались) и правила нашей таблицы
    while ip -4 rule del not fwmark 51820 table 51820 2>/dev/null; do :; done
    while ip -6 rule del not fwmark 51820 table 51820 2>/dev/null; do :; done
    while ip -4 rule del table "$TABLE_ID" 2>/dev/null; do :; done
    ip -4 route flush table "$TABLE_ID" 2>/dev/null || true

    # Удаляем per-subnet маршруты через $WG_IF из таблицы main (кроме адреса самого интерфейса)
    while read -r stale_cidr; do
        [ -n "$stale_cidr" ] || continue
        ip -4 route del "$stale_cidr" dev "$WG_IF" 2>/dev/null || true
    done < <(ip -4 route show dev "$WG_IF" proto boot 2>/dev/null | awk '$1 != "default" {print $1}'; \
             ip -4 route show dev "$WG_IF" scope link 2>/dev/null | awk '$0 !~ /proto kernel/ && $1 ~ /\// {print $1}')
    ip -4 route flush cache
}

cleanup_warp_iptables() {
    while iptables -t nat -D POSTROUTING -o "$WG_IF" -j MASQUERADE 2>/dev/null; do :; done
    while iptables -t mangle -D FORWARD -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
    while iptables -t mangle -D OUTPUT -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --clamp-mss-to-pmtu 2>/dev/null; do :; done
    for mss_val in "$ROUTE_ADVMSS" 1160 1080; do
        while iptables -t mangle -D OUTPUT -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$mss_val" 2>/dev/null; do :; done
        while iptables -t mangle -D FORWARD -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$mss_val" 2>/dev/null; do :; done
        while iptables -t mangle -D FORWARD -i "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$mss_val" 2>/dev/null; do :; done
    done
}

verify_routes_and_probes() {
    local expected_dev="${1:-$WG_IF}"
    local failures=0
    local checked=0
    echo ""
    echo "[*] Проверка маршрутов до хостов KTalk (ожидается dev ${expected_dev}):"
    local h ip route_line
    for h in "${KTALK_HOSTS[@]}"; do
        ip="$(resolve_ipv4_list "$h" | head -n1 || true)"
        [ -n "$ip" ] || continue
        is_valid_public_ipv4 "$ip" || continue
        checked=$((checked + 1))
        route_line="$(ip -4 route get "$ip" 2>/dev/null | head -n1 || true)"
        if grep -qw "dev ${expected_dev}" <<<"$route_line"; then
            printf "  [OK]   %-32s %-15s %s\n" "$h" "$ip" "$route_line"
        else
            printf "  [FAIL] %-32s %-15s %s\n" "$h" "$ip" "$route_line"
            failures=$((failures + 1))
        fi
    done

    if [ "$checked" -eq 0 ]; then
        echo "  [!] Не удалось отрезолвить ни одного хоста (проверьте DNS / dig)."
    fi

    echo ""
    echo "[*] Проверка TCP/TLS через системную маршрутизацию (без --interface):"
    local url out
    for url in "https://ktalk.ru/" "https://1-raz-talk-media08.ktalk.host/"; do
        out="$(curl -so /dev/null -w 'tcp=%{time_connect} tls=%{time_appconnect} code=%{http_code}' --max-time 6 "$url" 2>/dev/null || echo 'tcp=err tls=err code=000')"
        printf "  %-40s %s\n" "$url" "$out"
    done

    if [ "$failures" -gt 0 ]; then
        echo ""
        echo "[-] ВНИМАНИЕ: ${failures} хост(ов) KTalk всё ещё идут мимо ${expected_dev}!" >&2
        return 1
    fi
    return 0
}

if [ "$MODE" = "check" ]; then
    echo "[*] Режим --check (WG_IF=${WG_IF}, EXT_IF=${EXT_IF}, TABLE_ID=${TABLE_ID})"
    if ip link show "$WG_IF" >/dev/null 2>&1 && ip -4 rule show | grep -qw "lookup ${TABLE_ID}"; then
        echo "[*] Статус: WARP ВКЛЮЧЁН (${WG_IF}, table ${TABLE_ID})"
        verify_routes_and_probes "$WG_IF"
    else
        echo "[*] Статус: WARP ВЫКЛЮЧЕН (прямой маршрут через ${EXT_IF})"
        verify_routes_and_probes "$EXT_IF"
    fi
    exit $?
fi

if [ "$(id -u)" -ne 0 ]; then
    echo "[-] Запустите скрипт от root (sudo $0)." >&2
    exit 1
fi

if [ "$MODE" = "off" ]; then
    echo "[1/3] Удаляем policy routing (table ${TABLE_ID}) и маршруты через ${WG_IF}..."
    cleanup_warp_routing

    echo "[2/3] Удаляем NAT/TCPMSS правила для ${WG_IF} (FORWARD/MASQUERADE для anet+ -> ${EXT_IF} не трогаем)..."
    cleanup_warp_iptables

    echo "[3/3] Опускаем интерфейс ${WG_IF}..."
    if ip link show "$WG_IF" >/dev/null 2>&1; then
        wg-quick down "$WG_IF" 2>/dev/null || ip link del "$WG_IF" 2>/dev/null || true
    else
        echo "    Интерфейс ${WG_IF} уже выключен."
    fi

    verify_routes_and_probes "$EXT_IF"

    echo ""
    echo "[+] WARP для KTalk отключён (трафик идёт напрямую через ${EXT_IF})."
    echo "    Перезапустите anet-vpn.service, чтобы перепривязать WRTC-сокет к ${EXT_IF}:"
    echo "    sudo systemctl restart anet-vpn.service"
    exit 0
fi

if [ ! -f "$WG_CONF" ]; then
    echo "[-] Не найден конфигурационный файл $WG_CONF!" >&2
    echo "    Сгенерируйте профиль wgcf (wgcf register --accept-tos && wgcf generate)" >&2
    echo "    и скопируйте wgcf-profile.conf в $WG_CONF." >&2
    exit 1
fi

echo "[1/6] Обновляем конфигурацию ${WG_CONF} (Table = off, MTU = ${WG_MTU}, endpoint ${WARP_ENDPOINT})..."
sed -i '/^[[:space:]]*Table[[:space:]]*=/Id;/^[[:space:]]*MTU[[:space:]]*=/Id' "$WG_CONF"
sed -i "/^\[Interface\]/a Table = off\nMTU = ${WG_MTU}" "$WG_CONF"
sed -i "s/engage\.cloudflareclient\.com:2408/${WARP_ENDPOINT}/g" "$WG_CONF"

echo "[2/6] Проверяем/поднимаем интерфейс ${WG_IF} (без лишнего обрыва при повторном запуске)..."
if [ "$FORCE_WG_RESTART" = "1" ] && ip link show "$WG_IF" >/dev/null 2>&1; then
    wg-quick down "$WG_IF" 2>/dev/null || true
fi
if ! ip link show "$WG_IF" >/dev/null 2>&1; then
    wg-quick up "$WG_IF"
fi

PEER_KEY="$(wg show "$WG_IF" peers 2>/dev/null | head -n1 || true)"
if [ -n "$PEER_KEY" ] && [ -n "$WARP_ENDPOINT" ]; then
    wg set "$WG_IF" peer "$PEER_KEY" endpoint "$WARP_ENDPOINT"
fi

ip link set dev "$WG_IF" mtu "$WG_MTU" txqueuelen "$WG_TXQLEN" up
tc qdisc replace dev "$WG_IF" root fq_codel

echo "[3/6] Включаем IPv4 forwarding и loose rp_filter..."
sysctl -qw net.ipv4.ip_forward=1
for f in /proc/sys/net/ipv4/conf/*/rp_filter; do
    echo 2 > "$f"
done

echo "[4/6] Пересобираем policy routing (table ${TABLE_ID}) и маршруты в main (MTU ${ROUTE_MTU} / advmss ${ROUTE_ADVMSS})..."
cleanup_warp_routing

# При необходимости дообнаруживаем новые /24 по списку известных доменов KTalk
DISCOVERED_CIDRS=()
if [ "$KTALK_RESOLVE_HOSTS" = "1" ]; then
    echo "    Дообнаружение IPv4 по списку доменов KTalk..."
    # Временный default в table $TABLE_ID нужен только чтобы проверять попадание в статические правила
    for cidr in "${KTALK_CIDRS[@]}"; do
        ip -4 rule add to "$cidr" table "$TABLE_ID" priority "$RULE_PRIORITY"
    done
    ip -4 route replace default dev "$WG_IF" mtu "$ROUTE_MTU" advmss "$ROUTE_ADVMSS" table "$TABLE_ID"
    ip -4 route flush cache

    for h in "${KTALK_HOSTS[@]}"; do
        while read -r ip; do
            [ -n "$ip" ] || continue
            is_valid_public_ipv4 "$ip" || continue
            route_line="$(ip -4 route get "$ip" 2>/dev/null | head -n1 || true)"
            if ! grep -qw "dev ${WG_IF}" <<<"$route_line"; then
                IFS='.' read -r a b c _ <<<"$ip"
                new_cidr="${a}.${b}.${c}.0/24"
                if ! cidr_in_list "$new_cidr" "${KTALK_CIDRS[@]}" \
                   && ! cidr_in_list "$new_cidr" "${DISCOVERED_CIDRS[@]+"${DISCOVERED_CIDRS[@]}"}"; then
                    echo "    [+] Обнаружена новая подсеть для ${h} (${ip}): добавляем ${new_cidr}"
                    DISCOVERED_CIDRS+=("$new_cidr")
                    ip -4 rule add to "$new_cidr" table "$TABLE_ID" priority "$RULE_PRIORITY"
                fi
            fi
        done < <(resolve_ipv4_list "$h")
    done
    ALL_CIDRS=("${KTALK_CIDRS[@]}" "${DISCOVERED_CIDRS[@]+"${DISCOVERED_CIDRS[@]}"}")
else
    for cidr in "${KTALK_CIDRS[@]}"; do
        ip -4 rule add to "$cidr" table "$TABLE_ID" priority "$RULE_PRIORITY"
    done
    ip -4 route replace default dev "$WG_IF" mtu "$ROUTE_MTU" advmss "$ROUTE_ADVMSS" table "$TABLE_ID"
    ALL_CIDRS=("${KTALK_CIDRS[@]}")
fi

# Дублируем scope link маршруты в main (для прозрачной диагностики и любых lookup по main)
for cidr in "${ALL_CIDRS[@]}"; do
    ip -4 route replace "$cidr" dev "$WG_IF" scope link mtu "$ROUTE_MTU" advmss "$ROUTE_ADVMSS"
done
ip -4 route flush cache

echo "    Применено подсетей: ${#ALL_CIDRS[@]} (статических: ${#KTALK_CIDRS[@]}, авто-найдено: ${#DISCOVERED_CIDRS[@]})"

echo "[5/6] Настраиваем iptables (FORWARD anet+, MASQUERADE на ${EXT_IF}/${WG_IF}, TCPMSS)..."
iptables -P FORWARD ACCEPT

while iptables -D FORWARD -i anet+ -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable 2>/dev/null; do :; done
while iptables -D FORWARD -i anet+ -j ACCEPT 2>/dev/null; do :; done
while iptables -D FORWARD -o anet+ -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null; do :; done
while iptables -D FORWARD -o anet+ -j ACCEPT 2>/dev/null; do :; done

if [ "$BLOCK_FORWARD_QUIC_UDP_443" = "1" ]; then
    iptables -I FORWARD 1 -i anet+ -p udp --dport 443 -j REJECT --reject-with icmp-port-unreachable
    iptables -I FORWARD 2 -i anet+ -j ACCEPT
    iptables -I FORWARD 3 -o anet+ -j ACCEPT
else
    iptables -I FORWARD 1 -i anet+ -j ACCEPT
    iptables -I FORWARD 2 -o anet+ -j ACCEPT
fi

while iptables -t nat -D POSTROUTING -s "$ANET_SUBNET" -o "$EXT_IF" -j MASQUERADE 2>/dev/null; do :; done
iptables -t nat -A POSTROUTING -s "$ANET_SUBNET" -o "$EXT_IF" -j MASQUERADE

# Чистим старые NAT/TCPMSS для $WG_IF и выставляем актуальные значения под MTU WARP (1240 -> 1160) и anet+ (1040)
cleanup_warp_iptables
iptables -t nat -A POSTROUTING -o "$WG_IF" -j MASQUERADE
for mss_val in "$ANET_TCP_MSS" 1040 1000; do
    while iptables -t mangle -D FORWARD -i anet+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$mss_val" 2>/dev/null; do :; done
    while iptables -t mangle -D FORWARD -o anet+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$mss_val" 2>/dev/null; do :; done
done

iptables -t mangle -I OUTPUT 1 -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$ROUTE_ADVMSS"
iptables -t mangle -I FORWARD 1 -o "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$ROUTE_ADVMSS"
iptables -t mangle -I FORWARD 2 -i "$WG_IF" -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$ROUTE_ADVMSS"
iptables -t mangle -I FORWARD 3 -i anet+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$ANET_TCP_MSS"
iptables -t mangle -I FORWARD 4 -o anet+ -p tcp --tcp-flags SYN,RST SYN -j TCPMSS --set-mss "$ANET_TCP_MSS"

echo "[6/6] Финальная проверка маршрутов и доступности..."
verify_routes_and_probes "$WG_IF"

echo ""
echo "[+] Готово. Если anet-vpn.service уже запущен, перезапустите его для перепривязки WRTC-сокета к ${WG_IF}:"
echo "    sudo systemctl restart anet-vpn.service"
echo "    После перезапуска в логе должно появиться: Pinned WebRTC UDP socket to physical interface IP: 172.16.0.2"
