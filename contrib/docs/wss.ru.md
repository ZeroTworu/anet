# Транспорт `ws://` / `wss://` (WebSocket): топология, режимы работы и настройка

> Актуально на @b933253 (базовая спецификация `@20bb771` с доработками `@072b0b1`, `@4812c43`, `@4ff7816`, `@b933253`)

## 1. Режимы развёртывания: напрямую и через CDN / Edge-прокси

Транспорт WebSocket (`ws://` и `wss://`) поддерживает **оба режима эксплуатации** без необходимости пересборки клиента или сервера:

### Режим А: Прямое подключение к серверу (Direct Mode — без CDN)
Клиент подключается напрямую к целевому VPN-серверу:
1. **Через Nginx на самом VPN-сервере (`wss://example.com:443/socket`):**
   ```text
   [клиент] --wss:// (TLS 1.3 + ALPN) --> [Nginx на целевом сервере :443]
                                          --ws:// (loopback 127.0.0.1:8080)--> [anet-server] --> [интернет]
   ```
   Это основной рекомендуемый вариант для прямого подключения: трафик идёт без посредников с минимальным RTT, а снаружи порт `443` выглядит как обычный веб-сайт с валидным сертификатом Let's Encrypt и сайтом-прикрытием (decoy) на корневом пути `/`.
2. **Напрямую в сокет `anet-server` (`ws://203.0.113.10:8080/socket`):**
   ```text
   [клиент] --ws://--> [anet-server :8080] --> [интернет]
   ```
   Может использоваться во внутренних сетях, при отладке или за внешним L4/TLS-балансировщиком. Так как полезная нагрузка уже зашифрована на уровне ASTP (`X25519` + `ChaCha20-Poly1305`), отсутствие внешнего TLS не снижает криптографическую стойкость данных.

### Режим Б: Работа через CDN или промежуточный узел (CDN / Relay Mode)
Изначально транспорт проектировался также для прохождения через облачные CDN (Cloudflare, CDNVideo и аналоги) или промежуточные reverse-proxy в «белой» зоне:
```text
[клиент] --wss://--> [ТСПУ / фильтрация]
         --wss://--> [Edge-нода CDN или белый IP с Nginx + TLS]
         --ws(s)://--> [anet-server] --> [интернет]
```

`anet-server` **не завершает TLS внутри себя** — он всегда слушает обычный `ws://` на внутреннем адресе (`server.websocket_bind_to`). Вся TLS-терминация и отдача сайта-прикрытия вынесены на Nginx (или Caddy).

---

## 2. Почему TLS вынесен на Nginx, а не встроен в `anet-server`

С точки зрения защиты от активного зондирования (Active Probing со стороны ТСПУ и систем DPI) выделенный веб-сервер перед `anet-server` решает две критические задачи:

1. **Настоящий сертификат вместо самоподписанного.** Системы активного зондирования подключаются к IP:443 и проверяют цепочку доверия сертификата. Сертификат Let's Encrypt, автоматически обслуживаемый Nginx/Certbot, неотличим от обычного коммерческого веб-ресурса.
2. **Сайт-прикрытие (Decoy Content).** На всех путях, кроме секретного пути WebSocket (`websocket_path`), Nginx отдаёт полноценный статический сайт или веб-приложение. Кроме того, даже при обращении на сам путь `/socket` обычным браузером (без заголовка `Upgrade: websocket`) Nginx возвращает стандартный `404 Not Found`.

---

## 3. Архитектура конвейера данных и оптимизации производительности

Для достижения высокой пропускной способности (как напрямую, так и через прокси/CDN) в транспорте реализован полнодуплексный конвейер:

1. **Полнодуплексный Split-конвейер (Full-Duplex Reader/Writer):**
   * Каждый сокет пула делится (`StreamExt::split`) на полностью независимые асинхронные задачи чтения и записи: чтение входящих кадров больше не блокируется на время записи/ожидания ответа, а серверные очереди работают **неблокирующе** (`@b32822e`, `anet-server/src/servers/websocket.rs:142–170, 276–305`): на uplink (`run_uplink_sink`) используется `tun_tx.try_send(packet)` с дропом обычных и истёкших пакетов при переполнении очереди TUN (`TrySendError::Full`), а на downlink (`run_downlink_dispatcher`) — `slot_tx.try_send(packet)` с перебросом в другие активные слоты пула и **tail-drop**, если все слоты пула заполнены. Это исключает блокировку общего роутера и зависание сессий из-за одного медленного сокета.
   * Буферы сокета WebSocket расширены и настраиваются через `[websocket]` (по умолчанию `read_buffer_size = 128 КБ`, `write_buffer_size = 128 КБ`, `max_write_buffer_size = 512 КБ`, `max_message_size = 256 КБ`).
   * Все блокирующие сетевые операции записи, закрытия и рукопожатия (`ws_sink.send` для данных/Ping/Pong/Close, `close`, HTTP Upgrade и фазы ASTP/MUX) защищены настраиваемыми таймаутами (`write_timeout_ms`, `close_timeout_ms`, `handshake_timeout_secs`), чтобы полуоткрытый («чёрная дыра») TCP-сокет за CDN/NAT не замораживал задачу отправки или реконнекта навсегда.
2. **Отсутствие двойного фреймирования (Zero Redundant Framing):**
   * Протокол WebSocket (RFC 6455) уже содержит собственную длину каждого бинарного фрейма (`Message::Binary`).
   * Поэтому между клиентом и сервером в каждом `Message::Binary` передаётся один или несколько склеенных пакетов с 2-байтовым префиксом длины `[len: u16 BE][encrypted_astp_packet]` без лишних внешних обёрток.
3. **Адаптивная агрегация пакетов на отправке (Coalescing 16–64 КБ):**
   * Если в очереди накопилась пачка пакетов, воркер отправки вычитывает их через `try_recv()` и отправляет **одним** WebSocket-фреймом за один системный вызов.
   * При одном активном сокете используется `single_coalesce_budget_bytes` (по умолчанию **64 КБ**); при активном мульти-сокетном пуле (`active_sockets > 1`) — `pool_coalesce_budget_bytes` (по умолчанию **16 КБ**), чтобы пачки равномерно разбирались несколькими воркерами, а не уходили целиком в один сокет.
4. **Раздельные AEAD-полупространства и Reassembly-окно:**
   * Клиент нумерует исходящие пакеты начиная с `CLIENT_SEQUENCE_START = 1 << 63`, сервер — с `SERVER_SEQUENCE_START = 0`, что полностью исключает коллизию `(Key, Nonce)` при параллельной передаче через несколько сокетов.
   * На принимающей стороне `ReassemblyQueue` (по умолчанию окно `2048` пакетов, `gap_timeout = 150 мс`; настраивается через `[websocket]`) восстанавливает порядок IP-пакетов, если соседние кадры пришли по разным сокетам пула с отличающимся RTT.
5. **Принудительный `TCP_NODELAY = true`:**
   * И на клиенте (`connect_async_with_config(..., true)`), и на сервере (`stream.set_nodelay(true)`) алгоритм Нейгла принудительно отключён, что исключает 40-миллисекундные задержки TCP ACK при обмене мелкими фреймами.
6. **Пул параллельных WebSocket-соединений (`?pool=N` / `?mux=N`), защита от рассинхрона и Resume:**
   * Клиент по умолчанию открывает пул из **4 параллельных WebSocket-соединений** (максимум `8`) в рамках одной ASTP-сессии.
   * Первый слот выполняет полное ASTP-рукопожатие, а остальные подключаются за **1 RTT** по протоколу `WS_MUX_BIND` (`ANETMUX1` / `ANETOK01`). На сервере `WsSessionPool` и маршруты `ClientRegistry` регистрируются **до** отправки финального `AuthResponse`, исключая гонку при мгновенном старте `WS_MUX_BIND` от соседних слотов (при сбое отправки `AuthResponse` выполняется откат регистрации).
   * Если серверный пул потерян (например, из-за перезапуска узла или протухания сессии) или отклонён по `WS_MUX_BIND`, даже при локально ненулевом `active_slots` воркер слота по достижении порогов `bind_reject_max_retries` / `bind_max_retries` отменяет устаревшее поколение (`cancel_tx`) и запускает восстановление ASTP-сессии с актуальным `cur_gen.session_id`.
   * На сервере `resume_window_secs` (по умолчанию `45` с) задаёт время удержания suspended-сессии. Если к моменту Phase 3 `resume_session_id` уже недоступен, при `resume_allow_fresh_fallback = true` сервер освобождает возможную полумёртвую запись с тем же `session_id`, при необходимости перепроверяет права доступа у `AuthProvider` и выдаёт новую сессию (либо сразу возвращает `AuthError` при `resume_allow_fresh_fallback = false`). Если при этом сменился туннельный IP/шлюз и на клиенте включён `abort_on_ip_change = true`, транспорт немедленно завершает `reconnect_astp_session`, позволяя `ANetClient` сразу пересоздать TUN и маршруты.
7. **Предразрешение адресов (`PinnedTargets`), bypass-маршруты и общий `BrowserProfile::cookie_jar`:**
   * Перед подъёмом TUN клиент один раз резолвит хост из `dsn` (предпочитая IPv4 и отдавая их через `bypass_ips()` для гарантированного создания `/32` bypass-маршрутов, с IPv6 в хвосте), крутит адреса по round-robin и логирует полные цепочки ошибок (`{e:#}`) при реконнектах.
   * `Set-Cookie` от CDN/прокси (как на HTTP/1.1 Upgrade, так и на HTTP/2 Extended CONNECT) сохраняются в общий `BrowserProfile::cookie_jar`, поэтому заголовок `Cookie` подставляется **до** сортировки строго на своё место из `ws_headers_order` (а не дописывается в конец запроса).
8. **WSS поверх HTTP/2 (RFC 8441 Extended CONNECT) с авто-фоллбэком на HTTP/1.1 и L7-выравнивание:**
   * Для `wss://` клиент сначала устанавливает TLS с полноценным браузерным `ALPN: ["h2", "http/1.1"]`, `ech_grease` (`0xfe0d`), `alps_h2` (`0x44cd`) и `cert_compression` (`0x001b`). Если сервер согласует `h2` и присылает `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1` (Cloudflare и современные CDN), клиент открывает WebSocket через `:method = CONNECT`, `:protocol = websocket` (RFC 8441) поверх `H2WsStream`.
   * Если сервер выбирает `http/1.1`, клиент сразу выполняет HTTP/1.1 Upgrade в том же TLS-соединении (**0 лишних RTT**). Если сервер выбирает `h2`, но не поддерживает RFC 8441 (например, стандартный Nginx), клиент кеширует фоллбэк в `PinnedTargets` на текущую сессию и автоматически переключается на HTTP/1.1 Upgrade.
   * В Upgrade / CONNECT-запросы добавляется стандартный браузерный `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits` (при отсутствии подтверждения сервером сжатие не активируется и не тратит CPU).
   * Клиент **не инициирует** собственные 4-байтовые `Message::Ping` (браузеры никогда не шлют клиентские WS Ping — keepalive держит сервер, клиент исправно отвечает `Pong`).

### 3.1. Зачем вообще нужен пул параллельных соединений («нафига параллелиться»)

На первый взгляд может показаться, что раз VPN уже инкапсулирует десятки TCP/UDP-потоков пользователя (браузер, `iperf3 -P 2` и т. д.) внутрь одного IP-туннеля, достаточно одного WebSocket или одного HTTP/2-соединения. На практике при работе через прокси, CDN (Cloudflare) и ТСПУ **одиночный TCP-поток упирается в физические и протокольные ограничения**:

1. **TCP-over-TCP Head-of-Line (HoL) Blocking:** в одиночном WebSocket все пакеты всех приложений едут по одному внешнему TCP-соединению. Потеря даже одного TCP-сегмента на участке `клиент ↔ Cloudflare ↔ сервер` замораживает доставку *всех* следующих WebSocket-фреймов в ядре до завершения SACK/ретрансмита (~1–2 RTT). Внутренние TCP-потоки внутри туннеля видят скачок задержки и сразу режут окно (`cwnd`), проваливая скорость до 1–2 Мбит/с с провалами в `0.00 bits/sec`.
2. **HTTP/2 не спасает для WebSocket:** даже при наличии HTTP/2 (`RFC 8441`) несколько логических стримов всё равно делят **одно и то же** подлежащее TCP-соединение и буферы edge-прокси. Потеря TCP-пакета точно так же останавливает все H2-стримы одновременно. Именно поэтому Xray / v2ray и другие прокси-туннели при работе поверх `WS`/`gRPC`/`SplitHTTP` через CDN открывают пул **отдельных физических TCP+TLS-соединений**.
3. **Ограничение полосы и буферов на 1 соединение со стороны CDN/ТСПУ:** edge-прокси и промежуточные фильтры ограничивают размер окна, скорость сглаживания и буферизацию *на каждый TCP-сокет* (например, одиночный HTTPS-поток через CF до сервера может выдавать ~60–70 Мбит/с, а 4 параллельных потока — уже 100+ Мбит/с). При нескольких сокетах в пуле пока одно соединение ждёт ретрансмита или ротируется, остальные 3 продолжают качать данные без остановки конвейера.
4. **Почему оптимум — `?pool=4`, а не `?pool=8`:**
   * При тестировании через Cloudflare (`RU -> CF FRA -> NL VPS`, `iperf3 -P 2`) пул `?pool=4` дал лучший баланс: скачивание (downlink) выросло с ~1–2 Мбит/с до **66–75 Мбит/с** средних (пики **88 Мбит/с**), а отдача (uplink) разогналась до **50 Мбит/с** в пике.
   * При увеличении до `?pool=6..8` (8 — жёсткий потолок) растёт разброс RTT между 6–8 независимыми TCP-соединениями: пакеты одного внутреннего потока чаще приходят вразнобой, упираются в окно ожидания `ReassemblyQueue` (`150 мс`), что увеличивает TCP-ретрансмиты внутри туннеля и снижает среднюю скорость отдачи.

### 3.2. Планировщик пула: симметричный 5-tuple Flow-Affinity (`[websocket].pool_scheduler`)

В ранних версиях использовалась балансировка `work-stealing / round-robin` по батчам, из-за чего соседние пакеты одного внутреннего TCP-потока могли уходить по разным WS-сокетам пула с разным RTT и ждать восстановления порядка в `ReassemblyQueue`.

**Текущая реализация (по умолчанию, `@072b0b1`):** включён режим **5-tuple Flow-Affinity** (`[websocket].pool_scheduler = "flow_hash"`, переключение на старый режим — `"round_robin"`):
* симметричный хэш внутреннего IP-потока (`anet_common::transport::symmetric_ip_flow_hash`) закрепляет каждый TCP/UDP-поток за конкретным слотом пула `0..pool_size` с per-slot очередями без общего `Mutex`;
* сервер дополнительно запоминает отображение `flow_hash -> slot_id` по Uplink, возвращая Downlink того же потока в тот же WS-сокет **без межсокетного переупорядочивания** и задержек `ReassemblyQueue`, а разные потоки (разные вкладки, `-P 4`, торрент) параллелятся по разным сокетам пула;
* **известный компромисс:** один одиночный внутренний поток (`iperf3 -P 1`) в режиме `flow_hash` ограничен пропускной способностью одного WS-сокета, тогда как при `round_robin` он может утилизировать весь пул.

### 3.3. Диагностика просадок Upload при быстром Download (эффект «BBR на сервере vs CUBIC у клиента»)

Если при работе через CDN (`WSS`) **Download высокий (60–80+ Мбит/с), а Upload стабильно зажат в 3–7 Мбит/с** даже при `?pool=1` и отсутствии буферблоата, перед тем как винить `websocket.rs` или CDN, обязательно проверь сам исходящий канал VPS (подробный разбор реального кейса — в [`speed.test.md`](../../speed.test.md)):

1. **Почему локальный тест на VPS обманчив:** на многих VPS включён `net.ipv4.tcp_congestion_control = bbr`. BBR игнорирует `1–2%` случайных потерь и выбивает 250–450 Мбит/с (маскируя проблему тысячами ретрансмитов). Downlink в `WSS` едет внутри TCP-сокета сервера (под BBR), поэтому держит скорость, а Uplink пробрасывает наружу клиентский `CUBIC`, который на тех же `1–2%` потерь внешнего интерфейса VPS складывается по закону Матиса.
2. **Быстрая проверка на сервере (без ANet и без CDN):**
   ```bash
   iperf3 -C cubic -c <external_iperf3_host> -p <port> -P 4 -t 10
   ping -i 0.01 -c 500 1.1.1.1
   ```
   Если `-C cubic` напрямую с сервера проваливается в разы относительно `bbr`, а частый пинг до `1.1.1.1` показывает `> 0.3–1%` потерь — проблема в исходящем аплинке/ноде хостера, а не в `WSS`.

---

## 4. Примеры настройки Nginx

Ниже приведены готовые конфигурации Nginx для размещения непосредственно на VPN-сервере (прямой режим) или на промежуточном прокси-узле.

### 4.1. Полный конфиг Nginx с TLS (HTTPS :443 + сайт-прикрытие)

Файл `/etc/nginx/sites-available/ws-node.conf`:

```nginx
# Опциональный пул постоянных соединений к локальному anet-server
upstream anet_ws_backend {
    server 127.0.0.1:8080;
    keepalive 64;
}

server {
    listen 80;
    listen [::]:80;
    server_name example.com;

    # Редирект всего HTTP-трафика на HTTPS
    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name example.com;

    # Сертификаты Let's Encrypt (certbot)
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;

    # Отключаем алгоритм Нейгла на уровне TLS/TCP сокета Nginx
    tcp_nodelay on;

    # 1. Сайт-прикрытие (Decoy) для браузеров и сканеров ТСПУ
    location / {
        root /var/www/html;
        index index.html index.htm;
        try_files $uri $uri/ =404;
    }

    # 2. Маршрут WebSocket-транспорта (должен совпадать с websocket_path в server.toml)
    location /socket {
        # Скрываем эндпоинт от обычных GET-запросов без заголовка WebSocket Upgrade
        if ($http_upgrade !~* "websocket") {
            return 404;
        }

        proxy_pass http://anet_ws_backend;
        proxy_http_version 1.1;

        # Обязательные заголовки переключения протокола (RFC 6455)
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "Upgrade";

        # Проброс реального IP клиента
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # КРИТИЧНО: полностью отключаем буферизацию пакетов в Nginx
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_socket_keepalive on;

        # Длинные таймауты, чтобы Nginx не рвал туннель в моменты простоя
        proxy_connect_timeout 60s;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;

        # Запрет буферизации и кэширования для вышестоящих CDN (если используются)
        add_header X-Accel-Buffering "no" always;
        add_header Cache-Control "private, no-store, no-cache, max-age=0, must-revalidate" always;
    }
}
```

### 4.2. Конфиг Nginx за CDN или в режиме чистого HTTP (:80)

Если TLS терминируется на стороне CDN (или на внешнем фронтенде), достаточно секции `server` на порту `80`:

```nginx
server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    tcp_nodelay on;

    location / {
        root /var/www/html;
        index index.html;
    }

    location /socket {
        if ($http_upgrade !~* "websocket") {
            return 404;
        }

        proxy_pass http://127.0.0.1:8080;
        proxy_http_version 1.1;

        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection "Upgrade";
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;
        proxy_request_buffering off;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;

        add_header X-Accel-Buffering "no" always;
        add_header Cache-Control "private, no-store, no-cache, max-age=0, must-revalidate" always;
    }
}
```

---

## 5. Настройка `client.toml` и `server.toml`

### 5.1. Клиент (`client.toml`)

```toml
[stealth]
# Профиль TLS ClientHello (ALPN: "h2, http/1.1" для WSS/RFC 8441 с фоллбэком на "http/1.1") и HTTP-заголовков:
# "auto" (по умолчанию) | "chrome" | "firefox" | "safari" | "randomized"
tls_fingerprint = "auto"
# Защита от активного спуфинга ТСПУ (по умолчанию: true — разрывает соединение на этапе TLS Handshake
# при подмене сертификата до отправки HTTP Upgrade / Sec-WebSocket-Key и пути /socket)
tls_verify_peer = true
# L4 TCP-фрагментация TLS ClientHello (`tlshello`) для обхода DPI по открытому SNI:
# режет первый пакет 0x16 0x03 на фрагменты заданного диапазона байт (синтаксис Xcore "X..Y")
tls_frag_enabled = false
tls_frag_length = "10..20"
tls_frag_delay_ms = "0"

[[servers]]
name = "Direct or CDN Node [WSS]"
# Схема wss:// (через Nginx/CDN с TLS) или ws:// (без TLS)
# Дополнительные query-параметры (опционально):
#   ?pool=4            — количество параллельных WebSocket-соединений в пуле (по умолчанию 4, макс. 8)
#   ?fp=firefox        — переопределение TLS-профиля ("auto", "chrome", "firefox", "safari", "randomized")
#   ?verify=1          — управление проверкой сертификата (по умолчанию включена)
#   ?pin=<SHA256>      — SHA-256 пиннинг сертификата или SPKI публичного ключа
#   ?tls_frag=1        — включить L4 TCP-фрагментацию ClientHello (`tlshello`) для этой ноды
#   ?tfrag=10..20      — диапазон длины фрагмента в байтах (`X..Y` или `N`)
#   ?tdelay=0          — задержка между фрагментами ClientHello в мс (`X..Y` или `N`)
dsn = "wss://example.com/socket?pool=4"
timeout_secs = 10
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"
# Опциональные переопределения на уровне ноды:
# tls_fingerprint = "randomized"
# tls_verify_peer = true
# tls_pin_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
# tls_frag_enabled = true
# tls_frag_length = "10..20"
# tls_frag_delay_ms = "0"

# Интервал плановой ротации долгоживущих WebSocket-соединений (в секундах)
websocket_min_session_secs = 900
websocket_max_session_secs = 1800

[websocket]
# Размер скользящего окна ReassemblyQueue и таймаут дыры последовательности (мс).
# Для каналов 250+ Мбит/с рекомендуется увеличивать окно до 4096..8192.
reassembly_queue_max_size = 2048
reassembly_gap_timeout_ms = 150

# Таймауты операций WebSocket (мс / сек)
write_timeout_ms = 10000
close_timeout_ms = 2000
handshake_timeout_secs = 15
h2_decoy_timeout_secs = 5
close_notify_on_forced_close = false

# Устаревшие поля клиентского WS Ping (сохранены для обратной совместимости конфига;
# клиент больше не инициирует WS Ping — keepalive ведёт сервер, клиент отвечает Pong)
ping_interval_min_secs = 25
ping_interval_max_secs = 50

# Емкость очереди исходящих пакетов и входящих батчей
tx_queue_capacity = 512
downlink_queue_capacity = 1024

# Бюджеты коалесценции (байт): для пула (>1 сокета) и для одиночного сокета
pool_coalesce_budget_bytes = 16384
single_coalesce_budget_bytes = 65536

# Буферы и лимит сообщения tokio-tungstenite (байт)
max_message_size = 262144
read_buffer_size = 131072
write_buffer_size = 131072
max_write_buffer_size = 524288

# Эскалация WS_MUX_BIND при локально активных слотах (0 — без лимита) и задержки повторов (мс)
bind_max_retries = 3
bind_reject_max_retries = 2
bind_retry_min_ms = 500
bind_retry_max_ms = 1500

# Бюджет и паузы цикла reconnect_astp_session, а также мгновенный сброс при смене IP/шлюза
# reconnect_timeout_secs = 30 # по умолчанию: max(server.timeout_secs, 10) * 3
reconnect_retry_min_ms = 350
reconnect_retry_max_ms = 1400
abort_on_ip_change = true
```

*Примечание по проверке сертификата, RFC 8441 и защите от активного спуфинга ТСПУ:* клиентский TLS-коннектор WebSocket на базе BoringSSL для `wss://` пробует `ALPN: ["h2", "http/1.1"]` + RFC 8441 Extended CONNECT (`:protocol=websocket`) с автоматическим фоллбэком на HTTP/1.1 Upgrade (`ALPN: ["http/1.1"]`), формирует порядок заголовков (включая `Cookie` и `Sec-WebSocket-Extensions`) строго по профилю браузера (`ws_headers_order` из `[[browser_profiles]]`) и по умолчанию (`tls_verify_peer = true`) проверяет цепочку доверия сертификата (WebPKI + совпадение домена SNI) либо сверяет криптографический пин `tls_pin_sha256`. Если ТСПУ пытается перехватить TLS-сессию поддельным сертификатом, рукопожатие обрывается на уровне TLS до отправки заголовка `Upgrade: websocket` и пути `/socket`. Подробные команды `tcpdump` / `tshark` и описание `[[browser_profiles]]` приведены в [`boringssl_migration.ru.md`](./boringssl_migration.ru.md).

### 5.2. Сервер (`server.toml`)

```toml
[server]
# Локальный адрес, на который Nginx проксирует запросы (или 0.0.0.0:8080 при прямом ws://)
websocket_bind_to = "127.0.0.1:8080"
# Путь должен совпадать с location в Nginx и путём в dsn клиента
websocket_path = "/socket"

[websocket]
# Окно переупорядочивания входящего uplink-трафика на сервере (по умолчанию 2048 / 150 мс).
# Для каналов 250+ Мбит/с рекомендуется 4096..8192.
reassembly_queue_max_size = 2048
reassembly_gap_timeout_ms = 150

# Таймауты записи, закрытия и HTTP Upgrade / ASTP-рукопожатия (мс / сек)
write_timeout_ms = 10000
close_timeout_ms = 2000
handshake_timeout_secs = 15

# Диапазон случайного интервала серверного keepalive Ping (сек)
ping_interval_min_secs = 22
ping_interval_max_secs = 52

# Бюджеты коалесценции (байт): для пула (>1 сокета) и для одиночного сокета
pool_coalesce_budget_bytes = 16384
single_coalesce_budget_bytes = 65536

# Буферы и лимит сообщения tokio-tungstenite (байт)
max_message_size = 262144
read_buffer_size = 131072
write_buffer_size = 131072
max_write_buffer_size = 524288

# Окно resume_session_id (сек) и fallback на новую сессию при истечении/отсутствии suspended-сессии
resume_window_secs = 45
resume_allow_fresh_fallback = true
```

---

## Обновление @072b0b1: H2 Decoy `GET /` при фоллбэке, симметричный Flow-Affinity и стаггеринг пула

1. **HTTP/2 Decoy `GET /` вместо пустого `GOAWAY` на серверах без RFC 8441 (Gcore / Nginx):**
   * Если сервер/CDN согласовал `ALPN: h2`, но не прислал `SETTINGS_ENABLE_CONNECT_PROTOCOL = 1`, клиент отправляет браузерный HTTP/2 `GET /` (`BrowserProfile::build_h2_decoy_get_request`), сохраняет полученные `Set-Cookie` в `profile.cookie_jar`, вычитывает тело (до `256 КБ`) и держит H2-соединение открытым в фоне `30..90 с`, а перед HTTP/1.1 Upgrade делает браузерную паузу `80..220 мс`.
2. **Симметричный 5-tuple Flow-Affinity (`[websocket].pool_scheduler`):**
   * По умолчанию `pool_scheduler = "flow_hash"` (можно переключить обратно на `"round_robin"`). Клиент и сервер используют симметричный хэш внутреннего IP-потока (`anet_common::transport::symmetric_ip_flow_hash`) и per-slot очереди без общего `Mutex`, а сервер дополнительно запоминает `flow_hash -> slot_id` по Uplink, возвращая Downlink того же потока в тот же WS-сокет. Это устраняет искусственное распределение 50/50 и кросс-сокетовое переупорядочивание.
3. **Стаггеринг старта пула и общий TLS 1.3 `SessionCache`:**
   * Слоты `1..N` запускаются с разбросом `90..220 мс * slot_idx`, подхватывая TLS 1.3 PSK-тикет от слота `0` без синхронного SYN-шторма.
   * Базовый `WS_REASSEMBLY_GAP_TIMEOUT_MS` поднят с `60` до `150 мс`.


---

## Обновление @4812c43: Таймаут H2 decoy и закрытие TLS без `close_notify` при сбросе

1. **Конфигурируемый таймаут decoy-запроса H2 (`[websocket].h2_decoy_timeout_secs`):**
   * Таймаут фонового HTTP/2 decoy `GET /` в `try_open_h2_ws_socket` вынесен в `[websocket].h2_decoy_timeout_secs` (по умолчанию **`5`** с) с переприменением `AbortableTlsStream` к транспортному уровню.
2. **Тихое закрытие сокета при принудительном обрыве (`[websocket].close_notify_on_forced_close = false`):**
   * В `anet-common/src/boring_tls.rs` добавлена обёртка `AbortableTlsStream<S>` с `Arc<AtomicBool>`, подключаемая в `ManagedWsSocket` (`anet-client-core/src/transport/websocket.rs`) как для HTTP/2 Extended CONNECT (`wss://`), так и для HTTP/1.1 Upgrade.
   * При сбоях рукопожатия, auth/bind-ошибках, `GenCancelled` и принудительном `Disconnected` `close_ws_with_timeout` не вызывается и `poll_shutdown` не шлёт TLS `close_notify` (`close_notify_on_forced_close = false` по умолчанию). При штатной ротации `Rotated` или `TunnelClosed` выполняется чистое закрытие WebSocket и TLS.
3. **Заголовки `Pragma` и `Priority`:**
   * В отличие от обычных Fetch/REST-запросов (`apply_to_reqwest`), в HTTP/1.1 WebSocket Upgrade для `Chrome` заголовок `Pragma: no-cache` сохранён в соответствии с `ws_headers_order`.
---

## Обновление @b933253 / @4ff7816: Профильные HTTP/2 `SETTINGS`, порядок заголовков (`patches/h2`) и общий таймаут H2 decoy

1. **Профильные `SETTINGS` и порядок заголовков в `try_open_h2_ws_socket` (`anet-client-core/src/transport/websocket.rs`):**
   * `h2::client::Builder` теперь настраивается напрямую из активного `BrowserProfile`: выставляются `pseudo_header_order` (`m,a,s,p` для Chrome, `m,p,a,s` для Firefox, `m,s,p,a` для Safari), `header_table_size`, `max_frame_size` (в диапазоне `16384..=16777215`), `max_concurrent_streams` и `header_order`.
   * В `BrowserProfile::build_h2_ws_request` (RFC 8441 Extended `CONNECT`) и `BrowserProfile::build_h2_decoy_get_request` (фоллбэк `GET /`) к запросам через `http::Extensions` прикрепляются per-request `PseudoHeaderOrder` и профильный `HeaderOrder` (`h2_ws_headers_order` / `h2_decoy_headers_order`, с переопределением через `[[browser_profiles]].h2_headers_order`).

2. **Уточнение бюджета `h2_decoy_timeout_secs` (`@4ff7816`):**
   * `send_req.ready()`, `send_request` и ожидание ответа `resp_fut` объединены под одним `tokio::time::timeout(decoy_timeout, async { ... })`, чтобы фоллбэк H2 decoy не расходовал двойной бюджет времени из `handshake_timeout_secs`.

3. **TLS-коннекторы `connect_h2_ws_tls_with_config` и `connect_ws_tls_with_config`:**
   * Разделяют через `TLS_CONNECTOR_CACHE` поддержку `[stealth].verify_mtc_certs = true` (`X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` / `mldsa` в `boring 5.7.2`) и `TLSEXT_TYPE_trust_anchors` (`0xca34`) из `[[browser_profiles]]`.

---

## Живой профиль Chrome 159.0.8154.112 (захват 26.12.2026)

Обезличенный разбор реального захвата Chrome 159 (подробности, включая DTLS и TLS/HTTP/2 — в [`chrome159_live_capture.ru.md`](./chrome159_live_capture.ru.md)):

1. **WebSocket поверх HTTPS (`wss://`) в захвате шёл через HTTP/1.1 Upgrade:**
   * TLS ALPN: только `http/1.1`; JA4 `t13d1517h1_8daaf6152771_c4a234726a38`; TLS 1.3 + `TLS_AES_256_GCM_SHA384` (`0x1302`), `key_share = X25519MLKEM768`.
   * Порядок заголовков Upgrade-запроса: `Host`, `Connection: Upgrade`, `Pragma: no-cache`, `Cache-Control: no-cache`, `User-Agent`, `Upgrade: websocket`, `Origin`, `Sec-WebSocket-Version: 13`, `Accept-Encoding: gzip, deflate, br, zstd`, `Accept-Language`, `Cookie`, `Sec-WebSocket-Key`, `Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits`.
   * Ответ `101 Switching Protocols` содержит `Sec-WebSocket-Accept`; для XMPP-соединения также `Sec-WebSocket-Protocol: xmpp`, для обоих — `NEL` и `Report-To`; `Sec-WebSocket-Protocol` на служебном WS отсутствует.
2. **Кадры WebSocket:**
   * клиентские кадры маскированы (`text`, `pong`, `close`); серверные — без маски (`text`, `ping`);
   * клиент **не отправляет Ping**; на серверные Ping (8-байтовый возрастающий payload) отвечает Pong с тем же payload практически сразу (~0,1 мс);
   * закрытие обоих соединений инициирует клиент кадром Close со статусом `0x03e9` = `1001` («going away»);
   * текстовые кадры — JSON-обвязка XMPP/ktalk; содержимое и токены в отчёте не приводятся.
3. **HTTP/2 (для сравнения профиля WSS over H2 / RFC 8441):**
   * клиентские `SETTINGS`: `1:65536, 2:0, 4:6291456, 6:262144` (без `3` и `5`); серверные: `3:128, 4:65536, 5:16777215`;
   * порядок псевдозаголовков `:method, :authority, :scheme, :path` (`m,a,s,p`);
   * кадров RFC 7540 `PRIORITY` (type 2) нет — только заголовок RFC 9218 `priority`, причём его значение у Chrome 159 вариативно (`u=1`, `u=1, i`, `i`, `u=0`, `u=0, i`, `u=2`, `u=4`, `u=4, i`), а не всегда `u=1, i`;
   * клиентские `PING` с 8-байтовым счётчиком, `GOAWAY` сервера с `NO_ERROR`; фиксированного 20-секундного PING не наблюдается.
4. **WebSocket-соединения в захвате** не использовали RFC 8441 (H2 Extended CONNECT), но клиент ANet по-прежнему обязан поддерживать оба пути (`h2` + `http/1.1` с фоллбэком), так как профиль зависит от возможностей конкретного edge/CDN.
