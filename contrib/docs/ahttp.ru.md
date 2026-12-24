# Транспорт `ahttp` (`http://` / `https://`): архитектура, режимы работы и настройка

> Актуально на @30c1988 (базовая спецификация `@20bb771` с доработками `@072b0b1`, `@4812c43`, `@4ff7816`, `@b933253`, `@30c1988`)

## 1. Назначение и режимы работы (Напрямую, Cloudflare и строгие CDN)

Транспорт `ahttp` (`Asymmetric HTTP Stream` / Split UP/DOWN XHTTP-конвейер) инкапсулирует шифрованный трафик ASTP в **два полностью независимых HTTP-тракта** без использования заголовков `Upgrade: websocket`:
* **Uplink (клиент $\to$ сервер):** fire-and-forget `POST .../traffic` (или другой метод через `?method=`) через пул HTTP/2-клиентов (`uplink_client_pool`), который принимает батч из TUN, отправляет его на сервер и сразу получает пустой `200 OK` (`Content-Length: 0`).
* **Downlink (сервер $\to$ клиент):** непрерывный потоковый `GET .../traffic` поверх HTTP/1.1 `Transfer-Encoding: chunked` / HTTP/2 `DATA` (через выделенный `downlink_client` без общего таймаута `TotalTimeoutBody`). Сервер отдаёт приходящие пакеты в открытый поток с нулевой задержкой ожидания (`0 мс`), шлёт зашифрованные `0`-байтные keepalive-кадры в простое и планово закрывает поток (`0\r\n\r\n`) каждые `55` секунд (безопасно ниже лимита Cloudflare), после чего клиент мгновенно открывает следующий `GET`.

Для внешнего наблюдателя, корпоративного прокси, WAF или ТСПУ обмен выглядит как обычная отправка телеметрии и потоковая подгрузка медиа-фрагментов (`video/mp4`). **Транспорт работает в трёх сценариях:**

### Режим 1: Напрямую до сервера (Direct Mode — без CDN)
```text
[клиент] --https:// (HTTP/2, TLS 1.3)--> [Nginx на VPN-сервере :443]
                                         --http:// (127.0.0.1:8081)--> [anet-server] --> [интернет]
```
*(либо напрямую `http://203.0.113.10:8081/api/v2/telemetry` без Nginx)*

* `stream_downlink = true` (по умолчанию): Uplink и Downlink полностью развязаны по разным HTTP/2-стримам — загрузка и выгрузка больше не блокируют друг друга и не зависят от `poll_timeout_ms`.
* При `http2_adaptive_window = true` окна HTTP/2 динамически расширяются под реальный BDP канала, `http2_max_frame_size = 65536`, а бюджет батча (`coalesce_budget_bytes`) составляет `65536`–`131072` байт.

### Режим 2: Через Cloudflare Proxy (`CF`)
```text
[клиент] --https:// (HTTP/2, TLS 1.3)--> [Cloudflare Edge] --http(s):// (HTTP/1.1 / chunked)--> [Nginx на сервере]
                                                                                                --> [anet-server]
```
Cloudflare штатно пропускает как входящий chunked/HTTP2 `POST`, так и потоковый chunked `GET`-ответ при соблюдении лимита простоя/длительности транзакции (`100 с` у CF):
* **Раздельный дуплекс в базе (без `?cdn=1`):** на сервере `POST /traffic` сразу отвечает `200 OK`, а один активный `GET /traffic` держит поток открытым:
  * **`stream_max_duration_secs = 55`:** сервер принудительно завершает `GET` чистым `0\r\n\r\n` на `55`-й секунде (как в простое, так и под непрерывной 100% нагрузкой) и переводит сокет к Nginx в keep-alive, а клиент тут же открывает новый `GET`. Пакеты, пришедшие в зазор ротации (`~1 RTT`), не теряются — они копятся в `DownlinkHub` и отдаются в первом же чанке нового `GET`.
  * **`stream_keepalive_secs = 20` и `stream_read_timeout_secs = 35`:** при полном отсутствии трафика сервер раз в `20 с` шлёт лёгкий зашифрованный keepalive-кадр (полезная нагрузка `0` байт — клиент обновляет окно `ReassemblyQueue`, но в TUN ничего не пишет), чтобы CF и NAT не уронили idle-поток, а клиент ловит зависшее соединение не позже `35 с`.
  * **Минимум RPS в покое:** в полном простое генерируется ~1 `GET`-запрос раз в `55 с` (вместо постоянного poll-флуда) при мгновенной доставке первого же downlink-пакета.
* **Инкрементальный парсер `Transfer-Encoding: chunked` (RFC 9112 §7.1):** `anet-server` корректно принимает POST-запросы как с `Content-Length`, так и в `chunked`-кодировании от Cloudflare (с chunk extensions, трейлерами и проверкой `max_body_bytes`).
* **Учёт `429` / `503` и `Retry-After`:** при срабатывании rate-limiter CDN клиент синхронизирует общий backoff-гейт на весь пул (`pool_backoff_ms`) и повторяет запрос с экспоненциальной задержкой и джиттером (`max_retries`, `retry_base_ms..retry_max_ms`).
* **Рекомендуемые штрихи для CF:** `send_session_in_header = true` (прячет `session_id` в заголовок `X-Session-Id` вместо query-строки) и настройка Nginx с `proxy_buffering off` / `proxy_request_buffering off`.

### Режим 3: Через строгие буферизующие CDN (CDNVideo и др. — `?cdn=1` / `?poll=1`)
```text
[клиент] --https:// (HTTP/2)--> [Edge-нода CDN] --http(s):// (HTTP/1.1)--> [Nginx на сервере]
                                                                           --> [anet-server]
```
Некоторые edge-ноды CDN буферизуют chunked-ответы целиком до конца HTTP-транзакции и имеют жёсткое стартовое окно потока HTTP/2 по RFC 7540 (`65535` байт):
* Добавьте **`?cdn=1`** в `dsn` сервера (например, `https://cdn.example.com/api/v2/telemetry?cdn=1`).
* Что делает `?cdn=1`:
  1. Ограничивает Uplink-батч до `49152` байт (48 КБ) и при `http2_adaptive_window = false` выставляет окна H2 `49152` байт — каждый POST уходит за один RTT без ожидания `WINDOW_UPDATE`.
  2. Переключает Downlink клиента и сервера в **буферизованный long-poll (`GET /traffic?poll=1`)** с конечным `Content-Length: N` (если явно не задано `&stream=1`). На сервере `serve_poll_downlink` ждёт появления пакета до `idle_poll_timeout_ms` (`1500 мс`) без удержания мьютексов и мгновенно отдаёт собранную пачку.
* Переключиться в буферизованный опрос без урезания H2-окон и батчей до 48 КБ можно отдельно через `?poll=1` или `?stream=0` в `dsn` (либо `stream_downlink = false` в `[ahttp]`).

---

## 2. Архитектура конвейера данных (`AHTTP` Data Plane)

### 2.1. Фазы соединения и восстановление сессии
Весь обмен разделён на три HTTP-пути относительно базового префикса из `dsn` (например, `/api/v2/telemetry`):
1. **`POST .../handshake` (Phase I–II):** клиент отправляет `ClientHello`, сервер отвечает подписанным `ServerHello` и создаёт запись в `PendingHandshakes`.
2. **`POST .../auth` (Phase III–IV):** клиент отправляет зашифрованные учётные данные (при реконнекте — с `resume_session_id`), сервер валидирует их, выделяет/восстанавливает туннельный IP и возвращает параметры сессии (`session_id`, `nonce_prefix`, `ip`, `gateway`).
3. **`/traffic` (Раздельный Data Plane):**
   * `POST .../traffic` — только передача исходящих пакетов клиента (Uplink), ответ всегда конечный `200 OK` (`Content-Length: 0`).
   * `GET .../traffic` (без тела) — только приём входящих пакетов от сервера (Downlink): потоковый `Transfer-Encoding: chunked` по умолчанию либо конечный long-poll при `?cdn=1` / `?poll=1` / `?stream=0`.
   * Идентификатор сессии передаётся в настраиваемом HTTP-заголовке `session_id_header` (по умолчанию `X-Session-Id`, если `send_session_in_header = true`) либо в query-параметре `session_id_query_param` (по умолчанию `?session_id=<HEX>`); сервер принимает оба варианта.

**Автоматическое восстановление (`resume_session_id`):**
* Если любая из задач (`uplink_task` или `downlink_task`) получила `401 Unauthorized` / `404 Not Found` либо число подряд проваленных транзакций достигло `max_consecutive_failures`, клиент сериализованно (под `reauth_lock`) запускает `try_reconnect_ahttp` с `resume_session_id`.
* При успешном resume с тем же IP/шлюзом публикуется новое поколение `AhttpSessionState` (`gen_id`) через `watch`; `downlink_task` и `uplink_task` бесшовно переходят на новую сессию, а `ReassemblyQueue` сбрасывает счётчик под новый ключ без разрыва `DuplexStream` и TUN-интерфейса.
* Если сервер выдал новый туннельный IP при `abort_on_ip_change = true` (либо получен `AuthDenyError` / истёк `reconnect_timeout_secs`), транспорт закрывает `DuplexStream`, передавая управление failover-ядру клиента.

### 2.2. Сервер: `DownlinkHub`, насос и отсутствие мьютексов на `.await`
Раньше конкурентные HTTP/2-стримы на сервере блокировались в очереди на одном `tokio::sync::Mutex<mpsc::Receiver<Bytes>>` поверх длинного poll-ожидания. В новой архитектуре:
* **Атомарная инициализация сессии:** `get_or_create_session` использует шардовый лок `DashMap::entry()`, полностью исключая гонку создания дублирующихся `tx_router`/`rx_router` на стартовом бурсте параллельных запросов. При смене `nonce_prefix` (после `resume`) старая сессия корректно закрывается и пересоздаётся.
* **`run_downlink_pump` + `DownlinkHub`:** при старте `ServerSession` запускается лёгкая задача-насос `run_downlink_pump`, которая единолично вычитывает `rx_router` и складывает пакеты в `VecDeque<Bytes>` (ёмкостью `downlink_queue_capacity`, по умолчанию `4096`).
* **Только `std::sync::Mutex` без `.await`:** блокировка берётся строго на время быстрого push/pop указателей `Bytes` и атомарного резервирования `base_seq = sequence.fetch_add(...)` (чтобы вытесненный и новый `GET` никогда не обогнали друг друга по `sequence`). Всё асинхронное ожидание пакетов, смены эпохи (вытеснения старого `GET` новым через `epoch_tx`) и закрытия (`close_tx`) реализовано через `tokio::sync::Notify` и `tokio::sync::watch`.
* **Неблокирующий Uplink в TUN (`tun_tx.try_send`, `@b32822e`):** в `anet-server/src/servers/http_stream.rs:1410–1453` сервер отправляет расшифрованные и истёкшие (`flush_expired()`) uplink-пакеты в очередь TUN через `tun_tx.try_send(packet)` (а не блокирующий `send().await`). При заполненной очереди (`TrySendError::Full`) пакеты отбрасываются с `debug!`-логом (`TUN queue full, dropping uplink/expired packet`), чтобы медленный TUN не стопорил HTTP-обработчики и общий роутер; ошибка возвращается только при `TrySendError::Closed`.
* **RFC 9112 для потоковых заголовков (`format_streaming_response_headers`):** сервер автоматически вырезает `Content-Length:` и старые `Transfer-Encoding:` из шаблона `response_headers`, подставляя `Transfer-Encoding: chunked`, но сохраняя `Content-Type`, куки, `Cache-Control` и прочие заголовки мимикрии. Нулевые HTTP-чанки в середине потока никогда не пишутся (`0\r\n\r\n` отправляется только в самом конце транзакции).

### 2.3. Клиент: две независимые задачи, `downlink_client` и `ReassemblyQueue`
* **Раздельные HTTP-клиенты (`uplink_client_pool` и `downlink_client`):**
  * В патченом `reqwest-boring` задание `ClientBuilder::timeout(timeout_secs)` вешает `TotalTimeoutBody` от начала запроса на всё чтение тела, что обрывало бы потоковый `GET` каждые 10 секунд. Поэтому пул `uplink_client_pool` (размером `tcp_pool_size` / `?pool=`) строится с `.timeout(timeout_secs)` для быстрых `POST`, а выделенный `downlink_client` строится **без `ClientBuilder::timeout()`** — с явным `tokio::time::timeout` на заголовки и `stream_read_timeout_secs` (`35 с`) на каждый входящий чанк `resp.chunk().await`.
  * Оба клиента разделяют общий `cookie_jar` и `BrowserProfile` (TLS/HTTP мимикрия) и используют pre-resolved адрес `resolve(&target_host, resolved_addr)` (с корректным разбором портов и IPv6 `[...]`).
* **Инкрементальный потоковый декодер `decode_ready_stream_frames`:** вычитывает `resp.chunk().await` в `BytesMut`, мгновенно расшифровывает все готовые `[u16 len][encrypted]` кадры и аккуратно оставляет неполный хвост между границами HTTP-чанков до прихода следующего чанка.
* **Криптографическое разделение AEAD nonce:**
  * Uplink (клиент $\to$ сервер): `CLIENT_SEQUENCE_START` (`2^63`, старший бит `1`).
  * Downlink (сервер $\to$ клиент): `SERVER_SEQUENCE_START` (`0`, старший бит `0`).
  * При одном `shared_key` и `nonce_prefix` направления криптографически изолированы.
* **Изоляция `ReassemblyQueue` и keepalive:** расшифрованные пачки передаются в фоновую задачу `run_downlink_sink` с `ReassemblyQueue` (`gap_remaining()` -> `flush_expired()`). Пустые `0`-байтные пакеты keepalive обновляют счётчик последовательности ресемблера (не создавая дыр), но отфильтровываются до записи в `DuplexStream`/TUN.
* **Диагностика (`{e:#}`):** ошибки сети, таймауты заголовков/чанков, ошибки `FrameReader` / `decode_ready_stream_frames` и `unwrap_packet_with_seq` логируются на уровне `warn!` с полной цепочкой причин `{e:#}`.

---

## 3. Примеры настройки Nginx

Перед `anet-server` рекомендуется ставить Nginx, который терминирует TLS (HTTP/2) и проксирует запросы по HTTP/1.1 keep-alive к локальному сокету `ahttp_bind_to` (`127.0.0.1:8081`).

### 3.1. Полный конфиг Nginx с TLS и HTTP/2 (для работы напрямую и через Cloudflare / CDN)

Файл `/etc/nginx/sites-available/ahttp-node.conf`:

```nginx
# Пул постоянных HTTP/1.1 соединений от Nginx к локальному anet-server
upstream anet_ahttp_backend {
    server 127.0.0.1:8081;
    keepalive 64;
    keepalive_requests 100000;
    keepalive_timeout 3600s;
}

server {
    listen 80;
    listen [::]:80;
    server_name example.com;

    location / {
        return 301 https://$host$request_uri;
    }
}

server {
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name example.com;

    # Сертификаты Let's Encrypt или Cloudflare Origin CA
    ssl_certificate     /etc/letsencrypt/live/example.com/fullchain.pem;
    ssl_certificate_key /etc/letsencrypt/live/example.com/privkey.pem;
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_ciphers         HIGH:!aNULL:!MD5;
    ssl_buffer_size     4k;

    # Разрешаем крупные батчи в теле POST-запросов (согласовано с max_body_bytes = 4m..16m)
    client_max_body_size 16m;
    http2_body_preread_size 128k;
    http2_max_concurrent_streams 256;
    keepalive_requests 100000;
    keepalive_timeout 3600s;
    tcp_nodelay on;

    # 1. Сайт-прикрытие (Decoy) на всех остальных путях
    location / {
        root /var/www/html;
        index index.html index.htm;
        try_files $uri $uri/ =404;
    }

    # 2. Маршрут AHTTP-транспорта (должен совпадать с ahttp_path в server.toml)
    location /api/v2/telemetry {
        proxy_pass http://anet_ahttp_backend;
        proxy_http_version 1.1;

        # Очищаем заголовок Connection для корректной работы upstream keepalive
        proxy_set_header Connection "";

        # Проброс реального IP клиента (включая CF-Connecting-IP / X-Forwarded-For)
        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;

        # КРИТИЧНО: полностью отключаем буферизацию запросов и чанков потокового GET в Nginx
        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_socket_keepalive on;
        tcp_nodelay on;

        # Таймауты удержания соединений
        proxy_connect_timeout 10s;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;

        # Запрет буферизации и трансформации тела для CDN / Cloudflare
        add_header X-Accel-Buffering "no" always;
        add_header Cache-Control "private, no-store, no-cache, max-age=0, must-revalidate, no-transform" always;
        add_header Pragma "no-cache" always;
    }
}
```

### 3.2. Конфиг Nginx без TLS (за Cloudflare Flexible / внешним фронтендом на порту :80)

```nginx
upstream anet_ahttp_backend {
    server 127.0.0.1:8081;
    keepalive 64;
    keepalive_requests 100000;
    keepalive_timeout 3600s;
}

server {
    listen 80 default_server;
    listen [::]:80 default_server;
    server_name _;

    client_max_body_size 16m;
    tcp_nodelay on;

    location / {
        root /var/www/html;
        index index.html;
    }

    location /api/v2/telemetry {
        proxy_pass http://anet_ahttp_backend;
        proxy_http_version 1.1;
        proxy_set_header Connection "";

        proxy_set_header Host $host;
        proxy_set_header X-Real-IP $remote_addr;
        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;

        proxy_buffering off;
        proxy_request_buffering off;
        proxy_cache off;
        proxy_socket_keepalive on;

        proxy_connect_timeout 10s;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
```

---

## 4. Конфигурация `client.toml` и `server.toml`

### 4.1. Клиент (`client.toml`)

В `dsn` сервера поддерживаются query-параметры для точечной подстройки под маршрут:
* `?stream=1|0` — принудительно включить (`1`) или выключить (`0`) потоковый chunked `GET /traffic` (по умолчанию включён);
* `?poll=1|0` — инверсный алиас для буферизованного long-poll (`?poll=1` эквивалентно `?stream=0`);
* `?cdn=1` — профиль совместимости со строгими CDN (ограничивает Uplink-батч до `49152` байт, при `http2_adaptive_window = false` ставит окна `49152` байт и переключает downlink в `?poll=1`, если не переопределено `&stream=1`);
* `?budget=65536` — явное переопределение лимита Uplink-батча в байтах для данного сервера;
* `?pool=2` — переопределение `[ahttp].tcp_pool_size` (число HTTP/2-клиентов в Uplink-пуле);
* `?method=POST` — переопределение HTTP-метода для Uplink (`POST`, `PUT` и т.д.);
* `?fp=auto|chrome|firefox|safari|randomized` (`tls_fingerprint`) — профиль TLS ClientHello (BoringSSL) и HTTP-заголовков;
* `?verify=1|0` (`tls_verify_peer`) и `?pin=<SHA256>` (`tls_pin_sha256`) — защита от активного спуфинга ТСПУ (`tls_verify_peer = true` по умолчанию);
* `?tls_frag=1` (`?tls_frag=0`), `?tfrag=10..20`, `?tdelay=0` — L4 TCP-фрагментация первого TLS `ClientHello` (`tlshello`) для обхода DPI по открытому SNI.

```toml
[stealth]
tls_fingerprint = "auto"
tls_verify_peer = true
tls_frag_enabled = false
tls_frag_length = "10..20"
tls_frag_delay_ms = "0"

# Пример 1: Прямое подключение или через Cloudflare Proxy (раздельный chunked дуплекс по умолчанию)
[[servers]]
name = "Direct / CF Node [AHTTP]"
dsn = "https://example.com/api/v2/telemetry"
timeout_secs = 10
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

# Пример 2: Cloudflare с пулом из 2 H2-соединений для Uplink и фиксированным TLS-профилем
# [[servers]]
# name = "Cloudflare Node [AHTTP]"
# dsn = "https://cf.example.com/api/v2/telemetry?fp=chrome&pool=2"
# timeout_secs = 15
# server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

# Пример 3: Строгая буферизующая CDN (CDNVideo): 48 КБ Uplink + буферизованный ?poll=1 Downlink
# [[servers]]
# name = "CDNVideo Node [AHTTP]"
# dsn = "https://cdn.example.com/api/v2/telemetry?cdn=1"
# timeout_secs = 15
# server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[ahttp]
# --- Режим потокового Downlink ---
stream_downlink = true
stream_read_timeout_secs = 35

# --- Параметры параллельности и коалесценции пакетов ---
concurrency = 12
# concurrency = 8 # для CDN / Cloudflare

tcp_pool_size = 4
# tcp_pool_size = 2 # для CDN / Cloudflare

coalesce_budget_bytes = 131072
# coalesce_budget_bytes = 65536 # для CDN / Cloudflare

# Отдельный лимит размера Uplink POST-батча (для CDNVideo рекомендуется 49152)
# uplink_coalesce_budget_bytes = 49152

# Микро-коалесценция тяжелого uplink-трафика (длительность в мкс и порог активации в байтах)
micro_coalesce_us = 500
micro_coalesce_min_bytes = 256

# --- Управление фоновым опросом (только для ?cdn=1 / ?poll=1 / stream_downlink = false) ---
poll_timeout_ms = 10
max_idle_polls = 1
idle_poll_interval_ms = 25
idle_backoff_max_ms = 500

# --- Очереди и скользящее окно переупорядочивания ---
tx_queue_capacity = 256
downlink_queue_capacity = 512
reassembly_queue_max_size = 2048
# reassembly_queue_max_size = 1024 # для CDN
reassembly_gap_timeout_ms = 150

# --- Устойчивость к сбоям, rate-limit (429/503) и восстановление сессии ---
max_retries = 4
retry_base_ms = 100
retry_max_ms = 3000
max_consecutive_failures = 6
# reconnect_timeout_secs = 30
reconnect_retry_min_ms = 350
reconnect_retry_max_ms = 1500
abort_on_ip_change = true

# Передавать session_id в HTTP-заголовке вместо query-параметра (рекомендуется для Cloudflare)
send_session_in_header = false
# send_session_in_header = true
session_id_header = "X-Session-Id"
session_id_query_param = "session_id"

# --- Настройки HTTP/2 и пула сокетов ---
http2_adaptive_window = true
# http2_adaptive_window = false # для CDNVideo при жёстком окне edge-узла
# http2_initial_stream_window_size = 49152
# http2_initial_connection_window_size = 49152
# Активные браузерные значения SETTINGS (1, 3, 4, 5, 6) берутся из [[browser_profiles]], если не заданы ниже.
# Значение 0 для header_table_size / max_frame_size / max_concurrent_streams отключает отправку соответствующего SETTINGS ID.
# http2_header_table_size = 65536
# http2_max_frame_size = 0
# http2_max_concurrent_streams = 100
# http2_max_header_list_size = 262144
http2_keep_alive_interval_secs = 20
# http2_keep_alive_interval_secs = 15 # для CDN / Cloudflare
http2_keep_alive_timeout_secs = 10
http2_keep_alive_while_idle = false

# --- Таймаут TCP+TLS рукопожатия и подавление close_notify при сбросе (@4812c43) ---
connect_timeout_secs = 30
close_notify_on_forced_close = false

pool_max_idle_per_host = 16
# pool_max_idle_per_host = 8 # для CDN / Cloudflare
pool_idle_timeout_secs = 90
# pool_idle_timeout_secs = 45 # для CDN / Cloudflare
tcp_nodelay = true
timeout_secs = 10
# timeout_secs = 15 # для CDN / Cloudflare

# Суффиксы эндпоинтов (прибавляются к базовому пути из dsn; должны совпадать с server.toml)
handshake_path = "/handshake"
auth_path = "/auth"
traffic_path = "/traffic"
```

### 4.2. Сервер (`server.toml`)

```toml
[server]
# Локальный адрес, на который Nginx проксирует запросы (или 0.0.0.0:8081 при прямом http://)
ahttp_bind_to = "127.0.0.1:8081"
# Базовый префикс маршрута (должен совпадать с location в Nginx и путём в dsn клиента)
ahttp_path = "/api/v2/telemetry"

[ahttp]
handshake_path = "/handshake"
auth_path = "/auth"
traffic_path = "/traffic"

max_header_bytes = 16384
# Максимум тела входящего запроса (для Content-Length и Transfer-Encoding: chunked)
max_body_bytes = 4194304

# Таймауты HTTP-транспорта: чтение/запись (мс) и ожидание idle keep-alive сокета (сек, >= Nginx keepalive_timeout)
read_timeout_ms = 15000
write_timeout_ms = 15000
idle_keepalive_timeout_secs = 75

# Фоновая очистка устаревших ServerSession (сек)
session_gc_interval_secs = 15

# Настраиваемый HTTP-заголовок и query-параметр URL, из которых сервер извлекает session_id
session_id_header = "X-Session-Id"
session_id_query_param = "session_id"

# Шаблон HTTP-заголовков ответа:
# - для POST-квитанций и ?cdn=1/?poll=1 сервер подставляет размер в Content-Length: {};
# - для потокового GET /traffic сервер автоматически вырезает Content-Length и подставляет Transfer-Encoding: chunked.
response_headers = """
HTTP/1.1 200 OK
Content-Type: video/mp4
Cache-Control: no-cache, no-transform, private, must-revalidate
Pragma: no-cache
X-Accel-Buffering: no
Content-Length: {}
Connection: keep-alive\n\n"""

# --- Настройки раздельного дуплекса UP/DOWN ---
stream_max_duration_secs = 55
stream_keepalive_secs = 20
downlink_queue_capacity = 4096

# Скользящее окно ReassemblyQueue Uplink и таймаут дыры последовательности (мс)
reassembly_queue_max_size = 1024
reassembly_gap_timeout_ms = 150

# Бюджет коалесценции одного HTTP chunk / poll-ответа (байт)
coalesce_budget_bytes = 131072

# Параметры ниже используются только для fallback-режима (?cdn=1 / ?poll=1 / ?stream=0):
coalesce_max_wait_ms = 4
coalesce_gap_timeout_us = 1000
poll_timeout_ms = 25
idle_poll_timeout_ms = 1500
heavy_uplink_threshold_bytes = 8192
```

---

## 5. Что и зачем крутить (Тюнинг и диагностика)

Ниже — практическая шпаргалка по параметрам `[ahttp]` (в `client.toml` / `server.toml`) и query-флагам в `dsn`, когда нужно поджать скорость, убрать джиттер или обойти капризы конкретного CDN.

### 5.1. Упирается Download (сервер $\to$ клиент)
1. **Размер чанка на сервере (`[ahttp] coalesce_budget_bytes`, по умолчанию `131072`):**
   * Задаёт максимум байт, собираемых из `DownlinkHub` в один HTTP chunk (`write_http_chunk` + `flush`).
   * **Меньше (`32768..65536`):** меньше задержка одиночных пакетов и ровнее пинг под пиковой нагрузкой.
   * **Больше (`131072..262144`):** меньше накладных расходов на заголовки чанков и системных `flush()` на каналах `150+ Мбит/с`.
2. **Окна HTTP/2 (`[ahttp] http2_adaptive_window`):**
   * `true` (рекомендуется напрямую и для обычного Cloudflare): включает динамическое BDP-расширение окон под профиль браузера (`BrowserProfile`, до нескольких МБ) — даёт максимальный потолок скачивания.
   * `false` + явные `http2_initial_stream_window_size` / `http2_initial_connection_window_size`: фиксирует окна (без `?cdn=1` берутся значения профиля или заданные в конфиге, с `?cdn=1` — `49152` Б). Имеет смысл отключать адаптивное окно только если конкретный прокси/CDN начинает рвать поток или копить ретрансмиты при большом окне.
3. **Очереди (`downlink_queue_capacity`):**
   * На сервере (`4096` пакетов) держит буфер на микровсплески и на `~1 RTT` зазор при плановой ротации `GET` на `55`-й секунде. На клиенте (`512` батчей) сглаживает всплески перед записью в `ReassemblyQueue`. Раздувать сверх нормы без причины не стоит — растёт bufferbloat (пинг под нагрузкой).

### 5.2. Упирается Upload (клиент $\to$ сервер) или растёт пинг на выгрузке
1. **Пул TCP/TLS-соединений для Uplink (`?pool=N` в `dsn` / `[ahttp] tcp_pool_size`):**
   * Раскладывает параллельные `POST /traffic` по `N` независимым HTTP/2-соединениям в Round-Robin (`1..concurrency`).
   * При `1` все POST делят один TCP-сокет (любая потеря пакета тормозит всё окно). Поднятие до `?pool=2` или `?pool=4` обычно заметно выравнивает Upload через Cloudflare при потерях на трассе.
   * **Важно:** при `?pool=2..4` обязательно проверьте на **сервере** `[ahttp] reassembly_queue_max_size` (лучше поставить `2048..4096` вместо `1024`) и `reassembly_gap_timeout_ms` (`150..300 мс`), иначе параллельные POST из разных TCP-потоков начнут вываливаться за окно переупорядочивания на сервере.
2. **Параллельность (`[ahttp] concurrency`, шаблон `8..12`):**
   * Управляет тем, сколько `POST /traffic` могут лететь одновременно (`Semaphore`).
   * На «длинном» канале (RTT `150–250 мс`) слишком низкое значение (`2..4`) не заполнит BDP канала на выгрузку.
   * Слишком высокое (`16+`) через Cloudflare повышает шанс упереться в `429 Too Many Requests` или раздуть очередь перед Nginx (пинг под нагрузкой улетает вверх). Оптимум для CF обычно **`6..12`**.
3. **Микро-коалесценция Uplink (`micro_coalesce_us = 500`, `micro_coalesce_min_bytes = 256`):**
   * Когда накопленная пачка попадает в средний диапазон (`>= 256` Б и `< uplink_budget / 2`), клиент ждёт до `500 мкс`, чтобы доклеить соседние пакеты в один `POST`. Это экономит HTTP-запросы и спасает от лимитов RPS на CDN.
   * Для минимальной задержки в играх / интерактивном SSH (или если мелкие пакеты важнее экономии RPS) поставьте **`micro_coalesce_us = 0`** — батч уйдёт немедленно.
4. **Бюджет Uplink-пачки (`?budget=` / `uplink_coalesce_budget_bytes` / `coalesce_budget_bytes`):**
   * Напрямую и на обычном CF (`65536..131072` Б) снижает количество POST-запросов в секунду.
   * На жёстких CDN (`?cdn=1` или `49152` Б) гарантирует пролет POST в стартовое окно HTTP/2 `65535` Б без лишнего RTT на `WINDOW_UPDATE`.

### 5.3. Таймауты потокового `GET` и совместимость с CDN
1. **Инвариант таймеров при потоковом Downlink (`stream_downlink = true`):**
   * На сервере: `stream_keepalive_secs` (`20 с`) должно быть **строго меньше** клиентского `stream_read_timeout_secs` (`35 с`), иначе клиент начнёт рвать и переоткрывать живой простаивающий `GET` по таймауту чтения чанка.
   * На сервере: `stream_max_duration_secs` (`55 с`) должно быть **меньше** лимита промежуточного прокси/CDN (у Cloudflare — `100 с`), а в Nginx `proxy_read_timeout` и `idle_keepalive_timeout_secs` в `server.toml` (`75 с` $\ge$ Nginx `keepalive_timeout`) — заметно больше, чтобы прокси не рубили поток первыми.
2. **Когда включать `?cdn=1` или `?poll=1`:**
   * Симптом буферизации чанков со стороны чужого CDN: `/handshake` и `/auth` проходят, Upload идёт, а Download молчит ровно до `stream_read_timeout_secs` (`35 с`) и рвётся с таймаутом чтения (или работает рывками раз в `55 с`).
   * Решение: добавить **`?cdn=1`** (48 КБ Uplink + конечные ответы `GET /traffic?poll=1`) либо только **`?poll=1`** (если Uplink-окна резать не нужно). В poll-режиме обязательно держите клиентский `timeout_secs` больше серверного `idle_poll_timeout_ms` (`10..15 с` при `1500 мс` на сервере).
3. **Маскировка и защита от спуфинга:**
   * `send_session_in_header = true` прячет ID сессии в заголовок (`X-Session-Id`) вместо query-строки URL в access-логах CDN и Nginx.
   * Для обхода DPI по SNI и JA3/JA4 используйте `?fp=chrome|firefox|randomized` и `?tls_frag=1&tfrag=10..20&tdelay=0`.
   * Ошибки сети, таймауты, `401`/`404`/`429`/`503` и сбои расшифровки (`unwrap` / `FrameReader`) пишутся в лог на уровне **`warn!`** с полной цепочкой причин (`{e:#}`) — смотреть можно прямо на стандартном уровне логирования без `debug`.


---

## Обновление @072b0b1: Устранение Connection Race, общий TLS 1.3 `SessionCache` и браузерные HTTP/2 SETTINGS

1. **Устранение холодной гонки соединений (`Connection Race`):**
   * В `anet-client-core/src/transport/ahttp.rs` добавлен per-slot прогрев (`slot_warmed`): слот `0` прогревается на этапе `authenticate_http_session`, а для дополнительных слотов `1..N` первый запрос удерживает per-slot lock до завершения `req.send()`, предотвращая лавину лишних TLS-рукопожатий с последующими `GOAWAY`/`RST`.
2. **Общий `SslConnector` + TLS 1.3 PSK `SessionCache`:**
   * Все клиенты `uplink_client_pool` и `downlink_client` разделяют кэшированный `PrebuiltBoringTls`, благодаря чему последующие соединения используют TLS 1.3 PSK resumption.
3. **Согласование дефолтов `[ahttp]` в шаблонах `.toml` с `[[browser_profiles]]`:**
   * В `contrib/config/client.toml` и `contrib/client_template.toml` выставлены `http2_adaptive_window = false`, `tcp_pool_size = 1`, `concurrency = 8`, `pool_max_idle_per_host = 2`, `micro_coalesce_us = 2500`, `micro_coalesce_min_bytes = 0`, а `http2_max_frame_size` и `http2_max_header_list_size` оставлены закомментированными, чтобы применялись нативные браузерные HTTP/2 окна и лимиты из `[[browser_profiles]]`.
   * Для выравнивания размеров зашифрованных тел (как Uplink, так и Downlink в `anet-server/src/servers/http_stream.rs`) достаточно включить `[stealth].padding_step = "0..96"` на клиенте и сервере.


---

## Обновление @4812c43: Выживаемость handshake под ТСПУ, отказ от idle `H2 PING` и тихий сброс сокетов

1. **Увеличенные таймауты TCP + TLS handshake под ТСПУ-дросселированием:**
   * В `anet-common/src/http_help.rs` (`BrowserProfile::build_reqwest_builder`) базовый `connect_timeout` увеличен с `5` до `15` секунд (при сохранении коротких таймаутов в `probe_nodes` и `wrtc`).
   * В `[ahttp]` добавлена настройка `connect_timeout_secs` (по умолчанию **`30`** секунд — на уровне таймаутов современных браузеров для задушенных маршрутов и PQC `ClientHello`).
2. **Устранение детерминированного 20-секундного H2 `PING` в простое:**
   * Значение `[ahttp].http2_keep_alive_while_idle` по умолчанию изменено с `true` на **`false`** (в структуре `AhttpConfig` и в `client.toml` / `contrib/client_template.toml`), чтобы простаивающие HTTP/2-соединения не генерировали ровный период `PING` каждые 20 с.
3. **Принудительный разрыв без аномального `close_notify` (`[ahttp].close_notify_on_forced_close = false`):**
   * Через `patches/reqwest-boring` (`tls_suppress_close_notify_flag`) и `AhttpClientSlot` в `anet-client-core/src/transport/ahttp.rs` при сетевой ошибке, таймауте или принудительном реконнекте флаг подавления устанавливается в `true`, и слот закрывается без отправки TLS `close_notify` в сломанный канал (при этом поведение по умолчанию на живом HTTP/1.1 не ломается).
4. **Согласование заголовков `Pragma` и `Priority` с профилями `[[browser_profiles]]`:**
   * Из `BrowserProfile::apply_to_reqwest` убран безусловный `Pragma: no-cache` (управляется через `send_pragma_no_cache`, по умолчанию `false`), а заголовок RFC 9218 `Priority` (`priority_header`) выставляется профильно (`"u=1, i"` для `Chrome` и `Firefox`, и отсутствует для `Safari`).
---

## Обновление @b933253 / @30c1988: Akamai HTTP/2 `SETTINGS`, порядок заголовков (`patches/h2`) и MTC/TrustAnchors

1. **Полный контроль кадра HTTP/2 `SETTINGS` (`patches/reqwest-boring`, `anet-common`, `anet-client-core`):**
   * В `[ahttp]` добавлены опциональные поля `http2_header_table_size` и `http2_max_concurrent_streams`; передача `http2_max_frame_size` в `hyper_util` сделана безусловной (`Option<u32>`), чтобы `None` / `0` отключали дефолтный `SETTINGS_MAX_FRAME_SIZE = 16384` (как у **Chrome** и **Safari**). Ненулевые значения `max_frame_size` ограничиваются допустимым диапазоном RFC 9113 (`16384..=16777215`).
   * По умолчанию `AhttpClientFactory::build` берёт профиль из `BrowserProfile`:
     * **Chrome:** `1:65536, 2:0, 4:6291456, 6:262144` (без `3` и `5`);
     * **Firefox:** `1:65536, 2:0, 4:131072, 5:16384, 6:65536`;
     * **Safari:** `2:0, 3:100, 4:4194304, 6:65536` (без `1` и `5`).
   * Все параметры также переопределяются в `[[browser_profiles]]` (`h2_header_table_size`, `h2_max_frame_size`, `h2_max_concurrent_streams`).

2. **Браузерный порядок псевдозаголовков и обычных HTTP/2-заголовков (`patches/h2`):**
   * Через `[patch.crates-io]` подключён локальный форк `patches/h2` (`h2 0.4.20`), добавляющий `h2::ext::PseudoHeaderOrder` и `h2::ext::HeaderOrder` при HPACK-кодировании (на уровне соединения в `h2::client::Builder` и на уровне отдельных запросов через `http::Extensions`).
   * `BrowserProfile::build_reqwest_builder` передаёт в `reqwest-boring` профильный порядок псевдозаголовков (`Chrome` `m,a,s,p`, `Firefox` `m,p,a,s`, `Safari` `m,s,p,a`) и дефолтный порядок обычных заголовков (`h2_headers_order`).

3. **TLS-стек `PrebuiltBoringTls` (`[stealth].verify_mtc_certs`, `trust_anchors`):**
   * Общий `SSL_CTX` в `REQWEST_TLS_CACHE` учитывает флаг `[stealth].verify_mtc_certs = true` (`X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` + фича `mldsa` в `boring 5.7.2`) и опциональное расширение `TLSEXT_TYPE_trust_anchors` (`0xca34`) из `[[browser_profiles]]`.
