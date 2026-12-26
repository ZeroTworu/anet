# Живой захват Chrome 159.0.8154.112: TLS 1.3, DTLS, HTTP/2 и WebSocket

> **Обезличенный отчёт**, 26.12.2026, ветка `dev/dtls`.
> Сырые артефакты захвата (`pcap`, TLS keylog и Chrome netlog с чувствительными данными) в репозиторий не добавляются. Из отчёта исключены IP-адреса и имена хостов, URL с параметрами комнат/сессий, Cookie, `Authorization`, токены, содержимое кадров и любые иные пользовательские данные. Оставлены только транспортные факты и производные отпечатки TLS/DTLS/HTTP/2/WebSocket.

## 1. Методика и охват

- **Браузер:** Google Chrome `159.0.8154.112` (stable), отдельный временный профиль, живой сеанс работы веб-клиента с WebRTC/DSN и WebSocket.
- **Инструменты:** захват `tcpdump` + разбор `tshark`; для расшифровки и сверки использовались временные TLS/DTLS keylog и netlog Chrome, которые не копировались в репозиторий.
- **Объём и длительность захвата:** 195 526 пакетов (~125,6 МБ), интервал ~239,2 с.
- **Наблюдавшиеся потоки (роли):**
  - TLS 1.3 с ALPN `h2` к edge-узлу (основной HTTP/2-трафик);
  - TLS 1.3 с ALPN `http/1.1` для WebSocket Upgrade;
  - вспомогательный TLS 1.3-хост без ALPN (служебный/STUN-подобный транспорт);
  - один UDP-поток DTLS к TURN/WebRTC-узлу (порт `10001`);
  - два WebSocket-соединения (`101 Switching Protocols`) поверх TLS `http/1.1`.
- **Netlog:** 183 575 событий. Верхние категории: `UDP_BYTES_*`, `HTTP_TRANSACTION_*`, `HTTP2_SESSION_UPDATE_RECV_WINDOW`, `HTTP2_STREAM_UPDATE_RECV_WINDOW`, `SSL_SOCKET_*`, `SSL_HANDSHAKE_MESSAGE_*`. Содержимое запросов/ответов не переносилось.

Итог по протоколам: все TLS-соединения договорились до **TLS 1.3** с `TLS_AES_256_GCM_SHA384` (`0x1302`) и гибридным обменом **`X25519MLKEM768`**. Единственный DTLS-поток в живом сеансе договорился до **DTLS 1.2 + `x25519`** (сервер выбрал fallback из предложения Chrome `DTLS 1.3 + DTLS 1.2`).

---

## 2. TLS 1.3 (ClientHello Chrome 159)

### 2.1. Сводка отпечатков

| Поток | ALPN | JA4 | JA3 |
|---|---|---|---|
| HTTP/2 (`h2`) | `h2, http/1.1` | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `b26045a1508d969e6bd69444ab1e68f8` |
| HTTP/2 с возобновлением (`pre_shared_key`, `0x0029`) | `h2, http/1.1` | `t13d1518h2_8daaf6152771_e2d80978ab2e` | — |
| WebSocket поверх `http/1.1` | `http/1.1` | `t13d1517h1_8daaf6152771_c4a234726a38` | — |
| Вспомогательный хост без ALPN | нет | `t13d151500_8daaf6152771_5b37b36a67c0` | — |

Полный `JA4_r` для основного потока `h2`:

```text
t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,0023,002b,002d,0033,44cd,ca34,fe0d,ff01_0904,0905,0906,0403,0804,0401,0503,0805,0501,0806,0601
```

### 2.2. Состав ClientHello

- **Cipher suites (16, включая GREASE):** `GREASE (0xfafa)`, далее `1301, 1302, 1303, c02b, c02f, c02c, c030, cca9, cca8, c013, c014, 009c, 009d, 002f, 0035`. Порядок TLS 1.3: `AES-128-GCM` → `AES-256-GCM` → `CHACHA20`.
- **Ключевой обмен:** `key_share` для `X25519MLKEM768 (0x11ec)`; сервер ответил `key_share = X25519MLKEM768` (1120 байт) и выбрал `TLS_AES_256_GCM_SHA384 (0x1302)`.
- **Signature algorithms:** после GREASE присутствуют `mldsa44/mldsa65/mldsa87` (`0x0904/0x0905/0x0906`), далее классические ECDSA/RSA (`0403, 0804, 0401, 0503, 0805, 0501, 0806, 0601`).
- **Расширения (порядок из `JA4_r`):** `status_request (0x0005)`, `supported_groups (0x000a)`, `ec_point_formats (0x000b)`, `signature_algorithms (0x000d)`, `signed_certificate_timestamp (0x0012)`, `extended_master_secret (0x0017)`, `compress_certificate (0x001b, длина 3, Brotli)`, `session_ticket (0x0023)`, `pre_shared_key (0x002b)`, `psk_key_exchange_modes (0x002d)`, `key_share (0x0033)`, `application_settings / ALPS (0x44cd)`, `trust_anchors (0xca34, длина 186)`, `encrypted_client_hello (0xfe0d)`, GREASE (`0xff01`), плюс GREASE-значения в других полях.
- **Возобновление TLS 1.3:** на одном `h2`-потоке (`stream 6`) Chrome прислал `pre_shared_key (0x0029)`; счётчик расширений в JA4 изменился с `1517` на `1518`.
- **ALPN:** для HTTP/2 — `["h2", "http/1.1"]`; для WebSocket Upgrade — только `["http/1.1"]`; у вспомогательного хоста ALPN отсутствует.
- **SNI:** присутствует на публичных TLS-потоках (значения скрыты); в DTLS SNI отсутствует.

### 2.3. Сверка с текущим профилем ANet

Совпадает с текущими настройками `BrowserProfile`: TLS 1.3, `X25519MLKEM768`, порядок cipher suites/tls13, ALPN, `ech_grease (0xfe0d)`, `alps_h2 (0x44cd)`, `compress_certificate (0x001b)` с Brotli, `extended_master_secret`, OCSP/SCT/ticket, а также порядок псевдозаголовков `m,a,s,p`.

Расхождения/наблюдения, требующие отдельного решения (в этом отчёте не менялись):

1. **`trust_anchors (0xca34)`** присутствует в Chrome 159 по умолчанию (длина данных 186 байт, т.е. реальный список ID, а не пустой маркер). В ANet по умолчанию `trust_anchors = false` и пустой `trust_anchor_ids`.
2. **`mldsa44:mldsa65:mldsa87`** (`0x0904..0x0906`) входят в Chrome-список `signature_algorithms`; в дефолтном `CHROME_SIGALGS` ANet их пока нет.
3. **`priority_header`** в HEADERS-запросах Chrome 159 не константа: наблюдались `u=1`, `u=1, i`, `i`, `u=0`, `u=0, i`, `u=2`, `u=4`, `u=4, i` (навигационный GET — `u=0, i`, API/fetch — `u=1, i`). Текущее фиксированное значение `"u=1, i"` является упрощением.
4. **`pre_shared_key`** на одном `h2`-потоке подтверждает возобновление TLS 1.3 с PSK; профиль должен сохранять совместимость с возобновлением сессии (`SessionCache`), не ломая JA4-префикс.

---

## 3. HTTP/2 (Chrome 159 ↔ edge)

- **Клиентские `SETTINGS`:** `1:65536, 2:0, 4:6291456, 6:262144` — без параметров `3` и `5`. Полностью совпадает с текущим Chrome-профилем ANet.
- **Серверные `SETTINGS`:** `3:128, 4:65536, 5:16777215`; обмен `SETTINGS ACK` присутствует.
- **Счётчики кадров за захват:** `DATA` 55, `HEADERS` 68, **`PRIORITY` 0**, `RST_STREAM` 0, `SETTINGS` 12, `PUSH_PROMISE` 0, `PING` 2, `GOAWAY` 1, `WINDOW_UPDATE` 9, `CONTINUATION` 0.
- **RFC 7540 `PRIORITY`:** Chrome 159 **не отправляет** кадры `PRIORITY` (type 2) и не выставляет dependency/weight в `HEADERS`. Приоритизация передаётся только заголовком RFC 9218 `priority`. Патч `h2` под `stream_dep` не требуется.
- **Порядок псевдозаголовков запроса:** `:method, :authority, :scheme, :path` (`m,a,s,p`).
- **Обычные заголовки запросов:** наблюдались `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`, `user-agent`, `accept`, `sec-fetch-*`, `accept-encoding`, `accept-language`, `priority`, `cookie`, `referer` (значения приватных заголовков не выводились).
- **`PING`:** два клиентских `PING` с 8-байтовым opaque-счётчиком `…0001` и `…0002` (интервалы ~40 с в пределах наблюдаемого соединения). Детерминированного `PING` каждые 20 с не зафиксировано; текущий `http2_keep_alive_while_idle = false` соответствует отсутствию фиксированного фонового пинга.
- **Закрытие:** на другом H2-соединении сервер отправил `GOAWAY` с `last_stream_id = 1` и `error = 0 (NO_ERROR)`.

---

## 4. DTLS (WebRTC / TURN)

Единственный DTLS-поток: UDP-клиент ↔ TURN/WebRTC-узел (`:10001`). SNI-расширение в ClientHello отсутствует.

### 4.1. ClientHello

- Handshake length `1413`, разбит на **2 DTLS-фрагмента** (1175 + 238 байт).
- `supported_versions`: **DTLS 1.3 (`0xfefc`) + DTLS 1.2 (`0xfefd`)**.
- `supported_groups`: `X25519MLKEM768 (0x11ec)`, `x25519 (0x001d)`, `secp256r1`, `secp384r1`.
- `key_share`: `X25519MLKEM768` (1216 байт) + `x25519` (32 байта).
- `use_srtp`: профили `0001, 0008, 0007`.
- Cipher suites (14): `1301, 1302, 1303, c02b, c02f, cca9, cca8, c009, c013, c00a, c014, 009c, 002f, 0035`.
- Signature algorithms (9): `0403, 0804, 0401, 0503, 0805, 0501, 0806, 0601, 0201`.
- Расширения (в порядке провода): `use_srtp (14)`, `signature_algorithms (13)`, `renegotiation_info (65281)`, `psk_key_exchange_modes (45)`, `supported_groups (10)`, `key_share (51)`, `ec_point_formats (11)`, `extended_master_secret (23)`, `supported_versions (43)`.
- Отпечатки:
  - JA4: `dd2i140900_fa23b50283d1_01b4b87481e4`
  - JA4_r: `dd2i140900_002f,0035,009c,1301,1302,1303,c009,c00a,c013,c014,c02b,c02f,cca8,cca9_000a,000b,000d,000e,0017,002b,002d,0033,ff01_0403,0804,0401,0503,0805,0501,0806,0601,0201`
  - JA3: `c27e9e941619974498bb65c1b6ca244f`

### 4.2. ServerHello и рукопожатие

- Сервер выбрал **DTLS 1.2 (`0xfefd`)** и `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)`, кривая `x25519` (несмотря на предложенный `X25519MLKEM768`).
- Расширения ServerHello: `extended_master_secret`, `renegotiation_info`, `use_srtp = 0x0007 (SRTP_AEAD_AES_128_GCM)`, `ec_point_formats = uncompressed`.
- Сервер запросил клиентский сертификат (`CertificateRequest` без distinguished names; `signature_algorithms` — `ecdsa_secp256r1_sha256`).
- Клиентский сертификат: `CN = WebRTC`, ECDSA P-256, срок ~31 день; `CertificateVerify` — `ecdsa_secp256r1_sha256`.
- Серверный сертификат WebRTC: ECDSA P-256, `CN/TODO`-заглушка `TODO-APP-NAME TODO-APP-VERSION`, срок ~8 дней. Chrome принял его, т.к. аутентификация WebRTC идёт по `a=fingerprint` из SDP, а не по WebPKI-имени.

### 4.3. Вывод для ANet

- Живой сервер ktalk поддерживает только DTLS 1.2/`x25519`; Chrome 159 корректно выполняет fallback с DTLS 1.3 на DTLS 1.2, что подтверждает обратную совместимость обновлённого `rtc-dtls 0.22`.
- Подтверждение DTLS 1.3 + `X25519MLKEM768` на живом peer требует сервера с поддержкой 1.3; для этого нужен отдельный минимальный WebRTC-тест на `rtc/rtc-dtls 0.22` (в текущем захвате не подтверждено).
- Chrome 159 не шлёт SNI в DTLS; локальный патч SNI в `patches/rtc-dtls` остаётся актуальным.

---

## 5. WebSocket поверх TLS `http/1.1`

В живом захвате оба WebSocket-соединения открыты через **HTTP/1.1 Upgrade** (TLS ALPN `http/1.1`), а не через RFC 8441 поверх H2.

### 5.1. Запросы Upgrade

Порядок заголовков запроса (совпадает с Chrome-профилем `ws_headers_order` в ANet):

```text
Host
Connection: Upgrade
Pragma: no-cache
Cache-Control: no-cache
User-Agent
Upgrade: websocket
Origin
Sec-WebSocket-Version: 13
Accept-Encoding: gzip, deflate, br, zstd
Accept-Language
Cookie                    (значение не приводится)
Sec-WebSocket-Key
Sec-WebSocket-Extensions: permessage-deflate; client_max_window_bits
```

- Поток «служебный WS» (`/system/ws`): `101` с `Sec-WebSocket-Accept`, `NEL`, `Report-To`; `Sec-WebSocket-Protocol` отсутствует.
- Поток «XMPP-over-WS»: `101` с `Sec-WebSocket-Protocol: xmpp`, `NEL`, `Report-To`. Путь содержит query-параметры комнаты и токена сессии — исключены из отчёта.
- `Sec-WebSocket-Extensions` содержит только `permessage-deflate; client_max_window_bits`; остальные заголовки соответствуют обычному Chrome-XHR/WS-профилю.

### 5.2. Кадры и поведение

| Поток | Клиент → сервер | Сервер → клиент | Длительность |
|---|---|---|---|
| Служебный WS | 8 text + 1 close (masked), 920 байт | 8 text (unmasked), 503 байт | 84,576 с |
| XMPP WS | 27 text + 3 pong + 1 close (masked), 2781 байт | 23+3 text (unmasked) + 3 ping (unmasked), 3488 байт | 70,465 с |

- **Клиент не инициирует Ping.** Сервер отправил 3 Ping в потоке XMPP (примерно через 30 с, 30 с и 12,5 с; 8-байтовый payload — возрастающий счётчик `…01`, `…02`, `…03`). Клиент отвечал Pong с тем же payload примерно через `0,1 мс`.
- **Закрытие:** оба соединения закрыты клиентом в один момент (~183,37 с) кадром Close со статусом `0x03e9` = **1001 («going away»)**, маскированным, как требует RFC 6455.
- **Текстовые кадры:** JSON-обвязка XMPP/ktalk (`connect`, `message_subscribe`, `auth` и т.п.); содержимое не выводится.
- Отметить для серверной стороны ANet: наблюдавшийся интервал Ping 30 с / 12,5 с и payload-счётчик отличаются от дефолтного `ping_interval_min_secs..max_secs = 22..52`, но клиентская стратегия (не инициировать Ping, отвечать Pong, Close 1001) совпадает с требованиями.

---

## 6. Итоговые выводы и следующие шаги

1. **TLS/HTTP/2-профиль Chrome 159** совпадает с текущими настройками ANet по `SETTINGS`, `m,a,s,p`, `X25519MLKEM768`, `TLS_AES_256_GCM_SHA384`, ALPS `0x44cd`, `cert_compression` Brotli, ECH GREASE, `extended_master_secret`/OCSP/SCT/ticket.
2. **Требуют отдельного решения/обновления профиля:** дефолтный `trust_anchors` (`0xca34` с IDs), добавление `mldsa44:mldsa65:mldsa87` в `CHROME_SIGALGS`, вариативный `priority` вместо фиксированного `u=1, i`. Это отражено в `roadmap.ru.md`; код профиля в рамках отчёта не менялся.
3. **HTTP/2:** RFC 7540 `PRIORITY` отсутствует, `stream_dep`-патч `h2` не нужен; PING/GOAWAY обрабатываются на уровне протокола, фиксированного 20-секундного PING у Chrome нет.
4. **DTLS:** живой Chrome 159 согласовал DTLS 1.2 + `x25519` при наличии предложения DTLS 1.3 + `X25519MLKEM768`; для проверки DTLS 1.3 нужен отдельный локальный WebRTC-тест с `rtc-dtls 0.22`.
5. **WebSocket:** HTTP/1.1 Upgrade-профиль Chrome 159 (порядок заголовков, `permessage-deflate; client_max_window_bits`, отсутствие клиентского Ping, Pong на серверный Ping, Close `1001`, subprotocol `xmpp`) задокументирован в `contrib/docs/wss.ru.md`.
6. **Недоступные браузеры:** Firefox 162 в текущем окружении не снимался. Сырые дампы и keylog/netlog в git не коммитятся.
