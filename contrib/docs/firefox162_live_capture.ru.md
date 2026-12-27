# Живой захват Firefox 162.0.1: TLS 1.3, HTTP/2 и приоритеты

> **Обезличенный отчёт**, 27.12.2026, ветка `dev/dtls`.
> Сырые артефакты захвата (`pcap`, TLS keylog и временные профили Firefox с `SSLKEYLOGFILE`) в репозиторий не добавляются; они остаются в `/tmp/opencode`. Из отчёта исключены IP-адреса, имена хостов, URL с параметрами, Cookie, `Authorization`, токены и значения приватных заголовков. Оставлены только транспортные факты и производные отпечатки TLS/HTTP/2.

## 1. Методика и охват

- **Браузер:** Mozilla Firefox `162.0.1` (`/usr/lib/firefox/firefox`), Linux x86_64, отдельный временный headless-профиль с `SSLKEYLOGFILE`.
- **Инструменты:** захват уже настроенным `tcpdump` на интерфейсе `anet-client` (без root), разбор и расшифровка через `tshark` с временными TLS keylog; артефакты в git не коммитились.
- **Захваты:**
  - `ff162-run.pcap`: 19 229 пакетов, 13 618 397 Б, длительность 12,09 с — живая навигация и фоновая активность браузера;
  - `ff162-fetch.pcap`: 19 111 пакетов, 13 678 696 Б, длительность 15,79 с — `fetch()` со страницы (простые CORS-запросы, запрос с кастомным заголовком и preflight `OPTIONS`) и фоновая телеметрия.
- **Наблюдавшиеся потоки:** TLS 1.3 с ALPN `h2` (основной HTTP/2-трафик), фоновые потоки TLS 1.2 с ALPN `h2` и один служебный поток TLS 1.3 с ALPN `http/1.1`. WebSocket- и DTLS/WebRTC-потоков в этих захватах не было.

Итог по протоколам: Firefox 162 предлагает TLS 1.3 + TLS 1.2 и в живых соединениях согласует **TLS 1.3** с `TLS_AES_128_GCM_SHA256 (0x1301)` или `TLS_AES_256_GCM_SHA384 (0x1302)`; сервер сам выбирает `X25519MLKEM768` либо классический `x25519`. Клиентские HTTP/2 `SETTINGS` — `1:65536, 2:0, 4:131072, 5:16384` (без `3` и `6`), отдельных кадров RFC 7540 `PRIORITY` нет.

---

## 2. TLS 1.3 (ClientHello Firefox 162)

### 2.1. Сводка отпечатков

| Поток | ALPN | JA4 | JA3 |
|---|---|---|---|
| Основной `h2` | `h2, http/1.1` | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `9d42e90b0225e779f03141ddcd699df2` |
| Варианты `h2` с возобновлением/доп. расширением | `h2, http/1.1` | `t13d1518h2_8daaf6152771_0c9ac9b5c72c`, `t13d1518h2_8daaf6152771_e7cacf613b58` | — |
| Служебный `h1` | `http/1.1` | `t13d1516h1_8daaf6152771_e6d2851837fd` | — |
| Фоновый TLS 1.2 | `h2, http/1.1` | `t12d1211h2_d34a8e72043a_810e2f290f6f` | — |

Полный `JA4_r` для основного потока `h2`:

```text
t13d1517h2_002f,0035,009c,009d,1301,1302,1303,c013,c014,c02b,c02c,c02f,c030,cca8,cca9_0005,000a,000b,000d,0012,0017,001b,001c,0022,0023,002b,002d,0033,fe0d,ff01_0403,0503,0603,0804,0805,0806,0401,0501,0601,0203,0201
```

В `ff162-fetch.pcap` встречался также единичный вариант `t13d1517h2_8daaf6152771_e6dcd7ae0a9e` (отличается один суффикс JA4 при том же наборе параметров).

### 2.2. Состав ClientHello

- **Cipher suites (15, GREASE отсутствует):** TLS 1.3 в порядке `1301, 1303, 1302` (`TLS_AES_128_GCM_SHA256`, `TLS_CHACHA20_POLY1305_SHA256`, `TLS_AES_256_GCM_SHA384`), затем TLS 1.2 `c02b, c02f, cca9, cca8, c02c, c030, c013, c014, 009c, 009d, 002f, 0035`.
- **Группы (`supported_groups`, 5):** `X25519MLKEM768 (0x11ec)`, `x25519 (0x001d)`, `secp256r1 (0x0017)`, `secp384r1 (0x0018)`, `secp521r1 (0x0019)`.
- **`key_share` (3 записи):** `X25519MLKEM768` (1216 Б), `x25519` (32 Б), `secp256r1` (65 Б).
- **Signature algorithms (11):** `0403, 0503, 0603, 0804, 0805, 0806, 0401, 0501, 0601, 0203, 0201`. `mldsa*` отсутствуют.
- **Расширения (порядок в проводе):**
  1. `server_name (0)`
  2. `extended_master_secret (23)`
  3. `renegotiation_info (65281)`
  4. `supported_groups (10)`
  5. `ec_point_formats (11)`
  6. `session_ticket (35)`
  7. `ALPN (16)` — `h2`, `http/1.1`
  8. `status_request (5)`
  9. `delegated_credentials (34)` — 4 ECDSA sigalgs: `0x0403`, `0x0503`, `0x0603`, `0x0203`
  10. `signed_certificate_timestamp (18)`
  11. `key_share (51)`
  12. `supported_versions (43)` — TLS 1.3, TLS 1.2
  13. `signature_algorithms (13)`
  14. `psk_key_exchange_modes (45)`
  15. `record_size_limit (28)` — `16385`
  16. `compress_certificate (27)` — zlib, brotli, zstd
  17. `encrypted_client_hello (65037)` — Outer ClientHello, payload 240 Б (ECH GREASE)
- **Отсутствуют:** GREASE-значения, `ALPS / application_settings (0x44cd)`, `trust_anchors (0xca34)`, `mldsa44/65/87`.

### 2.3. ServerHello и согласование

- `ff162-run.pcap`: 62 ответа TLS 1.3 (56 × `0x1301`, 6 × `0x1302`), во всех сервер выбрал `key_share = X25519MLKEM768`; 3 фоновых потока завершились TLS 1.2 `TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 (0xc02f)`.
- `ff162-fetch.pcap`: 64 ответа TLS 1.3 (58 × `0x1301`, 6 × `0x1302`), из них 56 с `X25519MLKEM768` и 8 с классическим `x25519`; 3 фоновых потока — TLS 1.2 `0xc02f`.
- На потоке к публичному API сервер выбрал **TLS 1.3 + `0x1301` + `x25519`** (классический `x25519`, несмотря на предложенный первым гибрид `X25519MLKEM768`). На навигационном потоке к публичному сайту — **TLS 1.3 + `0x1301` + `X25519MLKEM768`**. В отличие от Chrome 159, Firefox ставит `0x1301` первым и чаще согласует `0x1301`, а не `0x1302`.

---

## 3. HTTP/2 (Firefox 162)

### 3.1. `SETTINGS`

- **Клиентские `SETTINGS`:** `1:65536, 2:0, 4:131072, 5:16384` — без параметров `3` и `6`. Совпадает с текущим профилем ANet (`h2_max_header_list_size = 0` означает не отправлять `6`).
- **Серверные `SETTINGS`:** `3:100`, `4:1048576`, `6:65536`; `SETTINGS ACK` присутствует.
- Прежняя строка roadmap с `6:65536` у Firefox 162 не подтверждается: `MAX_HEADER_LIST_SIZE` в клиентских `SETTINGS` отсутствует.

### 3.2. Кадры

Счётчики по обоим направлениям (клиент + сервер):

| Захват | `DATA` | `HEADERS` | `PRIORITY` | `RST_STREAM` | `SETTINGS` | `PUSH_PROMISE` | `PING` | `GOAWAY` | `WINDOW_UPDATE` | `CONTINUATION` |
|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| `ff162-run.pcap` | 651 | 348 | **0** | 0 | 140 | 0 | 15 | 35 | 272 | 0 |
| `ff162-fetch.pcap` | 397 | 197 | **0** | 0 | 139 | 0 | 17 | 37 | 241 | 0 |

- **RFC 7540 `PRIORITY` (type 2):** 0 кадров в обоих захватах — патч `h2` под кадры `PRIORITY` не требуется.
- **Приоритет в `HEADERS`:** все 175 (run) и 147 (fetch) клиентских `HEADERS` имеют флаг Priority (`0x25` — 167/140 шт., `0x24` — 8/7 шт.), `Stream Dependency: 0`, `Exclusive: False`. Значения поля веса в `tshark`: `11`, `12`, `21`, `22`, `41` (`weight_real` на единицу больше — `12`, `13`, `22`, `23`, `42`).
- **Порядок псевдозаголовков:** `:method, :path, :authority, :scheme` (`m,p,a,s`) — во всех 175/147 клиентских запросах.

### 3.3. Обычные заголовки, `priority` и `fetch()`

- Заголовков `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform` нет.
- На всех клиентских HTTP/2-запросах присутствует `te: trailers` (последним в блоке обычных заголовков).
- Базовый порядок обычных заголовков: `user-agent`, `accept`, `accept-language`, `accept-encoding`, затем контекстные (`content-type`, `content-length`, `cookie`, `referer`, `origin`, `x-probe`, `sec-fetch-dest/mode/site`, `priority`), последним `te`.
- **Варианты RFC 9218 `priority`:** навигация — `u=0, i`; обычные/API-запросы — `u=4`; изображения — `u=4, i` или `u=5, i`; встречался `u=6`; простой CORS `fetch()` к публичному API уходит **без** `priority`; preflight `OPTIONS` — `u=4`.
- **Порядок заголовков `fetch()` с кастомным `X-Probe`:** `user-agent`, `accept`, `accept-language`, `accept-encoding`, `referer`, `x-probe`, `origin`, `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `te` (без `priority` в этом запросе).
- **Preflight `OPTIONS`:** `user-agent`, `accept`, `accept-language`, `accept-encoding`, `access-control-request-method`, `access-control-request-headers`, `referer`, `origin`, `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `priority`, `te` (`priority: u=4`).
- **Навигационный запрос:** `user-agent`, `accept`, `accept-language`, `accept-encoding`, `upgrade-insecure-requests`, `sec-fetch-dest`, `sec-fetch-mode`, `sec-fetch-site`, `sec-fetch-user`, `priority: u=0, i`, `te`.

---

## 4. Сверка с текущим профилем ANet

Совпадает с текущими настройками `BrowserProfile` / `FIREFOX_*` и `contrib/config/client.toml`:

- порядок и состав cipher suites, TLS 1.3 `1301,1303,1302`, curves `X25519MLKEM768, X25519, P-256, P-384, P-521`, три `key_share`, 11 sigalgs, отсутствие GREASE, `mldsa*`, `ALPS` и `trust_anchors`;
- `extended_master_secret`, OCSP/SCT/session_ticket, `ech_grease (0xfe0d)`, `cert_compression` (`zlib`, `brotli`, `zstd`), `alps_h2 = false`;
- HTTP/2 `SETTINGS` `1:65536, 2:0, 4:131072, 5:16384` без `3` и `6`, `h2_max_header_list_size = 0`, порядок `m,p,a,s`;
- вариативный `priority` (`FIREFOX_PRIORITY_VARIANTS` — `u=0, i`, `u=2`, `u=4`, `u=4, i`, `u=5, i`, `u=6`) и отсутствие `sec-ch-ua*`.

Расхождения/наблюдения, требующие отдельного решения (код профиля в рамках отчёта не менялся):

1. **`delegated_credentials (0x0022)`** присутствует в живом ClientHello Firefox 162 с 4 ECDSA sigalgs; явной обработки/конфигурации этого расширения в ANet пока нет.
2. **`record_size_limit (0x001c)`** присутствует со значением `16385`; явной обработки/конфигурации в ANet пока нет.
3. **`te: trailers`** присутствует на всех живых HTTP/2-запросах Firefox; в профиле ANet явная настройка отсутствует — стоит проверить фактический провод ANet при отдельной сверке.
4. **Порядок `h2_headers_order`:** в живом Firefox позиции `referer`/`origin`/`x-probe`/`sec-fetch-*`/`priority` зависят от типа запроса (навигация, CORS `fetch()`, preflight), тогда как профиль ANet задаёт один фиксированный список. Полезные варианты зафиксированы в §3.3.
5. **DTLS/WebRTC:** в живом захвате Firefox 162 DTLS-потоков не было; живая проверка **DTLS 1.3 + `X25519MLKEM768` в WebRTC остаётся полузакрытой** — нет подходящей комнаты/стенда с поддержкой DTLS 1.3.

---

## 5. Итоговые выводы и следующие шаги

1. **TLS/HTTP2-профиль Firefox 162** по основным параметрам совпал с текущими настройками ANet: 15 шифров без GREASE, порядок TLS 1.3 `1301/1303/1302`, 5 curves, 3 `key_share`, 11 sigalgs, ECH GREASE, `compress_certificate`, `alps_h2=false`, `SETTINGS` без `3`/`6`, `m,p,a,s`, вариативный `priority`, без `sec-ch-ua*`.
2. **Требуют отдельного решения/обновления профиля:** `delegated_credentials (0x0022)` и `record_size_limit (0x001c)`; при желании — явный `te: trailers` и уточнение `h2_headers_order` под контекстные запросы.
3. **HTTP/2:** RFC 7540 `PRIORITY` кадры отсутствуют; Firefox передаёт приоритеты через флаг Priority в `HEADERS` (`dependency=0`, `exclusive=False`, веса `11/12/21/22/41`) и заголовок RFC 9218 `priority`.
4. **TLS-согласование:** Firefox 162 предлагает `X25519MLKEM768` первым, но серверы выбирают как гибрид, так и классический `x25519`; типичный cipher — `0x1301`.
5. **DTLS 1.3 / Safari:** живая проверка DTLS 1.3 остаётся полузакрытой (нет комнаты/стенда); Safari 27.2 — желательное направление, но недоступно для съёма («достать негде»). Сырые pcap/keylog/временные профили Firefox в git не коммитятся.
