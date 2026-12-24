> Актуально на @e75d5c6 (базовая миграция `@072b0b1`, с доработками `@4812c43`, `@b933253`, `@30c1988`, `@e75d5c6`)

## 1. Введение и модель угроз ТСПУ (`tspu-detect.svg`)

Все клиентские TCP/TLS-транспорты (`AHTTP`, `WebSocket`, `IMAPS`, сигнальные и резервные каналы `WRTC`: REST API Контур.Толк, XMPP-WS, Colibri-WS, локальный мост `TURNS`, а также фоновые службы `Updater` и `RuleCacheManager`) работают поверх нативной криптографической библиотеки Google **`boring` (BoringSSL)**.

Согласно актуальной архитектуре детектов ТСПУ и результатам полевых тестов, TLS-клиент должен защищаться от четырёх векторов обнаружения:

1. **Сверка L3/L4/L6/L7 и детект «гибридных» (синтетических) отпечатков:**
   * Если `BrowserProfile` выбирает HTTP-заголовки `Firefox` (или отправляет `sec-ch-ua*` при `User-Agent: Firefox/Safari`), а на уровне TLS отправляется `ClientHello` со скелетом расширений `Chrome/BoringSSL`, DPI фиксирует рассинхрон L6/L7.
   * Если на ОС Linux/Windows (`IP TTL = 64/128`, TCP Options Linux/Windows) отправляется TLS-отпечаток `Safari` (существующий только на macOS/iOS с ядром Darwin/XNU), пассивный OS-фингерпринтинг (`p0f` / `JA4T`) фиксирует конфликт `L3/L4 != L6/L7`.
   * Использование редких в РФ профилей (например, китайского `qq`) или несуществующих в природе комбинаций кривых/шифров в режиме `randomized` мгновенно выделяет трафик из фонового шума провайдера.
2. **Проблема двухсегментного `ClientHello` (Post-Quantum Kyber / ML-KEM) и сигнатур `uTLS`:**
   * В популярных прокси-клиентах (Xray / sing-box с `uTLS fp=chrome`) включение гибридной постквантовой группы `X25519MLKEM768` (`0x11ec`) раздувает `ClientHello` с ~517 байт до ~1750–1900 байт, разбивая его на **2 TCP-сегмента** (`> 1460 MSS`). В сочетании с чужим «ворованным» SNI (VLESS Reality) это стало основным триггером блокировки `fp=chrome` на ТСПУ.
   * В `anet` классический набор кривых (`X25519:P-256:P-384`) удерживает `ClientHello` в пределах **517 байт (ровно 1 TCP-сегмент)**, а соединение устанавливается к собственному реальному TLS-серверу/CDN.
3. **Анализ кадра HTTP/2 `SETTINGS` (Akamai HTTP/2 Fingerprint) и пула TCP-соединений:**
   * При использовании транспорта `AHTTP` (`ALPN = ["h2", "http/1.1"]`) антибот-системы CDN и DPI проверяют параметры первого кадра `HTTP/2 SETTINGS` (`INITIAL_WINDOW_SIZE`, `MAX_HEADER_LIST_SIZE`) и количество одновременно открываемых TCP-соединений к одному `SNI`. Стандартные дефолты Rust-крейта `h2`/`hyper` отличаются от браузерных и требуют явного переопределения.
4. **Активный спуфинг ТСПУ / MITM на этапе TLS Handshake:**
   * При подозрении на прокси/selfsteal ТСПУ перехватывает исходящий TCP-поток и инжектирует собственный `ServerHello` с подменным сертификатом (самоподписанным, выданным промежуточным DPI-центром или реальным сертификатом от чужого домена-заглушки).
   * Если на клиенте отключена проверка сертификата (`SslVerifyMode::NONE`), клиент завершает TLS-рукопожатие с сенсором ТСПУ и отправляет внутрь перехваченной сессии первый HTTP/2 или WebSocket запрос (`POST /api/v2/telemetry/handshake`, `Upgrade: websocket` на секретный путь `/socket` и т.д.). Сенсор ТСПУ расшифровывает этот первый пакет, видит сигнатуру VPN и мгновенно отправляет IP сервера в блэкхол.

---

## 2. Матрица профилей `Chrome`, `Firefox`, `Safari`, `Randomized` и синхронизация L4/L7

В модулях `anet-common/src/boring_tls.rs` и `anet-common/src/http_help.rs` реализована жёсткая сцепка между профилем TLS (`TlsFingerprint`) и HTTP-шаблоном (`BrowserProfile`):

| Профиль (`tls_fingerprint`) | GREASE | `permute_extensions` | Эллиптические кривые (`Supported Groups`) | Расширения OCSP / SCT / Ticket | Порядок шифров TLS 1.2 и хэш `JA4_b` | HTTP-заголовки L7 (`sec-ch-ua*` и `Accept-Encoding`) |
| :--- | :---: | :---: | :--- | :---: | :--- | :--- |
| **`chrome`** | Да | Да (`true`) | `X25519:P-256:P-384` (1 TCP-сегмент 517 B) или с `X25519MLKEM768` | OCSP (`0x0005`) + SCT (`0x0012`) + Ticket (`0x0023`) | `AES128-GCM` $\to$ `AES256-GCM` $\to$ `CHACHA20` (`JA4_b = 8daaf6152771`) | Отправляет `sec-ch-ua`, `sec-ch-ua-mobile`, `sec-ch-ua-platform`; `gzip, deflate, br, zstd` |
| **`firefox`** | **Нет** | **Нет (`false`)** | `X25519:P-256:P-384:P-521` (`0x0019`) | Только OCSP (`0x0005`), **без SCT (`0x0012`)** | `AES128-GCM` $\to$ **`CHACHA20`** $\to$ `AES256-GCM`, `c00a` перед `c009` (`JA4_b = 5b57614c22b0`) | **НЕ отправляет** `sec-ch-ua*` (в соответствии с NSS/Gecko); `gzip, deflate, br, zstd` |
| **`safari`** | Да | **Нет (`false`)** | `X25519:P-256:P-384:P-521` (`0x0019`) | OCSP (`0x0005`) + SCT (`0x0012`), **без Ticket (`NO_TICKET`)** | **`AES256-GCM`** $\to$ `AES128-GCM` $\to$ `CHACHA20` + RSA/3DES (20 шифров) | **НЕ отправляет** `sec-ch-ua*` (в соответствии с WebKit); `gzip, deflate, br` (без `zstd`) |
| **`randomized`** | **Всегда Да** | **Всегда Да (`true`)** | Валидные пресеты (`29-23-24` или `29-23-24-25`, **строго `P-256` перед `P-384`**) | OCSP + SCT | Валидные браузерные матрицы под текущую ОС (без Safari на Linux/Win) | Синхронизируется с выбранным шаблоном браузера для текущей сессии |
| **`auto`** *(по умолчанию)* | Авто | Авто | Авто (под текущую ОС компиляции) | Авто | На Linux/Windows/Android приоритет `Chrome`; на iOS — `Safari`; на macOS — `Chrome`/`Safari` | Намертво привязывает L4 к L7 и исключает конфликт ОС |

### Разделение ALPN для HTTP/2, WSS (RFC 8441) и WebSocket HTTP/1.1
* **`BrowserProfile::build_reqwest_builder`** (`build_ssl_connector_with_config`): анонсирует в ALPN `h2` и `http/1.1` (`b"\x02h2\x08http/1.1"`), включает `ech_grease` (`0xfe0d`), `alps_h2` (`0x44cd`) и `cert_compression` (`0x001b`) согласно активному профилю. Префикс JA4 имеет вид `t13d...h2`.
* **`BrowserProfile::connect_h2_ws_tls`** (`connect_h2_ws_tls_with_config`): используется в `WSS`-транспорте (`websocket.rs`) по умолчанию для `wss://` — анонсирует `["h2", "http/1.1"]` + `ech_grease` + `alps_h2` и открывает WebSocket через **RFC 8441 Extended CONNECT (`:protocol=websocket`)** (убирая аномальный `ALPN: http/1.1` при работе через Cloudflare/CDN). Если сервер выбирает `http/1.1` — поток переиспользуется без лишнего RTT; если сервер поддерживает `h2`, но не поддерживает RFC 8441 (например, Nginx), клиент кеширует фоллбэк на `connect_ws_tls` на текущую сессию.
* **`BrowserProfile::connect_ws_tls`** (`build_ws_ssl_connector_with_config`): используется для HTTP/1.1 Upgrade-фоллбэка `websocket.rs`, WebRTC signaling (`xmpp.rs`, `peer.rs` Colibri-WS) и потокового `turns_proxy.rs` — анонсирует в ALPN строго `http/1.1` (`b"\x08http/1.1"`). Префикс JA4 имеет вид `t13d...h1`.

---

## 3. Защита от активного спуфинга ТСПУ (`tls_verify_peer` и `tls_pin_sha256`)

Защита от активного спуфинга **включена по умолчанию (`tls_verify_peer = true`)** и управляется из секции `[stealth]` либо индивидуально для каждого сервера в `[[servers]]`.

### Как работает перехват на этапе TLS Handshake:
1. **Режим стандартной WebPKI + SNI верификации (`tls_verify_peer = true`, по умолчанию):**
   * При старте клиент однократно загружает системные корневые сертификаты ОС (`rustls-native-certs`: Windows CryptoAPI/`schannel`, macOS/iOS `Security.framework`, Linux `/etc/ssl/certs`, Android `/system/etc/security/cacerts` и `/apex/com.android.conscrypt/cacerts`) в кэш `SYSTEM_ROOT_CERTS` и добавляет опциональный `tls_ca_cert`.
   * В BoringSSL активируется режим `SslVerifyMode::PEER` и строгая проверка имени хоста `set_verify_hostname(true)` (сверка домена SNI с `SubjectAltName` сертификата).
   * Если ТСПУ пытается выполнить активный спуфинг, коллбэк верификации BoringSSL возвращает `false` **во время TLS-рукопожатия**. Соединение разрывается до завершения `tokio_boring::connect`, поэтому **в сеть не уходит ни одного байта HTTP-заголовков, путей `/handshake` или `/socket` и пакетов ASTP**.
2. **Режим криптографического пиннинга (`tls_verify_peer = true` + `tls_pin_sha256 = "..."`):**
   * На глубине `depth == 0` (листовой сертификат сервера) клиент вычисляет `SHA-256` как от полного DER-сертификата, так и от его публичного ключа `SPKI` (`SubjectPublicKeyInfo`).
   * Если любой из двух хешей совпадает с `tls_pin_sha256` (Hex или Base64), соединение разрешается; при несовпадении — мгновенно обрывается с предупреждением `[TLS Anti-Spoof] Certificate SHA-256 pin mismatch!`.
3. **Явное отключение (`tls_verify_peer = false`):**
   * Переводит BoringSSL в `SslVerifyMode::NONE`. Допускается только для локальной отладки на стендах без `tls_pin_sha256`.

### Настройка в `client.toml`:

```toml
[stealth]
# Профиль TLS и HTTP: "auto" (по умолчанию) | "chrome" | "firefox" | "safari" | "randomized"
tls_fingerprint = "auto"

# Защита от активного спуфинга ТСПУ (по умолчанию: true)
tls_verify_peer = true

# Опциональный SHA-256 пин сертификата или SPKI публичного ключа (Hex или Base64):
# tls_pin_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

# Опциональный пользовательский корневой/серверный сертификат (путь к PEM или inline PEM):
# tls_ca_cert = "/etc/anet/ca.pem"

# L4 TCP-фрагментация TLS ClientHello (`tlshello`) в стиле Xcore:
tls_frag_enabled = false
tls_frag_length = "10..20"
tls_frag_delay_ms = "0"

[[servers]]
name = "Pinned Chrome AHTTP Node"
dsn = "https://example.com/api/v2/telemetry"
tls_fingerprint = "chrome"
tls_verify_peer = true
tls_pin_sha256 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
# tls_frag_enabled = true
# tls_frag_length = "10..20"
# tls_frag_delay_ms = "0"
```

---

## 3.1. L4 TCP-фрагментация `TLS ClientHello` (`tlshello`) и отличие от старой ASTP-фрагментации

Для обхода DPI/ТСПУ, фильтрующих подключения по открытому `SNI` или сигнатуре первого TLS-пакета, добавлена опциональная L4-фрагментация **`ClientHello` (`tlshello`)**:
* **Обёртка потока на проводе:**
  * В `anet-common/src/boring_tls.rs` реализован адаптер `TlsHelloFragStream<S>` (типизированный алиас `AnetTlsStream<S> = tokio_boring::SslStream<TlsHelloFragStream<S>>`), используемый всеми коннекторами `connect_ws_tls_with_config`, `connect_chrome_ws_tls`, `connect_raw_tls_with_config`, `connect_email_tls_with_config` (`WSS`, `IMAPS`, `WRTC` XMPP/Colibri-WS, `TURNS Proxy`).
  * В `patches/reqwest-boring` реализован адаптер `FragStream<S>` (`boring_connector.rs`, `connect.rs`, `async_impl/client.rs`), подключаемый методом `.tls_hello_fragment(...)` из `BrowserProfile::build_reqwest_builder` для `AHTTP` и HTTP API `WRTC`.
* **Алгоритм работы без накладных расходов на Data Plane:**
  * Адаптер отслеживает первый исходящий `poll_write`. Если буфер начинается с TLS Record Handshake (`0x16 0x03`), пакет разрезается на куски случайного размера из диапазона `tls_frag_length` (с возможной задержкой `tls_frag_delay_ms` между отправками через неблокирующий `tokio::time::sleep`).
  * Сразу после отправки фрагментированного `ClientHello` адаптер отключает флаг фрагментации (`FragPhase::PassThrough`) и передаёт дальнейшие `poll_read`/`poll_write` напрямую в базовый сокет с нулевым оверхедом.
* **Отличие от старой ASTP-фрагментации (`frag_enabled` / `frag_chunks`):** старая ASTP-фрагментация (`handshake_fragmentation.rs`) режет первый фрейм уже после установки транспорта (используется для не-TLS транспортов `quic` и `vnc`) и на TLS `ClientHello` не влияет.
* **Синтаксис и настройка:** поддерживаются диапазоны `Xcore` (`"X..Y"` или `"N"`) в `[stealth]` (`tls_frag_enabled`, `tls_frag_length`, `tls_frag_delay_ms`), переопределения в `[[servers]]` и query-параметры DSN (`?tls_frag=1&tfrag=10..20&tdelay=0`). Автотест нарезки: `test_tls_hello_frag_stream_splits_client_hello_cleanly`.

### Команды `openssl` для получения `tls_pin_sha256` вашего сервера:

```bash
# Вариант А (рекомендуемый): SHA-256 пин публичного ключа (SPKI) — не меняется при продлении Let's Encrypt
openssl x509 -in /etc/letsencrypt/live/example.com/cert.pem -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -hex

# Вариант Б: SHA-256 отпечаток самого сертификата (с удалением двоеточий)
openssl x509 -in /etc/letsencrypt/live/example.com/cert.pem -noout -fingerprint -sha256 \
  | cut -d= -f2 | tr -d ':' | tr 'A-F' 'a-f'

# Вариант В: Снятие SPKI SHA-256 пина напрямую с удалённого боевого сервера
openssl s_client -connect example.com:443 -servername example.com </dev/null 2>/dev/null \
  | openssl x509 -pubkey -noout \
  | openssl pkey -pubin -outform der \
  | openssl dgst -sha256 -hex
```

---

## 4. Статус доработок текущего стека (`boring 5.7.2` + `reqwest-boring` + `patches/h2`)

> **Актуальный статус (`@df620a0` / `@072b0b1` / `@4812c43` / `@b933253` / `@e75d5c6`):** все обязательные доработки задач **4.1–4.4**, а также `patches/h2`, `TLSEXT_TYPE_trust_anchors` (`0xca34`), готовность к `MTC / ML-DSA` (`verify_mtc_certs`) и Wave 1 WebRTC DTLS (`build_webrtc_dtls_certificate` + `patches/rtc-dtls`) уже выполнены в коде; оставшиеся задачи (живая сверка отпечатков, апгрейд `boring` > `5.7.2`, QUIC, SSH и гибридный PQC ANet) ведутся в `roadmap.ru.md` и `fp_pqc_roadmap.draft.ru.md`.

### Задача 4.1. Исправление `SAFARI_CIPHERS`, `NO_TICKET` и `SIGALGS` в `anet-common/src/boring_tls.rs` *(выполнено с чисткой legacy в `@072b0b1`)*
1. **Проблема:**
   * Настоящий Safari на iOS и macOS использует собственный форк BoringSSL (`libboringssl.dylib` в `Network.framework`), поэтому его порядок расширений при `permute_extensions(false)` и `set_grease_enabled(true)` совпадает с BoringSSL, **кроме** расширения `session_ticket (0x0023)`, которое Apple принудительно отключает флагом `SSL_OP_NO_TICKET`.
   * В текущей константе `SAFARI_CIPHERS` указаны неподдерживаемые BoringSSL шифры `ECDHE-ECDSA-AES256-SHA384`, `ECDHE-RSA-AES256-SHA384`, `ECDHE-ECDSA-AES128-SHA256` (из-за чего остаётся одинокий `0xc027`) и пропущен блок `RSA` / `3DES` (в итоге в ClientHello уходит 14 шифров вместо 20, и хэш `JA4_b` не совпадает с Safari).
   * В `SAFARI_SIGALGS` добавлены `:ecdsa_sha1:rsa_pkcs1_sha1` (11 алгоритмов), в `Safari` выставлен `SslOptions::NO_TICKET`. В `@072b0b1` из `SAFARI_CIPHERS` сознательно удалены legacy 3DES-шифры (`*DES-CBC3-SHA`, остаётся 14 современных шифров), а из `FIREFOX_SIGALGS` — устаревшие SHA-1 сигнатуры (`ecdsa_sha1:rsa_pkcs1_sha1`, остаётся 9 алгоритмов).
2. **Требуемое изменение в `anet-common/src/boring_tls.rs`:**
   * Обновить константы шифров и алгоритмов подписи:
     ```rust
     const SAFARI_CIPHERS: &str = "\
         ECDHE-ECDSA-AES256-GCM-SHA384:ECDHE-ECDSA-AES128-GCM-SHA256:\
         ECDHE-ECDSA-CHACHA20-POLY1305:ECDHE-RSA-AES256-GCM-SHA384:\
         ECDHE-RSA-AES128-GCM-SHA256:ECDHE-RSA-CHACHA20-POLY1305:\
         ECDHE-ECDSA-AES256-SHA:ECDHE-ECDSA-AES128-SHA:\
         ECDHE-RSA-AES256-SHA:ECDHE-RSA-AES128-SHA:\
         AES256-GCM-SHA384:AES128-GCM-SHA256:\
         AES256-SHA:AES128-SHA:\
         ECDHE-ECDSA-DES-CBC3-SHA:ECDHE-RSA-DES-CBC3-SHA:DES-CBC3-SHA";

     const FIREFOX_SIGALGS: &str = "\
         ecdsa_secp256r1_sha256:ecdsa_secp384r1_sha384:ecdsa_secp521r1_sha512:\
         rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:\
         rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512:\
         ecdsa_sha1:rsa_pkcs1_sha1";

     const SAFARI_SIGALGS: &str = "\
         ecdsa_secp256r1_sha256:rsa_pss_rsae_sha256:rsa_pkcs1_sha256:\
         ecdsa_secp384r1_sha384:ecdsa_sha1:rsa_pss_rsae_sha384:\
         rsa_pkcs1_sha384:ecdsa_secp521r1_sha512:rsa_pss_rsae_sha512:\
         rsa_pkcs1_sha512:rsa_pkcs1_sha1";
     ```
   * В `build_ssl_connector_base_with_config` для ветки `TlsFingerprint::Safari` обязательно добавить отключение TLS 1.2 Session Ticket:
     ```rust
     TlsFingerprint::Safari => {
         builder.set_grease_enabled(true);
         builder.set_permute_extensions(false);
         builder.set_options(boring::ssl::SslOptions::NO_TICKET);
         builder.set_curves_list("X25519:P-256:P-384:P-521")?;
         builder.enable_ocsp_stapling();
         builder.enable_signed_cert_timestamps();
         builder.set_cipher_list(SAFARI_CIPHERS)?;
         let _ = builder.set_sigalgs_list(SAFARI_SIGALGS);
     }
     ```

### Задача 4.2. Защита `TlsFingerprint::Auto` и `TlsFingerprint::Randomized` от генерации мутантов *(выполнено)*
1. **Проблема:**
   * В `TlsFingerprint::resolve_for_os` на Linux, Windows и Android выбор `Firefox` или `Randomized` по умолчанию в `Auto` приводит к тому, что 66% соединений на движке BoringSSL используют неродной для него профиль.
   * В `TlsFingerprint::Randomized` выбор кривых `"X25519:P-384:P-256"` (`29-24-23`), отключение GREASE и подстановка `SAFARI_CIPHERS` на Linux/Windows создают аномальные отпечатки, отсутствующие в белых списках браузеров.
2. **Требуемое изменение в `anet-common/src/boring_tls.rs`:**
   * В `TlsFingerprint::resolve_for_os`:
      * На `ios` возвращать `Self::Safari`.
      * На `macos` выбирать между `Self::Chrome` и `Self::Safari`.
      * На `linux`, `windows`, `android` в режиме `Auto` возвращать **`Self::Chrome`** (так как BoringSSL является нативным движком Chromium и даёт 100% консистентный отпечаток без единого конфликта).
   * В `TlsFingerprint::Randomized`:
      * Всегда оставлять `builder.set_grease_enabled(true)` и `builder.set_permute_extensions(true)`.
      * Использовать только валидный порядок кривых (`"X25519:P-256:P-384"` или `"X25519:P-256:P-384:P-521"` — никогда не ставить `P-384` перед `P-256`).
      * Не выбирать `SAFARI_CIPHERS` на не-Apple платформах (`#[cfg(not(target_vendor = "apple"))]`).

### Задача 4.3. Выравнивание Akamai HTTP/2 Fingerprint и TCP-пула в `AHTTP` (`anet-client-core/src/config.rs`, `ahttp.rs`) *(выполнено)*
1. **Проблема:**
   * В `AhttpConfig::default()` (`anet-client-core/src/config.rs:431`) установлено `http2_adaptive_window: true` и `http2_max_header_list_size: Some(16384)`. Из-за этого крейт `h2` отправляет в кадре `SETTINGS` нетипичный для браузера лимит заголовков `16384` и стандартное окно `65535`, выдавая Rust `hyper`/`h2`.
   * Кроме того, `tcp_pool_size: Some(4)` открывает сразу 4 параллельных TLS-соединения к одному `SNI` в одну секунду, тогда как браузеры по RFC 9113 открывают строго 1 HTTP/2 соединение на origin.
2. **Требуемое изменение в `AhttpConfig::default()` (`anet-client-core/src/config.rs`):**
   * Установить дефолтные параметры HTTP/2 в соответствии с профилем Google Chrome:
     ```rust
     tcp_pool_size: Some(1),
     http2_adaptive_window: false,
     http2_initial_stream_window_size: Some(6_291_456),      // 6 MiB (Chrome SETTINGS_INITIAL_WINDOW_SIZE)
     http2_initial_connection_window_size: Some(15_728_640), // 15 MiB (Chrome Connection WINDOW_UPDATE)
     http2_max_frame_size: None,                             // Chrome не отправляет MAX_FRAME_SIZE (оставляет 16384 по умолчанию без явной записи в SETTINGS)
     http2_max_header_list_size: Some(262_144),              // 256 KiB (Chrome SETTINGS_MAX_HEADER_LIST_SIZE)
     ```
   * При активном флаге `?cdn=1` в DSN сохранять возможность занижения окна (`49152`), если это необходимо для прохождения специфичных буферов CDN.

### Задача 4.4. Нативные расширения BoringSSL FFI (`0xfe0d` ECH GREASE, `0x001b` `compress_certificate`, `0x44cd` ALPS) и `SessionCache` в `reqwest-boring` *(выполнено `@df620a0` / `@072b0b1`)*
1. **Проблема:**
   * Без FFI-вызовов `boring_sys` в `ClientHello` отсутствуют три ключевых браузерных расширения: `encrypted_client_hello` GREASE (`0xfe0d`), `compress_certificate` (`0x001b`, RFC 8879 — Brotli у Chrome, Zlib у Safari, Zlib+Brotli у Firefox) и `application_settings` / ALPS (`0x4469` для `h2` у Chrome).
   * В `patches/reqwest-boring/src/boring_tls.rs` метод `Config::preconfigured` (используемый при вызове `.tls_built_in_boring_connector`) не инициализирует `SessionCache` (из-за чего при повторных соединениях к тому же хосту не отправляется `pre_shared_key` `0x0029`) и жёстко ставит `verify_hostname: true` даже при `SslVerifyMode::NONE` (ломая `verify_peer = false` и IP-подключения).
2. **Реализация в `anet-common/src/boring_tls.rs`, `anet-common/src/http_help.rs` и `patches/reqwest-boring` (актуально на `@df620a0`):**
   * Реально подключены и управляются из `[[browser_profiles]]`:
     * `ech_grease` (`0xfe0d`) через `ConnectConfiguration::set_enable_ech_grease(true)` — по умолчанию включён в `Chrome`, `Firefox`, `Randomized` и выключен в `Safari`;
     * `alps_h2` (`0x44cd`, новый кодпоинт ALPS в BoringSSL 5.6) через `boring_sys::SSL_add_application_settings(..., b"h2", 2, b"", 0)` — по умолчанию включён в `Chrome` при наличии `h2` в ALPN (пробрасывается через `.tls_ech_grease()` / `.tls_alps_h2()` в `reqwest-boring` и через `apply_ssl_profile_extensions()` в `tokio-boring`);
     * `cert_compression` (`0x001b`, RFC 8879) — `brotli` (`2`, крейт `brotli`) и `zlib` (`1`, крейт `flate2`) через `boring::ssl::CertificateCompressor`, а `zstd` (`3`, крейт `zstd`) через `boring_sys::SSL_CTX_add_cert_compression_alg` (`Chrome: ["brotli"]`, `Firefox: ["zlib", "brotli", "zstd"]`, `Safari: ["zlib"]`; значение `["none"]` полностью отключает расширение).
   * Постквантовый гибрид `X25519MLKEM768` включён по умолчанию в `Chrome` (159), `Firefox` (162) и `Safari` (27.2) с безопасным фоллбэком на классические кривые при отсутствии поддержки.
   * В `patches/reqwest-boring/src/boring_tls.rs` в `Config::preconfigured` подключён `SessionCache` (`SslSessionCacheMode::CLIENT` + `set_new_session_callback`), а флаг `verify_hostname` автоматически синхронизируется с `ssl.verify_mode() != SslVerifyMode::NONE`.

---

## 5. Пользовательская конфигурация профилей `[[browser_profiles]]` в `client.toml` и `server.toml`

Помимо встроенных в бинарник эталонных профилей (`Chrome`, `Firefox`, `Safari`), конфигурационные файлы `client.toml`, `server.toml` и `contrib/client_template.toml` поддерживают массив таблиц **`[[browser_profiles]]`**.
Это позволяет обновлять версии браузеров и переопределять параметры существующих профилей (по имени `name = "Chrome" | "Firefox" | "Safari"`) или добавлять собственные кастомные профили в `.toml` без пересборки бинарников. При перезагрузке конфига с пустым списком `[[browser_profiles]]` активные оверрайды корректно сбрасываются к встроенным эталонам (**Chrome 159 / Edge 159**, **Firefox 162**, **Safari 27.2**).

### 5.1. Поддерживаемые поля `[[browser_profiles]]`
* `name` — имя профиля (`"Chrome"`, `"Firefox"`, `"Safari"` или произвольное имя).
* `cipher_list` — строка шифров TLS 1.2 в формате BoringSSL (`SSL_CTX_set_cipher_list`).
* `curves` — список эллиптических кривых / групп (`"X25519MLKEM768:X25519:P-256:P-384"` для Chrome, `"X25519MLKEM768:X25519:P-256:P-384:P-521"` для Firefox/Safari).
* `sigalgs` — список алгоритмов подписи (`SSL_CTX_set_sigalgs_list`).
* `grease` — включение GREASE (`true` / `false`).
* `permute_extensions` — случайная перестановка порядка расширений TLS (`true` / `false`).
* `session_ticket` — отправка расширения `session_ticket (0x0023)` (`true` для Chrome/Firefox, `false` для Safari).
* `ocsp_stapling` и `signed_cert_timestamps` — управление расширениями `status_request (0x0005)` и `SCT (0x0012)`.
* `ech_grease` — отправка расширения `encrypted_client_hello` GREASE (`0xfe0d`).
* `alps_h2` — отправка расширения `application_settings / ALPS (0x44cd)` для протокола `h2`.
* `cert_compression` — массив алгоритмов сжатия сертификатов RFC 8879 (`["brotli"]`, `["zlib"]`, `["zlib", "brotli", "zstd"]`; `["none"]` отключает расширение).
* `user_agents` — список строк `User-Agent` (при создании профиля выбирается случайная строка из списка; для Chrome/Edge/YaBrowser автоматически пересчитываются `sec-ch-ua`, `sec-ch-ua-mobile` и `sec-ch-ua-platform`, если они не переопределены явно в `headers`).
* `headers` — упорядоченный список дополнительных HTTP-заголовков в формате `"Header-Name: value"` (применяется к HTTP/HTTPS запросам в указанном порядке).
* `ws_headers_order` — порядок заголовков HTTP/1.1 WebSocket Upgrade.
* `trust_anchors`, `trust_anchor_ids` — включение расширения TLS `TLSEXT_TYPE_trust_anchors` (`0xca34`) и список идентификаторов доверенных якорей (relative OID вроде `"32473.1"` или `hex:`/`0x`-строка).
* `h2_header_table_size`, `h2_max_frame_size`, `h2_max_concurrent_streams`, `h2_initial_stream_window_size`, `h2_initial_connection_window_size`, `h2_max_header_list_size` — синхронизированные с браузером параметры кадра HTTP/2 `SETTINGS` (`0` отключает отправку соответствующего ID для `header_table_size` / `max_frame_size` / `max_concurrent_streams`).
* `h2_pseudo_headers_order`, `h2_headers_order` — порядок псевдозаголовков HTTP/2 (`"m,a,s,p"`, `"m,p,a,s"`, `"m,s,p,a"`, `"m,s,a,p"`) и порядок обычных заголовков HTTP/2 в HPACK (`patches/h2`).
* `send_pragma_no_cache` — отправлять ли устаревший `Pragma: no-cache` в `apply_to_reqwest` (по умолчанию `false`).
* `priority_header` — профильное значение заголовка RFC 9218 `Priority` (`"u=1, i"` для `Chrome` и `Firefox`, отключён/`"none"` для `Safari`).

### 5.2. Синхронизация HTTP/2 `SETTINGS` и порядка заголовков WebSocket Upgrade
* **`AHTTP` и `H2 WS` (`ahttp.rs`, `websocket.rs`, `patches/h2`, `patches/reqwest-boring`):** если в `[ahttp]` не заданы ручные переопределения, транспорты автоматически берут из активного профиля браузера полный набор Akamai HTTP/2 `SETTINGS` (`Chrome`: `1:65536, 2:0, 4:6291456, 6:262144` без `3`/`5`; `Firefox`: `1:65536, 2:0, 4:131072, 5:16384, 6:65536`; `Safari`: `2:0, 3:100, 4:4194304, 6:65536` без `1`/`5`), а также порядок псевдозаголовков и обычных заголовков HTTP/2 (per-client и per-request через `http::Extensions`). В `patches/reqwest-boring` параметр `http2_max_frame_size` передаётся в `hyper_util` безусловно (`Option<u32>`), чтобы `None` отключал дефолт `5:16384`.
* **`WebSocket` (`websocket.rs`, `wrtc/xmpp.rs`, `wrtc/peer.rs`):** порядок заголовков в HTTP/1.1 `GET ... Upgrade: websocket` формируется строго по `ws_headers_order` выбранного профиля (`Chrome` включает `Pragma: no-cache`, `Cache-Control: no-cache`, `User-Agent`, `Upgrade`, `Origin`, `Sec-WebSocket-Version`, `Accept-Encoding`, `Accept-Language`, `Sec-WebSocket-Key`, `Sec-WebSocket-Extensions`; `Firefox` и `Safari` используют свой нативный порядок без нехарактерных заголовков).
* **100% покрытие HTTP-трафика:** все исходящие HTTP/HTTPS-запросы в рабочей области (`ahttp`, `websocket`, `wrtc/ktalk`, `updater`, `rule_updater`, `connectivity`, `probe_nodes`, `auth_provider`, `control_plane`, `anet-auth/compiler_worker`) создаются исключительно через `BrowserProfile::build_reqwest_builder` + `apply_to_reqwest`.

---

## 6. Аудит и проверка TLS-отпечатка: автотесты, `tcpdump` / `tshark` и промпт для ИИ

### 6.1. Запуск встроенных модульных тестов
```bash
cargo test --package h2 -- --nocapture
cargo test --package anet-common boring_tls::tests -- --nocapture
cargo test --package anet-common http_help::tests -- --nocapture
cargo test --package anet-client-core config::tests::tls_fingerprint_and_verify_config_resolution -- --nocapture
```

### 6.2. Перехват реального `ClientHello` на боевом клиенте через `tcpdump` и `tshark`

#### Шаг 1. Захват только пакетов `TLS ClientHello` через `tcpdump`
```bash
# Вывод HEX + ASCII дампа пакета ClientHello прямо в терминал для копирования в ИИ:
sudo tcpdump -i any -nn -XX -s 0 -c 2 \
  'tcp port 443 and host <SERVER_IP> and (tcp[((tcp[12:1] & 0xf0) >> 2):1] = 0x16) and (tcp[((tcp[12:1] & 0xf0) >> 2)+5:1] = 0x01)'
```

#### Шаг 2. Детальная расшифровка структуры `ClientHello` через `tshark` (опционально)
```bash
tshark -r anet_client_hello.pcap -Y "tls.handshake.type == 1" \
  -T fields \
  -e ip.ttl \
  -e tcp.window_size_value \
  -e tls.handshake.version \
  -e tls.handshake.ciphersuite \
  -e tls.handshake.extension.type \
  -e tls.handshake.extensions_supported_group \
  -e tls.handshake.extensions_alpn_str \
  -e tls.handshake.extensions_server_name \
  -e tls.handshake.sig_hash_alg
```

---

### 6.3. Эталонный Промпт для ИИ-аудитора дампа `tcpdump` / `tshark`

Скопируйте следующий промпт и вставьте после него вывод команды `tcpdump -XX` или `tshark -V`:

```text
Ты — ведущий специалист по сетевой безопасности, анализу TLS-фингерпринтинга (JA3 / JA4 / Akamai HTTP/2) и системам DPI/ТСПУ.
Ниже приведён дамп пакета TLS ClientHello (и/или HTTP-заголовков), захваченный с моего клиента.
Если я не указал явно ОС, профиль tls_fingerprint и транспорт — определи их самостоятельно по заголовкам L2/L3/L4, структуре шифров/расширений и полю ALPN в дампе.

Проведи строгий побайтовый технический аудит дампа (с вычислением точных строк и хешей JA3 и JA4) по следующим 8 пунктам:
1. GREASE и перестановка расширений (Extension Permutation): присутствуют ли GREASE-значения (0x?a?a) во всех 5 точках (Cipher Suites, Extensions, Supported Groups, Key Share, Supported Versions)? Совпадает ли GREASE-группа в Key Share с первой GREASE-группой в Supported Groups? Соответствует ли наличие/отсутствие GREASE и перестановки расширений заявленному браузеру (Chrome — GREASE + permutation; Safari — GREASE без permutation; Firefox — без классических GREASE)?
2. Порядок и состав Cipher Suites (JA3 vs JA4_b): соответствует ли список и приоритет шифров TLS 1.3 и TLS 1.2 реальному браузеру? Проверь, нет ли гибридного конфликта (например, порядка TLS 1.3 0x1301->0x1302->0x1303 от BoringSSL при шифрах TLS 1.2 от Firefox, или урезанного списка шифров Safari без RSA-блока). Совпадает ли вычисленный JA4_b с эталонным хешем браузера (8daaf6152771 для Chrome, 5b57614c22b0 для Firefox)?
3. Supported Groups и Signature Algorithms: присутствуют ли корректные кривые (29-23-24 для Chrome; наличие P-521 = 0x0019 для Firefox/Safari; нет ли аномального порядка P-384 перед P-256)? Проверь список signature_algorithms (0x000d): 8 алгоритмов у Chrome, 11 алгоритмов (включая legacy 0x0203/0x0201) у Firefox и Safari. Не обрезан ли список до 9 алгоритмов (маркер Go crypto/tls)?
4. Набор и скелет TLS-расширений (JA4_c): проверь наличие status_request (OCSP, 0x0005), signed_certificate_timestamp (SCT, 0x0012 — обязан быть у Chrome/Safari и отсутствовать у Firefox), отсутствие session_ticket (0x0023) у Safari, наличие compress_certificate (0x001b) / ALPS (0x44cd или 0x4469) / ECH (0xfe0d) / padding (0x0015).
5. Размер пакета и сегментация TCP (BoringSSL Padding & Post-Quantum): проверь общий размер TLS Record и TCP-пейлоада. Укладывается ли ClientHello в один TCP-сегмент (< 1460 байт MSS, например 517 байт при выравнивании BoringSSL padding до 512 байт), и уместно ли наличие padding (0x0015) для выбранного профиля?
6. ALPN (0x0010): проверь, что для HTTP/2-транспорта (AHTTP/REST) и WSS over HTTP/2 (RFC 8441) анонсируется ["h2", "http/1.1"] (JA4 префикс h2), а для WebSocket HTTP/1.1 fallback / XMPP / Colibri / TURNS — строго ["http/1.1"] (JA4 префикс h1).
7. Синхронизация L3/L4/L6/L7 (OS & Browser Consistency): совпадает ли IP TTL, флаг DF и TCP Window / Options с ОС и выбранным браузером (например, нет ли отправки профиля Safari с Linux/Windows TCP-стека, или утечки заголовков sec-ch-ua* при профиле Firefox/Safari)?
8. Итоговый вердикт по схеме детектов ТСПУ / DPI: оцени по 10-балльной шкале стойкость пакета против пассивного DPI (чёрные списки библиотек Go/rustls/OpenSSL vs белые списки браузерных JA3/JA4) и укажи точные строки кода в boring_tls.rs / http_help.rs, если требуются исправления.

Вот дамп:
[ВСТАВЬТЕ ВЫВОД TCPDUMP -XX ИЛИ TSHARK -V СЮДА]
```
---

## Обновление @072b0b1: Кэширование `SslConnector`, общий TLS 1.3 `SessionCache` и чистка legacy-профилей

1. **Кэширование `SslConnector` и общий `SessionCache` (устранение задержки `+18..21 мс` и `0%` PSK resumption):**
   * В `anet-common/src/boring_tls.rs` добавлен потокобезопасный кэш `TLS_CONNECTOR_CACHE` (`CachedSslConnector` с общим `SslSession` map) для `connect_ws_tls_with_config`, `connect_h2_ws_tls_with_config` и `connect_raw_tls_with_config`. Корневое хранилище `X509Store` больше не пересобирается на каждый сокет пула, а тикеты TLS 1.3 (`NewSessionTicket`) разделяются между всеми сокетами одной сессии.
   * В `patches/reqwest-boring` добавлен `reqwest::tls::PrebuiltBoringTls` (`TlsBackend::BuiltBoringShared`), кэшируемый в `anet-common/src/http_help.rs` (`REQWEST_TLS_CACHE`), благодаря чему все клиенты `uplink_client_pool` и `downlink_client` в `AHTTP` разделяют один `SSL_CTX` и общий кэш TLS 1.3 PSK-сессий.
   * При вызове `set_browser_profiles(...)` инкрементируется `BROWSER_PROFILES_GENERATION` и очищается `TLS_CONNECTOR_CACHE`.
2. **Очистка устаревших алгоритмов в профилях браузеров (код + `.toml`):**
   * `Safari`: удалены legacy 3DES-шифры (`*DES-CBC3-SHA`).
   * `Firefox`: удалены устаревшие SHA-1 сигнатуры (`ecdsa_sha1:rsa_pkcs1_sha1`).


---

## Обновление @4812c43: `AbortableTlsStream`, `turns_proxy` TLS, DTLS X.509 и профиль заголовков

1. **Управляемое подавление `close_notify` в `tokio-boring` и `patches/reqwest-boring`:**
   * В `anet-common/src/boring_tls.rs` добавлен `AbortableTlsStream<S>` (управляет `poll_shutdown` по `Arc<AtomicBool>`), используемый в `websocket.rs` при принудительном сбросе/таймауте (`[websocket].close_notify_on_forced_close = false`).
   * В `patches/reqwest-boring` добавлен `ClientBuilder::tls_suppress_close_notify_flag(Arc<AtomicBool>)` и обёртка в `BoringTlsConn<T>::poll_shutdown`, применяемая в `AhttpClientFactory`/`AhttpClientSlot` (`[ahttp].close_notify_on_forced_close = false`). Глобальный `SSL_CTX_set_quiet_shutdown` намеренно не используется.
2. **TURNS-прокси (`ALPN_KIND_STUN_TURN` и проброс `TlsClientConfig`):**
   * В `anet-common/src/boring_tls.rs` добавлены `ALPN_KIND_STUN_TURN = 3` (`"stun.turn"`, RFC 7443), `build_turns_ssl_connector_with_config` и `connect_turns_tls_with_config`; `spawn_turns_udp_proxy` принимает пользовательский `TlsClientConfig` из `[stealth]` и флаг `[wrtc].turns_alpn` (по умолчанию `false`).
3. **Генерация DTLS-сертификатов WebRTC через BoringSSL:**
   * В `anet-common/src/wrtc/peer.rs` (`build_webrtc_dtls_certificate`) самоподписанные X.509 сертификаты для DTLS 1.2 формируются средствами `boring::x509::X509Builder` (`CN="WebRTC"`, `UTCTime`, без SAN, 63-битный случайный serial) с выбором алгоритма ключа через `[wrtc].dtls_cert_key_type`.
4. **Таймаут `reqwest` и заголовки Fetch/H2:**
   * Базовый `connect_timeout` в `BrowserProfile::build_reqwest_builder` поднят с `5` до `15` с (`probe_nodes` и `wrtc` сохраняют свои короткие значения), в `[[browser_profiles]]` вынесены `send_pragma_no_cache` и `priority_header`.
---

## Обновление @b933253 / @30c1988: `patches/h2`, Akamai HTTP/2, `TLSEXT_TYPE_trust_anchors` (`0xca34`) и готовность к MTC / ML-DSA

1. **Локальный форк `patches/h2` (`h2 0.4.20` + `[patch.crates-io]`):**
   * Добавлены `h2::ext::PseudoHeaderOrder` (`Masp`, `Mpas`, `Mspa`, `Msap`) и `h2::ext::HeaderOrder` с поддержкой переупорядочивания на уровне клиента и каждого запроса (`http::Extensions`).
   * В `.github/workflows/build-components.yaml` шаги `cargo update` дополнены флагом `-p h2`.

2. **Выравнивание `boring` / `boring-sys` / `tokio-boring` на `5.7.2` и `TLSEXT_TYPE_trust_anchors` (`0xca34`):**
   * Манифест `patches/reqwest-boring/Cargo.toml` выровнен с корневым `Cargo.toml` (`5.6.1` → `5.7.2`), в корневом `Cargo.toml` включена фича `mldsa`.
   * В `TlsClientConfig` и `[[browser_profiles]]` добавлены `trust_anchors` и `trust_anchor_ids` (парсинг relative OID и `hex:`/`0x`), прокинутые в `SslContextBuilder::set_requested_trust_anchors*` (`0xca34`); добавлен парсинг `trust_anchors_data` в `ParsedClientHello` и юнит-тест `test_trust_anchors_extension_wire_format`.

3. **Готовность верификатора к Merkle Tree Certificates (MTC) и ML-DSA (`[stealth].verify_mtc_certs = true`):**
   * В `build_x509_store` (`anet-common/src/boring_tls.rs`) при `verify_mtc_certs = true` (значение по умолчанию) на `X509StoreBuilder` устанавливается флаг `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`; флаг включён в ключи кэшей `TlsConnectorCacheKey` и `ReqwestTlsCacheKey`.
   * В `boring_tls::tests::test_mtc_and_mldsa_verifier_readiness` проверяются установка флага MTC в `X509Store` и подпись/проверка `boring::mldsa` (`Algorithm::MlDsa65`).

4. **Предупреждение для белых доменов (`contrib/config/client.toml`, `contrib/client_template.toml`):**
   * Рядом с `tls_frag_enabled = false` добавлен явный комментарий о необходимости оставлять фрагментацию `ClientHello` отключённой на белых доменах ВКС (`*.ktalk.ru`, `*.ktalk.host`).
