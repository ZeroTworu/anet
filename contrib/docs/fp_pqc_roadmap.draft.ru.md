# [DRAFT] Актуализация браузерных / WebRTC отпечатков (FP) и готовность ANet к переходу на PQC (2026–2027)

> **Статус:** `DRAFT` (черновик спецификации и дорожной карты; зафиксирован как отдельная задача после фиксов `WRTC WS` и `WRTC media_video`).  
> **Дата среза:** 2026-12-09 (базовый коммит: `b886c59`).

---

## 1. Внешний контекст (декабрь 2026 — март 2027)

По итогам отраслевых анонсов начала декабря 2026 (OpenNET `#66818`, `#66819`, `#66829`, `#66835`):

1. **Ускоренный переход на постквантовую криптографию (PQC):**
   - АНБ / CISA / ONCD совместно с Google, Apple, Cloudflare, Microsoft, Amazon и др. призвали к немедленному внедрению PQC для защиты от атак класса *Harvest Now, Decrypt Later* (HNDL).
   - Автор WireGuard начал проектирование постквантового обмена ключами (ветка WireGuard 2).
2. **TLS-сертификаты: ML-DSA и Merkle Tree Certificates (MTC):**
   - **Let's Encrypt** ускорил запуск выдачи постквантовых сертификатов на базе **ML-DSA (FIPS 204)** и **Merkle Tree Certificates (MTC)** — целевой запуск в продакшене намечен на **начало февраля 2027**.
   - **Mozilla (Firefox)** и **Google (Chrome)** подтвердили MTC как основной путь постквантовой аутентификации в WebPKI (из-за размера сырых подписей ML-DSA 2.4–4.6 КБ).
   - На переходный период CA рекомендуют перевод классических ключей на **ECDSA P-384** или **RSA-3072/4096**.
3. **Отказ Chrome Root Program от CA-ключей ECDSA P-256:**
   - С **15 марта 2027 (00:00 UTC, Chrome 164+)** Chrome перестанет доверять TLS-цепочкам, в которых **любой корневой или промежуточный CA** использует ключ **ECDSA P-256 (`secp256r1`)**.
   - Конечные (leaf) сертификаты и самоподписные WebRTC DTLS-сертификаты напрямую под это ограничение Root Program не подпадают, но вся инфраструктура CA и браузеров уходит с P-256 на P-384 / RSA-3072 и MTC.
4. **Ускоренный релизный цикл браузеров (2-недельная каденция с осени 2026):**
   - Актуальные стабильные версии на **9 декабря 2026**:
     - **Google Chrome / Edge:** `159` (релиз 8 дек 2026; `160` — 5 янв 2027).
     - **Mozilla Firefox:** `162` (релиз 8 дек 2026).
     - **Apple Safari:** `27.2` (macOS 27 / iOS 27; `27.3` в RC).
   - Все три браузерных стека (BoringSSL, NSS, Apple Network.framework) по умолчанию используют гибридный обмен ключами **`X25519MLKEM768`** (`0x11EC`, RFC 10024).
   - В **Chrome (141+)** включено расширение **`trust_anchors` (`0xca34` / `51764`, `TLSTrustAnchorIDs`)**, ставшее важным маркером современного отпечатка Chrome и базой для MTC.
   - В **WebRTC (Chrome / libwebrtc)** идёт внедрение **DTLS 1.3 + `X25519MLKEM768`**.

---

## 2. Аудит текущего состояния ANet (по слоям)

### 2.1. Внешний TLS-клиент и `BrowserProfile` (`boring_tls.rs`, `http_help.rs`, `config.rs`, `contrib/*.toml`)

**Что уже хорошо:**
- Клиент работает на `boring 5.6.1` / `tokio-boring 5.6.1` (BoringSSL).
- В профиле `Chrome` и профиле `Email IMAPS` уже выставлена группа `X25519MLKEM768:X25519:P-256:P-384`.
- Классические цепочки с P-384 / RSA-3072 CA (переход марта 2027) BoringSSL верифицирует уже сейчас.

**Статус на `@df620a0` / `@072b0b1` (пункты 1–3 уже закрыты в коде):**
1. **L7-шаблоны (`http_help.rs`, `contrib/*.toml`):** ✅ обновлены до `Chrome 159 / Edge 159`, `Firefox 162`, `Safari 27.2` с авто-синхронизацией `sec-ch-ua*` (`@df620a0`).
2. **`X25519MLKEM768` в `Firefox`, `Safari`, `Randomized` (`boring_tls.rs`):** ✅ включён по умолчанию с безопасным фоллбэком (`@df620a0`).
3. **Поля `ech_grease`, `alps_h2`, `cert_compression` в `BrowserProfileConfig`:** ✅ реально подключены к `boring_tls.rs` и `patches/reqwest-boring` (`@df620a0`), `SslConnector` и TLS 1.3 `SessionCache` кэшируются (`@072b0b1`).
4. **Оставшиеся пробелы по расширениям Chrome 141–159+:**
   - Отсутствует расширение `trust_anchors` (`0xca34`).
   - Требуется сверка актуального codepoint `ALPS` (`0x44cd` vs legacy `0x4469`), `cert_compression` (`brotli` / `zlib` / `zstd`), `ech_grease` (`0xfe0d`) и списка `signature_algorithms` (удаление устаревших `sha1` там, где браузеры их убрали, и подготовка к `ML-DSA`).
5. **Готовность к MTC / ML-DSA (февраль 2027):**
   - В феврале 2027 соединения не сломаются (серверы будут отдавать классический fallback клиентам без MTC), но для достоверной мимикрии под браузеры 2027 года потребуется апдейт `boring`/`boring-sys` до свежего среза BoringSSL с поддержкой `trust_anchors` и MTC/ML-DSA.

### 2.2. WebRTC DTLS / RTCP / ICE (`anet-common/src/wrtc/peer.rs`, `rtc 0.21.1`, `rtc-dtls`)

Выявлено по форензик-анализу `tcpdump -A` живой сессии и исходников `rtc 0.21.1`:

1. **[P0] Plaintext-сигнатуры `rcgen` / `webrtc-rs` в DTLS 1.2 Certificate (UDP):**
   - `RTCCertificate` по умолчанию генерируется с `Issuer/Subject CN = "rcgen self signed cert"`, сроком действия **`1975-01-01` → `4096-01-01`** (смесь `UTCTime` и `GeneralizedTime`) и случайным 16-символьным `DNS SAN` (`ScsrVdZpRVRkgpIK`).
   - *Эталон Chrome / libwebrtc:* `CN = "WebRTC"`, срок `now - 1d .. now + 30d` (строго `UTCTime`), **без расширения SAN**, случайный положительный 64-битный serial.
   - *Решение (без патча `rtc`):* генерировать сертификат явно через `rtc::peer_connection::certificate::{RTCCertificate, CertificateParams}` и передавать через `RTCConfigurationBuilder::with_certificates(vec![cert])` в `WrtcPeer` и `P2pSession`. Отдельно проверить совместимость ключей `ECDSA P-256` vs `ECDSA P-384` с JVB (Kontur.Talk и StandardJitsi).
2. **[P0] `SNI = "localhost"` в DTLS 1.2 ClientHello:**
   - В `rtc-dtls/src/config.rs:525-534` при пустом `server_name` насильно подставляется `"localhost"`, и `flight1.rs`/`flight3.rs` вставляют TLS-расширение `0x0000` (`server_name: localhost`), чего никогда не делают Chrome / Firefox / libwebrtc (аутентификация идёт по SDP `a=fingerprint`).
   - *Решение:* минимальный локальный патч `patches/rtc-dtls` через `[patch.crates-io]` в корневом `Cargo.toml` (по аналогии с существующими `patches/rtc-turn` и `patches/reqwest-boring`) — при `insecure_skip_verify == true` не подставлять `"localhost"` и полностью опускать расширение SNI.
3. **[P0 / Config] Агрессивная фрагментация `TLS ClientHello` на белых доменах:**
   - `tls_frag_enabled = true` (`10..20` байт, `2..4 мс`) на белых доменах (`*.ktalk.ru`, `*.ktalk.host`) режет `ClientHello` на ~100–105 сегментов, добавляет ~1.24 с задержки старта и создаёт аномалию для DPI. На белых релеях должно быть `tls_frag_enabled = false` (дефолт в коде уже `false`, но нужно следить в пользовательских конфигах).
4. **[P1] Периодические SRTCP-всплески и лишние аудио-SSRC в `ws`-режиме:**
   - `configure_rtcp_reports(Registry::new())` в `rtc-interceptor` шлёт Receiver Reports с фиксированным интервалом ровно `1.000 s` без RFC 3550 джиттера и пачкой по всем 22+ аудио-SSRC за 0.2 мс.
   - В `WrtcMode::Ws` отключать ненужные RTCP-репорты и/или не подписываться на лишние медиапотоки там, где это не ломает Colibri-WS.
5. **[P2 / Стратегически] DTLS 1.2 vs DTLS 1.3 + `X25519MLKEM768`:**
   - `rtc-dtls` поддерживает только DTLS 1.2 (155-байтный `ClientHello`). Выравнивание списка шифров/расширений DTLS 1.2 возможно в `patches/rtc-dtls`, но полноценный переход на **DTLS 1.3 + `X25519MLKEM768`** потребует либо апстрим-поддержки в `webrtc-rs/rtc`, либо альтернативной DTLS-реализации (например, поверх BoringSSL).

### 2.3. Собственный протокол туннеля ANet (`auth.rs`, `crypto_utils.rs`, `encryption.rs`)

- **Симметричное шифрование:** `ChaCha20Poly1305` (256-бит) — квантово-устойчиво (замена не требуется).
- **Обмен ключами:** чистый `x25519-dalek` + `SHA-256(shared_secret)` — **уязвим к HNDL**.
- **Аутентификация:** чистый `ed25519-dalek` (без ML-DSA).
- **План модернизации (отдельный протокольный трек, vNext):**
  - Гибридный обмен ключами **`X25519 + ML-KEM-768`** в хендшейке (`DhClientExchange`) с выводом сессионного ключа через **HKDF-SHA256** (с возможностью примешивания опционального PSK).
  - Согласование версии хендшейка для обратной совместимости при раскатке.

### 2.4. QUIC (`quinn 0.11.11` + `rustls 0.23.31`)

- В `Cargo.toml` сейчас включён криптопровайдер `ring`, который **не поддерживает `X25519MLKEM768`**.
- **План:** перевести `rustls` и `quinn` на криптопровайдер **`aws-lc-rs`** (поддерживает `X25519MLKEM768` из коробки в `rustls 0.23`), а генерацию серверных `quic_cert`/`quic_key` перевести на **ECDSA P-384** или **RSA-3072**.

### 2.5. SSH-транспорт (`ssh_stealth.rs`)

- Сейчас намеренно мимикрирует под OpenSSH 9.6p1 и в тесте (`ssh_stealth.rs:545`) запрещает `MLKEM768X25519_SHA256`.
- **План:** обновить профиль мимикрии до актуального **OpenSSH 9.9+/10.x** с включённым `mlkem768x25519-sha256` по умолчанию.

---

## 3. План реализации (разбивка по атомарным задачам)

### Этап A — P0 Hardening WebRTC DTLS (быстрый, без смены зависимостей)
- [x] Генерация Chrome-совместимого `RTCCertificate` (`CN = "WebRTC"`, `now - 1d .. now + lifetime_days` UTCTime, без SAN, 63-bit random positive serial; настройки `[wrtc]` `dtls_cert_key_type`, `dtls_cert_common_name`, `dtls_cert_lifetime_days`) в `WrtcPeer` и `create_p2p_channel` (`@4812c43`).
- [ ] Локальный `patches/rtc-dtls` в `[patch.crates-io]`: убрать принудительный `SNI = "localhost"` при `insecure_skip_verify == true`.
- [x] Убрать фиксированный 1.000s 23-пакетный SRTCP-бёрст в `WrtcMode::Ws` (`[wrtc].rtcp_in_ws_mode = false`) и добавить RFC 3550 джиттер там, где RTCP включён (`[wrtc].rtcp_report_jitter_percent = 50`) (`@4812c43`).

### Этап B — Обновление браузерных FP на текущем `boring` (Chrome 159 / Firefox 162 / Safari 27.2)
- [ ] Снять/сверить эталонные параметры `ClientHello` (JA3/JA4), `cipher_list`, `curves`, `sigalgs`, расширения и HTTP/2 `SETTINGS` по живым дампам актуальных релизов (`tshark` против Chrome 159 / Firefox 162 / Safari 27.2).
- [x] Обновить L7-шаблоны (`http_help.rs`, `contrib/client_template.toml`, `contrib/config/client.toml`, `contrib/config/server.toml`) до **Chrome 159 / Edge 159**, **Firefox 162**, **Safari 27.2** с авто-синхронизацией `sec-ch-ua*` при переопределении `user_agents` (`@df620a0`).
- [x] Включить `X25519MLKEM768` по умолчанию в профилях `Firefox`, `Safari` и `Randomized` (`boring_tls.rs`, `@df620a0`).
- [x] Реально подключить в `boring_tls.rs` и `patches/reqwest-boring` поля `BrowserProfileConfig`: `ech_grease` (`0xfe0d`), `alps_h2` (`0x44cd`), `cert_compression` (`zlib`/`brotli`/`zstd`/`none`) (`@df620a0`).
- [x] Обновить unit-тесты `parse_client_hello_record` в `boring_tls.rs` и `http_help.rs` (`@df620a0`).

### Этап C — Апгрейд `boring` под 2027 (`trust_anchors 0xca34`, новый ALPS, MTC / ML-DSA)
- [ ] Проверить свежую версию `boring` / `boring-sys` (сейчас `5.6.1`) и совместимость `patches/reqwest-boring`.
- [ ] Добавить поддержку `TLSEXT_TYPE_trust_anchors` (`0xca34`) в профиль Chrome (и Firefox по мере релиза).
- [ ] Подготовить верификатор сертификатов к **MTC / ML-DSA** (февраль 2027).

### Этап D — PQC остальных транспортов и ядра ANet
- [ ] QUIC: переключение `rustls` / `quinn` с `ring` на `aws-lc-rs` + сертификаты P-384/RSA-3072.
- [ ] SSH: обновление `ssh_stealth.rs` до OpenSSH 10.x (`mlkem768x25519-sha256`).
- [ ] Внутренний протокол ANet: гибридный `X25519 + ML-KEM-768` + `HKDF-SHA256` в `auth.rs` / `crypto_utils.rs`.

---

## 4. Чек-лист верификации (на целевой машине с `cargo` и `tshark`)

1. `cargo test -p anet-common boring_tls::tests` и `http_help::tests` — проверка сырых байт `ClientHello` (`supported_groups`, `extensions`, `cipher_suites`, `ALPN`).
2. `tshark -r capture.pcap -Y "tls.handshake.type == 1" -V` — сверка `ClientHello` ANet против живых Chrome 159 / Firefox 162 / Safari 27.2 (JA4, `X25519MLKEM768`, `trust_anchors`, `cert_compression`, `ech_grease`).
3. `tshark -r capture.pcap -Y "dtls.handshake" -V` — проверка отсутствия `SNI = "localhost"`, `"rcgen self signed cert"`, `40960101000000Z` и 16-символьного DNS SAN в DTLS.
