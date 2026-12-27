# [DRAFT] Актуализация браузерных / WebRTC отпечатков (FP) и готовность ANet к переходу на PQC (2026–2027)

> **Статус:** `DRAFT` (черновик спецификации и дорожной карты; зафиксирован как отдельная задача после фиксов `WRTC WS` и `WRTC media_video`).  
> **Дата среза:** 2026-12-09 (базовый коммит: `b886c59`).
> **Актуализация выполнения:** `@df620a0`, `@072b0b1`, `@4812c43`, `@41428ab`, `@d8ff92a`, `@4ff7816`, `@b933253`, `@30c1988`, `@cec5d53`, `@e75d5c6` (дальнейший сквозной план ведётся в `roadmap.ru.md`).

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
- Клиент работает на `boring 5.7.2` / `tokio-boring 5.7.2` (BoringSSL, с включённой фичей `mldsa`, выровнено в `@b933253`).
- В профиле `Chrome` и профиле `Email IMAPS` уже выставлена группа `X25519MLKEM768:X25519:P-256:P-384`.
- Классические цепочки с P-384 / RSA-3072 CA (переход марта 2027) BoringSSL верифицирует уже сейчас.

**Статус на `@df620a0` / `@072b0b1` (пункты 1–3 уже закрыты в коде):**
1. **L7-шаблоны (`http_help.rs`, `contrib/*.toml`):** ✅ обновлены до `Chrome 159 / Edge 159`, `Firefox 162`, `Safari 27.2` с авто-синхронизацией `sec-ch-ua*` (`@df620a0`).
2. **`X25519MLKEM768` в `Firefox`, `Safari`, `Randomized` (`boring_tls.rs`):** ✅ включён по умолчанию с безопасным фоллбэком (`@df620a0`).
3. **Поля `ech_grease`, `alps_h2`, `cert_compression` в `BrowserProfileConfig`:** ✅ реально подключены к `boring_tls.rs` и `patches/reqwest-boring` (`@df620a0`), `SslConnector` и TLS 1.3 `SessionCache` кэшируются (`@072b0b1`).
4. **Статус расширений Chrome 141–159+ (`@b933253`, `@30c1988`):**
   - ✅ Поддержка `trust_anchors` (`0xca34`) и `[[browser_profiles]].trust_anchor_ids` добавлена в `boring_tls.rs` (`@b933253`); живой Chrome 159 (26.12.2026) подтвердил `trust_anchors` с длиной 186 Б, Firefox 162 его не шлёт, зашитие конкретных Chrome Root Store `trust_anchor_ids` по умолчанию остаётся открытым.
   - ✅ Профильный HTTP/2 `SETTINGS`, порядок псевдозаголовков и обычных заголовков реализованы через `patches/h2` и `patches/reqwest-boring` (`@b933253`, `@30c1988`).
   - ✅ Живая сверка выполнена 26–27.12.2026: Chrome 159 (`contrib/docs/chrome159_live_capture.ru.md`) — `ALPS 0x44cd`, `compress_certificate` Brotli, `ech_grease 0xfe0d`, `mldsa44:mldsa65:mldsa87`, `trust_anchors`; Firefox 162 (`contrib/docs/firefox162_live_capture.ru.md`) — `compress_certificate` zlib/brotli/zstd, `ech_grease 0xfe0d`, `delegated_credentials 0x0022`, `record_size_limit 0x001c`, без `mldsa*`/`ALPS`/`trust_anchors`. Safari 27.2 — желательное направление, но недоступно для съёма (нет macOS/iOS — «достать его негде»). Расхождения Firefox с ANet (`delegated_credentials`, `record_size_limit`, `te: trailers`, контекстный `h2_headers_order`) требуют отдельного решения.
5. **Готовность к MTC / ML-DSA (февраль 2027, `@b933253`):**
   - ✅ В `boring 5.7.2` включена фича `mldsa`, а `[stealth].verify_mtc_certs = true` (по умолчанию) выставляет `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` в `X509StoreBuilder` (`@b933253`).
   - Следующий апгрейд `boring` > `5.7.2` под срез 2027 отложен до публикации новой версии крейта (живые сверки Chrome 159 и Firefox 162 выполнены 26–27.12.2026; Safari 27.2 недоступен для съёма).

### 2.2. WebRTC DTLS / RTCP / ICE (`anet-common/src/wrtc/peer.rs`, `rtc 0.21.1`, `rtc-dtls`)

Выявлено по форензик-анализу `tcpdump -A` живой сессии и исходников `rtc 0.21.1`:

1. **[P0] Plaintext-сигнатуры `rcgen` / `webrtc-rs` в DTLS 1.2 Certificate (UDP):**
   - `RTCCertificate` по умолчанию генерируется с `Issuer/Subject CN = "rcgen self signed cert"`, сроком действия **`1975-01-01` → `4096-01-01`** (смесь `UTCTime` и `GeneralizedTime`) и случайным 16-символьным `DNS SAN` (`ScsrVdZpRVRkgpIK`).
   - *Эталон Chrome / libwebrtc:* `CN = "WebRTC"`, срок `now - 1d .. now + 30d` (строго `UTCTime`), **без расширения SAN**, случайный положительный 64-битный serial.
   - *Статус:* ✅ **реализовано** (`@4812c43`, `@41428ab`, `@d8ff92a`, `@e75d5c6`) — сертификат строится через `boring::x509::X509Builder` (`build_webrtc_dtls_certificate`) со строгим `UTCTime`, `CN = "WebRTC"`, без SAN, 63-битным положительным serial, со строгим ASN.1 DER-разбором PKCS#8 для Ed25519 (`@e75d5c6`).
2. **[P0] `SNI = "localhost"` в DTLS 1.2 ClientHello:**
   - В `rtc-dtls/src/config.rs:525-534` при пустом `server_name` насильно подставлялось `"localhost"`, и `flight1.rs`/`flight3.rs` вставляли TLS-расширение `0x0000` (`server_name: localhost`), чего никогда не делают Chrome / Firefox / libwebrtc (аутентификация идёт по SDP `a=fingerprint`).
   - *Статус:* ✅ **реализовано в `@e75d5c6`** — добавлен локальный форк `patches/rtc-dtls` (`0.21.5`) через `[patch.crates-io]`, который при `insecure_skip_verify == true` полностью опускает SNI (`test_insecure_skip_verify_omits_default_localhost_sni`); обновлён до `0.22.0-alpha.2` в ветке `dev/dtls`.
3. **[P0 / Config] Агрессивная фрагментация `TLS ClientHello` на белых доменах:**
   - `tls_frag_enabled = true` (`10..20` байт, `2..4 мс`) на белых доменах (`*.ktalk.ru`, `*.ktalk.host`) режет `ClientHello` на ~100–105 сегментов, добавляет ~1.24 с задержки старта и создаёт аномалию для DPI. На белых релеях остаётся `tls_frag_enabled = false` (`@b933253`, `@cec5d53` — добавлены явные предупреждения в шаблонах конфигов).
4. **[P1] Периодические SRTCP-всплески и лишние аудио-SSRC в `ws`-режиме:**
   - `configure_rtcp_reports(Registry::new())` в `rtc-interceptor` слал Receiver Reports с фиксированным интервалом ровно `1.000 s` без RFC 3550 джиттера и пачкой по всем 22+ аудио-SSRC за 0.2 мс.
   - *Статус:* ✅ **реализовано** (`@4812c43`, `@4ff7816`, `@e75d5c6`) — в `WrtcMode::Ws` при `[wrtc].rtcp_in_ws_mode = false` RTCP-репорты отключаются, а при включённом RTCP используется `JitteredRtcpReportInterceptor`.
5. **[P2 / Стратегически] DTLS 1.2 vs DTLS 1.3 + `X25519MLKEM768`:**
   - *Исторически:* `rtc-dtls` (`0.21.5`) поддерживал только DTLS 1.2 (155-байтный `ClientHello`); полноценный переход требовал апстрим-поддержки в `webrtc-rs/rtc`.
   - *Статус (26.12.2026):* ✅ **реализовано в рабочем дереве** (`dev/dtls`, `webrtc`/`rtc`/`rtc-dtls` `0.22.0-alpha.2`): `rtc-dtls` поддерживает DTLS 1.3 с fallback на 1.2 и `X25519MLKEM768`; живой Chrome 159 согласовал DTLS 1.2 + `x25519` (полный тест DTLS 1.3 — на локальной VM/интеграционных тестах). `rustls`/`quinn` переведены на `aws-lc-rs` (см. §2.4).

### 2.3. Собственный протокол туннеля ANet (`auth.rs`, `crypto_utils.rs`, `encryption.rs`)

- **Симметричное шифрование:** `ChaCha20Poly1305` (256-бит) — квантово-устойчиво (замена не требуется).
- **Обмен ключами:** чистый `x25519-dalek` + `SHA-256(shared_secret)` — **уязвим к HNDL** *(историческое состояние)*.
- **Аутентификация:** чистый `ed25519-dalek` (без ML-DSA) *(историческое состояние)*.
- **Статус (26.12.2026): ✅ выполнено в рабочем дереве** (`dev/dtls`, без коммита; проверено unit/e2e-тестами и локальной VM):
  - Гибридный обмен ключами **`X25519 + ML-KEM-768`** в хендшейке (`DhClientExchange`/`DhServerExchange`) с выводом сессионного ключа через **HKDF-SHA256** (с возможностью примешивания опционального PSK).
  - Согласование версии хендшейка (`handshake_mode`: `auto`/`hybrid_only`/`legacy_only`) для обратной совместимости при раскатке.

### 2.4. QUIC (`quinn 0.11.11` + `rustls 0.23.31`)

- **Статус (26.12.2026): ✅ выполнено в рабочем дереве** (`dev/dtls`, без коммита). В workspace `rustls` переключён на `aws_lc_rs` + `prefer-post-quantum`, `quinn` — на `rustls-aws-lc-rs`, `tokio-rustls` — на `aws_lc_rs`. `anet-server/src/main.rs` и QUIC-клиент/сервер явно используют `rustls::crypto::aws_lc_rs::default_provider()`, что включает `X25519MLKEM768`. Генерация серверных `quic_cert`/`quic_key` в `contrib/docs/anet.ru.md` переведена на **ECDSA P-384** (с запасным вариантом **RSA-3072**).
- **Живая проверка (27.12.2026, сервер `NL`):** production-сервер слушает `quic_bind_to = "<NL_NEW_IP>:4915"`; изолированный тестовый клиент (`pasta --config-net`, `udp_mask = "rtp_vp8"`, `max_mtu = 1400`) прошёл гибридный хендшейк `X25519 + ML-KEM-768 + HKDF-SHA256`, получил `<TEST_VPN_IP>`, `Tunnel UP`, трафик через туннель к `<PROBE_IP>` — `HTTP 301` (167 Б). Сырой pcap на физическом интерфейсе не снимался (хост-сокеты `pasta` ушли через существующий production-туннель `anet-client`, источник на сервере `<PROD_VPN_IP>`); `X25519MLKEM768` подтверждается логом handshake/сборкой `aws-lc-rs`, но не pcap. Подробности — `contrib/docs/quic.ru.md` §8.
- *Исторически:* до этого в `Cargo.toml` был включён `ring`, который не поддерживает `X25519MLKEM768`.

### 2.5. SSH-транспорт (`ssh_stealth.rs`)

- **Статус (26.12.2026): ✅ выполнено в рабочем дереве** (`dev/dtls`, без коммита). Профиль мимикрии и `DEFAULT_SSH_BANNER` обновлены до штатного **OpenSSH 10.6p2**: `mlkem768x25519-sha256` первым, обновлённые порядки cipher/MAC/host-key/compression; тест `openssh_preferred_matches_openssh10_profile` проверяет профиль. Ранее профиль намеренно мимикрировал под OpenSSH 9.6p1 и запрещал `MLKEM768X25519_SHA256`.
- **Живая проверка (27.12.2026, сервер `NL`):** исходно ANet SSH выключен (`ssh_bind_to = ""`, `[SSH] Listening` отсутствует), TCP `822` обслуживает системный `/usr/sbin/sshd` (`OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`, KEX `mlkem768x25519-sha256`, host key `ssh-ed25519`). Временный стенд с бэкапом `/opt/anet/server.toml` и `/opt/anet/anet-server`: `ssh_bind_to = "0.0.0.0:22"` + сборка `dev/dtls` на `/opt/anet/anet-server` (исходный production-бинарник старой сборки отдавал `OpenSSH_9.6p1`); изолированный клиент в `pasta --config-net` подтвердил на проводе баннер `SSH-2.0-OpenSSH_10.6p2` и профильный `KEXINIT` с первым `mlkem768x25519-sha256` / `chacha20-poly1305@openssh.com` / `hmac-sha2-256-etm@openssh.com`, L4-фрагментацию баннера/`KEXINIT` на 2–4 TCP-сегмента, `publickey`-привратник, `exec`-канал, ASTP hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, `Tunnel UP` и `HTTP 301` (167 Б) через туннель к `<PROBE_IP>`. После теста исходные конфиг и бинарник восстановлены, сервис перезапущен (UDP `4915`, TCP `8080/8081`, `sshd` `822`, TCP `22` не слушается), production-маршруты не менялись. Подробности — `contrib/docs/ssh.ru.md` §7.4.

---

## 3. План реализации (разбивка по атомарным задачам)

### Этап A — P0 Hardening WebRTC DTLS (быстрый, без смены зависимостей)
- [x] Генерация Chrome-совместимого `RTCCertificate` (`CN = "WebRTC"`, `now - 1d .. now + lifetime_days` UTCTime, без SAN, 63-bit random positive serial; настройки `[wrtc]` `dtls_cert_key_type`, `dtls_cert_common_name`, `dtls_cert_lifetime_days`) в `WrtcPeer` и `create_p2p_channel` (`@4812c43`, фиксы UTCTime/PKCS#8 DER: `@41428ab`, `@d8ff92a`, `@e75d5c6`).
- [x] Локальный `patches/rtc-dtls` (`0.21.5`) в `[patch.crates-io]`: убрать принудительный `SNI = "localhost"` при `insecure_skip_verify == true` (`@e75d5c6`).
- [x] Убрать фиксированный 1.000s 23-пакетный SRTCP-бёрст в `WrtcMode::Ws` (`[wrtc].rtcp_in_ws_mode = false`) и добавить RFC 3550 джиттер там, где RTCP включён (`[wrtc].rtcp_report_jitter_percent = 50`) (`@4812c43`, фиксы таймера и тесты: `@4ff7816`, `@e75d5c6`).

### Этап B — Обновление браузерных FP на текущем `boring` (Chrome 159 / Firefox 162 / Safari 27.2)
- [x] Снять/сверить эталонные параметры `ClientHello` (JA3/JA4), `cipher_list`, `curves`, `sigalgs`, расширения и HTTP/2 `SETTINGS` по живым дампам Chrome 159 и Firefox 162 (`contrib/docs/chrome159_live_capture.ru.md`, `contrib/docs/firefox162_live_capture.ru.md`, 26–27.12.2026).
- [ ] Снять/сверить Safari 27.2 *(желательное направление, недоступно для съёма)*: нет macOS/iOS и устройства с Safari 27.2 — «достать его негде».
- [x] Обновить L7-шаблоны (`http_help.rs`, `contrib/client_template.toml`, `contrib/config/client.toml`, `contrib/config/server.toml`) до **Chrome 159 / Edge 159**, **Firefox 162**, **Safari 27.2** с авто-синхронизацией `sec-ch-ua*` при переопределении `user_agents` (`@df620a0`).
- [x] Включить `X25519MLKEM768` по умолчанию в профилях `Firefox`, `Safari` и `Randomized` (`boring_tls.rs`, `@df620a0`).
- [x] Реально подключить в `boring_tls.rs` и `patches/reqwest-boring` поля `BrowserProfileConfig`: `ech_grease` (`0xfe0d`), `alps_h2` (`0x44cd`), `cert_compression` (`zlib`/`brotli`/`zstd`/`none`) (`@df620a0`).
- [x] Обновить unit-тесты `parse_client_hello_record` в `boring_tls.rs` и `http_help.rs` (`@df620a0`).

### Этап C — Апгрейд `boring` под 2027 (`trust_anchors 0xca34`, новый ALPS, MTC / ML-DSA)
- [ ] Проверить свежую версию `boring` / `boring-sys` (сейчас выровнено на `5.7.2` + `mldsa` и `patches/reqwest-boring` в `@b933253`; дальнейший апгрейд > `5.7.2` ждёт публикации нового крейта — живые сверки Chrome 159 и Firefox 162 выполнены 26–27.12.2026, Safari 27.2 недоступен для съёма).
- [x] Добавить поддержку `TLSEXT_TYPE_trust_anchors` (`0xca34`) в `TlsClientConfig` / `[[browser_profiles]]` (`@b933253`, `@cec5d53`; Chrome 159 подтвердил `trust_anchors` len 186, зашитие конкретных Chrome Root Store `trust_anchor_ids` по умолчанию остаётся открытым).
- [x] Подготовить верификатор сертификатов к **MTC / ML-DSA** (`[stealth].verify_mtc_certs = true`, `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07`, `mldsa` — `@b933253`, `@cec5d53`; Chrome 159 подтвердил `mldsa44:mldsa65:mldsa87`, добавление `mldsa*` в `CHROME_SIGALGS` остаётся открытым; Firefox 162 их не шлёт).

### Этап D — PQC остальных транспортов и ядра ANet
- [x] QUIC: переключение `rustls` / `quinn` с `ring` на `aws-lc-rs` + сертификаты P-384/RSA-3072 *(рабочее дерево, 26.12.2026)*.
- [x] SSH: обновление `ssh_stealth.rs` до OpenSSH 10.x (`mlkem768x25519-sha256`) *(рабочее дерево, 26.12.2026)*.
- [x] Внутренний протокол ANet: гибридный `X25519 + ML-KEM-768` + `HKDF-SHA256` в `auth.rs` / `crypto_utils.rs` *(рабочее дерево, 26.12.2026; локальная VM)*.

---

## 4. Чек-лист верификации (на целевой машине с `cargo` и `tshark`)

1. `cargo test -p anet-common boring_tls::tests` и `http_help::tests` — проверка сырых байт `ClientHello` (`supported_groups`, `extensions`, `cipher_suites`, `ALPN`).
2. `tshark -r capture.pcap -Y "tls.handshake.type == 1" -V` — сверка `ClientHello` ANet против живых Chrome 159 и Firefox 162 (отчёты `contrib/docs/chrome159_live_capture.ru.md` и `contrib/docs/firefox162_live_capture.ru.md`: JA4, `X25519MLKEM768`, `trust_anchors`, `cert_compression`, `ech_grease`, `mldsa*`, `delegated_credentials`, `record_size_limit`); Safari 27.2 недоступен для съёма.
3. `tshark -r capture.pcap -Y "dtls.handshake" -V` — проверка отсутствия `SNI = "localhost"`, `"rcgen self signed cert"`, `40960101000000Z` и 16-символьного DNS SAN в DTLS.
