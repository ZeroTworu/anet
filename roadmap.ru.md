# Roadmap нереализованных задач ANet

> Актуально на коммит `e40b0a3` (`master`, после устранения дедлока `AdaptiveVideoPacer` по `BWE < 19 Мбит/с` и отвязки клиентского `ul_pacer` от `dl_video_stalled`).
> В файл вынесено **только то, что ещё не реализовано в коде**.

---

## 1. WebRTC DTLS Hardening и надёжность (`P0` / `P1`)

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md`, `contrib/docs/wrtc.ru.md` (§10).

- [ ] **[P0] Chrome-совместимый `RTCCertificate` для DTLS** (`anet-common/src/wrtc/peer.rs`, `P2pSession`):
  - Убрать дефолтный сертификат `rcgen` (`CN = "rcgen self signed cert"`, `1975-01-01 .. 4096-01-01`, 16-символьный DNS SAN).
  - Генерировать явно через `RTCCertificate` / `CertificateParams` (`CN = "WebRTC"`, `now - 1d .. now + 30d` строго в `UTCTime`, без SAN, случайный положительный 64-bit serial) и передавать через `RTCConfigurationBuilder::with_certificates(vec![cert])`.
  - Проверить совместимость ключей `ECDSA P-256` vs `ECDSA P-384` с JVB (Kontur.Talk и StandardJitsi).
- [ ] **[P0] Убрать `SNI = "localhost"` из DTLS 1.2 `ClientHello` (`patches/rtc-dtls`)**:
  - Добавить локальный патч `patches/rtc-dtls` через `[patch.crates-io]` в корневом `Cargo.toml` (сейчас в `patches/` есть только `reqwest-boring` и `rtc-turn`).
  - При `insecure_skip_verify == true` не подставлять `"localhost"` и полностью опускать расширение SNI (`0x0000`).
- [ ] **[P1] Убрать фиксированный `1.000s` SRTCP-бёрст в `WrtcMode::Ws`**:
  - В `anet-common/src/wrtc/peer.rs` (`configure_rtcp_reports`) отключить лишние RTCP Receiver Reports и/или подписки на ненужные аудио-SSRC в `WrtcMode::Ws`.
  - Там, где RTCP нужен, добавить RFC 3550 jitter вместо пачки по всем SSRC ровно раз в `1.000 s`.
- [ ] **[P1] Передача `[stealth]` TLS-конфига в `turns_proxy.rs` и опциональный `ALPN: stun.turn`**:
  - Отказ от `ALPN: http/1.1` уже выполнен (`connect_raw_tls` / `ALPN_KIND_RAW`).
  - Осталось: пробросить пользовательский `TlsClientConfig` из `[stealth]` в `spawn_turns_udp_proxy` (сейчас используется глобальный `get_default_tls_config()`) и при необходимости поддержать `ALPN: stun.turn` (RFC 7443).
- [ ] **[P1] Ленивая инициализация `spawn_turns_udp_proxy`**:
  - Запускать локальный мост `TurnsProxyHandle` только если прямой UDP-эшелон (`Tier 0: STUN`) недоступен или явно выбран режим `p2p_direct` (сейчас поднимается заранее для всех `turns:`/`stuns:` при `allow_turn == true`).
- [ ] **[P1] Случайный джиттер сервисных таймеров WRTC**:
  - `server_idle_room_rotation_secs`: ±30% (`anet-server/src/servers/wrtc.rs`).
  - `Colibri-WS` ping, `XMPP-WS` ping и `video_keepalive_interval_ms`: ±25% (`anet-common/src/wrtc/peer.rs`, `xmpp.rs`).
- [ ] **[P2 / Стратегически] DTLS 1.3 + `X25519MLKEM768` в WebRTC**:
  - `rtc-dtls` поддерживает только DTLS 1.2. Потребуется либо апстрим-поддержка в `webrtc-rs/rtc`, либо альтернативная DTLS-реализация (например, поверх BoringSSL).

- [ ] **[P2 / Оценка `0.21.4`] Оценить новые возможности `rtc`/`webrtc 0.21.4`:**
  - `UDPMux` / `TCPMux` (`webrtc` #942 / #919) и нативный TURN-over-TCP в релее (`webrtc` #907) против локального `turns_proxy.rs`.
  - `H264Payloader::preserve_nalus` (`rtc` #370 / #379), SNAP/SPED (`rtc` #364 / #365).

---

## 2. TLS, HTTP/2-мимикрия и выживаемость под ТСПУ-дросселированием

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этапы B и C), аудит релиза `XTLS/Xray-core v26.12.22` относительно стека ANet (`boring 5.7.2` + `hyper 1.12.0` + `h2 0.4.20`).

- [ ] **[P1] Выживаемость TCP + TLS handshake под ТСПУ-дросселированием (`5s` → `15–30s`, как у Chrome)**:
  - В `anet-common/src/http_help.rs` (`BrowserProfile::build_reqwest_builder`) сейчас стоит `.connect_timeout(Duration::from_secs(5))`, который в `reqwest` покрывает и TCP, и весь TLS-хендшейк целиком — на задушенных маршрутах (шейпинг, потери `SYN`/`ServerHello` + ретрансмиты, `tls_frag`, большие PQC-сертификаты) 5 секунд не хватает.
  - Вынести таймаут в `AhttpConfig` (`connect_timeout_secs`, дефолт `15–30s`, ориентир Chrome — `30s`) и проверить handshake timeout в `websocket.rs` / `ahttp.rs` (короткие таймауты оставить только для `wrtc` и health-проб, чтобы не тормозить переключение эшелонов).
- [ ] **[P1] Akamai HTTP/2 `SETTINGS`-отпечаток (`patches/reqwest-boring`, `patches/h2` / `hyper`, `anet-client-core/src/transport/websocket.rs`)**:
  - Сейчас `hyper 1.12.0` + `h2 0.4.20` отправляют `2:0, 4:6291456, 5:16384, 6:262144` (нет `1:65536`, зато присутствует дефолтный `5:16384` в `ahttp`; в `websocket.rs` `try_open_h2_ws_socket` также не задаёт `HEADER_TABLE_SIZE`), что прямо выдаёт Rust `hyper`/`reqwest`.
  - Прокинуть `HEADER_TABLE_SIZE` и не отправлять `MAX_FRAME_SIZE`, когда он равен дефолтным `16384` (и `MAX_CONCURRENT_STREAMS`), чтобы Chrome/Edge профиль давал строго `1:65536, 2:0, 4:6291456, 6:262144` (и профильные значения для Firefox/Safari).
- [ ] **[P1] Порядок псевдозаголовков и обычных HTTP/2-заголовков (`patches/h2`, `anet-common/src/http_help.rs`, `ahttp.rs`)**:
  - В `h2 0.4.20` (`src/frame/headers.rs`, `Iter::next`) захардкожен порядок `:method, :scheme, :authority, :path` (`m,s,a,p`), тогда как Chromium шлёт `m,a,s,p`, Firefox — `m,p,a,s`, Safari — `m,s,p,a`.
  - `http::HeaderMap` (Robin Hood hash table) перемешивает порядок обычных H2-заголовков (в отличие от HTTP/1.1 WS, где уже есть `ws_headers_order`). Нужен профильный порядок псевдозаголовков и заголовков HPACK (под Chromium `fetch()` / Firefox / Safari), отказ от безусловного `Pragma: no-cache` в `apply_to_reqwest` и привязка `Priority: u=1, i` только к поддерживающим его профилям (Chrome/Firefox, без Safari).
- [ ] **[P1] Убрать детерминированный `20.000s` H2 `PING` в простое (`anet-client-core/src/config.rs`, `ahttp.rs`)**:
  - Дефолт `http2_keep_alive_interval_secs = Some(20)` + `http2_keep_alive_while_idle = true` создаёт ровный периодический `PING`-маркер каждые `20s`, которого нет у браузера; убрать `keep_alive_while_idle` по умолчанию либо добавить джиттер / keepalive только при активном трафике.
- [ ] **[P2] Разрывы и таймауты TLS без лишнего `close_notify` (`anet-client-core/src/transport/ahttp.rs`, `websocket.rs`)**:
  - При принудительном сбросе/таймауте/реконнекте закрывать сокет без `poll_shutdown`, чтобы не слать нетипичный `close_notify` в сломанный или задушенный канал (без глобального `SSL_CTX_set_quiet_shutdown`, чтобы не сломать HTTP/1.1 EOF).
- [ ] **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**:
  - Снять реальные `tshark`-дампы (`ClientHello` JA3/JA4, `cipher_list`, `curves`, `sigalgs`, расширения, HTTP/2 `SETTINGS`, порядок `m,a,s,p`, заголовки `fetch()`) и сверить с текущими профилями ANet.
  - Отдельно проверить по живому дампу Chrome 159, выставляет ли он RFC 7540 `PRIORITY` на `HEADERS` (`Exclusive`, `Weight` из `Priority: u=1`) или ограничивается RFC 9218 заголовком `Priority` — не патчить `h2` под RFC 7540 `stream_dep` до сверки.
- [ ] **Апгрейд `boring` / `boring-sys` под срез 2027** (сейчас `5.7.2`):
  - Проверить совместимость новой версии с `patches/reqwest-boring`.
- [ ] **Поддержка расширения `TLSEXT_TYPE_trust_anchors` (`0xca34`)**:
  - Добавить в профиль Chrome (и Firefox по мере релиза).
- [ ] **Готовность верификатора сертификатов к MTC / ML-DSA** (целевой запуск Let's Encrypt — февраль 2027).
- [ ] **[Config / Эксплуатация] Контроль `tls_frag_enabled = false` на белых доменах** (`*.ktalk.ru`, `*.ktalk.host`): дефолт в коде уже `false`, следить за пользовательскими конфигами.

---

## 3. Постквантовая криптография (PQC) остальных транспортов и ядра ANet

Источник: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этап D).

- [ ] **QUIC (`quinn 0.11.11` + `rustls 0.23.31`)**:
  - Перевести `rustls` и `quinn` с `ring` на криптопровайдер `aws-lc-rs` (поддержка `X25519MLKEM768` из коробки).
  - Перевести генерацию серверных `quic_cert` / `quic_key` на **ECDSA P-384** или **RSA-3072**.
- [ ] **SSH-транспорт (`anet-common/src/ssh_stealth.rs`)**:
  - Обновить профиль мимикрии с `OpenSSH 9.6p1` до актуального `OpenSSH 9.9+ / 10.x` с включённым `mlkem768x25519-sha256` по умолчанию.
- [ ] **Внутренний протокол ANet (`auth.rs`, `crypto_utils.rs`, `encryption.rs`)**:
  - Заменить чистый `x25519-dalek` + `SHA-256(shared_secret)` на гибридный обмен ключами **`X25519 + ML-KEM-768`** в хендшейке (`DhClientExchange`).
  - Выводить сессионный ключ через **HKDF-SHA256** (с возможностью примешивания опционального PSK).
  - Добавить согласование версии хендшейка для обратной совместимости при раскатке.

---

## 4. Мелкие расхождения / опциональные улучшения

- [ ] **`wss.ru.md`:** 5-tuple Flow-Affinity реализован через конфиг `[websocket].pool_scheduler = "flow_hash"` — query-параметр `?sched=flow` в DSN не добавлялся (опционально, если нужен per-node override в DSN).
- [ ] **Верификация на целевой машине с `cargo` и `tshark`:**
  1. `cargo test -p anet-common boring_tls::tests` и `http_help::tests`
  2. `tshark -r capture.pcap -Y "tls.handshake.type == 1" -V`
  3. `tshark -r capture.pcap -Y "dtls.handshake" -V` (убедиться в отсутствии `SNI = "localhost"`, `"rcgen self signed cert"`, `40960101000000Z` и 16-символьного DNS SAN).
