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

## 2. TLS / Browser Fingerprint — оставшиеся проверки и подготовка к 2027

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этапы B и C).

- [ ] **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**:
  - Снять реальные `tshark`-дампы (`ClientHello` JA3/JA4, `cipher_list`, `curves`, `sigalgs`, расширения, HTTP/2 `SETTINGS`) и сверить с текущими профилями ANet.
- [ ] **Апгрейд `boring` / `boring-sys` под срез 2027** (сейчас `5.6.1`):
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
