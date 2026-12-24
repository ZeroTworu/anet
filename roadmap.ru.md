# Roadmap нереализованных задач ANet

> Актуально на коммит `e75d5c6` (`master`: Wave 1 маскировки `@4812c43..@41428ab`, стабилизация WRTC `@d8ff92a`, Wave 1 transport fixes & pacing `@4ff7816`/`@086115e`, Akamai HTTP/2 `SETTINGS` + `patches/h2` + `boring 5.7.2` `trust_anchors`/MTC `@b933253`/`@30c1988`/`@cec5d53`, форк `patches/rtc-dtls` + строгий DER PKCS#8 + тесты Wave 1 `@e75d5c6`).
> Выполненные пункты отмечены `[x]` с указанием точных коммитов; оставшиеся `[ ]` (живая сверка браузерных отпечатков, апгрейд `boring` > `5.7.2`, плановое обновление криптозависимостей в §2.5 и PQC-переход в §3) ожидают реализации.
> В документ внесены замечания ревью по Wave 1 (`@4812c43..@e75d5c6`) — как inline под соответствующими пунктами, так и сводным чек-листом в §5.

---

## 1. WebRTC DTLS Hardening и надёжность (`P0` / `P1`)

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md`, `contrib/docs/wrtc.ru.md` (§10).

- [x] **[P0] Chrome-совместимый `RTCCertificate` для DTLS** (`@4812c43`, `@41428ab`, `@d8ff92a`, `@e75d5c6`, `anet-common/src/wrtc/peer.rs`):
  - Реализована генерация через `boring::x509::X509Builder` (`CN = "WebRTC"`, срок `now - 1d .. now + lifetime_days` в RFC 5280 `UTCTime`, без SAN, 63-битный случайный положительный serial) и передача через `with_certificates(...)` в `WrtcPeer::create` и `create_p2p_channel`.
  - Управляется через `[wrtc]` `dtls_cert_key_type` (`"ecdsa_p256"` по умолчанию, также `"ecdsa_p384"`, `"ed25519"`, `"default"`), `dtls_cert_common_name` (`"WebRTC"`), `dtls_cert_lifetime_days` (`30`). Живая проверка совместимости `ecdsa_p256` / `ecdsa_p384` с JVB — в §4.
  - **Замечание ревью (`peer.rs`, приоритет низкий):** *[Закрыто в `@e75d5c6`]* — поиск `.windows().position()` и тихий откат заменены на строгий ASN.1 DER-разбор (`parse_der_tlv` / `normalize_ed25519_pkcs8_to_v1`) с проверкой внешнего `SEQUENCE`, версии `v1`/`v2`, OID `1.3.101.112`, внутреннего `OCTET STRING` и опциональных `[0]`/`[1]` полей, явной ошибкой при несовпадении и юнит-тестом `test_normalize_ed25519_pkcs8_strict_der`.
- [x] **[P0] Убрать `SNI = "localhost"` из DTLS 1.2 `ClientHello` (`@e75d5c6`, `patches/rtc-dtls`)**:
  - Добавлен локальный форк `patches/rtc-dtls` (`0.21.5`) через `[patch.crates-io]` в корневом `Cargo.toml` (обновлены `Cargo.lock` и `.github/workflows/build-components.yaml`).
  - В `ConfigBuilder::build` (`patches/rtc-dtls/src/config.rs`) при `is_client && server_name.is_empty() && !self.insecure_skip_verify` пропущена подстановка IP / `"localhost"` и предупреждение `conn.remote_addr is empty`: при `insecure_skip_verify == true` расширение SNI (`0x0000`) полностью опускается в `Flight1`/`Flight3` `ClientHello` (проверено тестом `test_insecure_skip_verify_omits_default_localhost_sni`).
- [x] **[P1] Убрать фиксированный `1.000s` SRTCP-бёрст в `WrtcMode::Ws`** (`@4812c43`, `@4ff7816`, `anet-common/src/wrtc/peer.rs`):
  - В `WrtcMode::Ws` при `[wrtc].rtcp_in_ws_mode = false` (по умолчанию) `effective_bwe_mode` принудительно переключается в `Off` и RTCP Receiver/Sender Reports не регистрируются.
  - При включённом RTCP (`configure_rtcp_reports_with_jitter` + `JitteredRtcpReportInterceptor`) используется RFC 3550 джиттер по `[wrtc].rtcp_report_jitter_percent` (по умолчанию `50` -> `[0.5*T, 1.5*T]`).
  - **Замечание ревью (`peer.rs`, приоритет высокий):** *[Закрыто в `@4ff7816` + расширены тесты]* — добавлен `maybe_sync_timer()` во все обработчики (устранён busy-loop), в `inner.handle_timeout(now)` передаётся реальный `now` без сдвига в будущее, `next_due` сбрасывается в `None` при `inner.poll_timeout() == None`; добавлен тест `test_jittered_rtcp_receiver_report_and_exact_timeout_sync` для `ReceiverReport`, точной передачи `now` и безусловного сброса при unbind.
- [x] **[P1] Передача `[stealth]` TLS-конфига в `turns_proxy.rs` и опциональный `ALPN: stun.turn`** (`@4812c43`, `anet-common/src/wrtc/turns_proxy.rs`, `boring_tls.rs`):
  - В `spawn_turns_udp_proxy` проброшен пользовательский `&TlsClientConfig` из `create_p2p_channel` / `WrtcPeer::create` через `connect_turns_tls_with_config` (`ALPN_KIND_RAW` или `ALPN_KIND_STUN_TURN` при `[wrtc].turns_alpn = true`, по умолчанию `false`).
- [x] **[P1] Ленивая инициализация `spawn_turns_udp_proxy`** (`@4812c43`, `@4ff7816`, `anet-common/src/wrtc/peer.rs`):
  - Добавлен параметр `[wrtc].turns_lazy_proxy = true` по умолчанию и отложенный запуск `DeferredTurnsProxySpec` (`materialize_tier_turns_proxies`): прокси для `turns:`/`stuns:` поднимаются только при переходе к соответствующему эшелону ICE.
  - **Замечания ревью (`peer.rs`, приоритет средний):** *[Закрыто в `@4ff7816` + добавлены тесты]* — `filter_tier` больше не выставляет `has_turn = true` оптимистично для отложенных `turns:` (флаг ставится только при наличии UDP TURN или после успешного `materialize_tier_turns_proxies`, пустые тиры пропускаются до `RTCIceTransportPolicy::Relay`); поведение `turns_proxy_priority = true` (`Tier 2` первым) является ожидаемым и покрыто тестами `test_build_ice_server_tiers_lazy_proxy_has_turn_accuracy` / `test_materialize_tier_turns_proxies_sets_has_turn_on_spawn`.
- [x] **[P1] Случайный джиттер сервисных таймеров WRTC** (`@4812c43`, `anet-common/src/wrtc/{peer.rs,xmpp.rs}`, `anet-server/src/servers/wrtc.rs`):
  - Вынесены `[wrtc]` `idle_room_rotation_jitter_percent = 30`, `colibri_ws_ping_interval_secs = 10`, `ws_ping_jitter_percent = 25`, `video_keepalive_jitter_percent = 25` (функция `jittered_duration`).
- [ ] **[P2 / Стратегически] DTLS 1.3 + `X25519MLKEM768` в WebRTC**:
  - `rtc-dtls` (`0.21.5`) поддерживает только DTLS 1.2. Потребуется либо апстрим-поддержка в `webrtc-rs/rtc`, либо альтернативная DTLS-реализация (например, поверх BoringSSL).
  - *(не выполнялось; **блокер в ч.3**: §3 п.1 «QUIC (`quinn 0.11.11` + `rustls 0.23.31`)» и единая миграция PQC-криптостека в §3 — общий workspace-провайдер `rustls` в `Cargo.toml`/`anet-common/Cargo.toml` всё ещё закреплён на `ring` без `aws-lc-rs`/`X25519MLKEM768`, а переключение криптопровайдера и согласование PQC в транспорте/ядре ANet выделены в §3)*.
- [x] **[P2 / Оценка `0.21.5`] Оценка новых возможностей `rtc`/`webrtc 0.21.5`** (`@e75d5c6`):
  - `UDPMux` / `TCPMux`: реализованы только в `webrtc 0.21.5` (`PeerConnectionDriver`), тогда как ANet работает напрямую через Sans-IO `rtc 0.21.5` (где есть лишь закомментированная заглушка `SetICETCPMux`) с мультисокетным UDP (`udp_ice_socket_count`).
  - Нативный TURN-over-TCP/TLS (`webrtc` #907): в `webrtc 0.21.5` использует `rtc::turn::tls` поверх `rustls` без контроля TLS-отпечатка/ALPN, поэтому для обхода ТСПУ остаётся `turns_proxy.rs` поверх BoringSSL (`boring_tls.rs`).
  - `H264Payloader::preserve_nalus`: не применяется (видеотранспорт ANet использует VP8).
  - `SNAP` / `SPED` (`with_ice_sped`, `with_sctp_snap` в `rtc 0.21.5`): черновые IETF-расширения (`a=ice-options:sped`, `a=sctp-init`), не требуются JVB и добавляют не-браузерные SDP-маркеры — оставляем выключенными.

---

## 2. TLS, HTTP/2-мимикрия и выживаемость под ТСПУ-дросселированием

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этапы B и C), аудит релиза `XTLS/Xray-core v26.12.22` относительно стека ANet (`boring 5.7.2` + `hyper 1.12.0` + `h2 0.4.20`).

- [x] **[P1] Выживаемость TCP + TLS handshake под ТСПУ-дросселированием (`5s` → `15–30s`, как у Chrome)** (`@4812c43`, `@4ff7816`, `anet-common/src/http_help.rs`, `anet-client-core/src/transport/ahttp.rs`):
  - Дефолтный `connect_timeout` в `BrowserProfile::build_reqwest_builder` поднят с `5` до `15` с (`probe_nodes.rs` и `wrtc` сохраняют короткие таймауты).
  - В `[ahttp]` добавлен `connect_timeout_secs = 30` (`AHTTP_DEFAULT_CONNECT_TIMEOUT_SECS`); в `[websocket]` уже используется `handshake_timeout_secs = 15` (и добавлен `h2_decoy_timeout_secs = 5`).
  - **Замечание ревью (`websocket.rs:472-490`, приоритет средний):** *[Закрыто в `@4ff7816`]* — `send_req.ready()`, `send_request` и `resp_fut` объединены под одним `tokio::time::timeout(decoy_timeout, async { ... })`.
- [x] **[P1] Akamai HTTP/2 `SETTINGS`-отпечаток** (`@b933253`, `@30c1988`, `@cec5d53`, `patches/reqwest-boring`, `patches/h2`, `anet-common/src/{config,http_help}.rs`, `anet-client-core/src/{config,transport/ahttp,transport/websocket}.rs`):
  - Прокинуты `http2_header_table_size`, `http2_max_frame_size` (безусловная передача `Option<u32>` в `hyper_util`, сбрасывающая дефолтный `5:16384` при `None`/`0`) и `http2_max_concurrent_streams` во все клиенты `reqwest` (`AHTTP`, `BrowserProfile`) и `h2::client::Builder` (`websocket.rs`).
  - Профильные дефолты на проводе: Chrome `1:65536, 2:0, 4:6291456, 6:262144` (без `3` и `5`), Firefox `1:65536, 2:0, 4:131072, 5:16384, 6:65536`, Safari `2:0, 3:100, 4:4194304, 6:65536` (+ переопределения в `[[browser_profiles]]` и `[ahttp]`).
- [x] **[P1] Порядок псевдозаголовков и обычных HTTP/2-заголовков** (`@4812c43`, `@b933253`, `@30c1988`, `@cec5d53`, `patches/h2`, `patches/reqwest-boring`, `anet-common/src/http_help.rs`, `ahttp.rs`, `websocket.rs`):
  - Выполнено в `@4812c43` (`http_help.rs` + `[[browser_profiles]]`): `send_pragma_no_cache = false` и `priority_header` (`"u=1, i"` для Chrome/Firefox, `None` для Safari); для HTTP/1.1 WebSocket Upgrade `Pragma: no-cache` сохранён.
  - Выполнено в `@b933253` / `@30c1988` в локальном форке `patches/h2` (`h2 0.4.20` + `[patch.crates-io]`): добавлены `PseudoHeaderOrder` (`m,a,s,p` Chrome / `m,p,a,s` Firefox / `m,s,p,a` Safari), `HeaderOrder` с сохранением заданного порядка обычных заголовков при HPACK-кодировании (per-client и per-request overrides через `http::Extensions`), прокинутые через `reqwest-boring`, `BrowserProfile::build_reqwest_builder`, `build_h2_decoy_get_request`, `build_h2_ws_request` и `websocket.rs`.
- [x] **[P1] Убрать детерминированный `20.000s` H2 `PING` в простое (`anet-client-core/src/config.rs`, `ahttp.rs`)** (`@4812c43`):
  - Дефолт `[ahttp].http2_keep_alive_while_idle` изменён с `true` на `false` (и в `contrib/config/client.toml` / `contrib/client_template.toml`) — H2 `PING` больше не уходит каждые `20s` на простаивающем соединении.
- [x] **[P2] Разрывы и таймауты TLS без лишнего `close_notify` (`anet-client-core/src/transport/ahttp.rs`, `websocket.rs`)** (`@4812c43`, `@4ff7816`, `patches/reqwest-boring`, `anet-common/src/boring_tls.rs`):
  - Реализованы `AbortableTlsStream` и `.tls_suppress_close_notify_flag(Arc<AtomicBool>)` на уровне сокета; при принудительном сбросе/таймауте/разрыве `close_notify` подавляется (управляется через `[ahttp].close_notify_on_forced_close = false` и `[websocket].close_notify_on_forced_close = false`), при штатной ротации `Rotated`/`TunnelClosed` сохраняется чистое закрытие.
  - **Замечания ревью (`ahttp.rs:205-211, 1122-1175`, `patches/reqwest-boring/src/connect.rs:1786`, приоритет средний):**
    1. **Общий флаг на весь `Client`:** задокументированный компромисс уровня пула (`reqwest` не предоставляет per-socket shutdown hook в `AhttpClientSlot`; слот сразу пересобирается со свежим флагом).
    2. **Прогрев не сбрасывается после пересборки:** *[Закрыто в `@4ff7816`]* — `suppress_and_rebuild` возвращает `bool`, и все вызовы в `ahttp.rs` сбрасывают `slot_warmed[slot_idx].0`.
    3. **Мелочь по memory ordering:** *[Закрыто в `@4ff7816`]* — в `patches/reqwest-boring/src/connect.rs:1786` чтение флага приведено к `Ordering::Acquire`.
- [ ] **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**:
  - Снять реальные `tshark`-дампы (`ClientHello` JA3/JA4, `cipher_list`, `curves`, `sigalgs`, расширения, HTTP/2 `SETTINGS`, порядок `m,a,s,p`, заголовки `fetch()`) и сверить с текущими профилями ANet.
  - Отдельно проверить по живому дампу Chrome 159, выставляет ли он RFC 7540 `PRIORITY` на `HEADERS` (`Exclusive`, `Weight` из `Priority: u=1`) или ограничивается RFC 9218 заголовком `Priority` — *(не реализовывать патч `h2` под RFC 7540 `stream_dep`; блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**)*.
- [ ] **Апгрейд `boring` / `boring-sys` под срез 2027** (сейчас `5.7.2`, выровнено в `@b933253`):
  - Выровнены манифесты `Cargo.toml` и `patches/reqwest-boring/Cargo.toml` (`5.6.1` → `5.7.2`, включена фича `mldsa` в корневом `Cargo.toml`), проверена совместимость API с `boring-5.7.2` по исходникам; сам апгрейд выше `5.7.2` отложен до выхода следующей версии крейта под срез 2027 *(блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2** / публикация нового `boring` > `5.7.2`)*.
- [x] **Поддержка расширения `TLSEXT_TYPE_trust_anchors` (`0xca34`)** (`@b933253`, `@cec5d53`, `anet-common/src/{config,boring_tls}.rs`, `[[browser_profiles]]`):
  - Добавлены поля конфигурации `trust_anchors: Option<bool>` и `trust_anchor_ids: Vec<String>` (relative OID или `hex:`/`0x`), прокинутые в `SslContextBuilder::set_requested_trust_anchors*` и покрытые тестом ClientHello-дампов.
  - Дефолтный `trust_anchors` для Chrome оставлен `false` / пустые ID *(зашитие конкретных Chrome Root Store `trust_anchor_ids` в профиль по умолчанию не выполнялось; блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**)*.
- [x] **Готовность верификатора сертификатов к MTC / ML-DSA** (`@b933253`, `@cec5d53`, `Cargo.toml`, `anet-common/src/{config,boring_tls,http_help}.rs`, `[stealth].verify_mtc_certs = true`):
  - Включена фича `mldsa` на `boring 5.7.2`, в `X509StoreBuilder` устанавливается флаг `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` при `verify_mtc_certs = true`, добавлен юнит-тест верификации флага и `boring::mldsa` sign/verify.
  - *(Добавление `mldsa44:mldsa65:mldsa87` в дефолтный `CHROME_SIGALGS` без живых дампов не выполнялось; блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**)*.
- [x] **[Config / Эксплуатация] Контроль `tls_frag_enabled = false` на белых доменах** (`@b933253`, `@cec5d53`, `*.ktalk.ru`, `*.ktalk.host`): дефолт в коде `false`, добавлено явное предупреждение в `contrib/config/client.toml` и `contrib/client_template.toml`.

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

---

## 5. Сводный список замечаний ревью Wave 1 (`@4812c43..@e75d5c6`)

Для быстрой передачи другой модели — точечные правки, которые стоит закрыть перед/вместе с Wave 2:

- [x] **[Bug / Высокий] `JitteredRtcpReportInterceptor` (`anet-common/src/wrtc/peer.rs`):**
  - Закрыто в `@4ff7816` + расширены тесты в `@e75d5c6`: добавлен `maybe_sync_timer()`, убрана подмена `now` в будущее и перевзвод при `None`, добавлен тест `test_jittered_rtcp_receiver_report_and_exact_timeout_sync`.
- [x] **[Bug / Средний] `turns_lazy_proxy` и `has_turn` (`anet-common/src/wrtc/peer.rs`):**
  - Закрыто в `@4ff7816` + добавлены тесты в `@e75d5c6`: `has_turn` выставляется только для UDP TURN или после успешного `materialize_tier_turns_proxies`, пустые тиры пропускаются; добавлены `test_build_ice_server_tiers_lazy_proxy_has_turn_accuracy` и `test_materialize_tier_turns_proxies_sets_has_turn_on_spawn`.
- [x] **[Perf / Надёжность / Средний] Бюджет `h2_decoy_timeout_secs` (`anet-client-core/src/transport/websocket.rs:472-490`):**
  - Закрыто в `@4ff7816`: общий `tokio::time::timeout(decoy_timeout, async { ... })` на `send_req.ready()` + `send_request` + `resp_fut`.
- [x] **[Correctness / Средний] `AhttpClientSlot::suppress_and_rebuild` (`anet-client-core/src/transport/ahttp.rs:205-211, 1122-1175` + `patches/reqwest-boring/src/connect.rs:1786`):**
  - Закрыто в `@4ff7816`: `slot_warmed[slot_idx].0` сбрасывается при пересборке `reqwest::Client`, в `patches/reqwest-boring/src/connect.rs:1786` используется `Ordering::Acquire`; общий `Arc<AtomicBool>` в пределах старого `Client` слота оставлен как компромисс (`reqwest` не даёт per-socket shutdown hook).
- [x] **[Hardening / Низкий] Нормализация Ed25519 PKCS#8 `v2 -> v1` (`anet-common/src/wrtc/peer.rs`):**
  - Закрыто в `@e75d5c6`: поиск `.windows(...).position(...)` заменён на строгий ASN.1 DER-разбор (`parse_der_tlv` / `normalize_ed25519_pkcs8_to_v1`) с явной ошибкой и юнит-тестом `test_normalize_ed25519_pkcs8_strict_der`.
- [ ] **[Процесс] Локальная проверка перед пушем:**
  - `4812c43` был запушен без компиляции (`[skip ci]` в `2f72069`, далее 4 фикс-коммита `a56155d..41428ab`). Для Wave 2 — прогонять `cargo test` локально или хотя бы не метить кодовые коммиты `[skip ci]`.
