# Roadmap нереализованных задач ANet

> Актуально на коммит `41428ab` (`master`, Wave 1 маскировки и устойчивости WRTC + HTTP/AHTTP/WSS под ТСПУ; CI полностью зелёный после фиксов `a56155d..41428ab` поверх `4812c43`).
> Выполненные пункты отмечены `[x]` с указанием коммита; оставшиеся `[ ]` (включая Wave 2 с форками `patches/rtc-dtls`, `patches/h2`, PQC и `boring`) ожидают реализации.
> В документ внесены замечания ревью по Wave 1 (`@4812c43..@41428ab`) — как inline под соответствующими пунктами, так и сводным чек-листом в §5.

---

## 1. WebRTC DTLS Hardening и надёжность (`P0` / `P1`)

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md`, `contrib/docs/wrtc.ru.md` (§10).

- [x] **[P0] Chrome-совместимый `RTCCertificate` для DTLS** (`@4812c43`, `anet-common/src/wrtc/peer.rs`, фикс `@41428ab`):
  - Реализована генерация через `boring::x509::X509Builder` (`CN = "WebRTC"`, срок `now - 1d .. now + lifetime_days` в RFC 5280 `UTCTime`, без SAN, 63-битный случайный положительный serial) и передача через `with_certificates(...)` в `WrtcPeer::create` и `create_p2p_channel`.
  - Управляется через `[wrtc]` `dtls_cert_key_type` (`"ecdsa_p256"` по умолчанию, также `"ecdsa_p384"`, `"ed25519"`, `"default"`), `dtls_cert_common_name` (`"WebRTC"`), `dtls_cert_lifetime_days` (`30`). Живая проверка совместимости `ecdsa_p256` / `ecdsa_p384` с JVB — в §4.
  - **Замечание ревью (`peer.rs:1303-1325`, приоритет низкий):** нормализация Ed25519 PKCS#8 `v2 -> v1` (`@41428ab`) ищет `INNER_PREFIX` по всему буферу через `.windows(INNER_PREFIX.len()).position(...)` и тихо откатывается на исходные `pkcs8_bytes` при несовпадении. Стоит проверять ожидаемую ASN.1-структуру/смещение заголовка и явно логировать/ошибаться при нестандартном формате.
- [ ] **[P0] Убрать `SNI = "localhost"` из DTLS 1.2 `ClientHello` (`patches/rtc-dtls`)**:
  - Добавить локальный патч `patches/rtc-dtls` через `[patch.crates-io]` в корневом `Cargo.toml` (сейчас в `patches/` есть только `reqwest-boring` и `rtc-turn`).
  - При `insecure_skip_verify == true` не подставлять `"localhost"` и полностью опускать расширение SNI (`0x0000`).
- [x] **[P1] Убрать фиксированный `1.000s` SRTCP-бёрст в `WrtcMode::Ws`** (`@4812c43`, `anet-common/src/wrtc/peer.rs`):
  - В `WrtcMode::Ws` при `[wrtc].rtcp_in_ws_mode = false` (по умолчанию) `effective_bwe_mode` принудительно переключается в `Off` и RTCP Receiver/Sender Reports не регистрируются.
  - При включённом RTCP (`configure_rtcp_reports_with_jitter` + `JitteredRtcpReportInterceptor`) используется RFC 3550 джиттер по `[wrtc].rtcp_report_jitter_percent` (по умолчанию `50` -> `[0.5*T, 1.5*T]`).
  - **Замечание ревью — нужно поправить (`peer.rs:1475-1489`, приоритет высокий):** в `JitteredRtcpReportInterceptor` 3 бага:
    1. **Риск busy-loop:** `poll_timeout()` возвращает `self.next_due.or_else(|| self.inner.poll_timeout())`, а `handle_timeout()` работает только внутри `if let Some(due) = self.next_due`. Если `inner` взвёл таймер до `handle_read`/`handle_write`, event loop будет крутиться впустую до прихода пакета.
    2. **Подмена времени в будущее:** `let inner_now = self.inner.poll_timeout().map_or(now, |d| d.max(now));` передаёт в `self.inner.handle_timeout(inner_now)` timestamp до `+0.5s` вперёд, искажая NTP timestamp / DLSR / `last_sent` в RTCP SR/RR.
    3. **Лишний перевзвод таймера:** после срабатывания `self.next_due` безусловно перевзводится `Some(now + jittered_duration(...))`, даже если `self.inner.poll_timeout()` вернул `None` (например, все стримы unbound).
    4. **Покрытие тестом (`peer.rs:4642`):** `test_jittered_rtcp_report_interceptor_bounds` проверяет только первичное взведение — добавить проверки срабатывания `handle_timeout` и unbind.
    5. **Примечание:** `JitteredRtcpReportInterceptor` активен в `RtcpOnly` и `Twcc` (`peer.rs:2930, 2936`); для A/B-проверки отключается через `rtcp_report_jitter_percent = 0`.
- [x] **[P1] Передача `[stealth]` TLS-конфига в `turns_proxy.rs` и опциональный `ALPN: stun.turn`** (`@4812c43`, `anet-common/src/wrtc/turns_proxy.rs`, `boring_tls.rs`):
  - В `spawn_turns_udp_proxy` проброшен пользовательский `&TlsClientConfig` из `create_p2p_channel` / `WrtcPeer::create` через `connect_turns_tls_with_config` (`ALPN_KIND_RAW` или `ALPN_KIND_STUN_TURN` при `[wrtc].turns_alpn = true`, по умолчанию `false`).
- [x] **[P1] Ленивая инициализация `spawn_turns_udp_proxy`** (`@4812c43`, `anet-common/src/wrtc/peer.rs`):
  - Добавлен параметр `[wrtc].turns_lazy_proxy = true` по умолчанию и отложенный запуск `DeferredTurnsProxySpec` (`materialize_tier_turns_proxies`): прокси для `turns:`/`stuns:` поднимаются только при переходе к соответствующему эшелону ICE.
  - **Замечания ревью (`peer.rs:1557-1595, 1668-1725`, приоритет средний):**
    1. **Оптимистичный `has_turn = true`:** `filter_tier` выставляет `has_turn = true` **до** реального запуска `spawn_turns_udp_proxy`. Если все отложенные TURNS-прокси в тире упадут при спавне (и UDP TURN в этом тире нет), `tier.has_turn` останется `true`, и `create_p2p_channel` может выбрать `RTCIceTransportPolicy::Relay` с **пустым** списком серверов. Пересчитывать `has_turn` после `materialize_tier_turns_proxies` (либо ставить по факту наличия UDP TURN или успешно поднятого прокси).
    2. **Расхождение с исходным планом:** при `turns_proxy_priority = true` `Tier 2` по-прежнему идёт первым (прокси просто стартуют внутри цикла по тирам, а не заранее). При `turns_proxy_priority = false` оптимизация работает корректно (`Tier 1` не поднимает лишние TURNS-прокси).
- [x] **[P1] Случайный джиттер сервисных таймеров WRTC** (`@4812c43`, `anet-common/src/wrtc/{peer.rs,xmpp.rs}`, `anet-server/src/servers/wrtc.rs`):
  - Вынесены `[wrtc]` `idle_room_rotation_jitter_percent = 30`, `colibri_ws_ping_interval_secs = 10`, `ws_ping_jitter_percent = 25`, `video_keepalive_jitter_percent = 25` (функция `jittered_duration`).
- [ ] **[P2 / Стратегически] DTLS 1.3 + `X25519MLKEM768` в WebRTC**:
  - `rtc-dtls` поддерживает только DTLS 1.2. Потребуется либо апстрим-поддержка в `webrtc-rs/rtc`, либо альтернативная DTLS-реализация (например, поверх BoringSSL).
- [ ] **[P2 / Оценка `0.21.4` → `0.21.5`] Оценить новые возможности `rtc`/`webrtc 0.21.5`:** *(репозиторий уже на `0.21.5`, формулировка `0.21.4` устарела)*
  - `UDPMux` / `TCPMux` (`webrtc` #942 / #919) и нативный TURN-over-TCP в релее (`webrtc` #907) против локального `turns_proxy.rs`.
  - `H264Payloader::preserve_nalus` (`rtc` #370 / #379), SNAP/SPED (`rtc` #364 / #365).

---

## 2. TLS, HTTP/2-мимикрия и выживаемость под ТСПУ-дросселированием

Источники: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этапы B и C), аудит релиза `XTLS/Xray-core v26.12.22` относительно стека ANet (`boring 5.7.2` + `hyper 1.12.0` + `h2 0.4.20`).

- [x] **[P1] Выживаемость TCP + TLS handshake под ТСПУ-дросселированием (`5s` → `15–30s`, как у Chrome)** (`@4812c43`, `@4ff7816`, `anet-common/src/http_help.rs`, `anet-client-core/src/transport/ahttp.rs`):
  - Дефолтный `connect_timeout` в `BrowserProfile::build_reqwest_builder` поднят с `5` до `15` с (`probe_nodes.rs` и `wrtc` сохраняют короткие таймауты).
  - В `[ahttp]` добавлен `connect_timeout_secs = 30` (`AHTTP_DEFAULT_CONNECT_TIMEOUT_SECS`); в `[websocket]` уже используется `handshake_timeout_secs = 15` (и добавлен `h2_decoy_timeout_secs = 5`).
  - **Замечание ревью (`websocket.rs:472-490`, приоритет средний):** *[Закрыто в `@4ff7816`]* — `send_req.ready()`, `send_request` и `resp_fut` объединены под одним `tokio::time::timeout(decoy_timeout, async { ... })`.
- [x] **[P1] Akamai HTTP/2 `SETTINGS`-отпечаток (`patches/reqwest-boring`, `patches/h2`, `anet-common/src/{config,http_help}.rs`, `anet-client-core/src/{config,transport/ahttp,transport/websocket}.rs`)**:
  - Прокинуты `http2_header_table_size`, `http2_max_frame_size` (безусловная передача `Option<u32>` в `hyper_util`, сбрасывающая дефолтный `5:16384` при `None`/`0`) и `http2_max_concurrent_streams` во все клиенты `reqwest` (`AHTTP`, `BrowserProfile`) и `h2::client::Builder` (`websocket.rs`).
  - Профильные дефолты на проводе: Chrome `1:65536, 2:0, 4:6291456, 6:262144` (без `3` и `5`), Firefox `1:65536, 2:0, 4:131072, 5:16384, 6:65536`, Safari `2:0, 3:100, 4:4194304, 6:65536` (+ переопределения в `[[browser_profiles]]` и `[ahttp]`).
- [x] **[P1] Порядок псевдозаголовков и обычных HTTP/2-заголовков (`patches/h2`, `patches/reqwest-boring`, `anet-common/src/http_help.rs`, `ahttp.rs`, `websocket.rs`)**:
  - Выполнено в `@4812c43` (`http_help.rs` + `[[browser_profiles]]`): `send_pragma_no_cache = false` и `priority_header` (`"u=1, i"` для Chrome/Firefox, `None` для Safari); для HTTP/1.1 WebSocket Upgrade `Pragma: no-cache` сохранён.
  - Выполнено в локальном форке `patches/h2` (`h2 0.4.20` + `[patch.crates-io]`): добавлены `PseudoHeaderOrder` (`m,a,s,p` Chrome / `m,p,a,s` Firefox / `m,s,p,a` Safari), `HeaderOrder` с сохранением заданного порядка обычных заголовков при HPACK-кодировании (per-client и per-request overrides через `http::Extensions`), прокинутые через `reqwest-boring`, `BrowserProfile::build_reqwest_builder`, `build_h2_decoy_get_request`, `build_h2_ws_request` и `websocket.rs`.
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
- [ ] **Апгрейд `boring` / `boring-sys` под срез 2027** (сейчас `5.7.2`):
  - Выровнены манифесты `Cargo.toml` и `patches/reqwest-boring/Cargo.toml` (`5.6.1` → `5.7.2`, включена фича `mldsa` в корневом `Cargo.toml`), проверена совместимость API с `boring-5.7.2` по исходникам; сам апгрейд выше `5.7.2` отложен до выхода следующей версии крейта под срез 2027 *(блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2** / публикация нового `boring` > `5.7.2`)*.
- [x] **Поддержка расширения `TLSEXT_TYPE_trust_anchors` (`0xca34`)** (`anet-common/src/{config,boring_tls}.rs`, `[[browser_profiles]]`):
  - Добавлены поля конфигурации `trust_anchors: Option<bool>` и `trust_anchor_ids: Vec<String>` (relative OID или `hex:`/`0x`), прокинутые в `SslContextBuilder::set_requested_trust_anchors*` и покрытые тестом ClientHello-дампов.
  - Дефолтный `trust_anchors` для Chrome оставлен `false` / пустые ID *(зашитие конкретных Chrome Root Store `trust_anchor_ids` в профиль по умолчанию не выполнялось; блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**)*.
- [x] **Готовность верификатора сертификатов к MTC / ML-DSA** (`Cargo.toml`, `anet-common/src/{config,boring_tls,http_help}.rs`, `[stealth].verify_mtc_certs = true`):
  - Включена фича `mldsa` на `boring 5.7.2`, в `X509StoreBuilder` устанавливается флаг `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` при `verify_mtc_certs = true`, добавлен юнит-тест верификации флага и `boring::mldsa` sign/verify.
  - *(Добавление `mldsa44:mldsa65:mldsa87` в дефолтный `CHROME_SIGALGS` без живых дампов не выполнялось; блокер: **Живая сверка отпечатков против Chrome 159 / Firefox 162 / Safari 27.2**)*.
- [x] **[Config / Эксплуатация] Контроль `tls_frag_enabled = false` на белых доменах** (`*.ktalk.ru`, `*.ktalk.host`): дефолт в коде `false`, добавлено явное предупреждение в `contrib/config/client.toml` и `contrib/client_template.toml`.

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

## 5. Сводный список замечаний ревью Wave 1 (`@4812c43..@41428ab`)

Для быстрой передачи другой модели — точечные правки, которые стоит закрыть перед/вместе с Wave 2:

- [ ] **[Bug / Высокий] `JitteredRtcpReportInterceptor` (`anet-common/src/wrtc/peer.rs:1475-1489`):**
  - Устранить busy-loop в `poll_timeout`/`handle_timeout`, не передавать timestamp из будущего (`d.max(now)`) в `self.inner.handle_timeout(...)`, не перевзводить `self.next_due` при `self.inner.poll_timeout() == None`, расширить тест `test_jittered_rtcp_report_interceptor_bounds`.
- [ ] **[Bug / Средний] `turns_lazy_proxy` и `has_turn` (`anet-common/src/wrtc/peer.rs:1557-1595, 1668-1725`):**
  - Не выставлять `has_turn = true` оптимистично до успешного `spawn_turns_udp_proxy`; при `turns_proxy_priority = true` уточнить/задокументировать, что `Tier 2` всё равно стартует первым.
- [x] **[Perf / Надёжность / Средний] Бюджет `h2_decoy_timeout_secs` (`anet-client-core/src/transport/websocket.rs:472-490`):**
  - Закрыто в `@4ff7816`: общий `tokio::time::timeout(decoy_timeout, async { ... })` на `send_req.ready()` + `send_request` + `resp_fut`.
- [x] **[Correctness / Средний] `AhttpClientSlot::suppress_and_rebuild` (`anet-client-core/src/transport/ahttp.rs:205-211, 1122-1175` + `patches/reqwest-boring/src/connect.rs:1786`):**
  - Закрыто в `@4ff7816`: `slot_warmed[slot_idx].0` сбрасывается при пересборке `reqwest::Client`, в `patches/reqwest-boring/src/connect.rs:1786` используется `Ordering::Acquire`; общий `Arc<AtomicBool>` в пределах старого `Client` слота оставлен как компромисс (`reqwest` не даёт per-socket shutdown hook).
- [ ] **[Hardening / Низкий] Нормализация Ed25519 PKCS#8 `v2 -> v1` (`anet-common/src/wrtc/peer.rs:1303-1325`):**
  - Заменить поиск `.windows(...).position(...)` по всему буферу на строгую проверку заголовка/ASN.1-смещения.
- [ ] **[Процесс] Локальная проверка перед пушем:**
  - `4812c43` был запушен без компиляции (`[skip ci]` в `2f72069`, далее 4 фикс-коммита `a56155d..41428ab`). Для Wave 2 — прогонять `cargo test` локально или хотя бы не метить кодовые коммиты `[skip ci]`.
