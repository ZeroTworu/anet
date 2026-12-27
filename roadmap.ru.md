# Roadmap нереализованных задач ANet

> Актуально на ветку `dev/dtls`, HEAD `cc22edd` (от `master`/`480cde9`: Wave 1 маскировки `@4812c43..@41428ab`, стабилизация WRTC `@d8ff92a`, Wave 1 transport fixes & pacing `@4ff7816`/`@086115e`, Akamai HTTP/2 `SETTINGS` + `patches/h2` + `boring 5.7.2` `trust_anchors`/MTC `@b933253`/`@30c1988`/`@cec5d53`, форк `patches/rtc-dtls` + строгий DER PKCS#8 + тесты Wave 1 `@e75d5c6`, обновление зависимостей §2.5 `@5fb9c2e`/`@33b2d53`/`@b7c0886` + фиксы под `hybrid-array` `@075f2ad`/`@480cde9`, тесты crypto/auth `@d5e627f..@9846f5b`, миграция WRTC `0.22.0-alpha.2` `@296a588` и запись Chrome 159 `@609a50d`, живые сверки Chrome 159 / Firefox 162 26–27.12.2026, фикс `ahttp` `@cc22edd`).
> Выполненные пункты отмечены `[x]` с указанием точных коммитов и пометкой «рабочее дерево» для незакоммиченных изменений; частично закрытые — `[~]`; оставшиеся `[ ]` (апгрейд `boring` > `5.7.2`, живая проверка DTLS 1.3 — полузакрыто из-за отсутствия комнаты/стенда, Safari 27.2 — желательное, но недоступное для съёма направление) ожидают реализации. Живой WRTC-дамп whole-session на `NL` снят 26.12.2026 на новом IP (см. §3a и `wrtc.bugs.md` §19.4). Внутренний гибридный PQC-хендшейк ANet, перевод QUIC на `aws-lc-rs` и SSH-мимикрия OpenSSH 10.6p2 (§3) реализованы в рабочем дереве 26.12.2026; гибридный хендшейк проверен в локальной VM, VNC там же работает без доработок; временный живой SSH-стенд на `NL` пройден 27.12.2026 (§3a).
> В документ внесены замечания ревью по Wave 1 (`@4812c43..@e75d5c6`) — как inline под соответствующими пунктами, так и сводным чек-листом в §5.
> **Фактическая сверка 26–27.12.2026 (ветка `dev/dtls`, HEAD `cc22edd` + рабочее дерево):** сняты и обезличенно разобраны живые захваты Chrome `159.0.8154.112` и Firefox `162.0.1` — см. [`contrib/docs/chrome159_live_capture.ru.md`](contrib/docs/chrome159_live_capture.ru.md) и [`contrib/docs/firefox162_live_capture.ru.md`](contrib/docs/firefox162_live_capture.ru.md); `webrtc`/`rtc`/`rtc-dtls`/`rtc-turn` переведены на `0.22.0-alpha.2`, живой Chrome согласовал DTLS 1.2 fallback, TLS 1.3 + `X25519MLKEM768` и HTTP/2 без RFC 7540 `PRIORITY`; Firefox 162 согласовал TLS 1.3 (`0x1301`/`x25519` или `X25519MLKEM768`) и HTTP/2 без `SETTINGS 3/6` и без RFC 7540 `PRIORITY`. На сервере `NL` 27.12.2026 живым тестом подтверждены QUIC (handshake + туннель, `aws-lc-rs`) и временно включённый ANet SSH (`OpenSSH 10.6p2`, гибридный KEX, `publickey`-привратник, ASTP и туннель; после проверки исходные конфиг/бинарник возвращены, TCP `822` вновь обслуживает системный OpenSSH) — см. §3a. Живая проверка DTLS 1.3 в WebRTC — **полузакрыто** (нет подходящей комнаты/стенда); Safari 27.2 — желательное, но недоступное для съёма направление.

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
- [x] **[P2 / Стратегически] Миграция WebRTC на upstream `webrtc`/`rtc`/`rtc-dtls`/`rtc-turn` `0.22.0-alpha.2` (DTLS 1.3 + `X25519MLKEM768`, рабочее дерево `dev/dtls`)**:
  - `Cargo.toml`/`Cargo.lock`, `patches/rtc-dtls`, `patches/rtc-turn` и `anet-common/src/wrtc/peer.rs` переведены на API `0.22.0-alpha.2`; локальный SNI-фикс перенесён в `patches/rtc-dtls` (тест `test_insecure_skip_verify_omits_default_localhost_sni`), `ANET_RTC_TURN_PATCHED` и патчи `rtc-turn` сохранены (включая повтор ChannelBind после таймаута и пропуск non-public `CreatePermission`).
  - `rtc-dtls 0.22` включает DTLS 1.3 с fallback на 1.2 и `X25519MLKEM768`; `webrtc::SettingEngineBuilder` получил `with_dtls_version_range`/`with_dtls_named_curves`; статистика `tls_version` различает `FEFC`/`FEFD`.
  - Проверка: `cargo test --manifest-path patches/rtc-dtls/Cargo.toml` (lib `347 passed` + интеграционные `certificate_chains`/`client_flight_verified_once`/`completed_handshake`/`crypto_only_in_rtc_crypto`/`dtls12_wire`/`dtls13`/`retransmission_timer`/`rsa_pss`/`srtp_profile_selection`; 5 `openssl_dtls13` ignored), `patches/rtc-turn` `176+1 passed`, `cargo test -p anet-common wrtc` (`11 passed`), `cargo check --workspace --exclude anet-ebpf --all-targets` — успешно.
  - Живой захват Chrome 159 (26.12.2026): Chrome предложил `DTLS 1.3 (0xfefc) + DTLS 1.2 (0xfefd)` и `X25519MLKEM768 + x25519`, но сервер ktalk выбрал **DTLS 1.2 + `x25519`** + `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256 (0xc02b)` и запросил клиентский сертификат (`CN=WebRTC`, ECDSA P-256) — fallback подтверждён; отчёт [`contrib/docs/chrome159_live_capture.ru.md`](contrib/docs/chrome159_live_capture.ru.md).
- [~] **[P2] Живая проверка DTLS 1.3 + `X25519MLKEM768` в WebRTC** *(полузакрыто)*:
  - Живой peer ktalk остаётся на DTLS 1.2/`x25519`; нужен отдельный минимальный WebRTC-тест/стенд на `rtc-dtls 0.22` с сервером, поддерживающим DTLS 1.3 и `X25519MLKEM768` (проверить согласование `0xfefc`, гибридный `key_share`, статистику `tls_version = FEFC` и `X25519MLKEM768` в `with_dtls_named_curves`).
  - *Статус:* `rtc-dtls 0.22` и unit/интеграционные тесты DTLS 1.3 готовы, fallback Chrome 159 → DTLS 1.2 подтверждён живым захватом 26.12.2026; **живая проверка на peer с DTLS 1.3 не закрыта — нет подходящей комнаты/стенда** (в живом захвате Firefox 162 27.12.2026 DTLS/WebRTC-трафика также не было).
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
  - Профильные дефолты на проводе: Chrome `1:65536, 2:0, 4:6291456, 6:262144` (без `3` и `5`), Firefox `1:65536, 2:0, 4:131072, 5:16384` (без `3` и `6`; подтверждено живым Firefox 162 27.12.2026, `h2_max_header_list_size = 0`) (+ переопределения в `[[browser_profiles]]` и `[ahttp]`).
- [x] **[P1] Порядок псевдозаголовков и обычных HTTP/2-заголовков** (`@4812c43`, `@b933253`, `@30c1988`, `@cec5d53`, `patches/h2`, `patches/reqwest-boring`, `anet-common/src/http_help.rs`, `ahttp.rs`, `websocket.rs`):
  - Выполнено в `@4812c43` (`http_help.rs` + `[[browser_profiles]]`): `send_pragma_no_cache = false` и `priority_header` (`"u=1, i"` для Chrome/Firefox, опционально `None`); для HTTP/1.1 WebSocket Upgrade `Pragma: no-cache` сохранён.
  - Выполнено в `@b933253` / `@30c1988` в локальном форке `patches/h2` (`h2 0.4.20` + `[patch.crates-io]`): добавлены `PseudoHeaderOrder` (`m,a,s,p` Chrome / `m,p,a,s` Firefox), `HeaderOrder` с сохранением заданного порядка обычных заголовков при HPACK-кодировании (per-client и per-request overrides через `http::Extensions`), прокинутые через `reqwest-boring`, `BrowserProfile::build_reqwest_builder`, `build_h2_decoy_get_request`, `build_h2_ws_request` и `websocket.rs`.
- [x] **[P1] Убрать детерминированный `20.000s` H2 `PING` в простое (`anet-client-core/src/config.rs`, `ahttp.rs`)** (`@4812c43`):
  - Дефолт `[ahttp].http2_keep_alive_while_idle` изменён с `true` на `false` (и в `contrib/config/client.toml` / `contrib/client_template.toml`) — H2 `PING` больше не уходит каждые `20s` на простаивающем соединении.
- [x] **[P2] Разрывы и таймауты TLS без лишнего `close_notify` (`anet-client-core/src/transport/ahttp.rs`, `websocket.rs`)** (`@4812c43`, `@4ff7816`, `patches/reqwest-boring`, `anet-common/src/boring_tls.rs`):
  - Реализованы `AbortableTlsStream` и `.tls_suppress_close_notify_flag(Arc<AtomicBool>)` на уровне сокета; при принудительном сбросе/таймауте/разрыве `close_notify` подавляется (управляется через `[ahttp].close_notify_on_forced_close = false` и `[websocket].close_notify_on_forced_close = false`), при штатной ротации `Rotated`/`TunnelClosed` сохраняется чистое закрытие.
  - **Замечания ревью (`ahttp.rs:205-211, 1122-1175`, `patches/reqwest-boring/src/connect.rs:1786`, приоритет средний):**
    1. **Общий флаг на весь `Client`:** задокументированный компромисс уровня пула (`reqwest` не предоставляет per-socket shutdown hook в `AhttpClientSlot`; слот сразу пересобирается со свежим флагом).
    2. **Прогрев не сбрасывается после пересборки:** *[Закрыто в `@4ff7816`]* — `suppress_and_rebuild` возвращает `bool`, и все вызовы в `ahttp.rs` сбрасывают `slot_warmed[slot_idx].0`.
    3. **Мелочь по memory ordering:** *[Закрыто в `@4ff7816`]* — в `patches/reqwest-boring/src/connect.rs:1786` чтение флага приведено к `Ordering::Acquire`.
- [x] **Живая сверка Chrome 159.0.8154.112** (`26.12.2026`, ветка `dev/dtls`, [`contrib/docs/chrome159_live_capture.ru.md`](contrib/docs/chrome159_live_capture.ru.md)):
  - **TLS:** везде согласован TLS 1.3 + `TLS_AES_256_GCM_SHA384 (0x1302)` + `X25519MLKEM768` (`key_share` 1120 байт); JA4 `h2` `t13d1517h2_8daaf6152771_cb7bf5808d99`, JA4 h1 `t13d1517h1_8daaf6152771_c4a234726a38`; расширения включают `ALPS 0x44cd`, `compress_certificate 0x001b` (Brotli, len 3), `ech_grease 0xfe0d`, `extended_master_secret`, OCSP/SCT/ticket; на одном `h2`-потоке — возобновление с `pre_shared_key (0x0029)` (`t13d1518h2_...`).
  - **Расхождения профиля:** Chrome 159 по умолчанию шлёт `trust_anchors (0xca34)` с данными (len 186) и `mldsa44/mldsa65/mldsa87 (0x0904/0x0905/0x0906)` в `signature_algorithms`; `priority`-заголовок вариативен (`u=1`, `u=1, i`, `i`, `u=0`, `u=0, i`, `u=2`, `u=4`, `u=4, i`). В ANet `trust_anchors` по-прежнему `false`/пустой, `mldsa*` не добавлены в `CHROME_SIGALGS`, `priority_header` зафиксирован как `"u=1, i"` — требуется отдельное решение об обновлении профиля.
  - **HTTP/2:** клиентские `SETTINGS` `1:65536, 2:0, 4:6291456, 6:262144` (без `3`/`5`) совпали с профилем; порядок `m,a,s,p` совпал; **кадров RFC 7540 `PRIORITY` (type 2) нет** — Chrome ограничивается RFC 9218 `priority`, патч `h2` под `stream_dep` не нужен; наблюдались 2 клиентских `PING` с 8-байтовым счётчиком и серверный `GOAWAY` (`NO_ERROR`), фиксированного 20-секундного `PING` нет.
  - **DTLS:** единственный поток — Chrome предложил DTLS 1.3/1.2 + `X25519MLKEM768`/`x25519`, сервер выбрал DTLS 1.2 + `x25519`; клиентский сертификат `CN=WebRTC` ECDSA P-256; JA4 `dd2i140900_fa23b50283d1_01b4b87481e4`.
  - **WebSocket:** оба соединения — HTTP/1.1 Upgrade поверх TLS `http/1.1`; порядок заголовков совпал с `ws_headers_order`; `permessage-deflate; client_max_window_bits`; клиент не инициирует Ping, отвечает Pong на серверный Ping; Close `0x03e9` (`1001`); для XMPP согласован `Sec-WebSocket-Protocol: xmpp`.
- [x] **Живая сверка Firefox `162.0.1`** (`27.12.2026`, ветка `dev/dtls`, [`contrib/docs/firefox162_live_capture.ru.md`](contrib/docs/firefox162_live_capture.ru.md)):
  - **TLS:** ClientHello — 15 шифров (TLS 1.3 `1301,1303,1302`; TLS 1.2 `c02b,c02f,cca9,cca8,c02c,c030,c013,c014,009c,009d,002f,0035`) без GREASE, 5 groups (`X25519MLKEM768`, `x25519`, `secp256r1/384/521`), 3 `key_share` (1216/32/65 Б), 11 sigalgs без `mldsa*`; расширения включают `delegated_credentials (0x0022)`, `record_size_limit (0x001c, 16385)`, `compress_certificate (zlib/brotli/zstd)`, `ech_grease (0xfe0d, Outer ClientHello 240 Б)`, `alps_h2=false`, без `trust_anchors`; JA4 `h2` `t13d1517h2_8daaf6152771_3cbfd9057e0d`, JA3 `9d42e90b0225e779f03141ddcd699df2`; согласован TLS 1.3 с `0x1301`/`0x1302` и `X25519MLKEM768` либо классическим `x25519`.
  - **HTTP/2:** клиентские `SETTINGS` `1:65536, 2:0, 4:131072, 5:16384` (без `3` и `6`), порядок `m,p,a,s`, `te: trailers` на всех запросах, `sec-ch-ua*` отсутствуют; **0 кадров RFC 7540 `PRIORITY`** (приоритеты — флаг Priority в `HEADERS`, `dependency=0`, `Exclusive=False`, веса `11/12/21/22/41`, и вариативный RFC 9218 `priority`: `u=0, i`, `u=4`, `u=4, i`, `u=5, i`, `u=6`); порядок заголовков `fetch()`/preflight контекстно-зависим и не сводится к одному фиксированному списку.
  - **Расхождения профиля:** Firefox 162 шлёт `delegated_credentials (0x0022)` и `record_size_limit (0x001c)`, явной поддержки/конфигурации в ANet пока нет; `te: trailers` и контекстный `h2_headers_order` требуют отдельного решения. Остальное (шифры, curves, `key_share`, sigalgs, ECH GREASE, `compress_certificate`, `alps_h2=false`, `h2_max_header_list_size=0`, отсутствие `SETTINGS 6`) совпало с профилем.
  - **DTLS/WebRTC:** DTLS-трафика в захватах не было.
- [ ] **Живая сверка Safari 27.2** *(желательное направление, недоступно для съёма)*:
  - Нужны `tshark`-дампы `ClientHello` и HTTP/2 Safari 27.2 (`JA3/JA4`, ciphers/curves/sigalgs/расширения, `SETTINGS`, порядок заголовков) для сверки профиля.
  - *Блокер:* нет macOS/iOS и устройства с Safari 27.2 — **достать его негде**. Chrome 159 и Firefox 162 уже сверены (26–27.12.2026).
- [ ] **Апгрейд `boring` / `boring-sys` под срез 2027** (сейчас `5.7.2`, выровнено в `@b933253`):
  - Выровнены манифесты `Cargo.toml` и `patches/reqwest-boring/Cargo.toml` (`5.6.1` → `5.7.2`, включена фича `mldsa` в корневом `Cargo.toml`), проверена совместимость API с `boring-5.7.2` по исходникам; сам апгрейд выше `5.7.2` отложен до выхода следующей версии крейта под срез 2027 *(блокер: публикация нового `boring` > `5.7.2`; Chrome 159 и Firefox 162 уже сверены 26–27.12.2026, Safari 27.2 недоступен для съёма)*.
- [x] **Поддержка расширения `TLSEXT_TYPE_trust_anchors` (`0xca34`)** (`@b933253`, `@cec5d53`, `anet-common/src/{config,boring_tls}.rs`, `[[browser_profiles]]`):
  - Добавлены поля конфигурации `trust_anchors: Option<bool>` и `trust_anchor_ids: Vec<String>` (relative OID или `hex:`/`0x`), прокинутые в `SslContextBuilder::set_requested_trust_anchors*` и покрытые тестом ClientHello-дампов.
  - Дефолтный `trust_anchors` для Chrome оставлен `false` / пустые ID. Живой Chrome 159.0.8154.112 (26.12.2026) подтвердил, что браузер шлёт `trust_anchors (0xca34)` с полезной нагрузкой (длина 186 байт) по умолчанию; зашитие/подбор `trust_anchor_ids` в профиль ANet остаётся отдельной задачей (см. [`chrome159_live_capture.ru.md`](contrib/docs/chrome159_live_capture.ru.md)).
- [x] **Готовность верификатора сертификатов к MTC / ML-DSA** (`@b933253`, `@cec5d53`, `Cargo.toml`, `anet-common/src/{config,boring_tls,http_help}.rs`, `[stealth].verify_mtc_certs = true`):
  - Включена фича `mldsa` на `boring 5.7.2`, в `X509StoreBuilder` устанавливается флаг `X509_V_FLAG_USE_MTC_DRAFT_PLANTS_07` при `verify_mtc_certs = true`, добавлен юнит-тест верификации флага и `boring::mldsa` sign/verify.
  - Живой Chrome 159.0.8154.112 (26.12.2026) подтвердил наличие `mldsa44:mldsa65:mldsa87` (`0x0904/0x0905/0x0906`) в ClientHello `signature_algorithms`; в дефолтный `CHROME_SIGALGS` ANet эти алгоритмы ещё не добавлены — требуется отдельное обновление профиля (см. [`chrome159_live_capture.ru.md`](contrib/docs/chrome159_live_capture.ru.md)).
- [x] **[Config / Эксплуатация] Контроль `tls_frag_enabled = false` на белых доменах** (`@b933253`, `@cec5d53`, `*.ktalk.ru`, `*.ktalk.host`): дефолт в коде `false`, добавлено явное предупреждение в `contrib/config/client.toml` и `contrib/client_template.toml`.

---

## 2.5. Плановое обновление зависимостей перед PQC (выполнено, перенесено из `update.modules.md`)

> **Связь с §3 (PQC):** **Шаги 1–3 выполнены** (`@5fb9c2e`, `@33b2d53`, `@b7c0886`; доводка под `hybrid-array` — `@075f2ad`, `@480cde9`): крейты `anet-*` переведены на единую ветку (`rand 0.10.5` / `rand_core 0.10`, `sha2 0.11.3` / `digest 0.11`, `ed25519-dalek 3.0.0`, `curve25519-dalek 5`, `x25519-dalek 3.0.0`, `aead 0.6.1`, `aes-gcm 0.11.1`, `chacha20poly1305 0.11.0`, `getrandom 0.4`), что позволяет напрямую подключить единую экосистему `ml-kem 0.3` + `hkdf 0.13` поверх `digest ^0.11` / `rand_core ^0.10` / `getrandom ^0.4` для гибридного хендшейка ANet (`§3`). **Шаг 2** (`russh 0.66.2`) закрывает 6 CVE/GHSA и приносит актуальные KEX-константы без breaking changes `0.67.x` (`§3` SSH-мимикрия). **Шаг 1** (`base64 0.23.1`) изолирован и выровнен с `patches/reqwest-boring`. Перевод QUIC `rustls`/`quinn` с `ring` на `aws-lc-rs` (`§3`) от этого раздела не зависит.
>
> **Правила безопасности границ плана:**
> - Все версии, фичи и места использования сверены с репозиторием `ZeroTworu/anet` и метаданными `crates.io` (декабрь 2026).
> - В `webrtc`/`rtc` и локальные патчи (`patches/rtc-turn`, `patches/reqwest-boring`, `patches/h2`, `patches/rtc-dtls`) в рамках этого плана **не лезем**. При обновлении `Cargo.lock` обязательно учитывать CI-команду `cargo update -p rtc-turn -p reqwest-boring -p h2 -p rtc-dtls` (см. `.github/workflows/build-components.yaml`); в `@671ff30` патч-крейты исключены из корневого workspace (`exclude = [...]`) для standalone-тестов `rtc-dtls`.
> - Перед выполнением шагов проверить актуальное состояние `Cargo.toml` в своей ветке.

- [x] **Шаг 1:** Обновление `base64` (`0.22.1` → `0.23.1`, изолированный шаг) — выполнено в `@5fb9c2e` (`Cargo.toml` + `anet-common/Cargo.toml` переведён на `{ workspace = true }`).
- [x] **Шаг 2:** Обновление `russh` (`0.65.0` → `0.66.2`, изолированный шаг + закрытие `GHSA-*`) — выполнено в `@33b2d53` (с сохранением `default-features`).
- [x] **Шаг 3:** Атомарная миграция крипто-связки (`rand`, `sha2`, `x25519-dalek`, `ed25519-dalek`, `aead`, `aes-gcm`, `chacha20poly1305`) + чистка хардкодов в `anet-common` / `anet-server` — выполнено в `@b7c0886`; доводка под `hybrid-array`: `@075f2ad` (`(&*tag_bytes).try_into()` в `anet-common/src/encryption.rs`) и `@480cde9` (`hex_encode` для SHA-256 ETag в `anet-auth/src/api/compiled_rules.rs`).
- [x] **Сопутствующие тесты crypto/auth:** `@d5e627f` (baseline unit/e2e: `anet-auth/src/{crypto,keygen}.rs`, `anet-client-core/src/auth.rs`, `anet-common/src/{crypto_utils,encryption,http_help}.rs`, `anet-keygen/src/main.rs`, `anet-server/src/{auth_handler,utils}.rs`), `@9bafdc1` (классификация transient deny при пустом `auth_servers`), `@3579de0` (HTTP `AuthProvider`, socket/stream-каналы, replay/идентификация resume-хайджека и конкурентные хендшейки, jitter-мост), `@4da7ece` (сборка 2-байтных UDP-фрагментов в DTLS loopback-тесте), `@9846f5b` (удалены нерабочий мок HTTP `AuthProvider` и избыточный UDP/DTLS loopback-тест).

### 2.5.1. Целевой список обновлений

| Крейт | Текущая версия | Целевая версия | Группа | MSRV |
|---|---:|---:|---|---|
| `base64` | `0.22.1` (+ хардкод в `anet-common`) | `0.23.1` | Шаг 1 (изолированный) | 1.71 |
| `russh` | `0.65.0` | `0.66.2` | Шаг 2 (изолированный) | **1.89** |
| `sha2` | `0.10.9` (+ `"0.10"` в `anet-server`) | `0.11.3` | Шаг 3 (крипто-связка) | 1.88 |
| `x25519-dalek` | `2.0.1` (`["static_secrets"]`) | `3.0.0` | Шаг 3 (крипто-связка) | 1.85 |
| `ed25519-dalek` | `2.1.1` (`["std", "rand_core"]`) | `3.0.0` (`["alloc", "rand_core"]`) | Шаг 3 (крипто-связка) | 1.85 |
| `rand` | `0.8` (`["std"]`) | `0.10.5` | Шаг 3 (крипто-связка) | 1.85 |
| `aead` | `0.5.2` (`["getrandom"]`, только в `anet-common`) | `0.6.1` (`["getrandom"]`) | Шаг 3 (крипто-связка) | 1.85 |
| `aes-gcm` | `0.10.3` (только в `anet-common`) | `0.11.1` | Шаг 3 (крипто-связка) | 1.85 |
| `chacha20poly1305` | `0.10.1` | `0.11.0` | Шаг 3 (крипто-связка) | 1.85 |

**Минимальная версия Rust для сборки после обновления:** `>= 1.89` (требование `russh 0.66.2`). В CI везде используется `toolchain: "stable"`, локальный тулчейн тоже должен быть не ниже `1.89`.

**Статус:** все 9 целевых крейтов закреплены в `[workspace.dependencies]` и перенесены в коде (`@5fb9c2e`, `@33b2d53`, `@b7c0886`, `@075f2ad`, `@480cde9`); старые версии в `Cargo.lock` остаются только у транзитивных зависимостей внешних крейтов (`webrtc`/`rtc` и др.).

### 2.5.2. Ключевые архитектурные рассуждения (почему именно так)

#### A. Почему Шаг 3 нужно делать атомарно, а не по одному крейту
Зависимости в Шаге 3 жёстко связаны общими трейтами и типами (`rand_core`, `digest`, `signature`, `aead`, `hybrid-array`):

1. `rand 0.10.5` реэкспортирует `rand_core ^0.10.0` (и `getrandom ^0.4.0`).
2. `x25519-dalek 3.0.0` требует `rand_core ^0.10` (`curve25519-dalek ^5.0.0`).
3. `ed25519-dalek 3.0.0` требует `sha2 ^0.11`, `curve25519-dalek ^5.0.0`, `signature ^3`, опционально `rand_core ^0.10`.
4. `sha2 0.11.3` переехал на `digest ^0.11` (с `hybrid-array` вместо `generic-array 0.14`).
5. `aead 0.6.1` (`features = ["getrandom"]`) переехал на `crypto-common 0.2` (`hybrid-array`) и `rand_core ^0.10` (`common/rand_core`).
6. `chacha20poly1305 0.11.0` и `aes-gcm 0.11.1` оба требуют `aead ^0.6` и `cipher ^0.5`.

**Следствие:**
- Если обновить только `rand` до `0.10`, отвалятся `x25519-dalek 2.0` и `ed25519-dalek 2.1` (они ждут `rand_core 0.6` из `rand 0.8`).
- Если обновить только `ed25519-dalek 3.0`, он потребует `rand_core 0.10` и `sha2 0.11`.
- Если обновить только `chacha20poly1305 0.11`, он потребует `aead 0.6`, а `anet-common` одновременно тянет `aead 0.5.2` и `aes-gcm 0.10.3`.

Поэтому вся крипто-связка Шага 3 обновляется **одним согласованным этапом**.

#### B. Схлопывание крипто-дубликатов в `Cargo.lock`
Прямо сейчас `russh 0.65.0` внутри себя **уже** сидит на новой ветке (`rand ^0.10`, `rand_core ^0.10`, `sha2 ^0.11`, `ed25519-dalek ^3`, `curve25519-dalek ^5`, `getrandom ^0.4`), в то время как сам `anet` сидит на старой (`rand 0.8`, `sha2 0.10`, `ed25519-dalek 2.1`, `x25519-dalek 2.0`).
Обновление Шага 3 убирает двойную криптографию между `russh` и крейтами `anet-*` и унифицирует версии по всему дереву зависимостей.

#### C. Чистка захардкоженных версий в подкрейтах
Сейчас в `Cargo.toml` подкрейтов есть обходы `[workspace.dependencies]`:
- `anet-common/Cargo.toml`:
  - `aes-gcm = "0.10.3"` (нет в `[workspace.dependencies]`)
  - `aead = { version = "0.5.2", features = ["getrandom"] }` (нет в `[workspace.dependencies]`)
  - `base64 = "0.22.1"` (хотя в корне `base64` уже объявлен в `[workspace.dependencies]`)
- `anet-server/Cargo.toml`:
  - `sha2 = "0.10"` (хотя в корне `sha2` уже объявлен в `[workspace.dependencies]`)

Вынести `aes-gcm` и `aead` в корневой `[workspace.dependencies]`, а в `anet-common/Cargo.toml` и `anet-server/Cargo.toml` везде прописать `{ workspace = true }`.

#### D. Что НЕ обновлять в этой задаче
- **`russh 0.67.x`** — пропускаем сознательно (см. Шаг 2 ниже).
- **`webrtc` / `rtc` / `patches/rtc-turn` / `patches/rtc-dtls` / `patches/h2`** — отдельные треки (DTLS 1.3 и стабильность под `iperf3` / `SendError` при смерти `PeerConnectionDriver`).
- **Криптопровайдер `russh` (`aws-lc-rs` -> `ring`)** — не менять одновременно с бампами версий, чтобы не смешивать риски C-линковки на musl/Windows/Android.

### 2.5.3. Пошаговый план миграции

#### Шаг 1. Обновление `base64`: `0.22.1` → `0.23.1` — выполнено в `@5fb9c2e`

**Зачем отдельно:** API для `Engine`, `prelude::*`, `STANDARD`, `URL_SAFE_NO_PAD` не ломается; заодно `patches/reqwest-boring/Cargo.toml` уже использует `base64 = "0.23"` — версии сойдутся в одну `0.23.1`.

**Изменения в манифестах:**
1. `Cargo.toml` (`[workspace.dependencies]`):
   ```toml
   base64 = "0.23.1"
   ```
2. `anet-common/Cargo.toml`: заменить `base64 = "0.22.1"` на:
   ```toml
   base64 = { workspace = true }
   ```

**Что изменилось в `base64 0.23.1` (риски):**
- Добавлены SIMD-движки за default-on фичей `simd-unsafe` (`AVX2` на `x86_64`, `NEON` на `aarch64` с runtime-детектом и fallback на `GeneralPurpose`). Для desktop/server/Android NDK это безопасно; при нестандартной cross/`no_std`-сборке иметь в виду `default-features = false, features = ["std"]`.
- `DecodeError::InvalidLastSymbol` уточняет вывод декодированного символа (если в тестах матчится точная строка ошибки — проверить `cargo test`).
- В `0.23.1` исправлена сборка тестов на non-SIMD архитектурах.

**Проверка Шага 1:**
```bash
cargo update -p base64
cargo test --package anet-common --package anet-filter-core --package anet-client-core --package anet-client-cli --package anet-server --package anet-auth --package anet-keygen --package anet-ebpf-common
```

#### Шаг 2. Обновление `russh`: `0.65.0` → `0.66.2` — выполнено в `@33b2d53`

**Почему именно `0.66.2`, а не `0.67.1`:**
- В `0.65.1..0.65.4` закрыты security-баги:
  - `GHSA-7qgr-cjxw-6vjf` (принятие `CHANNEL_OPEN_CONFIRMATION`/`FAILURE` для неожиданных каналов),
  - `GHSA-m6v5-wqxv-mffh` (вызовы `Handler` после `channel_close`),
  - `GHSA-ppq4-8rhp-9xrq` (неограниченный рост очереди `Reply`),
  - `GHSA-66vf-xq4p-pg7q` (несоответствие алгоритма host key/signature согласованному `Preferred::key`),
  - `GHSA-9264-jvgf-6w2f` (вызов `kex_done` до верификации host key),
  - `GHSA-xm3f-jwj9-3x8m` (инъекция аргументов в `ProxyCommand` в `russh-config`).
- В `0.66.0..0.66.2` опциональные алгоритмы вынесены в crate features, `russh` перестал включать `tokio/rt-multi-thread`, исправлена проверка конца zlib-потока внутри пакета (`#855`), а `0.66.2` перешёл с `ssh-key = "=0.7.0-rc.11"` на стабильный `ssh-key = "^0.7"` и `ssh-encoding = "^0.4.1"`.
- В `0.67.1` есть крупные поведенческие breaking changes:
  - refill receive window только по мере чтения `Channel` (риск stall при изменении логики чтения),
  - изменение семантики `channel_buffer_size`,
  - `client::Handler::check_server_key` вызывается только на первом KEX, на rekey добавлен `check_server_key_rekey`,
  - новый лимит `max_channels` (default 1024),
  - отказ от `server_channel_open_*` по умолчанию.
  Это нужно выносить в отдельную задачу с живым тестированием SSH-туннеля.

**Изменение в манифесте (`Cargo.toml`):**
```toml
russh = "0.66.2"
```

**Что проверить в коде (места использования `russh`):**
1. `anet-common/src/ssh_stealth.rs`:
   - `use russh::keys::ssh_key::private::Ed25519Keypair;`
   - `use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};`
   - `use russh::{cipher, compression, kex, mac, Preferred};`
   - `OPENSSH_CLIENT_KEX_ORDER` / `OPENSSH_SERVER_KEX_ORDER` используют `ECDH_SHA2_NISTP*`, `DH_GEX_SHA256`, `DH_G14/16/18_SHA*`, шифры AES-GCM/CTR/CBC, MAC HMAC-SHA1/SHA2. В `russh 0.66.2` `default` features включают `cipher-aes-cbc`, `cipher-aes-ctr`, `cipher-aes-gcm`, `kex-dh`, `kex-ecdh`, `kex-mlkem`, `kex-mlkem-nistp`, `key-ecdsa`, `key-mldsa`, `key-rsa`, `key-encryption`, `hash-sha1`. **НЕ отключать `default-features` у `russh`**, иначе константы в `ssh_stealth.rs` пропадут.
2. `anet-common/src/probe_nodes.rs`:
   - `russh::client::{connect_stream, Config, Handler}`, `russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate}`, `russh::{Disconnect, Error, SshId}`.
3. `anet-client-core/src/transport/ssh.rs`:
   - `russh::client::{connect_stream, Config as RusshClientConfig, Handle as RusshHandle, Handler}`, `PrivateKeyWithHashAlg`, `PublicKeyOrCertificate`, `SshId`.
   - В `Cargo.toml` у `tokio` задано `features = ["full"]`, поэтому удаление `rt-multi-thread` из `russh 0.66.0` нас не заденет.
4. `anet-server/src/servers/ssh.rs`:
   - `russh::keys::{load_secret_key, PublicKey}`, `russh::server::{run_stream, Auth, ChannelOpenHandle, Config as RusshServerConfig, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey}`, `russh::{Channel, ChannelId, MethodKind, MethodSet, SshId}`.

**На что обратить внимание при кросс-сборке:**
- `russh 0.66.2` (как и `0.65.0`) по умолчанию включает фичу `aws-lc-rs`. Проверить `x86_64-unknown-linux-musl`, Windows и Android NDK сборки.

**Проверка Шага 2:**
```bash
cargo update -p russh
cargo test --package anet-common --package anet-client-core --package anet-server
```

#### Шаг 3. Атомарная миграция крипто-связки — выполнено в `@b7c0886` (+ фиксы `@075f2ad`, `@480cde9`)

Затрагивает 7 крейтов: `rand`, `sha2`, `x25519-dalek`, `ed25519-dalek`, `aead`, `aes-gcm`, `chacha20poly1305`.

##### 3.1. Правки `Cargo.toml`

1. `Cargo.toml` (`[workspace.dependencies]`):
   ```toml
   rand = "0.10.5"
   chacha20poly1305 = "0.11.0"
   aes-gcm = "0.11.1"
   aead = { version = "0.6.1", features = ["getrandom"] }
   x25519-dalek = { version = "3.0.0", features = ["static_secrets"] }
   ed25519-dalek = { version = "3.0.0", features = ["alloc", "rand_core"] }
   sha2 = "0.11.3"
   ```
   > **Критическая ловушка:** в `ed25519-dalek 3.0.0` **нет фичи `"std"`** (доступны `alloc`, `rand_core`, `pkcs8`, `pem`, `digest`, `fast`, `zeroize`, `batch`, `serde`, `hazmat`, `legacy_compatibility`). Если оставить `"std"`, Cargo сразу упадёт на этапе резолва.
   > У `rand 0.10.5` в `default` features уже входят `["std", "std_rng", "sys_rng", "thread_rng"]`.

2. `anet-common/Cargo.toml`:
   ```toml
   aes-gcm = { workspace = true }
   aead = { workspace = true }
   ```
   (вместо `"0.10.3"` и `"0.5.2"`).

3. `anet-server/Cargo.toml`:
   ```toml
   sha2 = { workspace = true }
   ```
   (вместо `"0.10"`).

##### 3.2. Breaking changes и точные рецепты миграции в коде

###### A) `rand 0.8` → `0.10.5` (включая изменения `0.9` и `0.10`)

Основные изменения API:
1. **`rand::thread_rng()` удалён → `rand::rng()`** (возвращает `ThreadRng`, реализующий `Rng + CryptoRng + RngExt`).
2. **`rand::rngs::OsRng` переименован в `rand::rngs::SysRng`** (экспорт из `getrandom::SysRng`).
   - **Важно:** `SysRng` реализует `TryRng + TryCryptoRng`, но **НЕ реализует `Rng`/`RngExt`/`CryptoRng`** напрямую (`try_fill_bytes` возвращает `Result<(), SysError>`).
   - Для infallible `Rng` / `RngExt` / `CryptoRng`:
     - Прямой системный CSPRNG:
       ```rust
       use rand::rand_core::UnwrapErr;
       use rand::rngs::SysRng;
       let mut rng = UnwrapErr(SysRng); // impl Rng + CryptoRng + RngExt
       ```
       Либо разовое заполнение байтов: `SysRng.try_fill_bytes(&mut buf).expect("SysRng failed")` (с `use rand::TryRng;`).
     - Быстрый поточный CSPRNG (`ChaCha12`, засеянный из `SysRng`): `rand::rng()` (или свободные функции `rand::random::<T>()`, `rand::random_range(lo..=hi)`, `rand::random_bool(p)`, `rand::fill(&mut buf)`).
   - **Рекомендация по безопасности и производительности для ANet:**
     - В крипто-критичных местах (генерация ключей Ed25519/X25519, криптографические nonce/префиксы/токены: `auth_handler.rs`, `auth.rs`, `probe_nodes.rs`, `utils.rs`, `anet-auth/*`, `anet-keygen/src/main.rs`, `updater.rs`, `servers/vnc.rs`) использовать `UnwrapErr(SysRng)` или `SysRng.try_fill_bytes(...)`.
     - В стелс-таймингах, паддингах, фрагментации и генерации имён (`handshake_fragmentation.rs`, `ssh_stealth.rs`, `udp_finalmask.rs`, `config.rs`, `websocket.rs`, `ahttp.rs`, `boring_tls.rs`, `padding_utils.rs`, `http_help.rs`, `wrtc/*`) заменять `OsRng` / `thread_rng()` на `rand::rng()` или `rand::random_range(...)` — это криптостойкий `ChaCha12`, но без сисколла на каждый пакет.
3. **Переименование трейтов и методов:**
   - Старый `rand::Rng` → **`rand::RngExt`** (`.random()`, `.random_range()`, `.random_bool()`, `.fill()`).
   - Старый `rand::RngCore` → **`rand::Rng`** (`.next_u32()`, `.next_u64()`, `.fill_bytes()`).
   - `rng.r#gen::<T>()` / `rng.gen::<T>()` → **`rng.random::<T>()`** (не конфликтует с ключевым словом `gen` в Rust 2024).
   - `rng.gen_range(a..=b)` → **`rng.random_range(a..=b)`**.
   - `rng.gen_bool(p)` → **`rng.random_bool(p)`**.
4. **`StdRng::from_entropy()` удалён → `rand::make_rng::<StdRng>()`** (встроен в `rand 0.10`; альтернатива — `StdRng::from_rng(&mut UnwrapErr(SysRng))`).
   - Проверено: `StdRng` в коде **не клонируется** — удаление `Clone` у `StdRng` в `0.10.0` нас не ломает.
   - `StdRng::seed_from_u64(...)` в тестах остаётся в `SeedableRng`.
5. **Непрямой импорт `chacha20poly1305::aead::rand_core::RngCore` в `anet-server/src/utils.rs:3`:**
   - Удалить и импортировать напрямую `use rand::{Rng, TryRng};` + `use rand::rngs::SysRng;` (или `UnwrapErr(SysRng)`).

**Полный список файлов для правки под `rand 0.10.5`:**
- `anet-auth/src/api/api.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/api/user_auth.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/crypto.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/keygen.rs` (`OsRng`, `SigningKey::generate`)
- `anet-client-core/src/auth.rs` (`OsRng`, `Rng`, `RngCore`, `gen_range`, `StaticSecret::random_from_rng`)
- `anet-client-core/src/config.rs` (`OsRng.gen_range`)
- `anet-client-core/src/transport/ahttp.rs:165` (`rand::rngs::OsRng.gen_range`)
- `anet-client-core/src/transport/imap.rs` (`OsRng`, `RngCore`)
- `anet-client-core/src/transport/quic.rs` (`OsRng`, `Rng`)
- `anet-client-core/src/transport/ssh.rs` (`OsRng`, `StdRng::from_entropy`, `Rng`, `SeedableRng`)
- `anet-client-core/src/transport/vnc.rs` (`OsRng`, `StdRng::from_entropy`, `Rng`, `SeedableRng`)
- `anet-client-core/src/transport/websocket.rs` (`rand::rngs::OsRng.gen_range`, `.r#gen()`)
- `anet-client-core/src/transport/wrtc.rs` (`rand::random` — ок, проверить импорты)
- `anet-client-core/src/updater.rs` (`OsRng.fill_bytes`)
- `anet-common/src/boring_tls.rs` (`thread_rng().gen_range`)
- `anet-common/src/handshake_fragmentation.rs` (`OsRng.gen_range`)
- `anet-common/src/http_help.rs` (`thread_rng()`, `r#gen()`)
- `anet-common/src/imap_conn.rs` (`thread_rng().fill_bytes`, `RngCore`)
- `anet-common/src/jitter.rs` (`StdRng::from_entropy()`, `gen_range`)
- `anet-common/src/padding_utils.rs` (`thread_rng()`, `gen_range`)
- `anet-common/src/probe_nodes.rs` (`thread_rng().fill_bytes`, `OsRng.fill_bytes`, `StaticSecret::random_from_rng(OsRng)`)
- `anet-common/src/ssh_stealth.rs` (`OsRng.gen_range`)
- `anet-common/src/udp_finalmask.rs` (`OsRng.{fill_bytes, gen_range, gen_bool, next_u32}`)
- `anet-common/src/vnc.rs` (`Rng`, `gen_range`; тесты `StdRng::seed_from_u64` — ок)
- `anet-common/src/wrtc/colibri.rs`, `peer.rs` (`rand::random()` — ок)
- `anet-common/src/wrtc/providers/ktalk.rs` (`thread_rng()`, `gen_range`)
- `anet-common/src/wrtc/stealth.rs` (`thread_rng()`, `gen_range`, `fill`)
- `anet-common/src/wrtc/xmpp.rs` (`thread_rng()`, `r#gen()`, `rand::random()`)
- `anet-keygen/src/main.rs` (`OsRng`, `SigningKey::generate`)
- `anet-server/src/auth_handler.rs` (`OsRng.fill_bytes`, `StaticSecret::random_from_rng`, тесты `SigningKey::generate(&mut OsRng)`)
- `anet-server/src/config.rs` (`OsRng.gen_range`)
- `anet-server/src/servers/vnc.rs` (`OsRng.fill_bytes`, `StdRng::from_entropy()`, `gen_range`)
- `anet-server/src/servers/websocket.rs` (`OsRng.r#gen`)
- `anet-server/src/utils.rs` (`thread_rng()`, `OsRng`, `chacha20poly1305::aead::rand_core::RngCore`)

###### B) `x25519-dalek`: `2.0.1` → `3.0.0`

**Изменения API (проверено по `x25519-dalek-3.0.0/src/x25519.rs`):**
- `StaticSecret::random_from_rng` изменил сигнатуру:
  - Было (`2.0.1`): `pub fn random_from_rng<T: RngCore + CryptoRng>(mut csprng: T) -> Self` (по значению).
  - Стало (`3.0.0`): `pub fn random_from_rng<R: CryptoRng + ?Sized>(csprng: &mut R) -> Self` (по **`&mut R`**, и `CryptoRng` из `rand_core 0.10`, поэтому голый `SysRng` без `UnwrapErr` не пройдёт).
- Также в `3.0.0` появился `StaticSecret::random()` при включении фичи `"getrandom"` у `x25519-dalek` (внутри сам использует `SysRng`).

**Как менять в коде (`StaticSecret::random_from_rng(OsRng)`):**
- Вариант 1: `StaticSecret::random_from_rng(&mut UnwrapErr(SysRng))` (или `&mut rand::rng()` в тестах).
- Вариант 2: включить `x25519-dalek = { version = "3.0.0", features = ["static_secrets", "getrandom"] }` и вызывать `StaticSecret::random()`.

**Затронутые файлы:**
- `anet-server/src/auth_handler.rs:468`
- `anet-client-core/src/auth.rs:253`
- `anet-client-core/src/auth.rs:730` (тест)
- `anet-common/src/probe_nodes.rs:394`

###### C) `ed25519-dalek`: `2.1.1` → `3.0.0`

**Изменения API (проверено по `ed25519-dalek-3.0.0/src/signing.rs`):**
- `SigningKey::generate<R: CryptoRng + ?Sized>(csprng: &mut R) -> SigningKey` (из `rand_core 0.10`).
- `SigningKey::from_bytes`, `to_bytes`, `verifying_key`, `VerifyingKey::from_bytes`, `to_bytes`, `Signature::from_bytes`, `sign`, `verify` — сохраняются (в `anet-common/src/crypto_utils.rs` `signature.try_into()?` уже даёт `[u8; 64]`).
- `SigningKey::generate(&mut OsRng)` заменить на `SigningKey::generate(&mut UnwrapErr(SysRng))` (в тестах можно `&mut rand::rng()`).

**Затронутые файлы:**
- `anet-keygen/src/main.rs:27`
- `anet-auth/src/keygen.rs:13-14`
- `anet-server/src/auth_handler.rs` (тесты: строки 105, 106, 173, 174, 225, 226)
- Проверить компиляцией без изменений: `anet-common/src/crypto_utils.rs`, `anet-common/src/wrtc/colibri.rs`, `anet-client-core/src/auth.rs`, `anet-client-core/src/client.rs`, `anet-keygen/src/check_key.rs`, `anet-server/src/server.rs`, `anet-server/src/servers/imap.rs`, `anet-server/src/servers/wrtc.rs`.

###### D) `aead 0.6.1` + `aes-gcm 0.11.1` + `chacha20poly1305 0.11.0` + `sha2 0.11.3`

**Изменения API (проверено по `aead 0.6.1` и `hybrid-array`):**
1. Вся линейка переехала с `generic-array 0.14` на **`hybrid-array`** (`Array<u8, N>`).
2. В `hybrid-array` метод `Array::from_slice` **помечен `#[deprecated]`** (рекомендуется `TryFrom`!).
3. **Затронутый файл:** практически один — `anet-common/src/encryption.rs`:
   - `let key_generic: &Key<CryptoAlgorithm> = key.try_into().expect(...);` — продолжит работать через `TryFrom<&[u8]>`.
   - Заменить `Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes)` на `TryInto`:
     ```rust
     let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
         .try_into()
         .map_err(|_| EncryptionError::EncryptionFailed)?; // или DecryptionFailed в decrypt*
     ```
     (В `header_protection_mask`: `(&sample_tag[4..16]).try_into().expect("12-byte nonce")`).
   - Заменить `Tag::<CryptoAlgorithm>::from_slice(tag_bytes)` на:
     ```rust
     let tag: &Tag<CryptoAlgorithm> = tag_bytes
         .try_into()
         .map_err(|_| EncryptionError::DecryptionFailed)?;
     ```
   - Импорт `use aes_gcm::Key;` в `anet-common/src/encryption.rs:2` можно оставить (если `aes-gcm` остаётся ради возможного переключения `CryptoAlgorithm = Aes256Gcm`) или брать `Key` напрямую из `aead::Key` / `chacha20poly1305::Key`.
4. `sha2 0.11.3`:
   - `Sha256::new()`, `.update(...)`, `.finalize()` возвращают `Array<u8, U32>`, у которого сохраняется `.into() -> [u8; 32]` и индексация `&hash[..16]` (`Deref<Target = [u8]>`). Перекомпиляция затронутых файлов должна пройти без правок кода, но проверить warnings от `hybrid-array`.

### 2.5.4. Итоговый чеклист верификации после каждого шага и в конце

1. **Проверить дубликаты зависимостей** (особенно `rand`, `rand_core`, `sha2`, `ed25519-dalek`, `curve25519-dalek`, `aead`, `getrandom`):
   ```bash
   cargo tree -d -p anet-server -p anet-client-core -p anet-common
   ```
   Убедиться, что крейты `anet-*` больше не сидят на старой ветке (`rand 0.8` / `sha2 0.10` / `ed25519-dalek 2`). Остатки допустимы только от внешних транзитивных зависимостей (если их ещё тянут `webrtc`/`rtc` и др.).

2. **Прогнать полный набор тестов и сборок из CI (`.github/workflows/build-components.yaml`):**
   ```bash
   cargo update -p rtc-turn -p reqwest-boring -p h2 -p rtc-dtls
   cargo test --package anet-common --package anet-filter-core --package anet-client-core --package anet-client-cli --package anet-server --package anet-auth --package anet-keygen --package anet-ebpf-common
   cargo check --workspace --exclude anet-ebpf
   ```
   *(Если окружение позволяет — дополнительно проверить feature-флаги: `--package anet-client-cli --features per-app`, `--package anet-client-gui --features per-app`.)*

3. **Проверить чистоту перед коммитом:**
   ```bash
   git status
   ```
   - В `patches/rtc-turn`, `patches/reqwest-boring`, `patches/h2`, `patches/rtc-dtls` не должно быть нежелательных правок.
   - Коммитить по шагам (1 — `base64`, 2 — `russh`, 3 — крипто-связка), чтобы при любой регрессии легко откатиться точечно.
---

## 3. Постквантовая криптография (PQC) остальных транспортов и ядра ANet

Источник: `contrib/docs/fp_pqc_roadmap.draft.ru.md` (Этап D).

> **Статус предусловия:** крипто-миграция §2.5 завершена (`@b7c0886` + фиксы `@075f2ad`/`@480cde9`). Пункты QUIC и SSH закрыты в рабочем дереве `dev/dtls` 26.12.2026 (без коммита).

- [x] **QUIC (`quinn 0.11.11` + `rustls 0.23.31`)** *(рабочее дерево, 26.12.2026)*:
  - `rustls` переключён в workspace на `default-features = false` + `aws_lc_rs`, `std`, `tls12`, `logging`, `prefer-post-quantum`; `quinn` — на `rustls-aws-lc-rs` (вместо `ring`); `tokio-rustls` — на `aws_lc_rs`. В `anet-server/src/main.rs`, `anet-client-core/src/vpn.rs`, `anet-client-core/src/transport/quic.rs` и `anet-server/src/servers/quic.rs` явно используется `rustls::crypto::aws_lc_rs::default_provider()` (поддержка `X25519MLKEM768`).
  - Генерация серверных `quic_cert` / `quic_key` в `contrib/docs/anet.ru.md` переведена на **ECDSA P-384** (`secp384r1`) с запасным вариантом **RSA-3072**.
  - Проверка: `cargo check --workspace --exclude anet-ebpf --all-targets` — успешно (glibc); release-сборка `anet-server` + `anet-client-cli` успешна как для glibc, так и для `x86_64-unknown-linux-musl` (конфликта `aws-lc-sys`/`boring-sys` нет). В бинарнике `anet-server` `ring` остаётся только в `rtc-crypto`/`webrtc` (для WRTC); в workspace `rustls`-фичу `ring` дополнительно включает `sqlx` (`anet-auth`), поэтому QUIC-клиент/сервер и `main.rs` задают провайдер `aws-lc-rs` явно.
- [x] **SSH-транспорт (`anet-common/src/ssh_stealth.rs`)** *(рабочее дерево, 26.12.2026)*:
  - Профиль мимикрии и `DEFAULT_SSH_BANNER` обновлены с `OpenSSH 9.6p1` до **OpenSSH 10.6p2**: `mlkem768x25519-sha256` первым (с `curve25519`, `ecdh-nistp256/384/521`, DH-group-exchange/16/18/14), cipher `chacha20-poly1305`, `aes128/256-gcm`, `aes128/192/256-ctr`; MAC `hmac-sha2-256/512-etm`, `hmac-sha1-etm`, `hmac-sha2-256/512`, `hmac-sha1`; host keys Ed25519/ECDSA P-256/384/521/SK/RSA SHA-2/`ssh-mldsa44-ed25519`; compression `none,zlib@openssh.com`. Неподдерживаемые `russh 0.66.2` `sntrup761x25519-sha512*` и UMAC опущены.
  - Синхронизированы `anet-common/src/consts.rs`, `contrib/docs/ssh.ru.md`, `contrib/docs/fp_pqc_roadmap.draft.ru.md`, `contrib/client_template.toml`, `contrib/config/client.toml`, `contrib/config/server.toml`; тест `openssh_preferred_matches_openssh10_profile` + `cargo test -p anet-common --lib` проходят.
- [x] **Внутренний протокол ANet (`auth.rs`, `crypto_utils.rs`, `encryption.rs`)** *(рабочее дерево, без коммита; проверено unit/e2e-тестами и локальной VM 26.12.2026 — см. `## Local VM tests`)*:
  - [x] Заменить чистый `x25519-dalek` + `SHA-256(shared_secret)` на гибридный обмен ключами **`X25519 + ML-KEM-768`** в хендшейке (`DhClientExchange`/`DhServerExchange` в `protocol.proto`/`generated/anet.rs`: `handshake_version`, `kem_public_key` 1184 Б, `kem_ciphertext` 1088 Б, `client_signed_hybrid_key`/`server_signed_hybrid_key`, подписи гибридных транскриптов, `TempDHInfo.handshake_version`).
  - [x] Выводить сессионный ключ через **HKDF-SHA256** (с возможностью примешивания опционального `[stealth].handshake_psk`): `HKDF-SHA256(IKM = X25519_ss || ML-KEM_ss || PSK, salt = SHA-256(server_transcript), info = "anet-hybrid-handshake-v1 session-key")`; legacy v0 сохраняет `SHA-256(X25519_ss)`.
  - [x] Добавить согласование версии хендшейка (`[stealth].handshake_mode`: `auto` по умолчанию, `hybrid_only`, `legacy_only`) и защиту от downgrade (при `handshake_psk` или `hybrid_only` fallback на legacy v0 запрещён) для обратной совместимости при раскатке.

---

## 3a. Живая проверка WRTC, QUIC и SSH на новом IP NL (26–27.12.2026)

- [x] **WRTC `media_video` live + whole-session дамп на `NL`** *(без изменений кода; рабочее дерево)*:
  - Сервер `NL` (`<NL_NEW_IP>:822`, `<NL_HOST>`, `anet-vpn.service` active) не перезапускался; production-клиент не затрагивался, тест изолирован в `pasta --config-net` (`anet-nl-test`, `route_for`).
  - Исходящая доступность Контура восстановилась после смены IP: XMPP WS `<KTALK_HOST>` (`HTTP 101`), `PeerConnection Connected`, ASTP hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, выдан `<TEST_VPN_IP>`, bidirectional video, `Tunnel UP`, `curl` через туннель `http_code=200 size_download=12288`.
  - Валидный continuous unfiltered whole-session дамп (`/tmp/opencode/client-live/whole-dumps/wrtc/`): `pcap 201 647 Б`, `txt 890 076 Б` (`300 001..900 000 Б`), `0 packets dropped`, только адреса тестовой сессии (включая JVB-медиа UDP `10003`). Прежние отфильтрованные/превышающие лимит WRTC-артефакты удалены; `whole-dumps/{wss,ahttp}` сохранены. Подробности — `wrtc.bugs.md` §19.4.
- [x] **QUIC live на новом IP `NL` (27.12.2026)** *(без изменений кода; production не перезапускался)*:
  - `/opt/anet/server.toml` уже содержит `quic_bind_to = "<NL_NEW_IP>:4915"` (сервис перезапущен 26.12.2026 15:32 UTC до проверки), `anet-server` слушает UDP `4915`; `ssh_bind_to = ""`, `vnc_bind_to = ""`.
  - Тестовый клиент в изолированном `pasta --config-net` (`anet-nl-test`, `route_for`, `udp_mask = "rtp_vp8"`, `max_mtu = 1400`) прошёл гибридный хендшейк `X25519 + ML-KEM-768 + HKDF-SHA256`: `[QUIC] Connection established`, `QUIC MTU initial 1351`, `Tunnel UP`, выдан `<TEST_VPN_IP>`; сервер зафиксировал `QUIC Connected. Routed IP: <TEST_VPN_IP>` и `Finalized client <TEST_VPN_IP>`. Запрос через туннель к `<PROBE_IP>` вернул `HTTP 301` (167 Б). Тестовый процесс и netns удалены, production-маршруты не менялись.
  - Ограничение: хост-сокеты `pasta` ушли по существующему production-маршруту `anet-client` (сервер видел источник `<PROD_VPN_IP>`), поэтому прямой pcap QUIC на физическом интерфейсе не снимался; wire-отпечаток `X25519MLKEM768` подтверждается логом `Connection established`/сборкой `aws-lc-rs`, но не pcap. Для чистого wire-дампа нужен root/отдельный bypass.
- [x] **SSH live на новом IP `NL` (27.12.2026)** *(без изменений кода)*:
  - Исходно ANet SSH выключен (`ssh_bind_to = ""`, `[SSH] Listening` нет); TCP `822` обслуживает системный `/usr/sbin/sshd` (`Port 822` в `/etc/ssh/sshd_config`, процесс `sshd`, не `anet-server`): баннер `SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`, KEX `mlkem768x25519-sha256`, host key `ssh-ed25519`, cipher `chacha20-poly1305@openssh.com`, вход по `publickey` работает. Это не ANet-профиль `OpenSSH 10.6p2`.
  - Временный live-стенд: с бэкапом `/opt/anet/server.toml` и `/opt/anet/anet-server` включён `ssh_bind_to = "0.0.0.0:22"` и на время проверки положена сборка `dev/dtls` (`cc22edd`, musl release; исходный production-бинарник старой сборки отдавал `OpenSSH_9.6p1`). Изолированный клиент (`pasta --config-net`, `anet-nl-test`, `ssh_banner = "SSH-2.0-OpenSSH_10.6p2"`, `frag_enabled = true`, `frag_chunks = "2..4"`) прошёл баннер `SSH-2.0-OpenSSH_10.6p2`, профильный `KEXINIT` с первым `mlkem768x25519-sha256` / `chacha20-poly1305@openssh.com` / `hmac-sha2-256-etm@openssh.com`, L4-фрагментацию баннера и `KEXINIT` на 2–4 TCP-сегмента, `publickey`-привратник, `exec`-канал, ASTP hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, выдан `<TEST_VPN_IP>`, `Tunnel UP`, трафик к `<PROBE_IP>` — `HTTP 301` (167 Б); сервер зафиксировал `[SSH] Listening`, `ASTP authenticated` и `Finalized client <TEST_VPN_IP>`. Подробности — `contrib/docs/ssh.ru.md` §7.4.
  - После теста восстановлены исходные `/opt/anet/server.toml` (`ssh_bind_to = ""`) и `/opt/anet/anet-server`, `anet-vpn.service` перезапущен (UDP `4915`, TCP `8080/8081`, системный `sshd` на `822`; TCP `22` не слушается, `[SSH] Listening` отсутствует), production-маршруты сохранены; сырой pcap/keylog в git не добавлялись.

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

---

## Local VM tests

### 26.12.2026 — Фаза 2: гибридный PQC-хендшейк на tier-1 транспортах (QUIC / SSH / VNC)

Локальная проверка выполнена в QEMU/libvirt VM `debian13_x86_64` (Debian 13 trixie, kernel 6.12, адрес `192.168.122.95`), чтобы проверить реальные tier-1 транспорты без изменения удалённых серверов и без остановки текущего `anet-client` на хосте.

**Сборка и подготовка стенда**

- Собраны статические musl-бинарники с текущими правками Фазы 2:
  - `target/x86_64-unknown-linux-musl/release/anet-server`
  - `target/x86_64-unknown-linux-musl/release/anet-client`
  - `target/x86_64-unknown-linux-musl/release/anet-keygen`
- Бинарники и тестовые конфиги залиты в VM в `/root/anet-test`.
- Для теста сгенерированы отдельные ключи клиента/сервера (`anet-keygen all`), самоподписанный QUIC-сертификат (`CN=alco`, `SAN=DNS:alco`) и отдельный Ed25519 host key для SSH.
- Сервер запускался в корневом network namespace VM и слушал:
  - QUIC/UDP `0.0.0.0:4519`
  - SSH/TCP `0.0.0.0:822`
  - VNC/TCP `0.0.0.0:56678`
- Тестовый клиент запускался в изолированном network namespace `anet-test`, соединённом с VM через veth-пару:
  - VM: `10.200.0.1/24`
  - client netns: `10.200.0.2/24`
- VPN-подсеть тестового сервера: `10.88.0.0/24` (`server self_ip = 10.88.0.2`); клиент получал `10.88.0.3` или `10.88.0.4`.

**Результаты**

| Режим | Транспорт | Handshake | TUN / данные | Результат |
|---|---|---|---|---|
| `hybrid_only` + PSK `anet-vm-phase2-psk` | QUIC | `Negotiated hybrid handshake v1 (X25519 + ML-KEM-768 + HKDF-SHA256)` | `10.88.0.3`; ping в обе стороны `client ↔ 10.88.0.2`, 3/3, 0% loss | OK |
| `hybrid_only` + PSK `anet-vm-phase2-psk` | SSH | v1 hybrid | `10.88.0.4`; ping в обе стороны, 3/3, 0% loss | OK |
| `hybrid_only` + PSK `anet-vm-phase2-psk` | VNC | v1 hybrid | `10.88.0.3`; ping в обе стороны, 3/3, 0% loss | OK |
| `auto` без PSK (сервер и клиент) | QUIC | v1 hybrid (не legacy) | ping в обе стороны, 2/2, 0% loss | OK |
| `auto` без PSK (сервер и клиент) | SSH | v1 hybrid (не legacy) | ping в обе стороны, 2/2, 0% loss | OK |
| `auto` без PSK (сервер и клиент) | VNC | v1 hybrid (не legacy) | ping в обе стороны, 2/2, 0% loss | OK |
| Сервер `legacy_only`, клиент `auto` | QUIC | `Negotiated legacy handshake v0 (X25519 + SHA-256)` | ping в обе стороны, 2/2, 0% loss | OK (fallback) |

**Логи и состояние после теста**

- VNC закрыт как «работает на локальной VM» без отдельной доработки: оба режима (`hybrid_only` + PSK и `auto` без PSK) прошли ping в обе стороны с 0% loss (см. таблицу выше).

- Логи тестовых запусков сохранены в корне проекта: `anet-vm-test-logs/` (архив: `anet-vm-test-logs.tar.gz`; в git не добавлены).
- Тестовые сервисы остановлены, netns `anet-test` и veth-пара удалены, `/etc/resolv.conf` в VM восстановлен, VM возвращена в исходное состояние `выключен`.
- Процессы `anet-client` на хосте не перезапускались и не останавливались; их PID и интерфейс/маршруты не менялись.
- Удалённые серверы не затрагивались; в git на момент теста ничего не коммитилось и не пушилось.
