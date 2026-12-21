# Расследование деградации скорости и периодических столов `wrtc` (`media_video`)

> **Актуально на `@32e78c5`** (ветка `master`, сравнение с базовой точкой `@7d357de`)
> **Контекст:** полные доменные имена комнат, идентификаторы комнат, внешние IP-адреса, токены сессий и учётные данные убраны и заменены условными обозначениями (`<room>.ktalk.ru`, `<jvb>.ktalk.host`, `<server_ip>`, `<client_ip>`).

---

## 1. Предыстория и ограничения

1. **Исходный бейзлайн (`@7d357de`):**
   - Транспорт `wrtc` изначально создавался под **Контур.Толк** (находится в белых списках операторов).
   - В режиме `wrtc_mode = "media_video"` связка на Контур.Толк ранее стабильно выдавала **`~250 Mbps`** на канале **`300 Mbps`**.
2. **Что изменилось в процессе развития:**
   - Добавлена поддержка «диких» инстансов **Jitsi 2.3+** (бесплатные реле/мосты, без белых списков, но полезные как универсальные мосты).
   - Прошла серия экспериментов и правок под мобильных операторов с белыми списками (Т2 / МегаФон, `TURNS :443?transport=tcp`, `webrtc/rtc 0.21.3`, `bwe_mode`, пейсинг, `VP8` interframe, `wall_ts` 90 кГц и т.д.).
   - К коммиту `@32e78c5` и Контур.Толк, и «дикие» Jitsi формально подключаются и работают, но **скорость на Контур.Толк упала в пол**, браузерный Speedtest не стартует, а Telegram регулярно уходит в реконнект даже без нагрузки.
3. **Жёсткие требования к решению:**
   - **100% кроссплатформенность:** никаких ОС-специфичных костылей вроде поднятия `SO_RCVBUF`/`net.core.rmem_max` через `sysctl` на клиенте.
   - **Без реверта `master`:** все полезные наработки (дикие Jitsi, IMAP, stealth, обновлённый `webrtc/rtc 0.21.3` и т.д.) должны сохраниться; правки должны быть точечными.

---

## 2. Хронология и результаты всех тестовых прогонов

Все замеры проводились на одной комнате `<room>.ktalk.ru` (медиасервер `<jvb>.ktalk.host`, `region="kontur"`, ICE Tier 0 прямой UDP `:10000`, RTT `~67–68 ms`) с помощью `iperf3 -c speedtest.milkywan.fr -P 4 -t 30` (Upload) и `-R` (Download) + синхронный сбор логов клиента и сервера (`@32e78c5`).

### Сводная таблица прогонов

| # | Режим и ключевые параметры | Upload (`iperf3 -P 4`) | Download (`iperf3 -P 4 -R`) | Пик DL | Поведение / столы |
|---|---|---|---|---|---|
| **1** | `media_video`, `wrtc_bwe = "twcc"`, пейсинг `180/220` нс/Б *(опечатка ~44/36 Мбит/с)* | `2.34` sender / **`1.37 Mbps`** recv (`Retr 244`, 39.9s) | `12.5` sender / **`10.3 Mbps`** recv (`Retr 932`) | ~15–20 Mbps | Сервер: `5` `Uplink VP8 video stalled`; ТГ реконнектится на рандоме |
| **2** | `media_video`, `wrtc_bwe = "rtcp_only"`, пейсинг `180/220` нс/Б | `0.59` sender / **`0.31 Mbps`** recv (`Retr 157`) | `10.8` sender / **`8.14 Mbps`** recv (`Retr 5051`) | ~15–20 Mbps | Сервер: `4` `Uplink VP8 video stalled`; огромные ретрансмиты (`5051`), обрывы ТГ |
| **3** | `wrtc_mode = "ws"`, `wrtc_bwe = "off"` *(случайный прогон в WS-режиме)* | `1.89` sender / **`1.81 Mbps`** recv (`Retr 178`) | `1.73` sender / **`0.87 Mbps`** recv (`Retr 17`) | ~2 Mbps | Контрольный замер Colibri-WS (`RTT ~524–566 ms`), к `media_video` не относится |
| **4** | `media_video`, `wrtc_bwe = "off"`, пейсинг `18/22` нс/Б, `video_assumed_bandwidth_bps` **не задан (`None`)** | `0.35` sender / **`0.19 Mbps`** recv (`Retr 111`, 48.9s) | `2.14` sender / **`1.29 Mbps`** recv (`Retr 725`, 1-я попытка `EAGAIN`) | ~2–5 Mbps | Браузерный Speedtest не взлетает; длинные ямы `0.00` по 11–18с; ТГ падает в простое; JVB шлёт `jvb-v0` probing |
| **5** | `media_video`, `wrtc_bwe = "off"`, пейсинг `18/22` нс/Б, **`video_assumed_bandwidth_bps = 500000000`** | `0.80` sender / **`0.66 Mbps`** recv (`Retr 110`) | `26.4` sender / **`16.4 Mbps`** recv (`Retr 9344`) | **`91.2 Mbps`** (`4–6s`) | **Прорыв:** `0` uplink-столов на сервере, `drop[desc]` сервера застыл на `175`! Но клиент ловит **3** `Downlink VP8 video stalled` (каждые ~35с, включая фон) с восстановлением **ровно за 5с** и ямами `0.00` по 9–11с |

---

### Детальный разбор решающего прогона #5 (`video_assumed_bandwidth_bps = 500000000`)

Этот прогон полностью закрыл вопрос «не прикрутил ли Контур гайки на своей стороне» и дал прямое доказательство корневых багов в коде:

1. **`assumedBandwidthBps = 500000000` на Контур.Толк реально работает:**
   - На `iperf3 -R` (Download) трафик с `3.00s` разогнался: `48.2 Mbps` → **`91.2 Mbps`** (`4–5s`) → **`90.2 Mbps`** (`5–6s`) → `34.6 Mbps` (`6–7s`).
   - Средний итог `16.4 Mbps` receiver / `26.4 Mbps` sender получился **исключительно** из-за двух полных провалов в `0.00 bits/sec`:
     - `7.00–16.00s`: **9 секунд `0.00`** → затем снова разгон до **`61.9 Mbps`** (`16–22s`).
     - `22.00–30.00s`: **8+ секунд `0.00`** → в `18:00:19Z` сработал порог `age=10026ms` (`Downlink VP8 video stalled`).
   - На **сервере (`3ad36a47`)**:
     - **0** событий `Uplink VP8 video stalled` за всю сессию.
     - Счётчик `drop[desc]` (пакеты probing от `jvb-v0`, SSRC `3845855932`) **намертво замер на `175`** и не вырос ни на один пакет с `17:59:45Z` по `18:01:00Z`.
     - Uplink-поток клиента (`valid_v_rx`) на сервере оставался живым (`age=0..20ms`) даже в моменты, когда у клиента полностью стоял downlink.

2. **Точная хронология всех 3 клиентских столов и 5-секундного восстановления:**
   - **Stall #1 (`17:59:45Z → 17:59:50Z`, ровно +5с, после/во время Upload):**
     - Сервер отправил `v_tx=3031`, клиент получил `valid_v_rx=2202`, `ka_v_rx=8`, `drop[desc]=1644` (`ssrc=3845855932`, `jvb-v0`, `age=31ms`).
     - Клиент шлёт `video-rx-stall: true` → сервер уводит обычный трафик на Colibri-WS, перестаёт слать `P=1` интерфреймы по VP8 и раз в секунду шлёт чистые `P=0` warmup/keepalive (`v_tx: 3031 → 3047`, всего `+16` пакетов за 5с) → **ровно через 5 секунд** JVB снова начинает форвардить `3ad36a47-v0`.
   - **Stall #2 (`18:00:19Z → 18:00:24Z`, ровно +5с, конец `iperf3 -R`):**
     - Сервер отправил `v_tx=71290`, клиент принял `valid_v_rx=63512` (**потеряно ~7 778 пакетов ≈ 11%**, `Retr=9344`), `drop[desc]` у клиента вырос с `1645` до `2469` (`jvb-v0`).
     - Сервер переводит данные на WS и шлёт `P=0` пробы (`v_tx: 71290 → 71308`, `+18` пакетов) → **ровно через 5 секунд** видеопоток восстанавливается.
   - **Stall #3 (`18:00:55Z → 18:01:00Z`, ровно +5с, в фоне через 30с ПОСЛЕ завершения `iperf3`):**
     - За 30с фона сервер отправил `+1658` пакетов (`v_tx: 71308 → 72966`, т.е. ~55 pps — обычный фоновый трафик/ТГ), клиент не получал их последние 10с → `video-rx-stall: true` → сервер шлёт `+16` `P=0` проб (`72966 → 72982`) → **ровно через 5 секунд** JVB снова отпускает поток.

3. **Почему Upload (`iperf3`) зажался в `662 Кбит/с` при 0 столах на сервере:**
   - В `iperf3` Upload шёл по `1–5.25 Mbps` первые `0–8s`, затем **`8–17s` (9 секунд `0.00 bits/sec`, `cwnd = 1.21 KB`)**, затем всплеск `2.10 Mbps` (`17–18s`), затем **`18–29s` (11 секунд `0.00 bits/sec`)**.
   - На сервере при этом входящее видео от клиента было живо — но **TCP ACK'и для Upload едут обратно по Downlink (`Server → JVB → Client`)**! Стоит потерять один downlink-пакет в цепочке `P=1`, как JVB глушит downlink до клиента → клиент перестаёт получать ACK'и → TCP роняет `cwnd` в `1.21 KB` и сидит в RTO по 9–11 секунд.

---

## 3. Подтверждённые баги в коде (`@32e78c5` vs `@7d357de`)

### Баг #1 (КРИТИЧЕСКИЙ): `VP8_INTERFRAME_HEADER` (`P=1` на 31 из 32 пакетов)
- **Где:** `anet-common/src/wrtc/peer.rs:3496–3503` (внесён/возвращён коммитом `71e83ea`).
- **Суть:**
  ```rust
  let vp8_header = if force_kf
      || (frame_num & WRTC_KEYFRAME_INTERVAL_MASK) == 0
      || idle_ms >= 15
  {
      &VP8_KEYFRAME_1080P_HEADER
  } else {
      &VP8_INTERFRAME_HEADER
  };
  ```
- **Почему это ломает всё (и Download, и Upload, и Telegram в фоне):**
  - В базовом рабочем `@7d357de` (`anet-common/src/wrtc/peer.rs:2426–2435`) был **прямой комментарий-предупреждение**:
    > *«КРИТИЧНО: Всегда маркируем каждый RTP-пакет как самодостаточный VP8 Keyframe (P=0, 1920x1080). Использование P-frame (VP8_INTERFRAME_HEADER, P=1) приводит к тому, что при потере даже одного UDP-пакета на участке Server->JVB или JVB->Client фильтр Vp8AdaptiveTrackProjectionContext в JVB переходит в состояние needsKeyframe=true и отбрасывает ВСЕ последующие P-frame пакеты (включая одиночные TCP RTO ретрансляции!), вызывая замирание TCP-потоков в 0.00 bits/sec на 2–4 секунды.»*
  - При `P=1` на 31/32 пакетах любая потеря на трассе (как ~11% на пике 91 Mbps, так и одиночная потеря в фоновой пачке <15 мс при ~55 pps) переводит JVB в `needsKeyframe=true` и вызывает:
    1. Дроп всех последующих `P=1` кадров и 9–11-секундные ямы `0.00 bits/sec`.
    2. Активацию probing `jvb-v0` (`drop[desc]` у клиента: `0 → 1644 → 2469 → 2480`).
    3. Потерю TCP ACK на Upload (`cwnd = 1.21 KB`).
    4. Детерминированное восстановление ровно за 5 секунд после `video-rx-stall: true`, потому что `anet-server/src/servers/wrtc.rs:1483–1516` при `dl_stalled` перестаёт гнать `P=1`-поток по VP8 и шлёт чистые `P=0` keyframes (`force_next_keyframe()` + `VIDEO_WARMUP` + `500ms` keepalive).

### Баг #2 (ВЫСОКИЙ): `empty_keepalive_rx` не обновляет `last_rx_ms`
- **Где:** `anet-common/src/wrtc/peer.rs:620–624` (vs `last_rx_ms.store(now_ms, Ordering::Relaxed)` на строке `643`).
- **Суть:**
  ```rust
  data = data.slice(VP8_KEYFRAME_1080P_HEADER.len()..);
  if data.is_empty() {
      diag.empty_keepalive_rx.fetch_add(1, Ordering::Relaxed);
      continue; // <-- ДО last_rx_ms.store(now_ms)!
  }
  ```
- **Эффект:** В тихом простое входящие `500ms` VP8 keepalive реально доходят (`ka_v_rx` в логе растёт `8 → 9 → 10 → 11`), но `last_rx_ms` остаётся замороженным. Через 10 секунд простоя срабатывает ложный `Downlink VP8 video stalled`, клиент переключает сервер на Colibri-WS, дёргая маршрут и вызывая лишние обрывы/подвисания ТГ.
  *(При исправлении нужно также проверять `expected_ssrc` до обновления `last_rx_ms`, чтобы чужой/пробный SSRC не обновлял таймер.)*

### Баг #3 (ДИАГНОСТИЧЕСКИЙ): `log_jvb_control_message` — мёртвый код
- **Где:** `anet-common/src/wrtc/peer.rs:733–742` (DC), `1775–1802` (Colibri-WS Text/Binary), `2431–2440` (Remote DC).
- **Суть:**
  `ColibriClass` имеет вариант `#[serde(other)] Unknown`, а `ColibriMessage::msg_payload` имеет `#[serde(default)]`. Поэтому `serde_json::from_str::<ColibriMessage>(&text)` **всегда возвращает `Ok(...)`** для любого валидного JSON от JVB.
- **Эффект:** Ветка `else { log_jvb_control_message(...); }` **никогда не выполняется** — все реальные управляющие фреймы от JVB (`ForwardedSources`, `SenderVideoConstraints`, `ServerHello`, `DominantSpeakerEndpointChangeEvent` и т.д.) молча уходят в `in_tx` и игнорируются без записи в лог. Мы «слепы» к тому, что реально отвечает JVB на `ReceiverVideoConstraints` и почему он режет/переключает треки.

### Баг #4 (ВЫСОКИЙ): `video_assumed_bandwidth_bps` по умолчанию `None`
- **Где:** `anet-common/src/config.rs:336, 392`.
- **Суть:** По умолчанию `video_assumed_bandwidth_bps: None`, поэтому в `ReceiverVideoConstraints` поле `assumedBandwidthBps` не отправляется.
- **Эффект:** На Контур.Толк без `assumedBandwidthBps` (прогон #4) JVB держал канал на `1.29 Mbps` и постоянно сыпал `jvb-v0` probing; как только выставили `500000000` (прогон #5), серверная сторона полностью перестала столлиться (`drop[desc]` замер на `175`), а пик DL мгновенно вырос в **70×** (`1.29 → 91.2 Mbps`).
  Комментарий в `config.rs:334` (*«имеет смысл при `bwe_mode = "twcc"`»*) фактически опровергнут — `assumedBandwidthBps` отлично работает на Контур.Толк и при `bwe_mode = "off"`.

---

## 4. Вторичные факторы (проверить вторым шагом после фикса #1–#4)

1. **`wall_ts` 90 кГц RTP timestamp вместо `frame_num * 300` (`anet-common/src/wrtc/peer.rs:3472–3478`, коммит `064d4d5`):**
   - В `@7d357de` timestamp рос фиксированным шагом `frame_num * 300`.
   - Сейчас `wall_ts = elapsed_us * 90 / 1000` с монотонным клампом `+1`. На скорости `90+ Mbps` (`~9 000–10 000` пакетов/с) соседние `marker = true` «кадры» отличаются на `+1..+3` тика 90 кГц (~11–33 мкс), что для JVB выглядит как аномальный FPS (~10 000 fps) и потенциально способно провоцировать BWE/probing (`jvb-v0`).
   - Если после фикса #1 (`P=0`) на `90+ Mbps` ещё останутся ямы или рост `drop[desc]` у клиента — это первый кандидат на проверку.
2. **`videoType="camera"` vs `"desktop"`:**
   - В `anet-common/src/wrtc/xmpp_xml.rs:985, 1226` жёстко зашито `<videoType>camera</videoType>` и `videoType="camera"`.
   - `SourceVideoTypeMessage` с `"videoType":"desktop"` (`peer.rs:2387`) отправляется **только по SCTP DataChannel**, но не по Colibri-WS. Для высокобитрейтных потоков (screenshare/desktop) в JVB часто выше бюджет битрейта и мягче фильтрация.
3. **Ловушка конфига пейсинга (`downlink_pacing_ns_per_byte` / `uplink_pacing_ns_per_byte`):**
   - Опечатка `180 / 220` вместо `18 / 22` режет потолок канала до `~44 / 36 Мбит/с`. Корректные значения в `[wrtc]` — `18` (`~444 Мбит/с`) и `22` (`~363 Мбит/с`), либо `0` (отключён).
4. **Клиентский буфер UDP (`SO_RCVBUF=416 KiB` против серверного `32768 KiB`):**
   - На сервере ядро разрешило `32768 KiB`, на клиенте — дефолт `416 KiB`. Это может давать часть потерь на резких микро-бёрстах при `90+ Mbps`, но **НЕ является причиной** столов в простое/при 55 pps и **не должно** лечиться системным `sysctl` (требование кроссплатформенности). Вместо этого равномерный pacing (`downlink_pacing_ns_per_byte`) + 100% `P=0` keyframes снимают лавинообразный эффект от редкой потери пакета.

---

## 5. План точечных исправлений (без реверта `master`)

### Этап 1 (обязательные фиксы)
1. **`anet-common/src/wrtc/peer.rs:3496–3503`:**
   Убрать ветку `VP8_INTERFRAME_HEADER` (`P=1`) — всегда использовать `&VP8_KEYFRAME_1080P_HEADER` (`P=0`) для каждого RTP-пакета (как было в `@7d357de`).
2. **`anet-common/src/wrtc/peer.rs:620–643`:**
   Проверять `expected_ssrc` до ветки `if data.is_empty()` и обновлять `last_rx_ms.store(now_ms, Ordering::Relaxed)` также для валидных VP8 keepalive (`empty_keepalive_rx`), чтобы в простое не срабатывал ложный `Downlink VP8 video stalled`.
3. **`anet-common/src/wrtc/peer.rs:733–742, 1775–1802, 2431–2440`:**
   После успешного `serde_json::from_str::<ColibriMessage>` проверять `c_msg.colibri_class == ColibriClass::Unknown`: если это не `EndpointMessage`/`EndpointMessageFromClient`, вызывать `log_jvb_control_message(...)` и не пробрасывать мусор в `in_tx`.
4. **`anet-common/src/config.rs:392` (и шаблоны конфигов):**
   Вместо `None` задать адекватный дефолт для `video_assumed_bandwidth_bps` (например `Some(500_000_000)` для `MediaVideo`, с возможностью переопределить в `[wrtc]` или выставить `0` для отключения отправки поля — проверить совместимость с «дикими» Jitsi 2.3+).

### Этап 2 (проверка после прогона Этапа 1)
После применения Этапа 1 повторить тест `iperf3 -P 4 -t 30` (UL и DL `-R`) + 5 минут фона с Telegram и проверить:
1. Исчезли ли 9–11-секундные ямы `0.00` в `iperf3` (UL и DL).
2. Исчезли ли клиентские `Downlink VP8 video stalled` в простое и под нагрузкой.
3. Что реально отвечает JVB в `JVB WS IN` (благодаря фиксу #3 `log_jvb_control_message`).
4. Если на `90+ Mbps` всё ещё растёт `drop[desc]` (`jvb-v0`) на клиенте — отдельно проверить:
   - возврат RTP timestamp `frame_num * 300` vs `wall_ts`;
   - отправку `SourceVideoTypeMessage("desktop")` по Colibri-WS и/или `videoType="desktop"`;
   - сравнение `wrtc_bwe = "off"` vs `"rtcp_only"` vs `"twcc"` уже на чистом `P=0` потоке.
---

## 6. Журнал работ и опытов за 2026-12-21 (`Colibri-WS`, `VIDEO`, `WARP`, `ss -tin`)

### 6.1. Коммиты дня (`master`, HEAD `b95e0d3`)

| Коммит | Суть |
| :--- | :--- |
| `31132a9` | `fix(wrtc)`: переработан `contrib/scripts/setup_warp_ktalk.sh` — добавлены недостающие подсети KTalk/JVB/TURN, авто-обнаружение доменов и режим `--check`. |
| `d7e01a4` | `fix(wrtc)`: убран generic `nack` без RFC 4588 RTX (спам `srtp ...: duplicated`), ослаблен `stall_ceiling_ns`, выровнен `assumedBandwidthBps`. |
| `8fead40` | `chore(wrtc)`: обновление `webrtc`/`rtc`/`rtc-turn` до `0.21.4` + сброс устаревшего relay при TURN `437`. |
| `78348b4` | `docs(wrtc)`: синхронизация `wrtc.ru.md`, `wrtc.video.ru.md` и добавление `roadmap.ru.md` с `@8fead40`. |
| `e40b0a3` | `fix(wrtc)`: убран дедлок пейсера при `BWE < 19 Mbps` (`effective_floor_ns`) и передача `dl_video_stalled` в `ul_pacer` (пауза DL больше не душит UL). |
| `e621798` | `docs(wrtc)`: синхронизация `wrtc.ru.md`, `wrtc.video.ru.md`, `roadmap.ru.md` с `@e40b0a3`. |
| `61b56f2` | `fix(wrtc)`: детекция «тихого» зависания Colibri-WS — взведение `ws_probe_c` на `ws_ping_interval` и `AstpBatch`, отправка проверочного `WsMessage::Ping` через `WRTC_COLIBRI_WS_PROBE_PING_DELAY_MS = 2_000`, сброс `ws_probe_c` на `Ping`/`Pong`, снятие гарда `!dc_open_ws && !(has_video_flag && is_connected_ws)` в `probe_check_interval`, уменьшение `WRTC_COLIBRI_WS_DRAIN_MAX_FRAMES` с `15` до `3` (+ `yield_now()` при полном дренировании). |
| `b95e0d3` | `docs(wrtc)`: синхронизация `contrib/docs/wrtc.ru.md` с `@61b56f2`. |

> Нюанс по `setup_warp_ktalk.sh`: при обновлении живого интерфейса скрипт меняет `endpoint` через `wg set`, но не дописывает `PersistentKeepalive = 25` в `/etc/wireguard/wgcf-profile.conf` (после перезагрузки/повторного `wg-quick up` keepalive сбросится).

---

### 6.2. Диагностика `grubby-sapphire`: прямой канал `net0` vs WARP (`wgcf-profile`)

Проверка `curl` с `grubby-sapphire`:
- **`net0` (напрямую):**
  - `https://ktalk.ru/` (`46.17.203.9`) — `tcp=0.097s tls=0.200s code=403`
  - `https://ycs3y048.ktalk.ru/api/authorize/session` (`89.169.16.1`) — таймаут `6s` (`code=000`)
  - `https://1-raz-talk-media08.ktalk.host/` — таймаут `6s` (`code=000`)
  → Вывод: без WARP трафик сервер → Контур не идёт.
- **`wgcf-profile` (`WARP_ENDPOINT=162.159.193.1:4500`, `persistent-keepalive 25`):**
  - `https://ktalk.ru/` — `tcp=0.059s tls=0.207s code=403`
  - `https://ycs3y048.ktalk.ru/api/authorize/session` — `tcp=0.065s tls=0.168s code=405`
  - `https://1-raz-talk-media08.ktalk.host/` — `tcp=0.054s tls=0.148s code=404`
  - При этом внешний egress IP WARP **не изменился** (`srflx:104.28.219.144`, как и на `162.159.192.1:2408`).

---

### 6.3. Сравнение прогонов `Colibri-WS` и `VIDEO` (`itfg3mo84ri1`, `2-sd2-talk03.ktalk.host` / `89.169.16.7`)

| Прогон | Версия / PID | WARP endpoint | Наблюдение на сервере | Наблюдение на клиенте |
| :--- | :--- | :--- | :--- | :--- |
| До фикса WS (`10:54`–`10:56`) | `e621798` / `2745530` | `162.159.192.1:2408` | `ConnectionStats` идут 10–20 с, потом полная тишина → `Colibri-WS read timeout (25s)` (`10:54:09`, `10:54:57`, `10:55:30`, `10:56:21`). | — |
| После фикса WS (`10:57`–`10:59`) | `61b56f2` / `2775073` | `162.159.192.1:2408` | При WS-клиенте — `active probe timed out after 6xxxms` каждые ~7 с (`10:57:45`–`10:58:39`); без WS — отвал через 46 с (`10:59:25`). | `CloseFrame(Away, "endpoint closed")` в старых пробах (`10:57:23`, `11:29:35`, `11:29:54`, `11:30:44`, `11:31:03`). |
| Видео/WS после смены endpoint (`11:58`–`12:03`) | `b95e0d3` / `2813047` | `162.159.193.1:4500` | В простое/видео `Colibri-WS` замирает через ~36 с (`11:58:58`, `11:59:35`, `12:01:52`, `12:03:17`). В `WS`-режиме (`11:59:36`–`12:01:16`) — **13 отвалов подряд каждые ~7 с** (`6046–6740ms`), **0** `ConnectionStats` за все 100 с. После `de6fa33a` DL stall fallback на WS (`12:02:09`) — отвал через 8 с (`12:02:17`), затем `12:02:28`, `12:02:40`. `XMPP` (`89.169.16.1`) ловил 40-секундные таймауты (`11:59:01`, `12:02:13`) и получал отложенные станзы (`accept_96eaa08f`, `NRVRA-2571762`) только после XEP-0198 `resume`. | **`WS` (`a3b4f769`, `11:59:27`–`12:01:10`):** `0` таймаутов `Colibri-WS`/`XMPP`; `RTT: 122.91ms`, `0.01 / 0.05 Mbps`, `Rx: 53.34 KiB (271 dg)`, `Tx: 400.40 KiB (2592 dg)`. **`VIDEO` (`4b7e1851`, `12:01:36`–`12:02:54`):** стабильно, `RTT: 83.64ms`, `9.59 / 1.46 Mbps`, `Rx: 68.62 MiB (83782 dg)`, `Tx: 10.47 MiB (33148 dg)`, `ConnectionStats` каждые 10 с (`12:01:53`–`12:02:53`), `0` таймаутов. |

**Почему `61b56f2` не является регрессией:**
- В `anet-common/src/wrtc/peer.rs` **любой** входящий валидный WebSocket-фрейм (`Text`, `Binary`, `Ping`, `Pong`) обновляет `last_inbound_at` и сбрасывает `ws_probe_c = 0` и `ws_ping_sent_for_probe = false`.
- На прямом клиенте (`77.79.148.186` → тот же `89.169.16.7`) ложных срабатываний `active probe` — **0** в обоих режимах.
- Ещё на `e621798` (до `61b56f2`) сервер точно так же терял даже `ConnectionStats` и висел по 25 с до `read timeout`.
- В `11:59:28`–`11:59:35` сервер действительно не получал `e2ee-ping` от `a3b4f769` — они прошли мгновенно сразу после реконнекта в `11:59:36`.
- Таким образом, `61b56f2` лишь сократил время обнаружения мёртвого сокета с 25 с до 6–7 с (поэтому трафик в `WS` начал «просачиваться» короткими всплесками на каждом переподключении вместо глухого зависания). Ревертить `61b56f2` не стали — код оставлен на `b95e0d3`.
  *(Уточнение после прогонов на Финляндии, см. §6.6: сама по себе логика `61b56f2` действительно не является первопричиной зависания входящего потока, но связка `61b56f2` + `check_dead_reason()` оказалась реальным багом в `wrtc_mode = "ws"` и снимала гарды `!dc_open_ws`/`!(has_video_flag && is_connected_ws)`.)*

*(Побочный шум в `VIDEO`-логе `PID 2813047`: `12:02:09` DL VP8 stall на `de6fa33a`, `12:02:33–34` серия `srtp ssrc=847777800 ...: duplicated`, `12:02:35` UL VP8 stall `1703ms` на `4b7e1851` — на итоговую стабильность `9.59 / 1.46 Mbps` не повлияло.)*

---

### 6.4. Решающий опыт `ss -tin` (`ktalk_ss.log`, `12:21:58`–`12:22:22`)

Снятие состояния TCP-сокетов к `89.169.16.1` и `89.169.16.7` с шагом 1 с в течение 25 с (через `for` + `tee`, без `watch`):

1. **`XMPP` (`172.16.0.2:39708 → 89.169.16.1:443`) — здоров все 25 с:**
   - `mss:1024 pmtu:1240 rtt:7.03/0.334ms`, `retrans:0/1` (единственный старый ретрансмит `214 B` ещё до начала съёмки).
   - Три keepalive-обмена (`12:22:02`, `12:22:12`, `12:22:21`): отправка `+214 B`, ответ `+231..253 B` через `56–62 ms`.
2. **`Colibri-WS` (`172.16.0.2:43590 → 89.169.16.7:443`) — чистый TCP, мёртвый входящий поток приложения:**
   - `retrans: 0`, `unacked: 0`, `pmtu: 1240`, `mss: 1024`, `snd_wnd: 131072`, `rcv_wnd: 64512`, `rtt: 7.3–12.3 ms`.
   - До `12:22:06` двусторонний обмен шёл (`bytes_received`: `2975 → 3288 → 3594 → 3816 → 4129 → 4309`).
   - В `12:22:06`–`12:22:16` **`bytes_received` замер на `4309`** на **10.5 с** (`lastrcv: 342 → 10500`).
   - За это время ушли 7 исходящих сегментов (`bytes_sent: 5306 → 6180`, включая `+141 B` × 5 и **`+28 B` `WsMessage::Ping` в `12:22:10`**, `5729 → 5757`). **Каждый** получил TCP ACK за `7 ms` (`lastsnd: 928, lastack: 921`), но на уровне приложения вернулось **`0 B`** (ни `Pong`, ни `ConnectionStats`).
   - В `12:22:17` (~6 с после `Ping` `12:22:10`) `anet-server` штатно открыл новый сокет `172.16.0.2:41830`, и входящий поток тут же ожил (`bytes_received: 2002 → 2159 → 2442 → 2820`).

3. **Ключевой вывод (`rtt: 7 ms` vs app RTT `56–62 ms`):**
   - `grubby-sapphire` получает TCP ACK за **`7 ms`**, тогда как реальный round-trip приложения до РФ (`89.169.16.1`) — **`56–62 ms`**.
   - Это означает, что **TCP-соединение терминирует/проксирует сам Cloudflare WARP** (ближайший edge в ~7 ms), а не напрямую `89.169.16.7`.
   - Проблема **не** в `wgcf-profile`, **не** в PMTU/MSS/потерях на `grubby-sapphire` и **не** в `peer.rs`/`61b56f2`: входящий TLS-поток замирает на участке **`WARP TCP-прокси (104.28.219.144) ↔ 2-sd2-talk03 (89.169.16.7)`** (либо прокси WARP стопорит обратное направление WS, либо JVB/nginx глушит сессию для `104.28.219.144`).

---

### 6.5. Итог и практические варианты

- **`VIDEO` (UDP/SRTP)** — оставлять основным режимом: он идёт без TCP-проксирования WARP и на `grubby-sapphire` стабильно держит `~9.6 / 1.5 Mbps` (`RTT ~84 ms`).
- **Для стабильного `WS` на `grubby-sapphire`** смена WARP endpoint (`:2408` → `:4500`) бесполезна (выходной IP `104.28.219.144` и TCP-терминатор WARP остаются прежними). Нужен обычный L3-туннель/WG/прокси с **не-WARP** IP без промежуточного TCP-проксирования.
- **Мелочь в скрипте:** добавить запись `PersistentKeepalive = 25` в секцию `[Peer]` файла `/etc/wireguard/wgcf-profile.conf` внутри `setup_warp_ktalk.sh`, чтобы keepalive сохранялся после перезагрузки.

---

### 6.6. Контрольные прогоны на Финляндии (`1938806.xorek.cloud`) и подтверждённая регрессия `61b56f2` + `check_dead_reason()`

**Контекст:** нода `1938806.xorek.cloud`, комната `o4q3s9q9w1mx` (`ycs3y048.ktalk.ru`), JVB `89.169.18.11` (позднее `89.169.18.9`), `wgcf-profile` (`172.16.0.2`), клиент `v0.7.2-594-gb95e0d3`.

#### А. Прогон `auto` (`PID 13542`, `11.log` + начало `22.log`)
- Воспроизвелась ровно та же картина, что и на `grubby-sapphire`:
  - `Colibri-WS active probe timed out after 6xxxms` каждые ~7–8 с (`13:46:40`–`13:47:57`, `6170–6847ms`).
  - `XMPP` (`89.169.16.1`) — `WebSocket read timed out after 40s without incoming frames (half-open connection)` (`13:45:15`, `13:47:35`).
  - Перед рестартом в `22.log`: `active probe timed out after 6000ms` ровно (`14:17:29`, `14:18:16`).
- **Вывод:** гипотеза, что проблема уникальна для `grubby-sapphire`, JVB `2-sd2-talk03` (`89.169.16.7`) или комнаты `itfg3mo84ri1`, **опровергнута**.

#### Б. Прогон в принудительном `wrtc_mode = "ws"` (`PID 13760`, `22.log` + лог клиента `7:20PM`)
1. **Подтверждённый баг в коде (`61b56f2` + `check_dead_reason()`):**
   - В `anet-common/src/wrtc/peer.rs:2209` при выходе из цикла чтения `Colibri-WS` на 500-мс реконнект выставляется `has_ws_c.store(false, Ordering::SeqCst)`.
   - `health_watchdog` (`anet-server/src/servers/wrtc.rs:988-996`, `WRTC_WATCHDOG_TICK_SECS = 2`) вызывает `check_dead_reason()` (`peer.rs:3438-3474`). В `wrtc_mode = "ws"` `sctp_dc_alive == false` и `video_media_alive == false`, а проверки на активный реконнект `Colibri-WS` нет — после `watchdog_channel_grace_secs = 12` (`anet-common/src/config.rs:398`) любое кратковременное `has_ws == false` убивает всю комнату.
   - Таймлайн `22.log`:
     - `14:19:18`: `active probe timed out after 6328ms` → реконнект `14:19:19` (`ServerHello`, `ServerHello`).
     - `14:19:26`: `active probe timed out after 6585ms` → `Reconnecting Colibri-WS in 500ms (attempt 1/5)...`.
     - `14:19:27`: `Watchdog detected dead session (All WRTC channels (Colibri-WS, DataChannel, and MediaVideo ICE) are closed/disconnected)` → сервер шлёт `session-terminate` и выходит из комнаты как `8167eeaa`.
     - В ту же секунду `14:19:27` `Colibri-WS` **успешно переподключился** (`ServerHello`, `ServerHello`), но сессия уже уничтожена. Ветка `reconnect_attempts > 5` (`peer.rs:2218`) в `wrtc_mode = "ws"` фактически недостижима.
   - Дополнительно `61b56f2` снял гарды `!dc_open_ws` и `!(has_video_flag && is_connected_ws)` в 6-секундном `probe_age_ms` и начал безусловно ставить `ws_probe_c` по `ws_ping_interval` (10 с). Из-за этого даже в `auto`/`VIDEO` (`PID 13542`, `14:17:29`, `14:18:16`) ровно через `6000ms` тишины по WS запускается реконнект.

2. **Что принудительный `wrtc_mode = "ws"` исключил:**
   - При `use_sctp_dc=false` и `has_video_flag=false` (без `Twcc`, `SourceVideoTypeMessage` и `ReceiverVideoConstraints` / `assumedBandwidthBps`) входящий поток всё равно замерзал дважды за 14 с (`14:19:12 -> 14:19:18` `6328ms`, `14:19:19 -> 14:19:26` `6585ms`).
   - Отчёт клиента (`14:19:27`, длительность `14.8s`): `Tx: 88.33 KiB in 712 packets (last packet sent 0.388s ago)`, `Rx: 4.65 KiB in 49 packets (last packet received 7.164s ago)` — после ~`14:19:20` от сервера не пришло ни байта.

3. **Что НЕ объясняется правками в `peer.rs` / `61b56f2`:**
   - **`XMPP`** (`89.169.16.1`, отдельный `anet-common/src/wrtc/xmpp.rs`, не менялся с `62b7f64`):
     - `14:19:06`: `WebSocket read timed out after 40s without incoming frames (half-open connection)` — причина discovery-таймаута клиента `b6b2508f`.
     - `14:20:09`: повторный `40s half-open` — задержал `session-initiate` (`fbmu53kl1gfaf`) до `14:20:10` и вызвал discovery-таймауты у `f20af6ed` и `474e3db3` (в `14:21:04` Jicofo закрыл простаивающую сессию с `expired: Idle session timeout`).
   - **`IMAP`** (`imap.mail.ru:993`, `14:19:44`): `Timeout reading line from IMAP socket: deadline has elapsed`.
   - Заморозка `Colibri-WS` воспроизводилась и до `61b56f2` (на NL `e621798`, `25s read timeout`), а в `ktalk_ss.log` ядро Linux видело `0 B` входящих после WS `Ping`, ACK-нутого WARP за `7 ms`.

#### В. Уточнённый план действий
1. **Код (обязательный фикс регрессии):**
   - Не давать `check_dead_reason()` убивать комнату, пока идёт активный реконнект `Colibri-WS` (grace-флаг `ws_reconnecting` или учёт `reconnect_attempts` до исчерпания попыток).
   - В `61b56f2` вернуть гарды `!dc_open_ws` / `!(has_video_flag && is_connected_ws)` (либо ослабить/откатить агрессивный 6-секундный активный пробинг).
2. **Инфраструктура (проверка первопричины заморозки `Rx` и `XMPP`):**
   - Один контрольный прогон на ноде с прямым маршрутом без `wgcf-profile`: фикс watchdog уберёт самострел на 500-мс реконнекте, но 40-секундные half-open на `XMPP` и зависание `Rx` на `Colibri-WS` он не вылечит.
