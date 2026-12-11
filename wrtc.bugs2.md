# Диагностика `wrtc` (`media_video`, `rtcp_only` vs `twcc`) на `v0.7.2-557-gb32822e`

> **Актуально на `v0.7.2-557-gb32822e` (`b32822e`)** (развитие после отчёта в `wrtc.bugs.md`)
> **Контекст:** полные доменные имена комнат, идентификаторы комнат, внешние IP-адреса, токены сессий, пароли и публичные ключи убраны и заменены условными обозначениями (`<room>.ktalk.ru`, `<jvb>.ktalk.host`, `<server_ip>`, `<client_ip>`). Эфемерные ID участников JVB (`b2ac6a47`, `f97fe27d`, `c7c36a47`, `87c085e4`, `4f8c6a47`, `d53279eb`) сохранены для привязки к логам.

---

## 1. Общие условия тестов (`v0.7.2-557-gb32822e`)

Все прогоны выполнены на одной комнате `<room>.ktalk.ru` (медиасервер `<jvb>.ktalk.host`, `region="kontur"`, ICE Tier 0 прямой UDP `:10002`, клиент Linux, сервер Linux).

### Что уже изменилось по сравнению с `@32e78c5` (`wrtc.bugs.md`):
- Включены чистые `P=0` keyframes (`VP8_KEYFRAME_1080P_HEADER` на каждом RTP-пакете — столов в тихом простое и при 55 pps больше нет).
- Включено логирование `JVB WS IN` (`ColibriClass::Unknown` -> `ForwardedSources`, `SenderSourceConstraints`, `ConnectionStats`, `ServerHello`).
- Выставлен корректный статический пейсер:
  - `downlink_pacing_ns_per_byte = 18` (~444 Мбит/с)
  - `uplink_pacing_ns_per_byte = 22` (~363 Мбит/с)
  - `pacing_horizon_ns = 3000000` (3 мс)
  - `video_mtu_overhead = 110`, `min_tun_mtu = 900`, `max_video_batch_bytes = 1260`, `video_batch_max_packets = 16`, `uplink_burst_max_packets = 64`
- Выставлен `udp_socket_buffer_size = 16777216`:
  - **Сервер** получает от ОС `SO_RCVBUF=32768 KiB`, `SO_SNDBUF=32768 KiB`.
  - **Клиент (Linux)** ограничен лимитом ядра по умолчанию: **`SO_RCVBUF=416 KiB`**, **`SO_SNDBUF=416 KiB`** (что соответствует целевому ограничению: решение не должно требовать `sysctl` на клиенте — Linux/Win/Android).
- Конфиг ролей:
  - Сервер: `wrtc_mode = "auto"`, `jvb_use_turn = false`, `turns_proxy_priority = false`.
  - Клиент: `wrtc_mode = "media_video"`.
- Замер скорости: `iperf3 -c speedtest.milkywan.fr -p 9201 -P 4 -t 30` (Upload) и `-R` (Download) + работа Telegram в фоне.

---

## 2. Сводная таблица прогонов (`b32822e`)

| Прогон | Режим `wrtc_bwe` | Окно логов (UTC) | Upload (`iperf3 -P 4 -t 30`) | Download (`iperf3 -P 4 -t 30 -R`) | `ConnectionStats.estimatedDownlinkBandwidth` (JVB) | Ключевые симптомы |
|---|---|---|---|---|---|---|
| **A. `rtcp_only`** | `"rtcp_only"` (сервер `b2ac6a47`, клиент `f97fe27d`) | `21:28:54Z – 21:34:25Z` | `3.43` sender / **`3.17 Mbps`** recv (`Retr 227`), пик `14.7 Mbps` | `11.0` sender / **`8.70 Mbps`** recv (`Retr 2235`, `39.5 vs 31.1 MiB`), пик **`60.8 Mbps`** | Падает с `655k–708k` до **`30,000` (30 кбит/с)** на **обеих** сторонах и держится на 30 кбит/с всю сессию | Тяжёлый старт `iperf3` (`0.00` на 0–1с), длинные ямы `0.00` (6–15с, 19–30с UL; 9–19с, 24–30с DL); обрывы `ForwardedSources: []` по 5–15с; редкие реконнекты ТГ; фоллбэк на WS при простое ≥10с |
| **B. `twcc` #1** | `"twcc"` (сервер `c7c36a47`, клиент `87c085e4`) | `21:46:18Z – 21:48:32Z` | Оборвался: `iperf3: error - control socket has closed unexpectedly` | Не стартовал: `Resource temporarily unavailable` | Клиент **`19.24 Mbps`**, сервер **`19.03 → 20.00 Mbps`** (скачок в ~650× против `30 kbps` в `rtcp_only`) | Сервер 2 раза терял `87c085e4-v0` из `ForwardedSources` (`21:46:36→41`, `21:46:51→53`); через ~1 мин клиент ушёл в `Tx: 0.00 Mbps` (0 новых TUN-пакетов 60с, при живом `PROBE` RTT `65.57 ms`) |
| **C. `twcc` #2** | `"twcc"` (сервер `4f8c6a47`, клиент `d53279eb`) | `21:49:01Z – 21:52:02Z` | `5.45` sender / **`5.02 Mbps`** recv (`Retr 691`), старт **`40.9 Mbps`** | `54.0` sender (`194 MiB`) / **`36.4 Mbps`** recv (`130 MiB`, `Retr 33,325`), старт **`228 Mbps`** (`1–2s`) | До DL оба **`20,000,000` (20 Мбит/с)**; во время DL клиент остался **`20 Mbps`**, сервер просел в 7× до **`2.87 → 3.37 Mbps`** и остался там до конца сессии | В `iperf3` ровные **5-секундные** отсечки `ForwardedSources: []` от JVB (2 раза на UL у сервера, 3 раза за 25с на DL у клиента → суммарно 15с простоя); потери 64 MiB (~33%) на DL; реконнект ТГ; `Downlink/Uplink VP8 video stalled` (порог 10с) не сработал ни разу |

> **Побочное наблюдение пользователя (отдельно от транспорта `wrtc`):** CLI-клиент перестал завершаться по `CTRL+C`.

---

## 3. Детальная хронология прогонов

### Прогон A: `wrtc_bwe = "rtcp_only"` (`21:28:54Z – 21:34:25Z`)

1. **Сигналинг и параметры:**
   - Сервер (`b2ac6a47`) сменил предыдущего участника (`18426a47`), клиент (`f97fe27d`) подключился через STUN direct UDP (`ICE Tier 0`).
   - Оба узла зафиксировали `Negotiated Jingle feedback mode=LegacyRembOnly` (`transport-cc` не согласовано, TWCC-интерцепторы выключены).
2. **Первые секунды и BWE:**
   - В `21:29:30Z` сервер получил от JVB `SenderSourceConstraints { sourceName: "b2ac6a47-v0", maxHeight: 180 }` (при уходе старого участника `18426a47`).
   - В `21:29:50Z` сервер поймал `Uplink VP8 video stalled (age=10197ms)` при пересборке сессии; далее на протяжении теста uplink-видео восстанавливалось.
   - По логам `ConnectionStats` от JVB `estimatedDownlinkBandwidth`:
     - Сервер: `21:29:15Z = 76,026` → `21:29:25Z..21:34:15Z = 30,000` (30 кбит/с до конца сессии).
     - Клиент: `21:29:05Z = 655,360` → `21:30:08Z = 708,051` → `21:30:18Z = 76,026` → `21:30:28Z..21:34:18Z = 30,000` (30 кбит/с до конца сессии).
3. **`iperf3` и ямы `ForwardedSources: []`:**
   - **Upload (`-P 4 -t 30`):** общий итог `3.43` sender / `3.17 Mbps` receiver (`Retr 227`), старт `0.00` (0–1с) → `14.7 Mbps` (`1–2s`) → `14.5 Mbps` (`2–3s`) → спад → **`0.00 bits/sec` на 6–15s (9с)** → всплеск `6.55 Mbps` (`15–19s`) → **`0.00 bits/sec` на 19–30s (11с)**.
   - **Download (`-P 4 -t 30 -R`):** общий итог `11.0` sender (`39.5 MiB`) / `8.70 Mbps` receiver (`31.1 MiB`, `Retr 2235`). Очень тяжёлый старт: `0.00` (0–1с), затем `4.19–6.29 Mbps` первые 7с; пик **`60.8 Mbps` (`22–23s`)**; длинные ямы **`0.00` на 9–19s (10с)** и **`24–30s` (6с)**.
   - В `JVB WS IN` на обеих сторонах (особенно в `21:30:20..21:33:31Z`) видно, что JVB регулярно сбрасывает `ForwardedSources: []` интервалами по 5–15с, а на клиенте трижды сработал `Downlink VP8 video stalled` (`21:31:11Z` `age=10007ms` → восстановился `21:31:17Z`; `21:32:31Z` `age=10040ms` → восстановился `21:32:37Z`; `21:34:12Z` → сервер ушёл в WS fallback, при этом `raw_v_rx` продолжал расти за счёт probing от `jvb-v0`, `SSRC=3530158137`, пока `valid_v_rx` стоял).

---

### Прогон B: `wrtc_bwe = "twcc"` Run 1 (`21:46:18Z – 21:48:32Z`)

1. **Сигналинг и BWE:**
   - Сервер `c7c36a47`, клиент `87c085e4`. Оба: `Negotiated Jingle feedback mode=NegotiateOfferedTwcc` (`transport-cc` присутствует в `session-accept`, включены `TwccSender` + `TwccReceiver` 20ms).
   - `ConnectionStats.estimatedDownlinkBandwidth` вырос с 30 кбит/с до **`19,243,102`** на клиенте и **`19,029,120 → 20,000,000`** на сервере (~19–20 Мбит/с).
   - В `21:46:26Z` сервер получил `SenderSourceConstraints { sourceName: "c7c36a47-v0", maxHeight: 180 }` (уход старого участника `30436a47`).
2. **Обрыв `iperf3` и зависание клиентского data-plane:**
   - На сервере `87c085e4-v0` дважды выпадал из `ForwardedSources` на 2–5с (`21:46:36→21:46:41Z`, `21:46:51→21:46:53Z`), но на `iperf3` управляющий сокет оборвался (`control socket has closed unexpectedly`).
   - Клиент `[STATS]` в `21:47:25Z` (`1.0 min`): `RTT 65.89ms`, `Speed 0.21 / 5.53 Mbps`, `Tx: 39.59 MiB (33169 dgrams)`.
   - Клиент `[STATS]` в `21:48:25Z` (`2.0 min`): `Speed 0.00 / 0.00 Mbps`, **`Tx` замер на `33169` (+0 TUN-пакетов за 60с)**, `Rx` вырос минимально (`16672 → 16744`, +72), но **`RTT 65.57ms` продолжал обновляться** (in-tunnel `PROBE_IDENTIFIER` от `rx_probe` не инкрементирует `tx_packets` — транспорт формально оставался жив, но пользовательский TUN-поток/маршрутизация после краша управляющего канала остановились). Попытка `iperf3 -R` завершилась ошибкой `Resource temporarily unavailable`.

---

### Прогон C: `wrtc_bwe = "twcc"` Run 2 (`21:49:01Z – 21:52:02Z`)

Этот прогон дал самую чистую и сопоставленную по миллисекундам картину поведения JVB + клиента + сервера в режиме `twcc`.

1. **Инициализация и BWE до нагрузки (`21:49:01Z – 21:50:15Z`):**
   - Сервер `4f8c6a47`, клиент `d53279eb`. Оба в `NegotiateOfferedTwcc`.
   - `21:49:33Z`: сервер получил `SenderSourceConstraints { sourceName: "4f8c6a47-v0", maxHeight: 180 }` при уходе `c7c36a47`.
   - К `21:50:05Z` (клиент) и `21:50:12Z` (сервер) `ConnectionStats.estimatedDownlinkBandwidth` на **обеих** сторонах установился на **`20,000,000`** (20 Мбит/с).

2. **Upload (`iperf3 -P 4 -t 30`, старт `~21:50:16Z`):**
   - Старт без задержки (`0–1s`): **`40.9 Mbps`** → `1–2s`: **`22.0 Mbps`** → `2–3s`: **`15.7 Mbps`**.
   - Далее — **две 9-секундные ямы `0.00 bits/sec`:**
     - `3.00–12.00s`: `0.00 bits/sec` (разгон возобновился в `12–13s` до `9.82 Mbps`).
     - `19.00–28.00s`: `0.00 bits/sec` (в `28–30s` восстановление до `2.82 Mbps`).
   - Итог UL: `5.45` sender / **`5.02 Mbps`** receiver (`Retr 691`, `19.5 MiB` vs `17.9 MiB`).
   - **Точное совпадение с `JVB WS IN` на сервере (`4f8c6a47`):**
     - `21:50:23Z`: `ForwardedSources: []` (пропал `d53279eb-v0`) → `21:50:28Z`: восстановлен (**ровно 5.0с**).
     - `21:50:38Z`: `ForwardedSources: []` → `21:50:43Z`: восстановлен (**ровно 5.0с**).
     - Плюс ~4с сверху на TCP RTO экспоненциальный backoff дают ровно наблюдаемые 9-секундные нули в `iperf3`.

3. **Download (`iperf3 -P 4 -t 30 -R`, старт `~21:50:51Z`):**
   - Старт без провала: `0–1s` **`67.0 Mbps`** → `1–2s` **`228 Mbps`** → `2–3s` **`102 Mbps`**!
   - Далее канал рухнул в серию из **трёх** провалов `0.00 bits/sec`:
     - `3.00–7.00s` (4с `0.00`), затем пик `171 Mbps` (`11–12s`),
     - `13.00–21.00s` (8с `0.00`), всплеск `48.2 Mbps` (`21–22s`),
     - `23.00–30.00s` (7с `0.00`).
   - Итог DL: **`54.0 Mbps`** sender (`194 MiB`) / **`36.4 Mbps`** receiver (`130 MiB`, **`Retr 33,325`**, потеряно **64 MiB ≈ 33%** трафика!).
   - **Точное совпадение с `JVB WS IN` на клиенте (`d53279eb`):**
     - `21:50:58Z`: `ForwardedSources: []` (вырублен `4f8c6a47-v0`) → `21:51:03Z`: восстановлен (**ровно 5.0с**).
     - `21:51:08Z`: `ForwardedSources: []` → `21:51:13Z`: восстановлен (**ровно 5.0с**).
     - `21:51:18Z`: `ForwardedSources: []` → `21:51:23Z`: восстановлен (**ровно 5.0с**).
     - За 25 секунд теста клиент трижды сидел без downlink ровно по 5 секунд (15с из 25с в чёрной дыре) → именно это оборвало Telegram в реконнект.
   - Клиент `[STATS]` в `21:51:19Z` (`2.0 min`): `RTT 65.33ms`, `Speed 19.83 / 3.10 Mbps`, `Rx: 144.61 MiB (158,841 dgrams)`, `Tx: 22.50 MiB (51,895 dgrams)`.

4. **Асимметричный коллапс серверного BWE после Download:**
   - На клиенте (`d53279eb`) JVB `ConnectionStats.estimatedDownlinkBandwidth` **не упал**: `21:50:05Z = 20,000,000` → `21:51:05Z = 20,000,000` → `21:51:55Z = 20,000,000`.
   - На сервере (`4f8c6a47`) во время клиентского Download `estimatedDownlinkBandwidth` **обвалился в 7 раз и больше не восстановился**:
     - `21:50:52Z`: `20,000,000`
     - `21:51:02Z`: **`2,870,451`**
     - `21:51:12Z`: **`3,239,784`**
     - `21:51:22Z – 21:52:02Z`: застрял на **`3,373,893`** (~3.37 Мбит/с).

---

## 4. Главный вывод и подтверждённые корневые причины в коде

Переход с `rtcp_only` на `twcc` показал реальную картину: **JVB на Контур.Толк открывает канал до ~20 Мбит/с в `twcc` (против 30 кбит/с в `rtcp_only`), пик скакнул до 228 Мбит/с (средняя DL 36.4 Мбит/с вместо 8.7 Мбит/с)**, но дальнейший рост и стабильность упираются в 5 конкретных дефектов архитектуры и реализации:

### Причина #1 (КРИТИЧЕСКАЯ): Слепой статический pacing (363 / 444 Мбит/с) без учёта BWE и пропускной способности
- **Где:** `anet-client-core/src/transport/wrtc.rs:1223–1238`, `anet-server/src/servers/wrtc.rs` (`downlink_pacing_ns_per_byte = 18` → ~444 Мбит/с, `uplink_pacing_ns_per_byte = 22` → ~363 Мбит/с).
- **Механика:**
  - Транспорт вообще не читает ни `ConnectionStats.estimatedDownlinkBandwidth` (~20 Мбит/с), ни реальный BWE/TWCC-обратную связь, а сразу на старте TCP-теста вливает в UDP столько, сколько позволяет фиксированный потолок 363–444 Мбит/с (`40.9 Mbps` на UL, **`228 Mbps` на DL** в `1–2s`).
  - Для JVB (и маршрутизатора/приёмника) такой бёрст 2×–11× сверх оценённого BWE выглядит как катастрофическая перегрузка видеопотока: JVB жёстко отрубает `ForwardedSources: []` на **5 секунд** (2 раза на UL, 3 раза за 25с на DL).

### Причина #2 (КРИТИЧЕСКАЯ): Переполнение `SO_RCVBUF = 416 KiB` на клиенте + мгновенная обратная связь `TwccReceiver` (20мс)
- **Где:** `anet-common/src/wrtc/peer.rs:2211–2219` (`TwccReceiverBuilder::default().with_interval(Duration::from_millis(20))`), буфер сокета клиента `416 KiB`.
- **Механика:**
  - На скорости **`228 Mbps` (~28.5 МБ/с)** дефолтный приёмный буфер ядра Linux (`416 KiB`, как и типичные лимиты на Windows/Android без root/`sysctl`) переполняется за **~14.6 мс**, отбрасывая хвосты пачек — в результате на DL потеряно **64 MiB из 194 MiB (~33%, `33,325 Retr`)**.
  - `TwccReceiver` каждые 20мс честно отправляет эти массовые потери и скачки межпакетной задержки обратно в JVB. JVB немедленно режет клиентский downlink через `ForwardedSources: []` каждые 5–10 секунд.
  - Поскольку поднимать `sysctl net.core.rmem_max` на клиентах нельзя (требование кроссплатформенности), **единственный способ не рвать 416 KiB буфер — ограничивать и сглаживать скорость отдачи на сервере (BWE/AIMD/TWCC pacing) ниже порога потерь клиента**.

### Причина #3 (ВЫСОКАЯ): Порог stall fallback `10 секунд` никогда не срабатывает на 5-секундных отсечках JVB
- **Где:**
  - Клиент: `anet-client-core/src/transport/wrtc.rs:1117, 1158` (`let stalled = age >= 10_000;`).
  - Сервер: `anet-server/src/servers/wrtc.rs:86` (`const VIDEO_STALL_TIMEOUT_MS: u64 = 10_000;` — активный DL только при `age <= 10_000`).
- **Механика:**
  - В режиме `twcc` JVB стабильно отключает `ForwardedSources` на **5.0 секунд** и сразу восстанавливает их до истечения 10 секунд (`21:50:23→28`, `21:50:38→43`, `21:50:58→21:51:03`, `21:51:08→13`, `21:51:18→23`).
  - В итоге **`Downlink/Uplink VP8 video stalled` не сработал ни разу за оба прогона `twcc`**, резервный канал Colibri-WS не перехватывал трафик во время блэкаутов, и все фоновые пакеты (включая keepalive/ACK Telegram) гарантированно пропадали в чёрной дыре по 5 секунд подряд.
  - Фактически `JVB WS IN` уже мгновенно присылает событие `ForwardedSources: []` в тот же миллисекундный момент, когда JVB отключает видеопоток, то есть **не нужно даже ждать 10с таймера**, чтобы переключить передачу критичных/обычных данных на WS на время простоя VP8.

### Причина #4 (ВЫСОКАЯ): `SourceVideoTypeMessage ("videoType":"desktop")` — мёртвый код для Контур.Толк
- **Где:** `anet-common/src/wrtc/peer.rs:2364–2401` и `anet-common/src/wrtc/xmpp_xml.rs:985, 1226`.
- **Механика:**
  - В `peer.rs:2364–2401` отправка JSON `{"colibriClass":"SourceVideoTypeMessage","videoType":"desktop","sourceName":...}` выполняется **только внутри `DataChannelEvent::OnOpen` при `session.has_data_channel && use_sctp_dc`**.
  - У комнат Контур.Толк (`<room>.ktalk.ru`) в Jingle-оффере отсутствует SCTP DataChannel (`session.has_data_channel == false`), управляющий канал идёт через **Colibri WebSocket**. В результате `SourceVideoTypeMessage` не отправляется **вообще никогда**.
  - Одновременно в XMPP/Jingle `xmpp_xml.rs:985, 1226` жёстко зашито `<videoType>camera</videoType>` и `videoType="camera"`.
  - Как следствие, JVB считает поток 180p-камерой (в логах сервера прямо зафиксировано `SenderSourceConstraints { maxHeight: 180 }`) и применяет строгий бюджет/фильтры камерного видео вместо режима демонстрации экрана (`desktop`).

### Причина #5 (ВЫСОКАЯ): Неполная/несимметричная работа TWCC и деградация BWE сервера (`20M -> 2.87M`)
- **Где:** `anet-common/src/wrtc/peer.rs:2028, 2040, 2098, 2156, 3517–3535`, `anet-server/src/servers/wrtc.rs` / `wrtc.rs`.
- **Механика:**
  - На момент регистрации медиакодеков в `MediaEngine` (`peer.rs:2028, 2040, 2098, 2156`) у VP8/Opus передаётся `rtcp_feedback: vec![]` (без явного `transport-cc` feedback в `RTCPFeedback` кодека, хотя header extension `transport-cc` регистрируется отдельно); все пакеты VP8 маркируются фиктивным `VP8_KEYFRAME_1080P_HEADER` (`P=0`) с `extension: false`.
  - В `twcc` Run 2 во время клиентского DL сервер отдал `194 MiB` и принял **`51,895` TX-дейтаграмм** клиентских TCP ACK и probing-пакетов. При этом **на клиенте JVB сохранил BWE `20,000,000`**, а **на сервере `ConnectionStats.estimatedDownlinkBandwidth` обрушился с `20,000,000` до `2,870,451–3,373,893`** и застрял там до завершения сессии (при этом в клиентском `stats` `RTT` и `Rx` продолжали идти).
  - Дополнительно в `Send` тракте видео (`peer.rs`) общая блокировка `video_write_lock` + `tokio::time::sleep_until` внутри `lock` создаёт задержки джиттера по отправке RTP-пакетов, которые `TwccReceiver` на приёмной стороне воспринимает как очередь/перегрузку на канале.

---

## 5. Итог и направления следующих правок

1. **Адаптивный pacing вместо слепых 363 / 444 Мбит/с (главный рычаг скорости и стабильности на Windows/Linux/Android):**
   - Прекратить вливать бёрсты `228 Mbps` в `416 KiB` сокет клиента и `~20 Mbps` окно JVB.
   - Управлять темпом отправки на базе реального BWE / обратного отклика (плавный pacing + ограничение/AIMD по потерям и росту задержки TWCC/`ConnectionStats`), чтобы удерживать устойчивый поток (ориентир 50–150+ Мбит/с без `ForwardedSources: []` и без 33% дропа в `SO_RCVBUF`), не требуя `sysctl`.
   - Вынести `sleep_until` пейсера из-под удержания долгого mutex/отдавать точные RTP `wall_ts` в момент фактической отправки, чтобы не искажать межпакетные интервалы для TWCC.
2. **Мгновенное переключение на Colibri-WS при отсечке JVB (не ждать 10 секунд):**
   - Обрабатывать `ForwardedSources` в `JVB WS IN`: если видеоисточник удалённой стороны отсутствует в `ForwardedSources` (пришёл `[]`), или если `age >= 2_000–3_000 ms` (вместо `10_000 ms`), немедленно переводить критичный/текущий трафик на Colibri-WS, не допуская 5-секундных блэкаутов и отвалов Telegram.
3. **Починить сигнализацию `desktop` для Контур.Толк и JVB без SCTP DataChannel:**
   - Отправлять `SourceVideoTypeMessage` с `"videoType":"desktop"` **по Colibri WebSocket** сразу после открытия WS (а не только в `DataChannelEvent::OnOpen`), и сменить `<videoType>camera</videoType>` / `videoType="camera"` на `"desktop"` в `xmpp_xml.rs:985, 1226` (в режиме `media_video` / `auto`).
4. **Доисследовать падение серверного BWE (`20M -> 2.87M`) и краш `twcc` Run 1:**
   - Логировать исходящие/входящие TWCC feedback (`delta`, `lost`, `recv_rate`) и `ReceiverVideoConstraints` на сервере и клиенте, чтобы видеть, почему серверный BWE не восстанавливается после пика, и почему в `twcc` Run 1 после обрыва `iperf3` клиентский TUN-tx перестал отправлять пакеты при живом `PROBE` RTT.
5. **Отдельная проверка:** починить обработку `SIGINT` (`CTRL+C`) в CLI-клиенте.

---

## 6. Дополнение: диагностика на `65bfadd` (`wrtc_bwe = "off"`, провод без БС)

После применения фиксов из `65bfadd` (`videoType="desktop"`, `rtcp_feedback` на VP8, `AdaptiveVideoPacer`, быстрый stall fallback `2.5s` / `fwd=false`) был выполнен контрольный прогон на **обычном проводном соединении без операторских Белых Списков**, но с **`wrtc_bwe = "off"`** на клиенте и сервере (`mtu = 1500`, `downlink_pacing_ns_per_byte = 18`, `uplink_pacing_ns_per_byte = 22`).

### 6.1. Метрики `iperf3 -c tls.bbr.iperf.bytel.fr -p 9201 -P 4 -t 30` (`08:35:54Z – 08:38:10Z`)
- **Upload (`-P 4 -t 30`):**
  - Итог: **`6.64 Mbps` sender / `5.12 Mbps` receiver (`Retr 445`)**.
  - Старт: `22.9 Mbps` (`0–1s`) → `3.15 Mbps` (`1–2s`) → провал в **`0.00 bits/sec` на `7–13s` (6 секунд)** → вялое восстановление до `4–11 Mbps`.
- **Download (`-P 4 -t 30 -R`):**
  - Итог: **`52.0 Mbps` sender (`186 MiB`) / `41.0 Mbps` receiver (`147 MiB`, `Retr 25,166`)**.
  - Резкий старт: `54.5 Mbps` (`0–1s`) → **`204 Mbps` (`1–2s`)** → **`230 Mbps` (`2–3s`)** → **`229 Mbps` (`3–4s`)**.
  - Затем серии провалов в **`0.00 bits/sec` на `15–16s` и `23–26s`** (задержка отдельных кадров 3–7 секунд при перебросе в `Colibri-WS`) с коротким всплеском `118 → 115 Mbps` на `17–19s`.

### 6.2. Почему на кабеле без БС при `wrtc_bwe = "off"` всё равно сработал откат в `Colibri-WS`

По сопоставлению клиентского и серверного логов (`08:35:54Z – 08:38:10Z`) установлена точная 4-звенная цепочка:

1. **Противоречие `session-accept` и пустого `Registry::new()` обрушило BWE моста до `30 kbps`:**
   - В `session-initiate` Jicofo (`ycs3y048.ktalk.ru`) предлагает `transport-cc`, `abs-send-time`, `RTX`, `goog-remb`.
   - При `wrtc_bwe = "off"` в `peer.rs:2402` создаётся пустой `Registry::new()` (нет **ни RTCP SR/RR, ни REMB, ни TWCC, ни NACK**), однако `jingle_feedback_policy(Off) -> LegacyRembOnly` в `session-accept` всё равно декларирует `goog-remb`, `ccm fir`, `nack`, `nack pli`.
   - Не получая вообще никакого RTCP/REMB/TWCC-фидбека, JVB уронил `ConnectionStats.estimatedDownlinkBandwidth`:
     - Клиент: `08:36:25Z` `70 kbps` → `08:36:35Z` **`30 kbps`** (и держится на 30 кбит/с до конца).
     - Сервер: `08:36:15Z` `524 kbps` → `08:36:25Z` `56 kbps` → `08:36:35Z` **`30 kbps`**, с падением `SenderSourceConstraints maxHeight: 180` в `08:36:34Z`.
2. **При `30 kbps` BWE + `2160p desktop` + `assumedBandwidthBps = 500_000_000` JVB вошёл в цикл «5 сек OFF / 5 сек ON»:**
   - Даже **в полном простое после окончания `iperf3`** (`08:37:35Z – 08:38:10Z`, на одном 500-мс keepalive!) JVB `BandwidthAllocator` строго каждые 5 секунд сбрасывал и возвращал `ForwardedSources`:
     `08:36:41 OFF → 08:36:51 ON → 08:36:55 OFF → 08:37:00 ON → 08:37:05 OFF → 08:37:15 ON → 08:37:20 OFF → 08:37:30 ON → 08:37:35 OFF → 08:37:40 ON → 08:37:45 OFF → 08:37:50 ON → ...`
   - В начале сессии (до `08:36:30Z`) в комнате также висел неактивный «призрак» `0c636a47` (`active: false`), перетягивавший на себя `lastN: 1` до своего выхода.
3. **Мгновенный триггер `fwd_state == Some(false)` в `evaluate_dl_video_stall` (0 мс ожидания):**
   - В `anet-client-core/src/transport/wrtc.rs:103` условие `if fwd_state == Some(false) { true }` вызывало немедленный `VideoRxStall { stalled: true }`, даже когда валидные видеопакеты приходили **14–87 мс назад** (`08:36:41Z age=14ms`, `08:37:05Z age=51ms`, `08:37:20Z age=34ms`, `08:37:35Z age=87ms`).
   - Пока `valid_v_rx` тормозился, `raw_v_rx` продолжал тикать (`age=5..11ms`) на служебном потоке JVB `ssrc=2549105505` (`jvb-v0`).
4. **Переброс 200+ Мбит/с в одиночный TCP `Colibri-WS` + 1-секундный спам `ReceiverVideoConstraints` + переполнение `SO_RCVBUF = 416 KiB`:**
   - После сигнала `stalled: true` сервер на `<= 12 с` уводил весь downlink в JSON+Base64 поверх одного TLS-сокета `Colibri-WS` (создавая HOL-блокировки на 3–7 секунд и дыры `0.00 bits/sec`), а `handle_wrtc_warmup_tick` **каждую 1 секунду спамил `ReceiverVideoConstraints`** в Colibri-WS.
   - При активном видео `AdaptiveVideoPacer` игнорировал `jvb_bwe_bps = 30_000` (из-за фильтра `>= 5_000_000`) и за 1 с разгонялся до `downlink_pacing_ns_per_byte = 18` (~444 Мбит/с). На горизонте `3 мс` пачка из 64 пакетов занимала `1.5 мс < 3 мс`, то есть **`sleep_until` не срабатывал ни разу**, заливая `204–230 Mbps` напрямую в клиентский сокет `SO_RCVBUF = 416 KiB` (**`25,166 Retr`**).
   - Также обнаружен скрытый баг в `AdaptiveVideoPacer` (`colibri.rs:632`): для `twcc` при `estimatedDownlinkBandwidth = 20_000_000` формула `90%` (`18 Mbps`) искусственно зажала бы потолок пейсера до `~20 Мбит/с` (`400 ns/byte`) даже при чистом канале.

---

## 7. Сравнительный разбор `openlibrecommunity/olcrtc` и `zarazaex69/j`

Проведён аудит исходников `olcrtc` (`internal/engine/jitsi/*`, `internal/transport/vp8channel/*`) и `zarazaex69/j` (`internal/jingle/*`, `internal/peer/*`):

1. **Реальный транспорт `olcrtc` для Jitsi vs `vp8channel`:**
   - Для Jitsi `olcrtc` по умолчанию работает через **`colibri-ws` или `SCTP DataChannel`** (`bridge.go`, raw binary), используя VP8-трек исключительно как **1 FPS заглушку (`20 Б` `16×16` keyframe `vp8Keepalive`)** для обновления `lastRtpReceived` на JVB.
   - Модуль `vp8channel` создан не для 50–200 Мбит/с через JVB, а под **Яндекс.Телемост / WBStream** (потолок шейпера SFU ~10 Мбит/с): внутри `vp8channel` поверх `TrackLocalStaticSample` (под единым `writeMu`, `30 FPS` тикер = `33.3 мс`, батчинг `OLKB` до 64 кадров) работает **KCP (`nc=1`, окно `4096`, без congestion control) + `smux` + `reorderBuffer(256)` + `forceKeepalive`**.
2. **Почему пустой `Registry{}` работает в `olcrtc`, но ломается в ANet:**
   - В `olcrtc` либо идёт 1 FPS keepalive, либо `maxHeight: 720` (~10 Мбит/с без `assumedBandwidthBps = 500_000_000`), что не провоцирует `BandwidthAllocator` JVB. При попытке ANet передавать `2160p desktop` и `50–230 Mbps` без RTCP/TWCC JVB гарантированно сваливает BWE в `30 kbps`.
   - `olcrtc` **никогда не сваливается в `Colibri-WS`** при временных переключениях `ForwardedSources` (держится на реконнекте сессии и KCP-таймерах).
3. **Что полезно перенести из `olcrtc` / `zarazaex69/j`:**
   - Строгое соответствие `session-accept` / SDP возможностям `MediaEngine` и `Registry` (не обещать `goog-remb`/`nack` при пустом `Registry`).
   - Отсутствие мгновенного отката в `Colibri-WS` при кратковременных событиях `ForwardedSources` пока реальные RTP-кадры продолжают приходить.
   - Реалистичные параметры видеоограничений (`1080p` вместо `4K 2160p`, умеренный `assumedBandwidthBps`) и жёсткий потолок пейсинга ниже переполнения `416 KiB` `SO_RCVBUF` (`64..100 ns/byte`, т.е. `80–125 Мбит/с` при горизонте `1.5 мс`).

---

## 8. Дополнение: проверка на `v0.7.2-561-g22b5d67` (`22b5d67`) с явным `wrtc_bwe = "off"`

Пользователь собрал коммит `22b5d67` и повторил прогон на `<room>.ktalk.ru` (`09:35:36Z – 09:38:49Z`), оставив в обоих конфигах (`server.toml` и `client.toml`) **`wrtc_bwe = "off"`**.

### 8.1. Что фактически работало в этом прогоне
1. **Дефолтный `twcc` из `dfff359` не применялся**, так как явный параметр `wrtc_bwe = "off"` в конфигах перекрыл значение по умолчанию:
   - Сервер (`5d546a47`): `WebRTC transport mode: Auto (bwe=Off)` (`feedback=NoFeedback`, пустой `Registry::new()`).
   - Клиент (`303da365`): `Selected WebRTC transport mode: MediaVideo (bwe=Off)` (`feedback=NoFeedback`, пустой `Registry::new()`).
   - При этом Jicofo в `session-initiate` явно предлагал `transport-cc`, `abs-send-time`, `nack`, `nack pli`, `ccm fir` (и без `goog-remb`), но в `session-accept` с обеих сторон не ушло ни одного `<rtp-hdrext>` / `<rtcp-fb>` и не отправлялся ни один RTCP/TWCC-отчёт.
2. **Прямое следствие `bwe=Off` — обвал JVB BWE до `30 kbps` через 20 секунд и цикл отключений `ForwardedSources: []` каждые 5–20 секунд:**
   - Сервер `estimatedDownlinkBandwidth`: `419 kbps` (`09:35:57Z`) → **`30 kbps`** (`09:36:17Z..09:38:27Z`).
   - Клиент `estimatedDownlinkBandwidth`: `70 kbps` (`09:36:05Z`) → **`30 kbps`** (`09:36:15Z..09:38:45Z`).
   - Из-за `30 kbps` BWE мост JVB `BandwidthAllocator` **каждые 5 секунд выключал и включал `ForwardedSources`** даже на полном простое после окончания тестов (`09:38:03Z..09:38:49Z`), а во время `iperf3 -R` выключил downlink клиента на **10 секунд (`09:37:23Z–09:37:33Z`)** и **20 секунд (`09:37:38Z–09:37:58Z`)**.
   - Реальный возраст валидных видеокадров (`valid_v_rx`) достигал **`1350–6093 мс`**, поэтому переход в `Colibri-WS` на 1.5–15 секунд был закономерной реакцией на реальный стоп видео от JVB (и дал пик `RTT 845.74 ms`).
3. **Замер `iperf3 -c tls.bbr.iperf.bytel.fr -p 9201 -P 4 -t 30`:**
   - **Upload:** `10.1 Mbps` sender / **`8.78 Mbps`** receiver (`Retr 577`, пик `28.3 Mbps`, старые провалы `0.00 bits/sec` на `2–3s`, `12–14s`, `22–24s` в такт с отсечками JVB).
   - **Download (`-R`):** `12.5 Mbps` sender / **`8.56 Mbps`** receiver (`Retr 6031` против `25,166 Retr` в `65bfadd`; старт `18.9 → 73.4 Mbps` до срабатывания `AdaptiveVideoPacer`, затем провал в `0.00 bits/sec` на `2–4s`, `10–11s`, `17–19s`, `27–30s` из-за 10–20с пауз JVB).

### 8.2. Выявленный и исправленный баг инверсии гистерезиса в `evaluate_dl_video_stall`
В клиентском логе в `09:37:40Z` зафиксировано мгновенное ложное переключение внутри одной секунды:
- `09:37:40Z`: `Downlink VP8 video stalled (age=Some(1353) ms, fwd=Some(false))` → `video-rx-stall stalled: true`.
- `09:37:40Z` (+2 мс): `Downlink VP8 video recovered (fwd=Some(false)) ... valid_v_rx=24218 (age=1355ms)` → `video-rx-stall stalled: false` при **отсутствии новых кадров** и `fwd=false`.
- `09:37:40Z` (+500 мс): `Downlink VP8 video stalled (age=Some(1854) ms, fwd=Some(false))` → снова `stalled: true`.

**Причина (`anet-client-core/src/transport/wrtc.rs:103-107`):** порог входа при `fwd=false` (`age >= 1_200`) был ниже порога выхода (`age >= 1_500`). При `1_200 <= age < 1_500` вход переводил флаг в `true`, а следующая проверка с `age = 1355 < 1500` сразу сбрасывала его обратно в `false`.

**Исправление:** инвертированный гистерезис исправлен на строгий однонаправленный:
- Вход в `stall`: `(fwd_state == Some(false) && age >= 1_500) || age >= 3_000`.
- Выход из `stall` (остаётся `true`, пока): `age >= 800 || (fwd_state == Some(false) && age >= 300)` — сброс происходит только после реального прихода новых VP8-кадров.

> **Следующий шаг для проверки пропускной способности:** убрать `wrtc_bwe = "off"` из `server.toml` и `client.toml` (или выставить **`wrtc_bwe = "twcc"`** с обеих сторон), чтобы реально задействовать `AdaptiveVideoPacer` + `TwccSender`/`TwccReceiver` на Ktalk JVB.



---

## 9. Проверка `wrtc_bwe = "twcc"` на `v0.7.2-561-g22b5d67`: обвал `-R`, зависание TUN (общий баг QUIC + WRTC) и план исправлений

Проведён прогон с явным `wrtc_bwe = "twcc"` на обеих сторонах (`09:47:53Z – 09:50:44Z`, бинарник `v0.7.2-561-g22b5d67`, т.е. до фикса инверсии гистерезиса `8d27400`, но сам гистерезис в этом прогоне не срабатывал).

**Наблюдаемый симптом (воспроизводится также на stress test локального QUIC):**
- На `iperf3 -P 4 -t 30` (upload): `6.50 Mbps` sender / `4.92 Mbps` receiver (`595 Retr`, на `09:48:35Z` сервер ловил `ForwardedSources: []` на 3 с, BWE проседал `19417 → 4318 kbps`, затем восстановился до `19561 kbps` к `09:49:04Z`).
- На `iperf3 -P 4 -t 30 -R` (download, старт `09:49:21Z`):
  - `0–1s`: `38.8 Mbps`
  - `1–2s`: **`73.4 Mbps`**
  - `2–3s`: `12.6 Mbps`
  - `3.00–58.54s`: **полный `0.00 bits/sec` навсегда** (всего принято `14.9 MBytes`).
- После реконнекта: **аутентификация проходит успешно, сессия поднимается, но пользовательского трафика нет**.

---

### 9.1. Факты из логов (`09:49:21Z – 09:50:44Z`), доказывающие локализацию

1. `09:49:24Z`: клиент получает `ForwardedSources: []`, на сервере `estimatedDownlinkBandwidth` обваливается **`19561 → 3806 kbps`** и остаётся замороженным на `3806 kbps` до конца лога (`09:50:44Z`).
2. `09:49:25Z → 09:49:29Z`: клиент выставляет `video-rx-stall: true`, сервер временно уходит в Colibri-WS, и уже через 4 секунды (`09:49:29Z`) JVB **возвращает видеопоток**:
   - клиент: `ForwardedSources: ["72536a47-v0"]`, `Downlink VP8 video recovered` (`valid_v_rx=24153 (+2)`, `v_tx=26997 (+66)`);
   - сервер: снимает `VideoRxStall` (`valid_v_rx=26505 (+66)`, `v_tx=24345 (+12)`).
3. `09:50:10Z` (**через 46 секунд полного блэкаута трафика**):
   - клиентский `[STATS]` печатает свежий **`RTT: 65.69ms`** (обновился с `65.95ms` на `09:49:10Z`), `Total Rx: 24.63 MiB (27551 pkts)`, `Total Tx: 24.51 MiB (31427 pkts)`;
   - клиентский `health_task` (15s watchdog по отсутствию RX) **не срабатывает**;
   - серверный `cleanup_inactive_clients(30)` **не выкидывает** `172.112.222.5` более 75 секунд;
   - на сервере **ноль** предупреждений `[Registry] Downlink queue full` (`client_registry.rs:1105`) и **ноль** ошибок `Failed to write to TUN`.

**Ключевой вывод:** сам транспорт между клиентом и сервером оставался живым — внутритуннельный `PROBE_IDENTIFIER` (ICMP `0x414E`) продолжал ходить с RTT `65.69ms`, поскольку перехватывается в userspace **до TUN** (`anet-server/src/servers/wrtc.rs:557` и `anet-client-core/src/client.rs:1070`). Замёрзла именно **граница TUN ↔ data-plane**, через которую ходит весь пользовательский трафик, но не ходит `PROBE`. (Этот же эффект ранее отмечался в `twcc` Run 1 — «клиентский TUN-tx перестал отправлять пакеты при живом PROBE RTT».)

---

### 9.2. Первопричины общего бага QUIC + WRTC (TUN / data-plane)

В общем для всех транспортов слое (`anet-common/src/atun.rs`, `anet-server/src/server.rs`, `anet-client-core/src/client.rs`) сошлись три дефекта:

1. **`anet-common/src/atun.rs:118, 128–202` — `device.split()` на `tun 0.8.14` + жадный `writer_task` без квоты (регрессия `fe1fe37`)**
   - В `fe1fe37` `tokio::io::split(device)` заменён на `let (mut writer, mut reader) = device.split()?;` (`tun 0.8.14`), а `writer_task` переписан в цикл `writer.write_all(&packet).await` + `rx_to_tun.try_recv()` без лимита батча и без `yield_now()`.
   - В `tun 0.8` разделённые `DeviceReader`/`DeviceWriter` работают поверх одного underlying Linux TUN fd / `AsyncFd`. Под тяжёлым двунаправленным `-R` (высокий поток данных в одну сторону + плотный поток TCP ACK в обратную — как в stress test QUIC, так и при `73.4 Mbps` burst в WRTC) две независимые задачи конкурентно поллят один fd, что приводит к потере/перезаписи readiness waker'а (`epoll` miss): **либо `reader_task`, либо `writer_task` навсегда зависает в `Poll::Pending` без ошибок в логе**.
   - **Почему после реконнекта «auth прошёл, трафика нет»:**
     - Серверный TUN (`anet-test64`) создаётся один раз на процесс `anet-server` (`server.rs:76`) и **переживает реконнекты клиентов**.
     - Если завис серверный `reader_task`: пакеты из сети перестают читаться из `anet-test64` (`route_packet_to_ipv4` вообще не вызывается → 0 логов `Downlink queue full`), `PROBE` продолжает отвечать, любой реконнект клиента проходит ASTP auth, но трафика `0`.
     - Если завис серверный `writer_task`: переполняется `tx_tun` → см. пункт 2.

2. **`anet-server/src/server.rs:170` — блокирующий `tun_writer.send(packet).await` в едином глобальном диспетчере + немой дроп в WRTC**
   - В `b32822e` убрали блокировку на выходе из TUN (`route_packet_to_ipv4` перевели на non-blocking `try_send`), **но на обратном пути (client → TUN) в `server.rs:170` остался блокирующий `tun_writer.send(packet).await`** (из `965a720`) внутри единственной глобальной задачи `client_pkt_rx`, обслуживающей все транспорты сразу.
   - При подвисании `atun::writer_task` задача `client_pkt_rx` блокируется навсегда, `client_pkt_tx` (`4096`) заполняется:
     - В **WRTC** (`servers/wrtc.rs:506, 557, 578, 594, 615`): `last_activity` обновляется до `try_send`, `PROBE_IDENTIFIER` отвечает до `try_send`, а реальные uplink-пакеты попадают в `Err(TrySendError::Full(_)) => {}` (**молча дропаются без единого лога**). В итоге RTT живой, `cleanup_inactive_clients` молчит, `iperf3 -R` не получает ACK и встаёт в `0.00 bits/sec`.
     - В **QUIC** (`servers/quic.rs:189`): `t_tx.try_send(pkt)` забивается в `Full`, но `ServerAuthHandler` и `finalize_client` работают мимо TUN → после реконнекта auth успешен, маршрут зарегистрирован, трафика нет.

3. **Неатомарный teardown клиентского TUN при реконнекте (`anet-common/src/atun.rs:128, 174` + `anet-client-core/src/client.rs:1204, 1771–1804`)**
   - `reader_task` и `writer_task` в `atun.rs` запускаются как detached `tokio::spawn` без `JoinHandle` и без `CancellationToken`. При реконнекте `cleanup_running_session` ждёт `main_task` максимум `150ms`, абортит `t1`/`t2` и сразу сносит/пересоздаёт маршруты и новый `anet-client`, не дожидаясь освобождения старого TUN fd.
   - В `client.rs:1204` (`t2`) стоит блокирующий `tx_to_tun.send(packet).await`: если залипает клиентский `writer_task`, останавливается `t2` → забиваются `duplex` и `tun_inject_tx` в WRTC (`transport/wrtc.rs:1922, 1933`).

> **Экспресс-проверка (сервер vs клиент при воспроизведении):** при зависании трафика сравнить счётчики `ip -s link show anet-test64` (сервер) и `ip -s link show anet-client` (клиент), а также проверить, лечит ли перезапуск одного только клиента или требуется рестарт `anet-server`. Поскольку `atun.rs` общий, исправление нужно применять с обеих сторон.

---

### 9.3. WRTC-специфичные причины обвала в режиме `wrtc_bwe = "twcc"`

1. **Конфликт `AdaptiveVideoPacer` (`anet-common/src/wrtc/colibri.rs:574–644`) с реальным JVB BWE и `SO_RCVBUF = 416 KiB`:**
   - В `peer.rs:2423–2432` двусторонний TWCC (`TwccSender` + `TwccReceiver 20ms`) + NACK + RTCP SR/RR включены и работают.
   - Однако `AdaptiveVideoPacer` из `dfff359` имеет:
     - `min_ns = 64` (~125 Mbps), `initial = 100` (~80 Mbps), и **жёсткий пол `max_ns = 160` (~50 Mbps)** — пейсер физически **не может** замедлиться ниже `50 Mbps` даже при `stall` или обвале BWE;
     - фильтр `jvb_bwe_bps.filter(|&b| b >= 50_000_000)` (`colibri.rs:634`), который был добавлен, чтобы номинальные `20 Mbps` на простое не резали чистый канал, но в результате **игнорирует и падение BWE (`19561 → 3806 kbps`)**.
   - На `1–2s` теста `-R` сервер выстреливает **`73.4 Mbps`** в JVB (где `estimatedDownlinkBandwidth = 19.5 Mbps`) и клиентский сокет `SO_RCVBUF = 416 KiB` (переполнение буфера ядра за ~45 мс) → массовые UDP-потери → на `09:49:24Z` JVB выдаёт `ForwardedSources: []` и роняет BWE до `3806 kbps`, откуда тот уже не поднимается. Этот же `73.4 Mbps` burst триггерит зависание `atun.rs`.

2. **Перелив на клиентском upload (`6.50 / 4.92 Mbps`, `595 Retr`):**
   - На клиентском uplink (`transport/wrtc.rs:1162`) стоит тот же `AdaptiveVideoPacer` с полом `50 Mbps`, что на `09:48:35Z` вызывает `595 Retr`, 3-секундный `ForwardedSources: []` на сервере и просадку BWE `19417 → 4318 kbps`.

3. **Понижение `SenderSourceConstraints maxHeight: 180` при уходе старого участника (`09:48:30Z`):**
   - После выхода старой сессии сервера `5d546a47` из MUC мост JVB пересчитал ограничения и прислал активному серверу `72536a47` команду `SenderSourceConstraints { sourceName: "72536a47-v0", maxHeight: 180 }`. Клиент шлёт `ReceiverVideoConstraints (maxHeight: 1080)` однократно при подключении (`09:48:10Z`) и не переподтверждает его после таких событий.

---

### 9.4. План исправлений (кроссплатформенно, без клиентского `sysctl`)

#### Блок 1 — Общий слой TUN и data-plane (чинит QUIC и WRTC)
1. **`anet-common/src/atun.rs`** — ✅ исправлено в `@bed5242`:
   - Убрать `device.split()` на `tun 0.8.14` и detached `tokio::spawn`.
   - Перевести `TunManager` на единый actor-loop, эксклюзивно владеющий `device`, с честным чередованием `read_buf` и bounded-батча записи (до 32–64 пакетов за итерацию с возвратом в `select!`).
   - Добавить явный механизм остановки (`CancellationToken` / `shutdown`) и ожидание завершения actor-таски (закрытие TUN fd) перед `restore_routes()` и пересозданием интерфейса при реконнекте.
2. **`anet-server/src/server.rs:170` & `anet-server/src/servers/wrtc.rs:578, 594, 615` & `anet-client-core/src/client.rs:1204`** — ✅ исправлено в `@5e4cefc`:
   - В `server.rs:170` заменить блокирующий `tun_writer.send(packet).await` на non-blocking `try_send` с rate-limited `warn!` (симметрично `client_registry.rs:1105` из `b32822e`).
   - В `servers/wrtc.rs:578, 594, 615` заменить немой `Err(TrySendError::Full(_)) => {}` на rate-limited `warn!`.
   - В `client.rs:1204` (`t2 -> tx_to_tun`) перевести запись в `tx_to_tun` на non-blocking `try_send` (tail-drop с rate-limited `warn!`), чтобы переполнение клиентского TUN никогда не блокировало `t2` и `video_rx_task`.
3. **Защита от «зомби-сессий»** — ✅ исправлено в `@3a0777b`:
   - Не маскировать зависание TUN успешным прохождением userspace `PROBE_IDENTIFIER`; при атомарном teardown в `cleanup_running_session` гарантировать освобождение старого `TunManager` до старта новой сессии.

#### Блок 2 — WRTC `twcc` / `AdaptiveVideoPacer` / JVB constraints
4. **`anet-common/src/wrtc/colibri.rs` (`AdaptiveVideoPacer`)** — ✅ исправлено в `@4fafebe`:
   - Снять жёсткий пол `max_ns = 160` (`50 Mbps`) — расширить диапазон back-off (например до `~2 Mbps`), чтобы при `stall` или обвале BWE пейсер действительно мог снизить темп и дать JVB / клиентскому `SO_RCVBUF = 416 KiB` разгрузиться.
   - Учитывать реальные сигналы JVB BWE и резкое падение `estimatedDownlinkBandwidth` (например, `19561 → 3806 kbps`) вместо полного игнорирования всего ниже `50 Mbps`, с мягким пробингом вверх при стабильном приёме (чтобы не душить чистый канал выше `20 Mbps`, но и не взрывать `416 KiB` сокет мгновенным burst `73+ Mbps`).
   - Применить корректный диапазон back-off и для клиентского `ul_pacer` (`transport/wrtc.rs:1162`).
5. **Восстановление видеоограничений (`SenderSourceConstraints maxHeight < 720`)** — ✅ исправлено в `@2ec6c77`:
   - При получении сервером пониженных `SenderSourceConstraints` (например `maxHeight: 180` после ухода старого участника) или смене состава MUC переподтверждать клиентские `ReceiverVideoConstraints (maxHeight: 1080)`.

---

## 10. Тестирование сборки `v0.7.2-574-g3a794c0` (`wrtc_bwe = "twcc"`): подтверждение фикса TUN, диагностика 5 оставшихся багов и контрольный тест с тюнингом конфига

### 10.1. Прогон A — сборка `3a794c0` со старыми параметрами `[wrtc]` (`13:09:26Z – 13:12:01Z`)

**Конфиг теста:** обе стороны `wrtc_bwe = "twcc"`, `downlink_pacing_ns_per_byte = 18`, `uplink_pacing_ns_per_byte = 22`, `pacing_horizon_ns = 3000000`, `ws_batcher_max_bytes = 12288`, `udp_socket_buffer_size = 16777216` (клиент получил `SO_RCVBUF/SO_SNDBUF = 416 KiB`, сервер `32768 KiB`), `anet-client` MTU `1290`, `iperf3 -c tls.bbr.iperf.bytel.fr -p 9201 -P 4 -t 30` (UL и `-R`).

#### Что подтверждено исправленным (Блок 1 + 2.1):
- **TUN deadlock и полный отвал `-R` (и «реконнект без трафика») устранены полностью:**
  - Обе стороны стартовали с `TUN actor loop started.`, за весь сеанс `drop[desc=0,hdr=0,ssrc=0,full=0]`, `err=0`, ни одного дропа TUN-канала.
  - Оба 30-секундных теста штатно завершились `iperf Done.` при живом туннеле (`[STATS]` `RTT: 64.24ms`, `Rx: 34.54 MiB / 38045 pkts`, `Tx: 27.14 MiB / 37744 pkts`).
  - В отличие от `22b5d67` (мёртвые `0.00 bits/sec` с 3-й по 58-ю секунду `-R`), в `3a794c0` тест `-R` **9 секунд подряд плавно разгонялся без единого срыва**: `4.19 → 5.24 → 9.44 → 13.6 → 15.7 → 23.1 → 27.3 → 35.7 → 45.1 → 59.7 Мбит/с` (ровно по кривой `AdaptiveVideoPacer` `×1.336/с`, соответствующей шагу `dec = current / 12` каждые `300 мс`).

#### Фактические результаты Прогона A:
- **Upload (`-P 4 -t 30`):** `7.20 Мбит/с` sender / `5.91 Мбит/с` receiver, `447 Retr` (лучше прежних `6.50 / 4.92`, `595 Retr`). Первые 6 секунд `22.0 → 21.0 → 16.8 → 17.8 → 15.7 → 11.5 Мбит/с`, затем на `13:09:57Z` (7s) JVB прислал серверу `ForwardedSources updated: []` ровно на 5 секунд (`13:09:57Z → 13:10:02Z`), после чего скорость держалась `3–9 Мбит/с`.
- **Download (`-P 4 -t 30 -R`):** `11.4 Мбит/с` sender / `9.26 Мбит/с` receiver, `3411 Retr`. После пика `59.7 Мбит/с` (`9–10s`) в `13:10:36Z` JVB отключил видеопоток клиента (`ForwardedSources updated: []` на 5 секунд `13:10:36Z → 13:10:41Z`), клиент в `13:10:38Z` ушёл в `video-rx-stall: true`, в `13:10:42Z` отправил `video-rx-stall: false`, **но сервер получил его только в `13:10:48Z` (+6 секунд задержки!)**, а с `12s` до `30s` `-R` застрял на **`0–4.19 Мбит/с` (`22–30s`: `1.05 → 2.10 → 1.05 → 1.05 → 0.00 → 0.00 → 0.00 → 1.05`)**.

#### Ключевой контраст JVB `ConnectionStats.estimatedDownlinkBandwidth` в Прогоне A:
- **Клиент `84330536` (`JVB → Client` — реальное плечо `-R`):** `20000 kbps` **всю сессию без единой просадки** (`13:09:56`, `13:10:16`, `13:10:26`, `13:10:46`, `13:10:56`, `13:11:06`, `13:11:16`) — даже сразу после `59.7 Мбит/с`!
- **Сервер `ad186a47` (`JVB → Server` — входящее плечо UL и обратных TCP ACK):** `20000` (`13:09:47`, `13:09:57`) → **`5595 kbps`** (`13:10:07`, UL) → `7583 kbps` (`13:10:17`) → **`1647 kbps`** (`13:10:37`, пик `-R`, `+21,663` входящих ACK/UL-кадров) → **`275 kbps`** (`13:10:48`) → `332 → 464 → 470 → 515 kbps`.
- На всём протяжении сессии (`13:09:41Z – 13:12:01Z`) после ухода старого участника `a8196a47` сервер получил `SenderSourceConstraints { sourceName: "ad186a47-v0", maxHeight: 180 }` и **каждые 5 секунд (25+ раз подряд)** слал клиенту `video-constraints-refresh` + `force_next_keyframe()`, на что JVB ни разу не поднял `180` обратно (при этом через `180p` спокойно прошли `59.7 Мбит/с`).

---

### 10.2. Прогон B — контрольный тест `3a794c0` с рекомендованным тюнингом `[wrtc]` (`14:05:58Z – 14:09:07Z`)

**Изменения только в `server.toml` / `client.toml` (без изменений кода):**
- `downlink_pacing_ns_per_byte = 200` (~40 Мбит/с потолок)
- `uplink_pacing_ns_per_byte = 350` (~22.8 Мбит/с wire-потолок)
- `pacing_horizon_ns = 1500000` (1.5 мс вместо 3 мс)
- `ws_batcher_max_bytes = 4096` (вместо 12288)

#### Результаты Прогона B:
- **Upload (`-P 4 -t 30`, `~14:06:49Z – 14:07:20Z`):** `6.82 Мбит/с` sender / `5.94 Мбит/с` receiver, **`262 Retr`** (почти в 2 раза меньше потерь, чем `447 Retr`). Два кратких `ForwardedSources: []` на сервере (`14:06:55Z → 14:06:59Z` и `14:07:14Z → 14:07:17Z`).
- **Download (`-P 4 -t 30 -R`, `~14:07:43Z – 14:08:13Z`):** `4.92 Мбит/с` sender / `4.19 Мбит/с` receiver, **`306 Retr`** (**в 11 раз меньше потерь**, чем `3411 Retr`!), **0 `ForwardedSources: []` на клиенте, 0 `video-rx-stall` за все 30 секунд `-R`!**

#### Как Прогон B с точностью до секунды подтвердил все гипотезы:
1. **Доказательство бага перепутанного направления BWE («улика на 16-й секунде `-R`»):**
   - На клиенте (`JVB → Client`, плечо скачивания) весь тест `-R` стояли стабильные **`20000 kbps`** (`14:07:39`, `14:07:49`, `14:08:09`, `14:08:19`), без единого stall и без `ForwardedSources: []`.
   - Первые **16 секунд (`0–16s`)** `-R` шёл идеально ровно на **`8.39–9.44 Мбит/с`** (потолок `~15 Мбит/с` wire, т.к. на сервере `JVB → Server` был `12277 kbps` в `14:07:39Z` и `14:07:49Z`, и серверный `dl_pacer` душил скачивание по нему).
   - **Ровно в `14:07:59Z` (= `16.00 sec` теста `-R`)** на сервере входящий `JVB → Server` (где шли только крошечные TCP ACK!) просел **`12277 → 607 kbps`** — причём сам JVB поток ACK даже не глушил (`ForwardedSources` не падал).
   - **В ту же самую секунду (`16.00–17.00 sec`)** скорость `-R` мгновенно рухнула **`8.39 → 3.15 → 1.05 Мбит/с`** и осталась прибитой к `1–2 Мбит/с` до 30-й секунды: наш собственный серверный `dl_pacer` зарезал здоровый `20000 kbps` download из-за провала обратного плеча `JVB → Server`!
2. **Доказательство ловушки восстановления `64 KiB / 300 мс`:**
   - После падения в `4000 нс/Б` (`2.0 Мбит/с`) на `14:07:59Z` `dl_pacer` за все оставшиеся 14 секунд (`17–30s`) не смог разогнаться обратно.
3. **Доказательство роли `downlink_pacing_ns_per_byte = 200` + `horizon = 1.5 мс`:**
   - Ограничение темпа и горизонта полностью убрало 5-секундные отстрелы JVB (`ForwardedSources: []`) на `-R` и снизило ретрансмиты в 11 раз (`3411 → 306`).
4. **Доказательство роли `ws_batcher_max_bytes = 4096`:**
   - При стартовом кратком stall (`14:06:35Z – 14:06:40Z`) клиент отправил `video-rx-stall: false` в `14:06:40Z`, и сервер получил его уже в **`14:06:41Z` (< 1 секунды)** вместо **6 секунд** при `12288B`.
5. **Подтверждение слепоты клиентского `ul_pacer` и чувствительности `RU JVB → NL VPS`:**
   - В `14:06:40Z` (ещё до старта `iperf3` UL) серверный `JVB → Server` уже был `742 kbps`, но клиентский `ul_pacer` видел только свой `JVB → Client = 20000 kbps` и на старте UL ударил `14.7 Мбит/с` в `742 kbps` канал → два `ForwardedSources: []` (`14:06:55Z`, `14:07:14Z`).
   - Новое наблюдение: кросс-граничное плечо `RU JVB → NL VPS` подвержено ложным провалам GCC (`12277 → 607 kbps` на одних обратных TCP ACK без реальных потерь и без `ForwardedSources: []`), поэтому одиночное падение `estimatedDownlinkBandwidth` **без `stall` / `ForwardedSources: []`** не должно запирать пейсер в глухие `4000 нс/Б` (`2 Мбит/с`).

---

### 10.3. Пять выявленных багов (корневые причины в коде)

1. **Математический дедлок восстановления в `AdaptiveVideoPacer` (`anet-common/src/wrtc/colibri.rs:689–710`):**
   - При `current_ns_per_byte = 4000 нс/Б` (`2.0 Мбит/с` wire = `250 КБ/с`) теоретический максимум за окно `300 мс` — `75 КБ` (`73.2 KiB`).
   - Условие пробинга вверх `self.window_bytes >= 64 * 1024` (`65.5 KiB` = 87.4% от потолка) при реальном TCP-окне после потерь (`1.05–1.5 Мбит/с` ≈ `39–55 KiB / 300 мс`) **никогда не достигается**, а строка `709` каждые 300 мс безусловно обнуляет `self.window_bytes = 0`. Пейсер навечно запирает сам себя на `4000 нс/Б`.

2. **Перепутанные направления BWE (`anet-server/src/servers/wrtc.rs:1726, 1765` и `anet-client-core/src/transport/wrtc.rs:1334`):**
   - `peer.jvb_estimated_dl_bps()` — это входящий BWE **этого** пира (`JVB → Me`), а не исходящего направления (`Me → JVB → Remote`).
   - Серверный `dl_pacer` (управляет `Server → JVB → Client`) читает `JVB → Server`, а клиентский `ul_pacer` (управляет `Client → JVB → Server`) читает `JVB → Client`. Обе стороны реагируют на чужой канал.

3. **Игнорирование штатного потолка JVB `20000 kbps` (`colibri.rs:698, 719`) и чрезмерная реакция на ложный провал BWE без `stall`:**
   - В Kontur.Talk JVB при активном TWCC штатный потолок `ConnectionStats.estimatedDownlinkBandwidth` равен `20000 kbps` (`assumedBandwidthBps: 100000000` при TWCC игнорируется). Фильтр `b >= 25_000_000` полностью игнорировал `20000 kbps`, позволяя пейсеру с агрессивным конфигом разгоняться до `60+ Мбит/с` и ловить 5-секундный бан `ForwardedSources: []`.
   - С другой стороны, при ложной просадке `JVB → Server` до `607 kbps` без реального `stall` (как в `14:07:59Z`) формула `bps * 0.85` / `bps * 1.25` жёстко прибивала пейсер к `4000 нс/Б` (`~1–2 Мбит/с`).

4. **Риск HOL-блокировки `Colibri-WS` bulk-пачками при `video-rx-stall` (`servers/wrtc.rs`, `peer.rs`):**
   - Управляющие сообщения (`video-rx-stall`, будущий обмен BWE) и bulk-трафик fallback'а делят один TCP-поток `Colibri-WS`. При большом `ws_batcher_max_bytes` (12 KiB) или интенсивном заливании bulk во время `dl_stalled` control-сообщения задерживаются до 6 секунд, искусственно продлевая состояние `dl_stalled`.

5. **Бесконечный 5-секундный цикл `video-constraints-refresh` + `force_next_keyframe()` на `maxHeight: 180` (`servers/wrtc.rs:115`, `transport/wrtc.rs:1236`):**
   - `SenderSourceConstraints { maxHeight: 180 }` — advisory-подсказка кодеру браузера, не ограничивающая RTP-пропускание JVB (подтверждено прохождением `59.7 Мбит/с` и `73.4 Мбит/с` при `180p`). Проверка `sender_h < 720` превращала её в вечный 5-секундный спам `video-constraints-refresh` / `ReceiverVideoConstraints` / `force_next_keyframe()` на всю сессию.

---

### 10.4. План исправлений (Блок 3 — отдельными коммитами)

1. **Блок 3.1 — Исправление `AdaptiveVideoPacer` (`anet-common/src/wrtc/colibri.rs`) — ИСПРАВЛЕНО в `1121398`:**
   - Заменить жёсткий порог `64 * 1024` на адаптивный порог пробинга относительно текущей скорости пейсера (например, `>= 25–30%` от теоретического бюджета 300-мс окна `300_000_000 / current_ns_per_byte`, зажатый в `[4 KiB, 64 KiB]`) + мягкий decay к номиналу при длительном отсутствии `stall`, полностью исключая дедлок на `4000 нс/Б`.
   - Разделить реакцию на **реальный `stall` / `ForwardedSources: []`** и на **мягкое снижение BWE без `stall`**:
     - при реальном `stall` запоминать «потолок срыва» (`stall_ceiling_ns`) и после восстановления выходить в устойчивый коридор ~80–85% от него (с постепенным ослаблением потолка на длинной чистой серии), не врезаясь каждые 10 секунд в повторный 5-секундный бан JVB;
     - при провале `jvb_bwe_bps` **без `stall`** применять умеренный/ограниченный back-off (не глубже разумного пола, например `~6–8 Мбит/с`, пока не подтвердится реальный `stall`), чтобы ложные провалы GCC до `607 kbps` на RU↔NL плече не убивали живой канал в 1 Мбит/с.

2. **Блок 3.2 — Корректное направление BWE: двусторонний обмен `RemoteBweReport` (`colibri.rs`, `peer.rs`, `servers/wrtc.rs`, `transport/wrtc.rs`) — ИСПРАВЛЕНО в `62b7f64`:**
   - Добавить лёгкое `ColibriMessage` / `WrtcMessage` для передачи собственного `jvb_estimated_dl_bps` удалённой стороне (при изменении ≥15% или не чаще раза в 2 секунды, строго по быстрому `Colibri-WS`/`DC`, без спама в XMPP MUC).
   - Серверный `dl_pacer` (`Server → JVB → Client`) питать **клиентским `JVB → Client` BWE** (`remote_jvb_bwe_bps`).
   - Клиентский `ul_pacer` (`Client → JVB → Server`) питать **серверным `JVB → Server` BWE** (`remote_jvb_bwe_bps`).

3. **Блок 3.3 — Защита `Colibri-WS` от HOL-задержки во время `video-rx-stall` (`servers/wrtc.rs`, `transport/wrtc.rs`, `colibri.rs`) — ИСПРАВЛЕНО в `cea56d1`:**
   - Во время `dl_stalled` (5-секундное окно восстановления JVB) ограничивать скорость/глубину bulk-записи в `Colibri-WS` fallback (приоритетные пакеты ACK/DNS/control всегда идут без задержки, bulk — с ограничением темпа и без раздувания TCP-буфера), чтобы `video-rx-stall: false` и `bwe-report` всегда доставлялись за ~1 RTT (~65 мс).

4. **Блок 3.4 — Устранение вечного 5-секундного спама `video-constraints-refresh` при `maxHeight: 180` (`servers/wrtc.rs`, `transport/wrtc.rs`) — ИСПРАВЛЕНО в `e7fa971`:**
   - Периодический `video-constraints-refresh` и `force_next_keyframe()` вызывать **только при `sender_h == 0`** (реальная блокировка источника в JVB).
   - При переходе в `0 < sender_h < 720` (например `180p`) делать не более 1–2 одноразовых попыток обновления без бесконечного 5-секундного цикла и без лишних `force_next_keyframe()`.

5. **Блок 3.5 — Обновление безопасных дефолтов `[wrtc]` в коде/конфигах (`anet-common/src/consts.rs`, примеры конфигов) — ИСПРАВЛЕНО в `727440c`:**
   - Выставить проверенные Прогоном B дефолты `pacing_horizon_ns = 1_500_000` (1.5 мс), `ws_batcher_max_bytes = 4096` и задокументировать рекомендованные стартовые значения `downlink_pacing_ns_per_byte` / `uplink_pacing_ns_per_byte`.
