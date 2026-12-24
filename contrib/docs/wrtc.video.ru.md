# Архитектура и спецификация: Транспортный режим Fake Video Track (`media_video`) в WebRTC/JVB

> Актуально на `@e75d5c6` (ветка `master`, `ANet v0.7.5+`, с доработками DTLS/RTCP/SSRC/pacing `@4812c43`, `@d8ff92a`, `@4ff7816`, `@086115e`, `@e75d5c6`)

---

## 1. Концепция и назначение

Режим `wrtc_mode = "media_video"` (и `wrtc_mode = "auto"` при активном видеоканале) — это механизм инкапсуляции туннельного трафика в стандартный медиа-видеопоток WebRTC (кодек **VP8** поверх **SRTP / DTLS 1.2 / UDP**) в комнатах корпоративных сервисов видеоконференцсвязи (Ktalk / Jitsi Meet).

### Главное отличие от стандартных транспортов:
* **Стабильность маршрутизации на промежуточных узлах:** Трафик передаётся через штатные серверы видеоконференций (медиа-мосты Jitsi Videobridge — JVB, например, `89.169.16.0/24`, UDP-порты `10000–10010` и STUN/TURN `34788`), что исключает проблемы с соединением на нестабильных внешних магистралях.
* **Топология «Звезда» через SFU (Selective Forwarding Unit):** Клиент и сервер являются участниками одной конференции Jitsi. Медиа-сервер JVB принимает исходящий видеопоток от каждого участника и реплицирует его (forward) подписчикам комнаты.
* **Сквозная криптографическая изоляция:** Медиа-мост обрабатывает валидные кадры видео VP8 (FullHD `1920x1080`) с корректными заголовками RTP (90 кГц) и расширенным VP8 Payload Descriptor (RFC 7741). Полезные сетевые IP-пакеты туннеля зашифрованы персональным симметричным шифром ASTP (ChaCha20-Poly1305) и снабжены 2-байтным идентификатором сессии (`client_tag`).

---

## 2. Структура сетевого пакета (Wire Format)

Каждый зашифрованный сетевой пакет (или микро-батч пакетов) передаётся внутри RTP-пакета видеодорожки VP8 с 26-байтным префиксом (`VP8_ASTP_PREFIX_LEN = 26`):

```text
+----------------------------------------------------------------------------------------------------------------------------+
|                                                 L4: UDP Datagram                                                           |
+----------------------------------------------------------------------------------------------------------------------------+
|                                            SRTP Packet (RFC 3711 / RFC 5764)                                               |
+-----------------------+---------------------------+--------------------------+---------------------------------------------+
| RTP Header (12 байт)  | VP8 Descriptor (4 байта)  | VP8 Frame Header (20 Б)  | Тег клиента + Зашифрованный ASTP-конверт    |
| V=2, P=0, M=1         | RFC 7741:                 | Keyframe 1080p (0x30...) |                                             |
| PT=100/96             | [0x90, 0x80,              | или Interframe (0x31...) |                                             |
| Seq, Timestamp(90kHz) |  0x80 | (pic_id >> 8),    | + 10B сигнатура хвоста   |                                             |
| SSRC                  |  pic_id & 0xFF]           | VP8_HEADER_TAIL_MAGIC    |                                             |
+-----------------------+---------------------------+--------------------------+-------------------+-------------------------+
                                                                               | Client Tag (2 Б)  | ASTP Envelope           |
                                                                               | u16 Big-Endian    | Nonce (12 Б)            |
                                                                               | [ip_2, ip_3]      | Ciphertext (IP / Batch) |
                                                                               |                   | Poly1305 MAC (16 Б)     |
                                                                               +-------------------+-------------------------+
```

### 2.1. Структура 26-байтного префикса (`VP8_ASTP_PREFIX_LEN`)
1. **VP8 Payload Descriptor (`4 байта`, RFC 7741):**
   * `payload[0] = 0x90` — бит расширения `X=1` (`0x80`) + бит начала партиции `S=1` (`0x10`).
   * `payload[1] = 0x80` — бит наличия `PictureID` (`I=1`).
   * `payload[2..4]` — 15-битный монотонно растущий `PictureID` с установленным старшим битом `M=1` (`0x8000 | pic_id`).
   * На приёмной стороне дескриптор произвольной длины разбирается и отсекается по стандарту RFC 7741 функцией `strip_vp8_payload_descriptor()`.
2. **VP8 Frame Header (`20 байт`):**
   * Каждый RTP-пакет маркируется как самодостаточный ключевой кадр **`VP8_KEYFRAME_1080P_HEADER`** (`0x30, 0x01, 0x00, 0x9d, 0x01, 0x2a, 0x80, 0x07, 0x38, 0x04, ...`, бит `P=0`, разрешение `1920x1080`):
     * Отказ от P-frame (`VP8_INTERFRAME_HEADER`, `P=1`) критичен для стабильности TCP поверх JVB: при единичной потере UDP-пакета фильтр `Vp8AdaptiveTrackProjectionContext` в JVB переходит в `needsKeyframe=true` и отбрасывает все последующие `P=1` кадры, вызывая 9–11-секундные провалы в `0.00 bits/sec` и потерю TCP ACK.
     * Заявленное разрешение `1920x1080` предотвращает искусственное занижение битрейта контроллером `BitrateController` внутри JVB.
   * На приёме заголовок проверяется функцией `is_valid_vp8_frame_header()` (принимает как `0x30`, так и `0x31` для обратной совместимости) по стартовым байтам и 10-байтной сигнатуре хвоста `VP8_HEADER_TAIL_MAGIC`. Валидные пустые keepalive-кадры (`empty_keepalive_rx`) после проверки `expected_ssrc` обновляют `last_rx_ms`, исключая ложный `Downlink VP8 video stalled` в простое.
   * **Согласование `ReceiverVideoConstraints`, TWCC (`wrtc_bwe`) и привязка `FID`/`RTX` (`Failed to get track_remote`):**
     * По умолчанию активен двусторонний профиль `WrtcBweMode::Twcc` (`[wrtc].bwe_mode = "twcc"`): `WrtcPeer::create` регистрирует `RTCP SR/RR`, `NACK`, `TwccSender` и `TwccReceiver` (с компактным интервалом `20 мс`), прописывает `transport-cc` как для видеокодеков, так и для Opus (`build_audio_rtcp_feedback`), а в Jingle/SDP зеркалирует `transport-cc` и RTP-расширение TWCC; при явном выборе `wrtc_bwe = "off"` используется честный профиль `JingleFeedbackPolicy::NoFeedback` (без фиктивной рекламы `goog-remb`/`nack` при пустом `Registry`). Все аудио/видео `payload-type` и `rtx` (`apt=...`) из Jingle `session-initiate` регистрируются до `set_remote_description`, исключая `Failed to get track_remote`.
     * Парсер `xmpp_xml.rs` извлекает группы `<ssrc-group semantics="FID|FEC|FEC-FR">` как из XML Jingle, так и из `<json-message>` (`arr[1]` / `arr[3]`), отделяя вторичные repair/RTX SSRC от основных видеоисточников и прокидывая `rtx_pairs` в `JingleSession::to_sdp_with_policy()` и `append_remote_ssrcs_with_rtx_to_sdp()` (`a=ssrc-group:FID`).
     * Новые `audio` и `video` SSRC из `session-initiate` / `source-add` инжектируются в SDP за **одну общую транзакцию** `add_remote_ssrcs_with_rtx(&audio_ssrcs, &video_ssrcs, &rtx_pairs)` вместо N последовательных перегенераций SDP, а удаление участников (`source-remove`) очищает `ReceiverVideoConstraints`.
     * Активные ограничения видео запрашивают `maxHeight = 1080` (`WRTC_DEFAULT_MAX_VIDEO_HEIGHT = 1080`, в точности под `VP8_KEYFRAME_1080P_HEADER`) и `assumedBandwidthBps = 100_000_000` (100 Мбит/с по умолчанию). После подключения по `Colibri-WS`/`DataChannel` сразу объявляется `SourceVideoTypeMessage` (`"videoType": "desktop"`). Повторная отправка `ReceiverVideoConstraints` в `handle_wrtc_warmup_tick` на сервере ограничена частотой не более 1 раза в `5 с`, а стартовые ретраи (`WRTC_CONSTRAINTS_RETRY_ATTEMPTS = 30` каждые `100 мс`) и клиентский `reassert` досрочно завершаются после прогрева (`first_client_rx = false`).
   * **Двустороннее подтверждение прогрева видеоканала (`VIDEO_WARMUP_PAYLOAD` и `VIDEO_WARMUP_ACK_PAYLOAD`) и защита от флуда XMPP:**
     * `VIDEO_WARMUP_PAYLOAD` (`[0x00, 0xFF, 0xFF, 0x00, ...]`, 16 байт) — зонд прогрева без подтверждения обратного канала. Как только ICE/DTLS переходит в состояние `Connected`, клиент мгновенно (с шагом опроса 100 мс) отправляет серию из 3 ключевых кадров `VIDEO_WARMUP_PAYLOAD` и продолжает слать их каждые 500 мс до получения подтверждения от сервера.
     * `VIDEO_WARMUP_ACK_PAYLOAD` (`[0x00, 0xFF, 0xFF, 0x01, ...]`, 16 байт, `byte[3] == 1`) — кадр подтверждения двусторонней готовности RTP Video от сервера. Сервер отправляет его мгновенно при успешной расшифровке первого видеокадра от клиента и далее каждую **1 секунду** (`warmup_probe_interval`), пока канал активен (`uplink_rx_age_ms <= 2.5 с`).
     * Клиент переводит `first_client_rx = false` (`video_warmed_up = true`) и отключает дублирование Uplink-пакетов в `Colibri-WS` **только после получения `VIDEO_WARMUP_ACK_PAYLOAD` (`byte[3] == 1`) или реального пакета данных по видеоканалу**, что полностью исключает односторонний «чёрный ящик».
     * На этапе до `video_warmed_up` дублирование пакетов в `PacketBatcher` разрешено **только при наличии открытого `Colibri-WS` или `DataChannel` (`has_ws || dc_is_open`)**. Если оба текстовых канала закрыты (например, домен `*.ktalk.host` заблокирован по SNI), пакеты не сбрасываются в `PacketBatcher`, что предотвращает флуд XMPP MUC.
     * На стороне сервера одиночные RTP-видеокадры отправляются клиенту сразу при `peer.is_connected()`, не дожидаясь `video_warmed_up`, тогда как склейка в микро-батчи (`VIDEO_BATCH_MARKER`) включается строго после `video_warmed_up`.
3. **Идентификатор сессии `client_tag` (`2 байта`):**
   * Для исключения коллизий ключей шифрования при широковещательной рассылке кадров через JVB сервер и клиент используют детерминированный тег из двух младших октетов назначенного туннельного IPv4-адреса:
     $$\text{client\_tag} = (ip_2 \ll 8) \mid ip_3$$
     * Для IP `172.112.224.5` $\to$ тег `0xE005`.
     * Для IP `172.112.224.7` $\to$ тег `0xE007`.
   * **Алгоритм фильтрации $O(1)$:**
     * Клиент читает первые 2 байта после заголовка VP8 и при `pkt_tag != my_client_tag` (и `pkt_tag != TAG_UNTAGGED`) мгновенно отбрасывает чужой кадр без попыток расшифровки.
     * Сервер по `client_tag` за $O(1)$ находит контекст клиента в `clients_by_tag: Arc<DashMap<u16, Arc<ClientTransportInfo>>>`.

### 2.2. Формат полезной нагрузки внутри ASTP (одиночный пакет и микро-батчинг)
Перед шифрованием ChaCha20-Poly1305 в видеоканале отключён случайный паддинг, а малые IP-пакеты автоматически агрегируются в микро-батчи:
* **Одиночный IP-пакет:** начинается со стандартного заголовка IPv4 (`0x4x`) или IPv6 (`0x6x`).
* **Микро-батч (`VIDEO_BATCH_MARKER = 0x00`):** если в очереди туннеля есть несколько пакетов и суммарный размер не превышает `max_video_batch_bytes` (по умолчанию `1260` байт для прямого подключения и `960` байт при маршрутизации через Cloudflare WARP; до `video_batch_max_packets = 16` пакетов за раз), формируется буфер:
  ```text
  [0x00 (1B)][len_1: u16 BE][ip_pkt_1][len_2: u16 BE][ip_pkt_2]...
  ```
  Поскольку ни один валидный IPv4/IPv6 пакет не начинается с байта `0x00`, приёмник однозначно отличает микро-батч от одиночного пакета и распаковывает его через `unpack_batch(&decrypted[1..])`.

### 2.3. Изолированный расчёт MTU туннеля для `WRTC` без занижения MTU остальных транспортов
Для предотвращения IP-фрагментации UDP-датаграмм WebRTC на промежуточных шлюзах и в туннельных интерфейсах (таких как `wgcf-profile` с MTU 1280) расчёт MTU для `WRTC` в `anet-server/src/server.rs` полностью отвязан от глобального `[network] mtu`, используемого `QUIC`, `SSH`, `VNC`, `WS`, `AHTTP`, `DoH` и `ASTP-L`:
$$\text{WRTC\_TUN\_MTU} = \min\Big(\max\big(\text{max\_video\_batch\_bytes} + 30,\; \text{min\_tun\_mtu}\big),\; \text{network.mtu}\Big)$$
Полный сетевой оверхед `video_mtu_overhead = 110` байт включает:
* `20 байт` (внешний заголовок IPv4) + `8 байт` (UDP) + `16 байт` (SRTP Auth Tag / MKI) + `12 байт` (RTP Header) + `24 байта` (VP8 Descriptor + Frame Header) + `2 байта` (`client_tag`) + `28 байт` (ASTP Nonce + Poly1305 MAC) = **110 байт**.
* **Ограничение одиночного кадра (`max_single_video_pkt_bytes = video_tun_mtu`):** и на сервере, и на клиенте пакеты длиннее эффективного `video_tun_mtu` принудительно направляются в резервный батчер `Colibri-WS`/`DataChannel`, чтобы ни при каких всплесках не переполнить MTU `1280` в `wgcf-profile`.
* Серверный интерфейс `TUN` и все классические транспорты (`SSH`, `QUIC`, `VNC`, `WS`) работают на полном `[network] mtu = 1400`.
* Для клиентов `WRTC` сервер передаёт в `AuthResponse` индивидуальный MTU с учётом `max_video_batch_bytes`:
  * При прямом соединении (`max_video_batch_bytes = 1230` на сервере) эффективный MTU туннеля `WRTC` составляет `1260` байт.
  * При маршрутизации через Cloudflare WARP (`max_video_batch_bytes = 960`, `wgcf-profile` MTU `1280`) эффективный MTU туннеля `WRTC` составляет `990` байт, гарантируя прохождение каждого RTP-пакета внутри WireGuard без фрагментации и без просадки скорости на `SSH`/`QUIC`.

---

## 3. Архитектура конвейера высокой пропускной способности (EDT Micro-Pacer и сериализация RTP)

Для достижения стабильной скорости 100–200+ Мбит/с через медиа-мост JVB без потерь пакетов и переполнения буферов реализованы следующие механизмы:

### 3.1. Zero-Copy формирование пакета в едином буфере (`wrap_packet_slice_with_headroom`)
На горячем пути отправки (`anet-common/src/transport.rs` $\to$ `WrtcPeer::send_video_frame_preallocated`) исключены промежуточные аллокации и копирования памяти:
1. Функция `wrap_packet_slice_with_headroom()` выделяет единый `BytesMut` ёмкостью `26 + 12 + payload.len() + 16`, сразу оставляя 26 байт (`VP8_ASTP_PREFIX_LEN`) в начале буфера, и шифрует полезную нагрузку ChaCha20-Poly1305 на месте (`encrypt_in_place_detached`).
2. Метод `send_video_frame_preallocated()` записывает 4 байта дескриптора VP8, 20 байт заголовка кадра VP8 и 2 байта `client_tag` непосредственно в зарезервированные первые 26 байт этого же буфера, после чего вызывает `payload.freeze()` и передаёт `Bytes` в `video_track.write_rtp()`.

### 3.2. Строгая сериализация RTP `(seq, pic_id, timestamp)` при многопоточной отправке
Когда несколько асинхронных задач параллельно отправляют видеокадры, несинхронизированный инкремент счётчика и вызов `write_rtp()` приводили бы к тому, что пакет с `seq = N+1` попадал в сокет раньше `seq = N`. На стороне SFU JVB и в `wgcf-profile` это вызывало ложные срабатывания детектора потерь (NACK) и сброс кадров в `Vp8FrameMap`.
* В `WrtcPeer::send_video_frame_preallocated()` генерация `(sequence_number, pic_id, timestamp)` и вызов `video_track.write_rtp()` выполняются строго атомарно внутри критической секции `video_write_lock`:
  * `sequence_number = (frame_num & 0xFFFF) as u16`
  * `pic_id = (frame_num & 0x7FFF) as u16`
  * `timestamp` привязан к реальным монотонным часам **90 кГц** (`((start_instant.elapsed().as_micros() * 90) / 1000) as u32`) с гарантией строгого монотонного роста при пакетах внутри одной 11 мкс единицы.

### 3.3. Адаптивный микро-пейсер EDT (`AdaptiveVideoPacer`) для защиты `SO_RCVBUF`
При чтении пачки пакетов из TUN (`uplink_burst_max_packets = 64`) мгновенный залп десятков UDP-пакетов со скоростью 200+ Мбит/с за пару миллисекунд переполняет штатный клиентский буфер сокета `SO_RCVBUF` (`416 KiB` без root `sysctl`) и очередь `wgcf-profile` (MTU 1280), вызывая лавину TCP retransmits.
В `anet-client-core/src/transport/wrtc.rs` и `anet-server/src/servers/wrtc.rs` применяется **`AdaptiveVideoPacer`** с горизонтом `1.5 мс`:
* Каждому отправляемому кадру длиной $L$ байт назначается расчётное время отправки со следующими штатными границами:
  * **Downlink (сервер $\to$ JVB):** `WRTC_DOWNLINK_PACING_NS_PER_BYTE = 80` нс/байт (~100 Мбит/с).
  * **Uplink (клиент $\to$ JVB):** `WRTC_UPLINK_PACING_NS_PER_BYTE = 90` нс/байт (~89 Мбит/с).
  * **Безопасные границы `AdaptiveVideoPacer` (`@1121398`, обновлено в `@d7e01a4` и `@e40b0a3`):** потолок `min_ns = configured.max(64)` ($\le 125\text{ Мбит/с}$, защищает `416 KiB` `SO_RCVBUF` даже при заниженных значениях `18`/`22` в старых конфигах), мягкий старт `250 нс/Б` (~32 Мбит/с), полный диапазон отката до `max_ns = 4000 нс/Б` (~2 Мбит/с) при ошибках сокета (`tx_err`) с запоминанием «потолка срыва» (`stall_ceiling_ns`), ограниченный откат `bwe_only_max_ns = 1250 нс/Б` (~6.4 Мбит/с) при просадке BWE и для не-`tx_err` `stall` (мягкий прирост `+10%` вместо монотонного скатывания к 2 Мбит/с, ускоренное ослабление каждые 5 чистых окон / 1.5 с на 10% или `ceil_ns / 7` при `valid_bwe >= 19 Мбит/с`), адаптивный порог пробинга `25%` от 300-мс бюджета (зажат в `[4 KiB, 64 KiB]`, исключает дедлок на `4000 нс/Б`) и мягкий decay после паузы. Также в `@d7e01a4` убран generic `nack` без RTX из интерсепторов/SDP/Jingle (сохранены `nack pli`, `ccm fir`, `transport-cc`) для устранения SRTP `duplicated` и выровнен `video_assumed_bandwidth_bps = 100000000` в шаблонах и пресетах.
  * **Корректное направление BWE (`@62b7f64`):** стороны обмениваются лёгкими сообщениями `WrtcMessage::BweReport { estimated_dl_bps }` по `Colibri-WS`/`DC` (при изменении $\ge 15\%$ или раз в 2–5 с, без XMPP MUC). Серверный `dl_pacer` питается клиентской оценкой `JVB -> Client`, а клиентский `ul_pacer` — серверной оценкой `JVB -> Server`. В `@e40b0a3` убраны по-пакетный зажим `probe_floor_ns` и жёсткий потолок `effective_floor_ns` по условию `bps < 19 Мбит/с` / `bwe_depressed` (исключён дедлок, запиравший скорость на `5–6.4 Мбит/с` при низкой оценке TWCC): резкий провал BWE (`>= 25%`) по-прежнему вызывает однократный ограниченный откат `sharp_bwe_drop` до `bwe_only_max_ns` (~6.4 Мбит/с), после чего AIMD свободно разгоняется вверх до `min_ns` / `stall_ceiling_ns`. Кроме того, клиентский `ul_pacer` больше не получает входящий флаг `dl_video_stalled` (для UL учитываются только `is_sender_video_suppressed()` и `video_tx_errors()`).
* Поскольку таймер Tokio имеет шаг ~1 мс, используется **горизонт коалесценции `WRTC_PACING_HORIZON_NS = 1_500_000` (1.5 мс)**: короткие пачки уходят без задержки, а поток на высокой скорости плавно дозируется без выбросов в сокетный буфер.

### 3.4. Жадное неблокирующее чтение `FrameReader`, буфер `WRTC_DUPLEX_BUFFER_SIZE` и тюнинг 1-vCPU VPS
* **Жадная вычитка `FrameReader::read_next_packet` (`anet-common/src/stream_framing.rs`):** Буфер чтения увеличен до `65 536` байт (`64 КиБ`), а после первого `reader.read().await` выполняется неблокирующий цикл `poll_read` (`Poll::Ready`), забирающий все готовые байты из `DuplexStream` (до `64 КиБ` за раз). Благодаря этому `frame_reader.try_next_packet()` не обрывает цикл `uplink_burst_max_packets = 64` и микро-батчинг каждые 8 КБ.
* **Полноразмерный `tokio::io::duplex` (`WRTC_DUPLEX_BUFFER_SIZE = 4 MiB`):** Буфер внутреннего моста между задачей чтения TUN (`t1` в `client.rs`) и `uplink_task` составляет `4 МиБ`, что исключает блокировку `stream_writer.write_all` во время пауз `sleep_until` микро-пейсера.
* **Отказ от `try_send` на каналах TUN:** Воркеры приёма видеопотока (`video_rx`) и резервных каналов используют асинхронный `send().await` с обратным давлением (backpressure) вместо `try_send`, что полностью исключает тихое отбрасывание расшифрованных TCP-сегментов внутри клиента и сервера при пиковой нагрузке.
* **Тюнинг потоков на маломощных KVM VPS (`anet-server/src/main.rs` и `anet-common/src/wrtc/peer.rs`):** Количество рабочих потоков Tokio и `reactor_pool_size` вычисляется как `available_parallelism().clamp(2, 4)` (на 1-ядерном KVM VPS запускается ровно 2 потока вместо 4), избавляя гипервизор от лишних переключений контекста при интенсивном шифровании SRTP + ChaCha20-Poly1305.
* **Системные буферы `SO_RCVBUF` / `SO_SNDBUF` (8 МиБ):** Среда `TunedTokioRuntime` автоматически запрашивает буферы каждого UDP-сокета WebRTC в `8 MiB` (`udp_socket_buffer_size = 8388608`). В Linux без тюнинга ядро ограничивает их лимитом `net.core.rmem_max = 212992` (удваивается до `416 KiB`); на сервере/клиенте при необходимости поднимается через `sysctl -w net.core.rmem_max=16777216 net.core.wmem_max=16777216`.

---

## 4. Стабильность сессий, развязка жизнеспособности каналов и очистка состояния

### 4.1. Развязка `media_video` от кратковременных сбоев `Colibri-WS` (`colibri_ws_read_timeout_secs = 15`)
* При работе через сложные сетевые маршруты (или туннель Cloudflare WARP) TCP-соединение управляющего канала `Colibri-WS` может кратковременно «замирать» из-за потерь TCP-сегментов, в то время как UDP-поток `media_video` продолжает штатно передавать пакеты.
* В `WrtcPeer` реализовано **независимое фоновое переподключение `Colibri-WS`** (`@f25a61a`, `@b7a4f2f`):
  1. Если из `Colibri-WS` нет входящих кадров дольше `colibri_ws_read_timeout_secs` (дефолт `WRTC_COLIBRI_WS_READ_TIMEOUT_SECS = 15 с`), либо срабатывает безусловный таймаут keepalive-пинга `ws_ping_awaiting_pong_at` (`6 с` без любого входящего кадра), фоновая задача тихо переоткрывает WebSocket к тому же URL JVB (с быстрым перебором исходных TCP-портов) и заново отправляет `ReceiverVideoConstraints`. Активный зонд `ws_probe_c` сбрасывается только по `ColibriClass::EndpointMessage`.
  2. Сторожевой таймер `check_dead_reason()` (`peer.rs:3490–3519`) **не** проверяет `last_video_rx_ms`: он удерживает сессию `WrtcPeer`, пока активен `video_track.is_some() && is_connected` либо идёт фоновый реконнект `Colibri-WS` в окне `WRTC_COLIBRI_WS_RECONNECT_GRACE_SECS = 15 с` (`ws_reconnecting`).

### 4.2. Автоматическое переключение `MediaVideo` $\leftrightarrow$ `Colibri-WS` при потере или асимметричном застое UDP
Если на маршруте возникают проблемы с прохождением UDP-пакетов (включая **одностороннюю деградацию**, когда клиент шлёт видео на JVB, а JVB перестаёт отдавать VP8-поток клиенту):
1. **На стороне клиента (толерантность к `ForwardedSources` при свежем RTP и гистерезис входа 1.5 с / 3 с, выхода 0.8 с / 0.3 с):** признак активности видеоканала (`video_warmed_up`) требует одновременного выполнения условий: получен хотя бы один видеокадр от сервера, активно UDP ICE-соединение (`peer.is_connected == true`), не взведён флаг `dl_video_stalled`, `last_v_rx <= 3 с`, а статус `ForwardedSources == false` игнорируется до тех пор, пока возраст последнего входящего RTP-видеопакета `<= 1.2 с`. Отслеживание `peer.video_rx_age_ms()` работает со стартовым grace-периодом `6 с`:
   * переход в состояние застоя `dl_video_stalled = true` происходит при `(fwd_state == Some(false) && age >= 1.5 с) || age >= 3 с` (при наличии открытого `Colibri-WS`/`DataChannel`), после чего клиент переводит Uplink в `PacketBatcher` (`AstpBatch`) с ограничением bulk-резерва `WsFallbackBulkLimiter` (~2 Мбит/с) и однократно отправляет `WrtcMessage::VideoRxStall { stalled: true }`;
   * выход из застоя (`dl_video_stalled = false`) срабатывает, когда возраст последнего видеопакета становится **`< 0.8 с`** (либо **`< 0.3 с`** при `fwd_state == Some(false)`), сопровождаясь отправкой `stalled: false` и вызовом `peer_tx.force_next_keyframe()` для перезапуска потока на JVB.
2. **На стороне сервера (сохранение прогрева, 5-секундный rate-limit constraints и TTL `8 с`):** при получении от клиента `WrtcMessage::VideoRxStall { stalled: true }` сервер взводит таймер `dl_stalled` (единый TTL **`8 с`** во всех ветках проверки), не сбрасывая `client_video_warmed_up`, и допускает транзиентный `ForwardedSources == false` при свежих входящих RTP-кадрах (`age <= 1.2 с`). Отправка `ReceiverVideoConstraints` в `handle_wrtc_warmup_tick` выполняется не чаще одного раза в `5 с`, а переключение Downlink в `PacketBatcher` — только при открытом `has_ws || dc_is_open`.

### 4.3. Корректный выход из комнаты (`leave_room`) и защита от «призрачных» источников
* При завершении сессии метод `XmppSession::leave_room()` отправляет в Jicofo:
  1. `<jingle action="source-remove" ...>` с локальными `audio` и `video` SSRC;
  2. `<jingle action="session-terminate" ...><reason><success/></reason></jingle>`;
  3. `<presence type="unavailable" xmlns="jabber:client"/>` в MUC-комнату;
  4. Выдерживает паузу `120 мс` перед закрытием потока `<close/>`, чтобы Prosody гарантированно доставил IQ-станзы в Jicofo.

---

## 5. Диагностика с помощью `tcpdump` и Wireshark

### Быстрая проверка в консоли:
```bash
# Проверка наличия RTP-заголовков (байт 0x80/0x90) на портах медиа-моста Ktalk
sudo tcpdump -ni any "udp and (net 89.169.16.0/20 or net 213.189.204.0/24 or port 34788) and greater 200" -c 20 -X
```

### Характеристики трафика в дампе:
1. **ICE/STUN согласование:** Обмен пакетами STUN Binding Request / Response с атрибутом `USERNAME` (стек `ice4j.org` на стороне JVB).
2. **DTLS 1.2 Handshake:** Согласование ключей SRTP через `TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256`.
3. **Медиа-поток (RTP over SRTP):**
   * **Video Track:** Пакеты Payload Type `100` (или `96`, VP8) с тактовой частотой 90 кГц, строго монотонным приростом Sequence Number (+1), реальным 90 кГц wall-clock Timestamp и фоновым keepalive при простое.
   * **Audio Keepalive:** Пакеты Payload Type `111` (Opus silence `0xf8, 0xff, 0xfe`) размером ~70–90 байт с интервалом 20 мс (48 кГц).


---

## Обновление @4812c43..@e75d5c6: DTLS-сертификат/SNI, стабилизация SSRC, `pacing_mode`, `video_max_height` и RTCP

1. **Самоподписанный DTLS-сертификат видеоканала и отсутствие `SNI = "localhost"` (`@4812c43`, `@41428ab`, `@d8ff92a`, `@e75d5c6`):**
   * В `WrtcPeer::create` (`anet-common/src/wrtc/peer.rs`) видеосоединение к JVB больше не использует маркерный дефолт `rcgen`: по умолчанию генерируется ключ **ECDSA P-256** с `CN = "WebRTC"`, сроком `now - 1d .. now + 30d` в 2-значном RFC 5280 `UTCTime` (`@d8ff92a`), без расширения SAN (при необходимости переключения на `P-384` или `Ed25519` со строгим ASN.1 DER `v2 -> v1` разбором `@e75d5c6` задаётся через `dtls_cert_key_type`).
   * Локальный форк `patches/rtc-dtls` (`0.21.5`, `@e75d5c6`) убирает вставку `SNI = "localhost"` в `DTLS 1.2 ClientHello` при `insecure_skip_verify == true`.
2. **Фиксация серверного видео-SSRC, `pacing_mode` и `video_max_height` (`@d8ff92a`, `@4ff7816`, `@086115e`):**
   * Серверный ожидаемый видео-SSRC больше не перепривязывается на пакеты чужих пиров (предотвращает маскировку `video-rx-stall`), а застрявший DTLS-хендшейк принудительно переподключается (`@d8ff92a`).
   * Добавлены опции `[wrtc]` `pacing_mode` (`"adaptive"` по умолчанию или `"fixed"` — чистый EDT без автоотката) и `video_max_height` (по умолчанию `1080` для `ReceiverVideoConstraints.maxHeight`) (`@4ff7816`, `@086115e`).
3. **Устранение периодичности RTCP и `video_keepalive_interval_ms` (`@4812c43`, `@4ff7816`, `@e75d5c6`):**
   * `JitteredRtcpReportInterceptor` добавляет RFC 3550 разброс интервалов RTCP SR/RR (`rtcp_report_jitter_percent = 50%` по умолчанию; фиксы `maybe_sync_timer()` и точного `now` в `@4ff7816`, тесты в `@e75d5c6`), а в режиме `WrtcMode::Ws` при `rtcp_in_ws_mode = false` RTCP-репорты полностью отключаются.
   * Фоновый таймер keepalive VP8-кадров (`video_keepalive_interval_ms`) переведён на `sleep_until` со случайным сдвигом `video_keepalive_jitter_percent = 25` (`±25%`), убирая строго детерминированную сетку интервалов на проводе.
