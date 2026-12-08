# Архитектура и спецификация транспорта `quic` (ASTP over Obfuscated QUIC)

> Актуально на @bbbbab6

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `quic` (`dsn = "quic://host:port"`) — базовый высокопроизводительный UDP-транспорт ANet, сочетающий современный стек **QUIC (`quinn` + `rustls`)** с полным криптографическим сокрытием заголовков QUIC на уровне UDP-сокета (**Crypted QUIC / ASTP UDP Envelope**), маскировкой UDP-заголовка (**UDP Finalmask**: `none` / `xor` / `rtp_vp8` / `stun`) и бесшовной ротацией UDP 5-tuple (**Port Hopping**).

В отличие от стандартного RFC 9000 QUIC, где пакеты начинаются с узнаваемых флагов (`Long Header` с открытым `ClientHello` SNI/ALPN и версией `0x00000001`, либо `Short Header` с `Connection ID`), в ANet `quinn::Endpoint` работает поверх виртуального сокета (`AsyncUdpSocket` trait):
* На стороне клиента: `AnetUdpSocket` (`anet-client-core/src/socket.rs`).
* На стороне сервера: `MultiKeyAnetUdpSocket` (`anet-server/src/multikey_udp_socket.rs`).
* Общий слой маскировки: `anet-common/src/udp_finalmask.rs`.

Каждая UDP-датаграмма, выходящая из `quinn`, упаковывается в конверт **ASTP** (ChaCha20-Poly1305) с выравниванием длины (`padding_step`) и (в зависимости от `udp_mask`) оформляется под валидный поток WebRTC/ICE (`STUN` $\to$ `RTP VP8`), `STUN Data Indication` либо высокоэнтропийный поток с динамическим XOR счётчика.

### 1.2. Ключевые особенности реализации
1. **Единый UDP-порт для Handshake и Data Plane:** Сервер слушает один UDP-сокет (`server.quic_bind_to`, по умолчанию `0.0.0.0:8443`). Демультиплексор в `MultiKeyAnetUdpSocket::poll_recv` за $O(1)$ отличает трафик активных QUIC-сессий по 4-байтному `nonce_prefix` (или RTP `SSRC`) от пакетов первичного рукопожатия ASTP (Phase I / Phase III) и прогревочных `STUN Binding Request`.
2. **UDP Finalmask с автоопределением на сервере (`udp_mask`):** Режим задаётся только на клиенте (`none` / `xor` / `rtp_vp8` / `stun`). Сервер автоматически определяет режим каждой клиентской сессии (`ClientTransportInfo.detected_udp_mask`) и отвечает тем же форматом на хендшейке и Data Plane (100% обратная совместимость со старыми клиентами `none`).
3. **Поддержка UDP-фрагментации хендшейка (`DatagramReassembler`):** Первые пакеты рукопожатия (до появления сессионного ключа) могут дробиться клиентом на $N$ независимых UDP-фрагментов со случайными точками разреза и наносекундным джиттером (`[stealth] frag_enabled = true`) и собираться на сервере даже при перестановке датаграмм в сети (работает как в `Plain`, так и внутри `STUN`-обёртки).
4. **Zero-Copy дешифрация на месте (`unwrap_masked_datagram_in_place` / `unwrap_packet_in_place`):** Приём пакетов в `AnetUdpSocket` и `MultiKeyAnetUdpSocket` выполняется в стековом буфере без промежуточных аллокаций кучи, после чего чистый QUIC-пакет передаётся напрямую в слайс `IoSliceMut` движка `quinn`.
5. **Адаптивный расчёт окон BDP, динамический MTU и BBR/Cubic:** Модуль `anet-common/src/quic_settings.rs` вычисляет окна управления потоком по формуле $\text{BDP} \times 2.5$, учитывает оверхед выбранной маски (`+38` / `+53` / `+58` Б) и синхронизирует потолок Downlink с сервером через RFC 9000 `max_udp_payload_size`.
6. **Бесшовная миграция адреса (NAT Rebinding) и Port Hopping:** При естественной смене IP/порта клиента или принудительной ротации `src_port` (`port_hop_interval`, с опциональным `port_hop_ports` через DNAT) `AnetUdpSocket` держит старый сокет в 10-секундном drain-окне, а сервер хранит оба адреса (`old_addr` и `new_addr`) в `clients_by_addr` и бесшовно мигрирует сессию по `nonce_prefix` без разрыва QUIC и TUN.

---

## 2. Схема установки соединения и мультиплексирования сокета

```text
+-----------------------------------+                         +---------------------------------------+
|            anet-client            |                         |              anet-server              |
|        (QuicTransport / UDP)      |                         |  (MultiKeyAnetUdpSocket + Quinn Ep)   |
+-----------------------------------+                         +---------------------------------------+
                  |                                                               |
                  | 1. Bind UdpSocket (0.0.0.0:0 / [::]:0)                        |
                  |    Wrap in UdpAuthChannel (with udp_mask)                     |
                  |                                                               |
                  | 2. ASTP Phase I: DhClientExchange                             |
                  |    (Obfuscated with HandshakeKey = SHA256(ServerPubKey))      |
                  |    Optional UDP Fragmentation: [idx: u8][total: u8][chunk...] |
                  |    [rtp_vp8: STUN Binding Req 0x0001 | stun: STUN Data 0x0017]|
                  |-------------------------------------------------------------->|
                  |                                                               | 3. Strip STUN (if any) & remember
                  |                                                               |    HandshakeWireMode (tx_id)
                  | 4. ASTP Phase II: DhServerExchange                            |    DatagramReassembler::feed()
                  |    [echoes STUN Binding Resp 0x0101 / Data 0x0017 or Plain]   |    Verify Ed25519, derive X25519
                  |<--------------------------------------------------------------|    shared_key, store TempDHInfo
                  |                                                               |
                  | 5. ASTP Phase III: EncryptedAuthRequest                       |
                  |    (Double envelope + optional STUN wrapper)                  |
                  |-------------------------------------------------------------->|
                  |                                                               | 6. AuthProvider::authenticate()
                  |                                                               |    Allocate VPN IP & 4B nonce_prefix
                  | 7. ASTP Phase IV: EncryptedAuthResponse                       |    Register in ClientRegistry
                  |    (ip, netmask, gateway, mtu, nonce_prefix, quic_cert, SEID) |    (detected_udp_mask = Unknown)
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 8. Wrap same UdpSocket into AnetUdpSocket                     |
                  |    (ArcSwap<UdpSocket>, udp_mask, RtpClockState, server_addr) |
                  |                                                               |
                  | 9. Quinn Endpoint::connect(server_addr, SNI="alco")           |
                  |    Client advertises RFC 9000 max_udp_payload_size(envelope)  |
                  |    TLS 1.3 pinned to dynamically received auth_response.cert  |
                  |<=============================================================>| 10. MultiKeyAnetUdpSocket auto-detects
                  |                                                               |     mask (RTP SSRC / STUN / None / Xor),
                  | 11. connection.open_bi() -> QuicDuplexStream                  |     latches detected_udp_mask, unwraps
                  |     [optional background Port Hopping task]                   |     in-place & replies in same mask
                  |<=============================================================>|
                  |     [u16 BE length][IPv4/IPv6 Packet] (Coalesced up to 64 KB) |
```

---

## 3. Структура пакетов на уровне сети (Wire Format) и `UDP Finalmask`

### 3.1. Фрагментированный UDP-хендшейк (Phase I–IV) и пробы узлов (`probe_quic`)
В фазе аутентификации (`UdpAuthChannel::send` $\to$ `send_fragmented_datagrams` в `anet-common/src/handshake_fragmentation.rs`) каждое сообщение ASTP снабжается 2-байтным заголовком фрагментации:

```text
+-----------------------------------------------------------------------+
| L4: UDP Datagram (Client -> Server, без STUN-обёртки)                 |
+-------------------+-------------------+-------------------------------+
| Frag Index (1 Б)  | Frag Total (1 Б)  | Срез пакета ASTP Handshake    |
| u8 (0 .. total-1) | u8 (1 .. N)       | [Nonce (12 Б)][Ciphertext+Tag]|
+-------------------+-------------------+-------------------------------+
```

* Если `frag_enabled = false`, отправляется одна датаграмма с заголовком `[0x00, 0x01]`.
* Если `frag_enabled = true`, пакет режется в случайных точках (`random_split_points` через `OsRng` без выравнивания по кратным границам) на число частей из диапазона `frag_chunks = "2..4"` (синтаксис `Xcore`, имеет приоритет над `frag_min_chunks..=frag_max_chunks`) с задержкой `min_jitter_ns..=max_jitter_ns` между отправками. *(Опция `tls_frag_enabled` / `tlshello` относится только к L4 TCP-рукопожатию в TLS-транспортах и на `quic` не влияет.)*
* **STUN-обёртка хендшейка (`udp_mask = "rtp_vp8"` или `"stun"`):**
  * В режиме `rtp_vp8` каждый фрагмент хендшейка (и пакеты зондирования `probe_quic` в `anet-common/src/probe_nodes.rs`) заворачивается в 20-байтный **`STUN Binding Request`** (`msg_type = 0x0001`, `msg_len = chunk.len()`, `Magic Cookie = 0x2112A442`, случайный 12-байтный `Transaction ID`).
  * В режиме `stun` фрагмент заворачивается в 20-байтный **`STUN Data Indication`** (`msg_type = 0x0017`).
  * Сервер (`MultiKeyAnetUdpSocket`) распознаёт Magic Cookie `0x2112A442`, снимает 20-байтный заголовок STUN, запоминает `HandshakeWireMode` (включая `tx_id` клиента) вместе с `DatagramReassembler` (`DashMap<SocketAddr, (Instant, DatagramReassembler, HandshakeWireMode)>`, таймаут самоочистки `QUIC_REASSEMBLY_TIMEOUT = 5s`).
  * Воркер `serve_udp_auth_layer` отправляет ответы Phase II и Phase IV (а также ответы на `TransportProbeRequest`) через `wire_mode.wrap_response(&resp)`:
    * для `Plain` — сырой ASTP-пакет;
    * для `StunBinding(tx_id)` — валидный **`STUN Binding Success Response`** (`0x0101`) с эхом `tx_id` клиента (0 лишних RTT);
    * для `StunData(tx_id)` — **`STUN Data Indication`** (`0x0017`) с тем же `tx_id`.

### 3.2. Базовый конверт Data Plane (ASTP) и режимы `udp_mask`

#### Проблема классического ASTP под ТСПУ
В классическом режиме (`udp_mask = "none"`) каждая датаграмма Data Plane начинается с открытого 12-байтного `Nonce`:

```text
+---------------------------------------------------------------------------------------------------+
|                             L4: UDP Datagram (базовый ASTP, +38 Б)                                |
+-----------------------------------+-----------------------------------------------+---------------+
|            Nonce (12 Б)           |         Зашифрованный блок (ChaCha20)         | Poly1305 Tag  |
+----------------+------------------+---------------+---------------+---------------+---------------+
| Nonce Prefix   | Sequence         | Sequence      | QUIC Len      | QUIC Payload  | Zero Padding  |
| 4 Б (от серв.) | 8 Б (u64 BE)     | 8 Б (u64 BE)  | 2 Б (u16 BE)  | (N байт)      | (0..P байт)   |
+----------------+------------------+---------------+---------------+---------------+---------------+
| <--------- Открытый ------------> | <------------- Зашифровано ChaCha20 --------> | <-- 16 байт ->|
```

* Первые **4 байта** (`nonce_prefix`) одинаковы в каждом пакете сессии в обе стороны.
* Байты **`4..8`** представляют старшую половину `u64`: `80 00 00 00` от клиента (`CLIENT_SEQUENCE_START = 1 << 63`) и `00 00 00 00` от сервера (`SERVER_SEQUENCE_START = 0`), а байты **`8..12`** — монотонно растущий счётчик `00 00 00 00`, `00 00 00 01`, `00 00 00 02`...
* Stateful-классификатор ТСПУ отслеживает UDP 5-tuple `(client_ip, client_port, server_ip, server_port, udp)`, помечает поток без заголовков STUN/RTP/DTLS/QUIC v1 и с константными 8 байтами в начале каждого пакета как *«Unknown Encrypted UDP Tunnel»* и включает двусторонний policer (token bucket / drop) на весь 5-tuple (просадка скорости и рост RTT под нагрузкой на Uplink и Downlink).

#### Сравнение режимов `udp_mask` (`none` | `xor` | `rtp_vp8` | `stun`)

Настройка задаётся **исключительно на клиенте** (`[quic_transport] udp_mask = "..."`, `[[servers]] udp_mask = "..."` или query-параметр `dsn`: `quic://host:port?mask=rtp_vp8`). Сервер автоматически определяет режим по первым пакетам клиента и отвечает тем же форматом.

| Режим `udp_mask` | Оверхед конверта | `envelope_limit` (при MTU 1450) | Что видит DPI / ТСПУ на проводе | Когда выбирать |
| :--- | :---: | :---: | :--- | :--- |
| **`none`** | **+38 Б** | `1412 Б` | Классический ASTP: открытые `[nonce_prefix(4B), 80/00 00 00 00, seq(4B)]` + шифротекст + Poly1305 tag. | Старые серверы, локальные/доверенные каналы без ТСПУ, максимальный MTU. **Под ТСПУ триггерит полисер.** |
| **`xor`** | **+38 Б** | `1412 Б` | Тот же размер, что `none`, но байты `4..12` (`seq`) **динамически** XOR-ятся с `poly1305_tag[0..8]`. Пропадают нули и монотонный счётчик; статичным остаётся только 4-байтный `nonce_prefix` для $O(1)$ роутинга. | Нужен «чистый высокоэнтропийный шум» без потери MTU и без имитации конкретного протокола. Пробивает сигнатуры `00 00 00 00 + counter`, но **не попадает в белые списки ВКС**. |
| **`rtp_vp8`** *(рекомендуемый)* | **+53 Б** *(+15 Б к ASTP)* | `1397 Б` | **Хендшейк (Phase I–IV):** завёрнут в валидный `STUN Binding Request / Success Response` (`Magic Cookie 0x2112A442`, 0 лишних RTT).<br>**Data Plane:** валидный 12-байтный **RTP** (`0x80 0x60`, PT=96, честный `seq++`, реалистичный 90 kHz `timestamp += delta_ms * 90`, `SSRC = nonce_prefix` — по RFC 3550 обязан быть константой в потоке!) + 3-байтный **VP8 Payload Descriptor** (`0x90 0x80 <pic_id_7bit>`) + динамическое маскирование `seq ^ tag[0..8]` внутри ASTP. | **Основной режим против шейпинга ТСПУ.** Поток с первого пакета выглядит как WebRTC/ICE видеозвонок (STUN $\to$ RTP VP8) и проходит по профилю ВКС без включения полисера. |
| **`stun`** | **+58 Б** *(+20 Б к ASTP)* | `1392 Б` | **Все пакеты** (и хендшейк Phase I–IV, и весь Data Plane) завёрнуты в валидный 20-байтный заголовок `STUN Data Indication` (`0x0017`, `Magic Cookie 0x2112A442`, случайный 12-байтный `Transaction ID`) + динамическая маска `seq ^ tag[0..8]` внутри. | Запасной режим для корпоративных/мобильных сетей, где жёстко пропускают STUN/TURN, но фильтруют «голый» RTP без внешнего SDP. |

#### Детали криптографии и автоопределения (`udp_finalmask.rs` + `MultiKeyAnetUdpSocket`)
1. **Динамическая маска `seq` с нулевым оверхедом (`apply_seq_tag_xor`, режимы `xor`, `rtp_vp8`, `stun`):**
   * Статичная маска от `shared_key` бесполезна (константные байты просто превращаются в другие константные байты).
   * В `wrap_masked_datagram()` после штатного шифрования `ChaCha20-Poly1305` (дающего 16-байтный криптографически случайный `tag` в конце датаграммы) байты `4..12` ASTP-конверта на месте XOR-ятся с первыми 8 байтами тега:
     $$\text{wire\_seq}[0..8] = \text{seq}[0..8] \oplus \text{poly1305\_tag}[0..8]$$
   * На приёме в `unwrap_masked_datagram_in_place()` выполняется обратная симметричная операция до проверки AEAD (поддельный пакет не пройдёт верификацию Poly1305).
2. **Порядок автоопределения на сервере (`MultiKeyAnetUdpSocket::poll_recv`):**
   1. **RTP VP8 (`is_rtp_vp8_datagram`):** длина $\ge 53$ Б, `(raw[0] & 0xC0) == 0x80`, `(raw[1] & 0x7F) == 0x60`, `ssrc = raw[8..12]` найден в `ClientRegistry` $\to$ расшифровка в режиме `UdpMask::RtpVp8`, фиксация `detected_udp_mask = RtpVp8` (после успешной проверки AEAD).
   2. **STUN (`parse_stun_packet`, `raw[4..8] == 0x2112A442`):**
      * `0x0001` с 4-байтным payload (`nonce_prefix` из `ClientRegistry`) $\to$ прогревочный пакет Port Hopping: `touch_client` + немедленный ответ 20-байтным `STUN Binding Success Response (0x0101)` (без преждевременного вытеснения старого адреса из `clients_by_addr`).
      * `0x0017` с payload $\ge 38$ Б и `payload[0..4]` в `ClientRegistry` $\to$ расшифровка в режиме `UdpMask::Stun`, фиксация `detected_udp_mask = Stun`.
      * Иначе $\to$ STUN-обёрнутый хендшейк (Phase I/III или `TransportProbeRequest`) в `DatagramReassembler` с сохранением `HandshakeWireMode`.
   3. **Raw ASTP (`None` / `Xor`):** длина $\ge 38$ Б и `raw[0..4]` найден в `ClientRegistry`:
      * Если `detected_udp_mask` уже зафиксирован (`None` или `Xor`) — прямая расшифровка на месте (0 копий).
      * На первом пакете (`Unknown`) проверяется `None` на временной копии; при несовпадении тега — `Xor` на исходном буфере; успешный режим фиксируется в `detected_udp_mask`.
   4. **Plain Handshake:** всё остальное передаётся в `DatagramReassembler` с `HandshakeWireMode::Plain`.
3. **Защита от превышения MTU при паддинге:**
   ```rust
   let total_len = transmit.contents.len() + mask.total_overhead(); // 38 / 53 / 58 Б
   let padding = calculate_padding_needed(total_len, self.stealth_config.padding_step);
   let safe_padding = if total_len + usize::from(padding) > PADDING_MTU { 0 } else { padding };
   ```

---

### 3.3. Диагностика режимов в `tcpdump` (шпаргалка для живых тестов и ИИ-анализа)

Во всех BPF-фильтрах ниже учтено, что заголовок UDP занимает **8 байт (`udp[0..8]`)**, поэтому первый байт полезной нагрузки UDP находится по смещению **`udp[8]`**. Замените `<PORT>` на порт QUIC-сервера (например `8443` или `4519`) и `<SERVER_IP>` на IP ноды.

#### 1) Режим `udp_mask = "none"` (классический ASTP)
* **Команда захвата (первые 10 пакетов с hex-дампом):**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT>"
  ```
* **Что искать в hex-дампе UDP payload (начиная с `udp[8]`):**
  * **Байты `0..4` (`udp[8:4]`):** одинаковый 4-байтный `nonce_prefix` в каждом пакете C2S и S2C (например, `a1b2 c3d4`).
  * **Байты `4..8` (`udp[12:4]`):** статический маркер направления — **`8000 0000`** от клиента (`CLIENT_SEQUENCE_START = 1 << 63`) и **`0000 0000`** от сервера (`SERVER_SEQUENCE_START = 0`).
  * **Байты `8..12` (`udp[16:4]`):** монотонный счётчик `0000 0000`, `0000 0001`, `0000 0002`...
  * **Быстрая проверка фильтром (должно матчить Data Plane `none`):**
    ```bash
    sudo tcpdump -nn -i any -c 6 "udp port <PORT> and (udp[12:4] == 0x80000000 or udp[12:4] == 0x00000000)"
    ```
  * **Пример ожидаемого начала UDP payload:**
    ```text
    C -> S: a1b2 c3d4 8000 0000 0000 0001 <шифротекст...> <16B tag>
    S -> C: a1b2 c3d4 0000 0000 0000 0001 <шифротекст...> <16B tag>
    ```

#### 2) Режим `udp_mask = "xor"` (динамический XOR счётчика с Poly1305 tag)
* **Команда захвата:**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT>"
  ```
* **Что искать (критерии корректности):**
  * **Байты `0..4` (`udp[8:4]`):** константный 4-байтный `nonce_prefix` сессии (одинаковый на C2S и S2C).
  * **Байты `4..12` (`udp[12:8]`):** **НЕ нули и НЕ монотонный счётчик** — полностью случайные 8 байт на каждом пакете (`seq ^ tag[0..8]`).
  * **Негативный тест (НЕ должно поймать ни одного пакета Data Plane):**
    ```bash
    sudo tcpdump -nn -i any -c 5 "udp port <PORT> and (udp[12:4] == 0x80000000 or udp[12:4] == 0x00000000)"
    ```
  * **Пример ожидаемого начала UDP payload:**
    ```text
    pkt #1 C -> S: a1b2 c3d4 7f31 9c0e 42a8 11d5 <шифротекст...> <tag[0..8]=ff319c0e42a811d4...>
    pkt #2 C -> S: a1b2 c3d4 c409 e17b 88f0 3a92 <шифротекст...> <tag[0..8]=4409e17b88f03a90...>
    ```
    *(Проверка вручную: `0x7f319c0e42a811d5 ^ 0xff319c0e42a811d4 == 0x8000000000000001` — бит 63=1, `seq=1`!)*

#### 3) Режим `udp_mask = "rtp_vp8"` (STUN хендшейк + RTP VP8 Data Plane)
* **Шаг A — проверить STUN-хендшейк (Phase I–IV и `probe_quic`):**
  ```bash
  sudo tcpdump -nn -i any -X -c 6 "udp port <PORT> and udp[12:4] == 0x2112a442"
  ```
  * **Что искать:**
    * От клиента (`C -> S`): `0001 <len:2B> 2112 a442 <12B tx_id> 0001 <ASTP handshake...>` (`0001` = `STUN Binding Request`).
    * От сервера (`S -> C`): `0101 <len:2B> 2112 a442 <тот же 12B tx_id> <ASTP response...>` (`0101` = `STUN Binding Success Response`).
    * Если в `tcpdump` виден `0001` от клиента, а ответ сервера приходит БЕЗ `2112 a442` — на сервере ещё старая сборка `anet-server`.
* **Шаг B — проверить Data Plane (RTP v2 PT=96 + 3-байтный VP8 Payload Descriptor):**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT> and udp[8:2] == 0x8060 and udp[20:2] == 0x9080"
  ```
  * **Что искать в hex-дампе UDP payload (должно совпадать в ОБЕ стороны C2S и S2C):**
    * `udp[8:2]` = **`8060`** (RTP v2, PT=96 VP8).
    * `udp[10:2]` = RTP `seq` (растёт на `+1` на каждом пакете в данном направлении: `e310`, `e311`, `e312`...).
    * `udp[12:4]` = RTP `timestamp` (плавно растёт со скоростью ~90 тиков/мс).
    * `udp[16:4]` = RTP `SSRC` (равен 4-байтному `nonce_prefix`, одинаковый на C2S и S2C).
    * `udp[20:3]` = **`9080 <00..7f>`** (3-байтный VP8 Payload Descriptor, старший бит 3-го байта всегда `0`).
    * `udp[23:4]` = тот же `nonce_prefix`, далее `udp[27:8]` = динамически замаскированный `seq ^ tag[0..8]` (не нули).
  * **Пример ожидаемого начала UDP payload:**
    ```text
    C -> S: 8060 e310 1a2b 3c4d a1b2 c3d4 9080 15 a1b2 c3d4 7f31 9c0e 42a8 11d5 <...>
            ^^^^ ^^^^ ^^^^^^^^^ ^^^^^^^^^ ^^^^^^^ ^^^^^^^^^ ^^^^^^^^^^^^^^^^^^^
            RTP  seq  90kHz ts  SSRC=pref VP8(3B) prefix    seq ^ tag[0..8]
    ```
  * **Контроль размера пакета:** длина UDP payload (поле `length` в выводе `tcpdump`) **не должна превышать `1450`** байт (`max_mtu` QUIC ограничен `1397` + `53` = `1450`), IP-фрагментов (`frag`) быть не должно.

#### 4) Режим `udp_mask = "stun"` (STUN Data Indication на всех пакетах)
* **Команда захвата (и хендшейк, и Data Plane должны подходить под один фильтр):**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT> and udp[8:2] == 0x0017 and udp[12:4] == 0x2112a442"
  ```
* **Что искать:**
  * Каждый пакет в обе стороны начинается с `0017 <len:2B> 2112 a442 <12B случайный tx_id>`.
  * На Data Plane `udp[28:4]` = `nonce_prefix`, `udp[32:8]` = `seq ^ tag[0..8]` (случайные байты, не нули).
  * Длина UDP payload $\le 1450$ Б (`envelope_limit = 1392` + `58` = `1450`).
  * **Пример ожидаемого начала UDP payload:**
    ```text
    C -> S: 0017 0566 2112 a442 <12B random tx_id> a1b2 c3d4 9e41 0c77 2b1a 55f8 <...>
            ^^^^ ^^^^ ^^^^^^^^^ ^^^^^^^^^^^^^^^^^^ ^^^^^^^^^ ^^^^^^^^^^^^^^^^^^^
            Data len  MagicCook Transaction ID     prefix    seq ^ tag[0..8]
    ```

#### 5) Проверка `Port Hopping` (смена `src_port` и опционального `dst_port`)
* **Команда захвата (фильтр по IP сервера, без привязки к одному порту, чтобы видеть и прыжки `dst_port`):**
  ```bash
  sudo tcpdump -nn -i any -X "udp and host <SERVER_IP>"
  ```
* **Что искать в момент срабатывания таймера `port_hop_interval` (в логе клиента: `[QUIC] Port hop complete: local ... -> remote ...`):**
  1. Исходящие пакеты клиента переключаются на **новый локальный `src_port`** (например, `51234` $\to$ `60412`), а при заданном `port_hop_ports` — и на новый `dst_port` сервера.
  2. В режиме `rtp_vp8` **самым первым** по новому 5-tuple проходит короткая пара STUN-прогрева (фильтр `udp and host <SERVER_IP> and udp[12:4] == 0x2112a442 and (udp[10:2] == 0x0004 or udp[10:2] == 0x0000)`):
     ```text
     C(new_port) -> S: 0001 0004 2112 a442 <12B tx_id> a1b2 c3d4   (24 Б UDP payload: STUN Binding Req + nonce_prefix)
     S -> C(new_port): 0101 0000 2112 a442 <тот же tx_id>           (20 Б UDP payload: STUN Binding Success Resp)
     ```
  3. Сразу после первого `RTP`/`STUN`/`ASTP`-пакета с `new_port` сервер переводит весь Downlink на `new_port` (в логе сервера: `[Registry] Client <IP> roamed from <old> to <new>`).
  4. **Признак проблемы, если что-то пошло не так:** если после хопа идут `ICMP port unreachable` на старый порт — не сработал 10-секундный drain; если после хопа пропадает Downlink — проверь в серверном логе, что оба адреса (`old_addr` и `new_addr`) обслуживаются до завершения QUIC Path Validation; если при `port_hop_ports` нет ответов — на сервере отсутствует правило `iptables`/`nftables` REDIRECT.

---

### 3.4. Фрейминг IP-пакетов внутри QUIC Bi-Stream (`stream_framing.rs`)
После установки QUIC-соединения клиент открывает один долгоживущий двунаправленный поток (`connection.open_bi()`), внутри которого передаются L3 IP-пакеты с 2-байтным префиксом длины:

```text
+------------------------+----------------------------------------------+
| Length Prefix (2 байта)| Полезная нагрузка (Сырой IPv4/IPv6 пакет)    |
| u16 Big-Endian         | от 20 до MAX_PACKET_SIZE (2048) байт         |
+------------------------+----------------------------------------------+
```

* Фреймы с `len == 0` безопасно пропускаются парсером `read_next_packet` без разрыва соединения (защита от keep-alive пустышек).
* Фреймы с `len > MAX_PACKET_SIZE (2048)` немедленно прерывают поток с ошибкой `InvalidData`.

---

## 4. Тонкая настройка QUIC, BDP, MTU и `Port Hopping` (`quic_settings.rs`, `socket.rs`)

### 4.1. Автоматический расчёт окон потока по BDP (Bandwidth-Delay Product)
Поскольку весь туннельный трафик мультиплексируется в один двунаправленный QUIC-стрим, окно уровня стрима (`stream_receive_window`) по умолчанию приравнивается к окну всего соединения (`receive_window`), чтобы не ограничивать скорость скачивания:

$$\text{BDP} = \left(\text{Mbps} \times 125\,000\right) \times \frac{\text{expected\_rtt\_ms}}{1000}$$

$$\text{Window} = \max\left(\lfloor \text{BDP} \times 2.5 \rfloor,\; 1\,048\,576\text{ байт}\right)$$

* При значениях по умолчанию (`bandwidth_down_mbps = 200`, `bandwidth_up_mbps = 100`, `expected_rtt_ms = 60`):
  * `receive_window` = `stream_receive_window` = `3 750 000` байт (~3.57 МиБ).
  * `send_window` = `1 875 000` байт (~1.78 МиБ).

### 4.2. Отключение GSO (Generic Segmentation Offload)
В `build_transport_config()` принудительно вызывается:
```rust
config.enable_segmentation_offload(false);
```
**Причина:** Каждый UDP-пакет шифруется в `AnetUdpSocket::try_send` со своим уникальным `sequence` (nonce) и тегом Poly1305. Если бы `quinn` склеивал несколько QUIC-пакетов в один GSO супер-сегмент, криптографический адаптер зашифровал бы их как единую датаграмму, нарушив границы пакетов при расшифровке.

### 4.3. Согласование MTU и PMTUD с учётом `udp_mask`
Чтобы зашифрованный конверт (`+38` Б для `none`/`xor`, `+53` Б для `rtp_vp8`, `+58` Б для `stun`) гарантированно помещался в `PADDING_MTU = 1450` без IP-фрагментации во внешней сети:
* Верхний потолок для QUIC (`envelope_limit`) рассчитывается динамически от выбранного `udp_mask`:
  $$\text{envelope\_limit} = 1450 - \text{udp\_mask.total\_overhead()} \in \{1412,\; 1397,\; 1392\}\text{ байт}$$
* `initial_mtu = mtu.min(envelope_limit).max(1200)`.
* Верхняя граница Path MTU Discovery (`MtuDiscoveryConfig::upper_bound`) ограничивается `cfg.max_mtu.min(envelope_limit).max(initial_mtu)`.
* На клиенте `EndpointConfig::max_udp_payload_size(envelope_limit)` передаётся серверу в QUIC Transport Parameters (RFC 9000), поэтому сервер автоматически ограничивает размер Downlink-пакетов под маску каждого конкретного клиента без изменения `server.toml`.

### 4.4. Защита от вымывания NAT на клиенте
В `anet-client-core/src/transport/quic.rs` клиент задаёт дефолты таймаутов перед сборкой `TransportConfig`, если пользователь не переопределил их явно:
* `keep_alive_interval_seconds` — по умолчанию **7 секунд**, чтобы NAT-таблицы домашних роутеров и мобильных операторов (CGNAT) не закрывали UDP-трансляцию при простое.
* `idle_timeout_seconds` — по умолчанию **60 секунд**, чтобы кратковременный сетевой джиттер или потеря 1–2 пингов не приводили к обрыву сессии.

### 4.5. Принудительная ротация UDP 5-tuple (`Port Hopping`)
Поскольку сервер поддерживает бесшовный NAT Rebinding по 4-байтному `nonce_prefix` (`registry.update_client_addr`), клиент периодически меняет UDP 5-tuple без разрыва `quinn`-соединения и без сброса `TUN`:

1. **Базовый режим — прыжок клиентским `src_port` (`port_hop_interval = "120..300"`):**
   * **Не требует никаких изменений на сервере и не требует `iptables`!** Сервер продолжает слушать свой единственный `quic_bind_to`.
   * Каждый клиент самостоятельно выбирает случайный интервал из диапазона `port_hop_interval` (формат `"min..max"` в секундах, нижний защитный предел `5` с; `"0"` или `""` отключают).
   * В момент хопа (`AnetUdpSocket::perform_port_hop`):
     * Открывается новый локальный `UdpSocket` на случайном `src_port` (`0.0.0.0:0` или `[::]:0`) с тюнингом буферов `SO_RCVBUF`/`SO_SNDBUF` (4 МиБ) и атомарно подменяется в `ArcSwap<UdpSocket>` (`AnetUdpPoller` автоматически опрашивает новый сокет).
     * Старый локальный сокет переводится в `ArcSwapOption<DrainingSocket>` на **10 секунд** (длиннее `keep_alive_interval = 7s`), чтобы все пакеты в полёте и возможный серверный push в idle дошли до `quinn` и BBR не сбросил окно.
     * Сохраняемый `recv_waker` будит драйвер `quinn`, если соединение находилось в idle-состоянии на старом сокете.
     * В режиме `udp_mask = "rtp_vp8"` первым пакетом по новому 5-tuple улетает короткий `STUN Binding Request` с 4-байтным `nonce_prefix` клиента (сервер отвечает 20-байтным `STUN Binding Success Response`, не сбрасывая преждевременно `old_addr` в `clients_by_addr` до прихода первого реального QUIC-пакета с нового порта).
   * Фоновая задача Port Hopping завершается автоматически по `connection.closed()` и через `ConnectionResult.shutdown_hook`.
2. **Расширенный опциональный режим — прыжок ещё и серверным `dst_port` (`port_hop_ports = "20000..30000"`):**
   * Если провайдер вешает ограничение не на 5-tuple, а на сам серверный порт, клиент при каждом хопе дополнительно выбирает случайный целевой порт из `port_hop_ports`.
   * **Прозрачность для `quinn`:** `AnetUdpSocket::try_send` подменяет `destination.port` на `active_dst_port`, а `poll_recv` возвращает в `RecvMeta.addr` исходный `initial_server_addr`.
   * **На сервере код `anet-server` не меняется** — достаточно одного правила DNAT/REDIRECT (если `port_hop_ports = ""`, правило не нужно):
     ```bash
     # iptables (Linux сервер, проброс диапазона 20000..30000 на локальный порт QUIC 8443):
     iptables -t nat -A PREROUTING -p udp --dport 20000:30000 -j REDIRECT --to-ports 8443

     # nftables (альтернатива):
     nft add rule ip nat prerouting udp dport 20000-30000 redirect to :8443
     ```

---

## 5. Коалесценция пакетов, джиттер и защита от Bufferbloat

### 5.1. Пакетная запись в стрим (`COALESCE_BUDGET_BYTES = 64 КБ`)
Как на клиенте (`client.rs`), так и на сервере (`bridge_with_jitter` в `anet-common/src/jitter.rs`):
* При отсутствии искусственного джиттера (`max_jitter_ns <= min_jitter_ns`) воркер отправки вычитывает первый пакет из канала `rx.recv().await`, а затем в неблокирующем цикле `rx.try_recv()` добирает все ожидающие в очереди IP-пакеты в единый буфер `BytesMut` вплоть до бюджета **`COALESCE_BUDGET_BYTES = 65 536` байт** через `frame_packet_into(&mut buf, &packet)`.
* Весь накопленный батч записывается в `SendStream` одним вызовом `stream.write_all(&buf).await` без принудительного `flush()`, позволяя `quinn` максимально плотно упаковывать QUIC STREAM-фреймы в UDP-датаграммы.
* Если джиттер включён (`max_jitter_ns > min_jitter_ns`), каждый пакет ставится в очередь задержки `FuturesUnordered` (до `MAX_PENDING_JITTER_PACKETS = 256` пакетов в полёте) на случайное время $\text{delay} \in [\text{min\_jitter\_ns}, \text{max\_jitter\_ns}]$.

### 5.2. Неблокирующий Backpressure, лимит конкурентных рукопожатий и вытеснение старых `writer_task` (`servers/quic.rs`)
1. **Ограничение числа параллельных рукопожатий (`QUIC_HANDSHAKE_CONCURRENCY_LIMIT = 128`):**
   * В `serve_udp_auth_layer` используется `Semaphore::new(QUIC_HANDSHAKE_CONCURRENCY_LIMIT)` (`try_acquire_owned()`), защищающий сервер от исчерпания памяти и CPU при всплесках одновременных подключений или UDP-флуде.
2. **Мгновенная отмена устаревшего `writer_task` при переподключении (`downlink_tasks: DashMap<String, (String, AbortHandle)>`):**
   * При открытии нового двунаправленного QUIC-стрима для уже выделенного туннельного `assigned_ip` сервер немедленно вызывает `old_handle.abort()` для предыдущей задачи записи этого же IP. По завершении сессии запись удаляется атомарно через `remove_if` с проверкой `session_id`.
3. **Неблокирующая запись в TUN (`try_send`):**
   * В задаче чтения потока от клиента (`reader_task` в `anet-server/src/servers/quic.rs`) запись в очередь TUN-интерфейса выполняется через **`t_tx.try_send(pkt)`**. Если очередь `CHANNEL_BUFFER_SIZE = 4096` заполнена, сервер **отбрасывает** пакет с предупреждением `[QUIC] TUN queue full, dropping uplink packet`, не приостанавливая чтение из QUIC-стрима и предотвращая Bufferbloat.

---

## 6. Конфигурация

### 6.1. Настройка клиента (`client.toml`)
Параметры `udp_mask`, `port_hop_interval` и `port_hop_ports` можно задавать на трёх уровнях (в порядке возрастания приоритета):
1. Глобально в `[quic_transport]`;
2. Точечно для ноды в `[[servers]]`;
3. Через query-параметры в `dsn`: `quic://vpn.example.com:8443?mask=rtp_vp8&hop_interval=120..300&hop_ports=20000..30000`.

```toml
[[servers]]
name = "Frankfurt QUIC"
# Порт по умолчанию (если не указан в quic://host): 443
# Можно переопределять параметры прямо в DSN: ?mask=rtp_vp8&hop_interval=120..300&hop_ports=20000..30000
dsn = "quic://vpn.example.com:8443"
timeout_secs = 10
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>" # Опциональное переопределение глобального ключа
# udp_mask = "rtp_vp8"                          # Опциональное переопределение [quic_transport].udp_mask
# port_hop_interval = "120..300"                # Опциональное переопределение интервала Port Hopping
# port_hop_ports = ""                           # Опциональное переопределение диапазона dst_port

[quic_transport]
algorithm = "bbr"                   # "bbr" (по умолчанию) или "cubic"
expected_rtt_ms = 60
bandwidth_down_mbps = 200
bandwidth_up_mbps = 100
max_mtu = 1400                      # Автоматически зажимается до 1412 / 1397 / 1392 Б под выбранный udp_mask
keep_alive_interval_seconds = 7     # По умолчанию на клиенте 7 сек (защита от NAT timeout)
idle_timeout_seconds = 60

# Режим маскировки UDP-заголовка (настраивается только на клиенте, сервер определяет автоматически):
#   "none"    — классический ASTP (+38 Б, max MTU 1412 Б; статичные первые 8 байт, под ТСПУ триггерит полисер)
#   "xor"     — динамический XOR счётчика с тегом Poly1305 (+38 Б, чистый шум, без мимикрии под ВКС)
#   "rtp_vp8" — [рекомендуемый] STUN на хендшейке + RTP VP8 на Data Plane (+53 Б, профиль WebRTC/ВКС)
#   "stun"    — все пакеты в STUN Data Indication (+58 Б, для сетей с жёстким белым списком STUN/TURN)
udp_mask = "rtp_vp8"

# Принудительная ротация UDP 5-tuple (Port Hopping):
port_hop_interval = "120..300"      # Интервал смены клиентского src_port в сек ("0" или "" — отключить)
port_hop_ports = ""                 # Опциональный диапазон dst_port сервера (напр. "20000..30000" при DNAT)

[stealth]
padding_step = 64                   # Выравнивание размера UDP-датаграмм (до 1450 байт с учётом маски)
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = false                # ASTP-фрагментация UDP-датаграмм хендшейка (Phase I / Phase III)
frag_chunks = "2..4"                # Диапазон числа чанков в стиле Xcore (приоритет над min/max)
frag_min_chunks = 2
frag_max_chunks = 4
```

> **Примечание о зондировании нод (`probe_quic`):** `anet-common/src/probe_nodes.rs` автоматически читает `udp_mask` из `[quic_transport]`, `[[servers]]` и `?mask=...` в `dsn` и оборачивает проверочные пакеты `TransportProbeRequest` / `DhClientExchange` в `STUN` для режимов `rtp_vp8` и `stun`.

### 6.2. Настройка сервера (`server.toml`)
```toml
[server]
quic_bind_to = "0.0.0.0:8443"       # Пустая строка "" отключает QUIC-сервер

[network]
mtu = 1400                          # На прямом канале 1400; при работе сервера через CF WARP (MTU 1280) снижайте до 1100 (<= 1200)

[crypto]
server_signing_key = "<BASE64_ED25519_PRIVATE_KEY>"
quic_cert = """-----BEGIN CERTIFICATE-----
...
-----END CERTIFICATE-----"""
quic_key = """-----BEGIN PRIVATE KEY-----
...
-----END PRIVATE KEY-----"""

[quic_transport]
algorithm = "bbr"
expected_rtt_ms = 60
bandwidth_down_mbps = 200
bandwidth_up_mbps = 100
max_mtu = 1400
keep_alive_interval_seconds = 20
idle_timeout_seconds = 3600

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
```

> **Примечания:**
> * **Автоопределение на сервере:** `server.toml` не требует указания `udp_mask` или включения базового `Port Hopping` — сервер обслуживает клиентов в режимах `none`, `xor`, `rtp_vp8` и `stun` одновременно на одном `quic_bind_to`.
> * **Сертификат `quic_cert`:** Клиент **не использует** системные корневые УЦ при проверке TLS внутри QUIC. Сервер передаёт свой PEM-сертификат `quic_cert` внутри зашифрованного и аутентифицированного ответа `AuthResponse` (Phase IV), а клиент добавляет ровно этот сертификат в изолированный `rustls::RootCertStore` и подключается с фиксированным SNI `"alco"`.
