# Архитектура и спецификация транспорта `quic` (ASTP over Obfuscated QUIC)

> Актуально на @20bb771

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `quic` (`dsn = "quic://host:port"`) — базовый высокопроизводительный UDP-транспорт ANet, сочетающий современный стек **QUIC (`quinn` + `rustls`)** с полным криптографическим сокрытием заголовков QUIC на уровне UDP-сокета (**Crypted QUIC / ASTP UDP Envelope**), маскировкой UDP-заголовка (**UDP Finalmask v2**: `none` / `xor` / `rtp_vp8`) и криптографически несвязуемой ротацией UDP 5-tuple (**Port Hopping**).

В отличие от стандартного RFC 9000 QUIC, где пакеты начинаются с узнаваемых флагов (`Long Header` с открытым `ClientHello` SNI/ALPN и версией `0x00000001`, либо `Short Header` с `Connection ID`), в ANet `quinn::Endpoint` работает поверх виртуального сокета (`AsyncUdpSocket` trait):
* На стороне клиента: `AnetUdpSocket` (`anet-client-core/src/socket.rs`).
* На стороне сервера: `MultiKeyAnetUdpSocket` (`anet-server/src/multikey_udp_socket.rs`).
* Общий криптографический слой и слой маскировки: `anet-common/src/encryption.rs`, `anet-common/src/udp_finalmask.rs`.

Каждая UDP-датаграмма, выходящая из `quinn`, упаковывается в конверт **ASTP** (`ChaCha20-Poly1305`) с ключевым Header Protection (RFC 9001-style PRF от полного 16-байтного тега Poly1305), AAD-привязкой внешнего заголовка, анти-фингерпринт паддингом длин и (в зависимости от `udp_mask`) оформляется либо как каноничный поток WebRTC/ICE (`STUN FINGERPRINT` $\to$ `DTLS 1.2 Handshake` $\to$ покадровый `RTP/VP8` + `RTCP SR/RR`), либо как чистый высокоэнтропийный шум с нулём статических байт (`xor`).

### 1.2. Ключевые особенности реализации
1. **Единый UDP-порт для Handshake и Data Plane:** Сервер слушает один UDP-сокет (`server.quic_bind_to`, по умолчанию `0.0.0.0:8443`). Демультиплексор в `MultiKeyAnetUdpSocket::poll_recv` за $O(1)$ отличает RTCP, `RTP/VP8` (по динамическому `hop_ssrc`), короткие RFC 5389 `STUN Binding Request` (с проверкой IEEE CRC-32 `FINGERPRINT`), записи `DTLS 1.2 Handshake` (`0x16 0xfe 0xfd`), а также сессии `xor`/`none` (по `remote_addr` с поддержкой роуминга).
2. **UDP Finalmask v2 с автоопределением на сервере (`udp_mask`):** Режим задаётся только на клиенте (`none` / `xor` / `rtp_vp8`). Сервер автоматически определяет режим каждой клиентской сессии (`ClientTransportInfo.detected_udp_mask`) и отвечает тем же форматом на хендшейке и Data Plane (100% обратная совместимость со старыми клиентами `none`).
3. **Ключевой Header Protection и AAD-привязка (`Cipher::header_protection_mask`):**
   * Вместо открытого XOR с сырым тегом используется сессионный ключ `hp_key = SHA256(shared_key || 0x01)` и keyed ChaCha20-Poly1305 PRF от всех 16 байт тега Poly1305 (без новых зависимостей, ~40 нс на пакет).
   * Внешний заголовок `RTP+VP8` (`raw[0..15]`) в `rtp_vp8` (и маркер режима `[1]` в `xor`) привязывается через AEAD AAD — подмена хотя бы 1 бита заголовка немедленно ломает проверку подлинности.
4. **Поддержка UDP-фрагментации хендшейка (`DatagramReassembler`):** Первые пакеты рукопожатия (до появления сессионного ключа) могут дробиться клиентом на $N$ независимых UDP-фрагментов со случайными точками разреза и задержками (`[stealth] frag_enabled = true`; для `rtp_vp8` гарантируется нелинейный разброс `4..35 мс` между DTLS-записями) и собираться на сервере даже при перестановке датаграмм.
5. **Zero-Copy дешифрация на месте (`unwrap_masked_datagram_in_place` / `unwrap_packet_in_place`):** Приём пакетов в `AnetUdpSocket` и `MultiKeyAnetUdpSocket` выполняется в стековом буфере без промежуточных аллокаций кучи, после чего чистый QUIC-пакет передаётся напрямую в слайс `IoSliceMut` движка `quinn`.
6. **Адаптивный расчёт окон BDP, динамический MTU с учётом `[stealth]` и BBR/Cubic:** Модуль `anet-common/src/quic_settings.rs` вычисляет окна управления потоком по формуле $\text{BDP} \times 2.5$, вычитает из `min(cfg.max_mtu, PADDING_MTU = 1450)` оверхед выбранной маски (`+38` / `+49` Б) и динамический резерв `pad_headroom` из `[stealth].padding_step` (`0 Б` при `"0"` / `"64"`, либо `min(max, 48)` при диапазоне `"X..Y"`), синхронизируя потолок Downlink с сервером через RFC 9000 `max_udp_payload_size`.
7. **Несвязываемый Port Hopping и бесшовный NAT Rebinding:** При ротации `src_port` (и опционального `dst_port` через DNAT) `AnetUdpSocket` держит старый сокет в 10-секундном drain-окне, а в режиме `rtp_vp8` дополнительно переходит на следующую эпоху `hop_epoch`: вычисляет новый `SSRC = derive_hop_ssrc(hop_epoch)`, сбрасывает `RTP SeqNum`/`Timestamp`/`PictureID` в свежие случайные значения и отправляет чистый 28-байтный RFC 5389 `STUN Binding Request` (0 байт сессии). Сервер предрегистрирует окно `SSRC_HOP_LOOKAHEAD = 8` будущих эпох (`clients_by_ssrc`), сохраняет предыдущую эпоху в grace-окне и бесшовно мигрирует сессию без разрыва QUIC и TUN.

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
                  | 1a. [rtp_vp8] 1..3x RFC 5389 STUN Binding Request (28 B,      |
                  |     CRC-32 FINGERPRINT, random delays 4..35 ms)               |
                  |-------------------------------------------------------------->| 1b. Verify FINGERPRINT,
                  |<--------------------------------------------------------------|     reply 40/52 B STUN Resp
                  |     STUN Binding Success Response (XOR-MAPPED-ADDR + FP)      |     (stateless, <= 160 B)
                  |                                                               |
                  | 2. ASTP Phase I: DhClientExchange                             |
                  |    (Obfuscated with HandshakeKey = SHA256(ServerPubKey))      |
                  |    Optional UDP Fragmentation: [idx: u8][total: u8][chunk...] |
                  |    [rtp_vp8: DTLS 1.2 Handshake 0x16 0xfe 0xfd, 4..35 ms gap] |
                  |-------------------------------------------------------------->|
                  |                                                               | 3. Strip DTLS 1.2 (if any) &
                  |                                                               |    save HandshakeWireMode
                  | 4. ASTP Phase II: DhServerExchange                            |    DatagramReassembler::feed()
                  |    [echoes DTLS 1.2 Handshake Record or Plain]                |    Verify Ed25519, derive X25519
                  |<--------------------------------------------------------------|    shared_key, store TempDHInfo
                  |                                                               |
                  | 5. ASTP Phase III: EncryptedAuthRequest                       |
                  |    (Double envelope + DTLS 1.2 Handshake in rtp_vp8)          |
                  |-------------------------------------------------------------->|
                  |                                                               | 6. AuthProvider::authenticate()
                  |                                                               |    Allocate VPN IP & 4B prefix
                  | 7. ASTP Phase IV: EncryptedAuthResponse                       |    Pre-register hop_ssrc[0..=8]
                  |    (ip, netmask, gateway, mtu, nonce_prefix, quic_cert, SEID) |    (detected_udp_mask = Unknown)
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 8. Wrap same UdpSocket into AnetUdpSocket                     |
                  |    (ArcSwap<UdpSocket>, udp_mask, RtpClockState, hop_epoch=0) |
                  |                                                               |
                  | 9. Quinn Endpoint::connect(server_addr, SNI="alco")           |
                  |    Client advertises RFC 9000 max_udp_payload_size(envelope)  |
                  |    TLS 1.3 pinned to dynamically received auth_response.cert  |
                  |<=============================================================>| 10. MultiKeyAnetUdpSocket auto-detects
                  |                                                               |     mask (RTP hop_ssrc / Xor / None),
                  | 11. connection.open_bi() -> QuicDuplexStream                  |     latches detected_udp_mask, unwraps
                  |     [rtp_vp8: frame RTP/VP8 + RTCP SR/RR every 2..5s]         |     in-place & replies in same mask
                  |     [background unlinkable Port Hopping task]                 |
                  |<=============================================================>|
                  |     [u16 BE length][IPv4/IPv6 Packet] (Coalesced up to 64 KB) |
```

---

## 3. Структура пакетов на уровне сети (Wire Format) и `UDP Finalmask v2`

### 3.1. Фрагментированный UDP-хендшейк (Phase I–IV), STUN-прогрев и пробы узлов (`probe_quic`)
В фазе аутентификации (`UdpAuthChannel::send` $\to$ `send_fragmented_datagrams` в `anet-common/src/handshake_fragmentation.rs`) каждое сообщение ASTP снабжается 2-байтным заголовком фрагментации:

```text
+-----------------------------------------------------------------------+
| L4: UDP Datagram (внутри DTLS 1.2 Record для rtp_vp8 или Plain)       |
+-------------------+-------------------+-------------------------------+
| Frag Index (1 Б)  | Frag Total (1 Б)  | Срез пакета ASTP Handshake    |
| u8 (0 .. total-1) | u8 (1 .. N)       | [Nonce (12 Б)][Ciphertext+Tag]|
+-------------------+-------------------+-------------------------------+
```

* Если `frag_enabled = false`, отправляется одна датаграмма с заголовком `[0x00, 0x01]`.
* Если `frag_enabled = true`, пакет режется в случайных точках (`random_split_points` через `OsRng` без выравнивания по кратным границам) на число частей из диапазона `frag_chunks = "2..4"` (синтаксис `Xcore`, имеет приоритет над `frag_min_chunks..=frag_max_chunks`). *(Опция `tls_frag_enabled` / `tlshello` относится только к L4 TCP-рукопожатию в TLS-транспортах и на `quic` не влияет.)*
* **Каноничный WebRTC-хендшейк в режиме `udp_mask = "rtp_vp8"`:**
  1. **Фаза ICE / STUN (RFC 5389):** Перед отправкой ASTP Phase I клиент отправляет `1..=3` стандартных **28-байтных `STUN Binding Request`** (`0x0001`, `msg_len = 8`, `Magic Cookie = 0x2112A442`, случайный 12-байтный `tx_id`, атрибут `FINGERPRINT` `0x8028` с IEEE CRC-32 `^ 0x5354554E`) со случайными задержками `4..=35 мс`.
     * Сервер (`MultiKeyAnetUdpSocket`) принимает только валидные короткие STUN-запросы длиной $\le 160$ Б (кратные 4 байтам) с корректной контрольной суммой `FINGERPRINT` (защита от UDP-амплификации и мусора) и отвечает штатным **`STUN Binding Success Response`** (`0x0101`, **40 Б** для IPv4 / **52 Б** для IPv6) с атрибутами `XOR-MAPPED-ADDRESS` (`0x0020`) и `FINGERPRINT` (`0x8028`).
     * Внутри STUN **никогда** не переносится полезная нагрузка ASTP или `nonce_prefix` — только чистые RFC 5389 ICE-чеки.
  2. **Фаза DTLS 1.2 Handshake (RFC 6347 §4.1):** Каждый фрагмент ASTP Phase I / Phase III (и проверочные пакеты `probe_quic` в `anet-common/src/probe_nodes.rs`) заворачивается в 13-байтный заголовок записи **DTLS 1.2 Handshake**:
     ```text
     [0x16 (Handshake)] [0xFE 0xFD (DTLS 1.2)] [Epoch: u16 BE] [Seq: u48 BE] [Len: u16 BE] [ASTP Frag...]
     ```
     * Между фрагментами DTLS-хендшейка гарантируется нелинейный разброс задержек **`4..=35 мс`** (даже если глобальный `jitter_ns` меньше `4 мс`), исключая роботизированные интервалы ~1 мс.
     * Сервер распознаёт префикс `0x16 0xfe 0xfd`, снимает 13-байтный заголовок, запоминает `HandshakeWireMode::DtlsHandshake { epoch, next_seq }` вместе с `DatagramReassembler` (`DashMap<SocketAddr, (Instant, DatagramReassembler, HandshakeWireMode)>`, таймаут `QUIC_REASSEMBLY_TIMEOUT = 5s`).
     * Воркер `serve_udp_auth_layer` отправляет ответы Phase II и Phase IV (а также ответы `TransportProbeResponse`) через `wire_mode.wrap_response(&resp)` в таком же формате DTLS 1.2 Handshake Record (или `Plain` для `none`/`xor`).

---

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

* Первые **4 байта** (`nonce_prefix`) одинаковы в каждом пакете сессии в обе стороны; байты **`4..8`** представляют статический маркер направления (`80 00 00 00` от клиента, `00 00 00 00` от сервера); байты **`8..12`** — монотонно растущий счётчик.
* Stateful-классификатор ТСПУ помечает UDP 5-tuple без заголовков STUN/DTLS/RTP и с константными байтами в начале каждого пакета как *«Unknown Encrypted UDP Tunnel»* и включает двусторонний policer (token bucket / drop).

#### Сравнение режимов `udp_mask` (`none` | `xor` | `rtp_vp8`)

Настройка задаётся **исключительно на клиенте** (`[quic_transport] udp_mask = "..."`, `[[servers]] udp_mask = "..."` или query-параметр `dsn`: `quic://host:port?mask=rtp_vp8`). Сервер автоматически определяет режим по первым пакетам клиента и отвечает тем же форматом.

| Режим `udp_mask` | Оверхед конверта | `envelope_limit` (`padding="0"` / `"64"`) | `envelope_limit` (`padding="0..96"`) | Что видит DPI / ТСПУ на проводе | Когда выбирать |
| :--- | :---: | :---: | :---: | :--- | :--- |
> Значения `1412/1364` и `1401/1353` в таблице ниже рассчитаны при `max_mtu >= 1450` (`PADDING_MTU = 1450`). При шаблонном `max_mtu = 1400` вычитайте ещё `50 Б`: **`1362 / 1314 Б`** (`none`/`xor`) и **`1351 / 1303 Б`** (`rtp_vp8`).

| **`none`** | **+38 Б** | `1412 Б` | `1364 Б` | Классический ASTP: открытые `[nonce_prefix(4B), 80/00 00 00 00, seq(4B)]` + шифротекст + Poly1305 tag. | Старые серверы, прямые/доверенные каналы без ТСПУ, максимальный MTU. **Под ТСПУ триггерит полисер.** |
| **`xor`** | **+38 Б** | `1412 Б` | `1364 Б` | **0 статических байт на проводе.** Все 12 байт `nonce` (`nonce_prefix` + `seq`) маскируются через keyed ChaCha20-Poly1305 PRF от 16-байтного тега (`hp_key`). AAD = `[1]`. Паддинг управляется строго `[stealth].padding_step` (`"0"`, `"64"` или диапазон `"0..96"`). | Нужен «чистый криптошум» без имитации конкретного протокола и без единой константы в заголовке. Пробивает все статистические и байтовые сигнатуры, но **не попадает в белые списки ВКС**. |
| **`rtp_vp8`** *(рекомендуемый)* | **+49 Б** *(+11 Б к ASTP)* | `1401 Б` | `1353 Б` | **Каноничный профиль WebRTC/ВКС:**<br>1. `1..3` чистых RFC 5389 `STUN Binding` (`28 Б` / `40 Б` с CRC-32 `FINGERPRINT`).<br>2. ASTP-хендшейк в записях `DTLS 1.2 Handshake` (`0x16 0xfe 0xfd`, паузы `4..35 мс`).<br>3. Data Plane: покадровый **RTP v2** (`PT=96`, честные `M`/`S`-биты, общий `Timestamp` и `PictureID` на кадр, шаг ~3000 тиков ±180 @ 30 fps, ротируемый `hop_ssrc`) + 3-байтный **VP8 Descriptor** + keyed HP-маскинг `seq` (`[15..23]`, **без** дублирующегося `nonce_prefix`) + AAD на `[0..15]` + паддинг из `[stealth].padding_step`.<br>4. Мультиплексированный **`RTCP SR/RR`** (`PT=200/201` + опц. SDES CNAME, `28..56 Б` каждые `2..5 с`, `rtcp-mux`). | **Основной режим против ТСПУ и поведенческого DPI.** Поток с первого пакета и при каждом Port Hop выглядит как реальный WebRTC-видеозвонок (STUN $\to$ DTLS $\to$ RTP/VP8 + RTCP). |

#### Wire-формат `xor` (+38 Б) и `rtp_vp8` (+49 Б)

```text
=== udp_mask = "xor" (38 Б оверхед, 0 статических байт) ===
[masked_nonce (12 Б)] [AEAD([seq(8)|len(2)|payload|rand_pad], aad=[0x01])] [Poly1305 Tag (16 Б)]
  where masked_nonce[0..12] = (nonce_prefix || seq_be)[0..12] ^ hp_mask[0..12]

=== udp_mask = "rtp_vp8" (49 Б оверхед, дубликат nonce_prefix убран) ===
[RTP Header (12 Б)] [VP8 Desc (3 Б)] [masked_seq (8 Б)] [AEAD([seq(8)|len(2)|payload|rand_pad], aad=raw[0..15])] [Tag (16 Б)]
  RTP[0]      = 0x80 (V=2, P=0, X=0, CC=0)
  RTP[1]      = 0x60 (M=0, PT=96) на промежуточных пакетах кадра | 0xE0 (M=1, PT=96) на последнем пакете кадра
  RTP[2..4]   = SeqNum (u16 BE, +1 на каждый пакет, случайный старт на каждой эпохе)
  RTP[4..8]   = Timestamp (u32 BE, одинаков внутри кадра, шаг ~3000 ± 180 тиков между кадрами @ 90 kHz)
  RTP[8..12]  = SSRC = cipher.derive_hop_ssrc(hop_epoch) (ротируется при каждом Port Hop)
  VP8[12]     = 0x90 (X=1, S=1 — начало кадра) | 0x80 (X=1, S=0 — продолжение кадра)
  VP8[13]     = 0x80 (I=1, присутствует PictureID)
  VP8[14]     = PictureID (7-bit 0x00..0x7F, одинаков внутри кадра, +1 на новый кадр)
  [15..23]    = seq_be[0..8] ^ hp_mask[0..8]
```

#### Детали криптографии, кадровой модели и автоопределения (`encryption.rs`, `udp_finalmask.rs`, `MultiKeyAnetUdpSocket`)
1. **Keyed Header Protection (`Cipher::header_protection_mask`):**
   * При создании `Cipher::new(shared_key)` детерминированно выводится ключ защиты заголовков:
     $$\text{hp\_key} = \text{SHA256}(\text{shared\_key} \mathbin{\|} \texttt{0x01})$$
   * Для каждого пакета по его 16-байтному тегу Poly1305 вычисляется криптографическая 16-байтная маска `hp_mask` через `ChaCha20-Poly1305(key = hp_key, nonce = tag[4..16], aad = tag[0..4], plaintext = [])`.
   * Без знания `hp_key` байты `masked_nonce` (`xor`) и `masked_seq` (`rtp_vp8`) неотличимы от равномерного случайного шума; прямой XOR `[4..12] ^ tag[0..8]` больше **не** раскрывает счётчик.
2. **Кадровая машина состояний RTP/VP8 и `RTCP SR/RR` (`RtpClockState`):**
   * Мелкие управляющие/ACK пакеты (`payload_len < 400` Б) оформляются как одиночные кадры (`S=1`, `M=1`).
   * Крупные bulk-пакеты объединяются в логические видеокадры из `2..=9` пакетов (либо новый кадр при паузе `> 18 мс`): `S=1` (`0x90`) только на первом пакете, `S=0` (`0x80`) на продолжениях, `M=1` (`0xE0`) только на последнем пакете кадра; `Timestamp` и `PictureID` идентичны внутри всего кадра.
   * Каждые `2..5` с (со случайным джиттером) на обоих направлениях (`AnetUdpSocket::try_send` и `MultiKeyAnetUdpSocket::try_send`) поверх активного RTP-сокета подмешивается валидный пакет **`RTCP Sender Report` (`PT=200`, 28 Б)** или **`RTCP Receiver Report` (`PT=201`, 32 Б)** с 50% вероятностью составного блока **`SDES CNAME` (`PT=202`, +24 Б)** — итоговая длина `28..56` Б, полная совместимость с RFC 5761 `rtcp-mux`.
3. **Управляемый паддинг длин (`PaddingSpec` + `compute_obfuscated_padding`):**
   * QUIC **строго** подчиняется `[stealth].padding_step` (алиас `padding`) во всех режимах (`none`, `xor`, `rtp_vp8`) — никакого скрытого хардкода паддинга нет:
     * `"0"` / `0` (`PaddingSpec::Disabled`): паддинг = `0 Б`, резерв MTU `pad_headroom = 0 Б` (`1351 Б` / `1362 Б` при шаблонном `max_mtu = 1400`, либо `1401 Б` / `1412 Б` при `max_mtu >= 1450` — например, серверный `mtu = 1370` при `max_mtu >= 1450` работает без урезания).
     * `"X..Y"` (например `"0..96"`, `PaddingSpec::Range`): к каждому пакету добавляется случайный анти-фингерпринт паддинг в `[X..=min(Y, PADDING_MTU - base_wire_len)]` Б, а QUIC автоматически резервирует `pad_headroom = min(Y, 48)` Б под разброс длин даже на полноразмерных bulk-пакетах.
     * `"N"` / `N` (например `"64"`, `PaddingSpec::Step`): классическое выравнивание до кратного `N` Б с защитой от превышения `PADDING_MTU = 1450` и `pad_headroom = 0 Б`.
4. **Порядок демультиплексирования на сервере (`MultiKeyAnetUdpSocket::poll_recv`):**
   1. **RTCP (`is_rtcp_packet`, `V=2`, `PT=200..=204`):** обновляет `touch_client` для известного `remote_addr` и отбрасывается до дешифрации.
   2. **RTP VP8 (`is_rtp_vp8_datagram`, длина $\ge 49$ Б, `V=2`, `PT=96`):** $O(1)$ поиск `ssrc = raw[8..12]` в `clients_by_ssrc` $\to$ расшифровка в режиме `UdpMask::RtpVp8` (с проверкой AAD `[0..15]`) $\to$ фиксация `detected_udp_mask = RtpVp8`, вызов `advance_client_hop_epoch(&client_info, hop_epoch)` (обновляет Downlink `active_ssrc`, сбрасывает Downlink `rtp_clock` и двигает окно lookahead) и `update_client_addr`.
   3. **RFC 5389 STUN Binding Request (`parse_valid_stun_binding_request`):** длина `28..=160` Б, кратна 4, валидный `FINGERPRINT` CRC-32 $\to$ `touch_client` (если известен адрес) + немедленный ответ `STUN Binding Success Response` (`XOR-MAPPED-ADDRESS` + `FINGERPRINT`).
   4. **DTLS 1.2 Handshake (`parse_dtls_handshake_record`, `0x16 0xfe 0xfd`):** снятие 13-байтного заголовка и передача фрагмента в `DatagramReassembler` с `HandshakeWireMode::DtlsHandshake { epoch, next_seq }`.
   5. **Быстрый путь по известному `remote_addr` (`None` / `Xor` / `Unknown`):**
      * Если `detected_udp_mask == Xor`: быстрая 4-байтная проверка `matches_xor_prefix()` (отсекает повторные Plain-хендшейки) $\to$ расшифровка на месте.
      * Если `detected_udp_mask == None`: проверка `raw[..4] == nonce_prefix` $\to$ расшифровка на месте.
      * Если `detected_udp_mask == Unknown`: при совпадении `nonce_prefix` пробуется `None` на временной копии, иначе (или при неудаче) проверяется `matches_xor_prefix()` и расшифровывается `Xor`; успешный режим фиксируется в `detected_udp_mask`.
   6. **Роуминг / NAT Rebinding / Port Hopping с неизвестного `remote_addr` (`None` и `Xor`):**
      * Проверка `get_by_prefix(&raw[..4])` для `None`;
      * Если не найдено — `registry.find_xor_client_for_packet(raw)` (сканирует только активные QUIC-сессии в статусе `Xor`/`Unknown` через быструю 4-байтную проверку HP-маски), обновляет `clients_by_addr` и фиксирует `Xor`.
   7. **Plain Handshake:** всё остальное передаётся в `DatagramReassembler` с `HandshakeWireMode::Plain`.

---

### 3.3. Диагностика режимов в `tcpdump` (шпаргалка для живых тестов и DPI-аудита)

Во всех BPF-фильтрах ниже учтено, что заголовок UDP занимает **8 байт (`udp[0..8]`)**, поэтому первый байт полезной нагрузки UDP находится по смещению **`udp[8]`**. Замените `<PORT>` на порт QUIC-сервера (например `8443` или `4519`) и `<SERVER_IP>` на IP ноды.

#### 1) Режим `udp_mask = "none"` (классический ASTP)
* **Команда захвата:**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT>"
  ```
* **Что искать:**
  * `udp[8:4]` — константный 4-байтный `nonce_prefix` в обе стороны.
  * `udp[12:4]` — `0x80000000` от клиента и `0x00000000` от сервера; `udp[16:4]` — монотонный счётчик.
  * **Фильтр проверки (должен матчить Data Plane `none`):**
    ```bash
    sudo tcpdump -nn -i any -c 6 "udp port <PORT> and (udp[12:4] == 0x80000000 or udp[12:4] == 0x00000000)"
    ```

#### 2) Режим `udp_mask = "xor"` (keyed Header Protection, 0 статических байт)
* **Команда захвата:**
  ```bash
  sudo tcpdump -nn -i any -X -c 10 "udp port <PORT>"
  ```
* **Критерии корректности:**
  * **Первые 12 байт (`udp[8:12]`) полностью случайны в каждом пакете** — нет ни константного `nonce_prefix`, ни нулей счётчика, ни корреляции с сырым `tag[0..8]`.
  * При `padding_step = "0..96"` размеры одинаковых управляющих пакетов имеют случайный разброс (до `+96 Б`), максимальный размер UDP payload $\le \min(\text{max\_mtu}, 1450)$ Б (при `max_mtu = 1400`: `1362 Б` при `"0"` / `1314 Б` при `"0..96"`; при `max_mtu >= 1450`: `1412 Б` / `1364 Б`).
  * **Негативный тест (НЕ должно поймать ни одного пакета Data Plane):**
    ```bash
    sudo tcpdump -nn -i any -c 5 "udp port <PORT> and (udp[12:4] == 0x80000000 or udp[12:4] == 0x00000000)"
    ```

#### 3) Режим `udp_mask = "rtp_vp8"` (STUN FINGERPRINT $\to$ DTLS 1.2 $\to$ покадровый RTP/VP8 + RTCP)
* **Шаг A — проверить ICE/STUN прогрев (RFC 5389 с FINGERPRINT):**
  ```bash
  sudo tcpdump -nn -i any -X -c 8 "udp port <PORT> and udp[12:4] == 0x2112a442"
  ```
  * Ожидается `1..3` пары коротких пакетов (с паузами `4..35 мс`):
    * `C -> S`: `0001 0008 2112 a442 <12B tx_id> 8028 0004 <4B CRC>` (**28 Б** UDP payload).
    * `S -> C`: `0101 0014 2112 a442 <тот же tx_id> 0020 0008 <XOR-MAPPED-ADDR> 8028 0004 <4B CRC>` (**40 Б** для IPv4 / **52 Б** для IPv6).
* **Шаг B — проверить DTLS 1.2 Handshake (Phase I–IV и `probe_quic`):**
  ```bash
  sudo tcpdump -nn -i any -X -c 8 "udp port <PORT> and udp[8] == 0x16 and udp[9:2] == 0xfefd"
  ```
  * Ожидаются записи `16 fe fd 00 00 <6B seq> <2B len> <ASTP handshake>` в обе стороны с паузами `4..35 мс` между фрагментами.
* **Шаг C — проверить покадровый Data Plane RTP/VP8:**
  ```bash
  sudo tcpdump -nn -i any -X -c 16 "udp port <PORT> and udp[8] == 0x80 and (udp[9] == 0x60 or udp[9] == 0xe0)"
  ```
  * **Критерии корректности (в обе стороны C2S и S2C):**
    * `udp[8:2]` чередует **`8060`** (`M=0`, внутри кадра) и **`80e0`** (`M=1`, последний пакет кадра / мелкий ACK).
    * `udp[10:2]` = RTP `SeqNum` (строго `+1` на пакет в данном направлении).
    * `udp[12:4]` = RTP `Timestamp` (**одинаков** внутри многопакетного кадра, скачет на ~`3000 ± 180` тиков при смене кадра).
    * `udp[16:4]` = `hop_ssrc` (константа в пределах эпохи, **НЕ** повторяется после заголовка VP8!).
    * `udp[20:3]` = **`9080 <pic_id>`** (`S=1`) на первом пакете кадра и **`8080 <pic_id>`** (`S=0`) на продолжениях кадра с тем же `pic_id`.
    * `udp[23:8]` = случайный `masked_seq` (keyed HP, никаких `nonce_prefix` и нулей).
    * Максимальный размер UDP payload $\le \min(\text{max\_mtu}, 1450)$ Б (при `max_mtu = 1400`: `1351 Б` при `padding_step = "0"` / `1303 Б` при `"0..96"`; при `max_mtu >= 1450`: `1401 Б` / `1353 Б`), IP-фрагментов нет.
* **Шаг D — проверить фоновый `RTCP SR/RR` (`rtcp-mux`):**
  ```bash
  sudo tcpdump -nn -i any -X -c 6 "udp port <PORT> and udp[8] & 0xc0 == 0x80 and udp[9] >= 200 and udp[9] <= 204"
  ```
  * Раз в `2..5 с` в обе стороны проходят пакеты `80 c8 00 06 <SSRC> ...` (`RTCP SR`, 28 Б) или `81 c9 00 07 <SSRC> ...` (`RTCP RR`, 32 Б), иногда с добавленным блоком `SDES` (`81 ca 00 05`, +24 Б).

#### 4) Проверка несвязываемого `Port Hopping` (смена `src_port`, `SSRC`, `Seq/TS` и опц. `dst_port`)
* **Команда захвата (без привязки к одному порту):**
  ```bash
  sudo tcpdump -nn -i any -X "udp and host <SERVER_IP>"
  ```
* **Что искать в момент срабатывания `port_hop_interval` (в логе клиента: `[QUIC] Port hop complete: local ... -> remote ...`):**
  1. Клиент переключается на новый `src_port` (и при заданном `port_hop_ports` — на новый `dst_port` сервера).
  2. В режиме `rtp_vp8` **самым первым** по новому 5-tuple проходит чистый 28-байтный RFC 5389 `STUN Binding Request` (с `FINGERPRINT`, **0 байт сессии**) и сервер отвечает 40/52-байтным `STUN Binding Success Response`.
  3. Первый RTP-пакет с нового `src_port` имеет **совершенно новый `SSRC`** (`derive_hop_ssrc(epoch)`), **новые случайные `SeqNum`, `Timestamp`, `PictureID`** — кросс-потоковая корреляция со старым 5-tuple полностью исключена.
  4. Сервер по `get_by_ssrc` переводит Downlink на новый `src_port` и синхронно переключает свой Downlink `SSRC` и `RtpClockState` (в логе сервера: `[Registry] Client <IP> roamed from <old> to <new>`).
  5. **Признак проблемы:** если идут `ICMP port unreachable` на старый порт — нарушено 10-секундное drain-окно; если при `port_hop_ports` нет ответов — на сервере отсутствует правило `iptables`/`nftables` REDIRECT.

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
**Причина:** Каждый UDP-пакет шифруется в `AnetUdpSocket::try_send` со своим уникальным `sequence` (nonce), AAD и тегом Poly1305. Если бы `quinn` склеивал несколько QUIC-пакетов в один GSO супер-сегмент, криптографический адаптер зашифровал бы их как единую датаграмму, нарушив границы пакетов при расшифровке.

### 4.3. Согласование MTU и PMTUD с учётом `udp_mask` и `[stealth]`
Чтобы зашифрованный конверт (`+38` Б для `none`/`xor`, `+49` Б для `rtp_vp8`) вместе с настроенным в `[stealth]` паддингом гарантированно помещался в `PADDING_MTU = 1450` без IP-фрагментации:
* Верхний потолок для QUIC (`envelope_limit`) рассчитывается динамически от `udp_mask` и `padding_spec = stealth.padding_spec()`:
  $$\text{pad\_headroom} = \begin{cases} 0, & \text{если } \texttt{padding\_step} = \texttt{"0"} \text{ или шаг } \texttt{"N"} \\ \min(Y,\; 48), & \text{если задан диапазон } \texttt{"X..Y"} \end{cases}$$
  $$\text{wire\_ceiling} = \min(\text{cfg.max\_mtu},\; 1450)$$
  $$\text{envelope\_limit} = \max(1200,\; \text{wire\_ceiling} - \text{udp\_mask.total\_overhead()} - \text{pad\_headroom})$$
  ```text
  wire_ceiling   = min(max_mtu, PADDING_MTU=1450)
  mask_overhead  = 38 (none | xor) | 49 (rtp_vp8)
  pad_headroom   = 0 ("0" | "N") | min(Y, 48) ("X..Y")
  envelope_limit = max(1200, wire_ceiling - mask_overhead - pad_headroom)
  initial_mtu    = max(1200, min(tun_mtu, envelope_limit))
  pmtud_upper    = max(initial_mtu, envelope_limit)
  ```
  * При шаблонном `max_mtu = 1400` (консервативный дефолт для PPPoE/мобильных сетей; параметр можно менять):
    * `padding_step = "0"` (или `"64"`): **`1362 Б`** (`none`/`xor`), **`1351 Б`** (`rtp_vp8`).
    * `padding_step = "0..96"`: **`1314 Б`** (`none`/`xor`), **`1303 Б`** (`rtp_vp8`).
  * При `max_mtu = 1450..1500` (дефолт в `QuicConfig::default()` — `1500`):
    * `padding_step = "0"` (или `"64"`): `1412 Б` (`none`/`xor`), `1401 Б` (`rtp_vp8`).
    * `padding_step = "0..96"`: `1364 Б` (`none`/`xor`), `1353 Б` (`rtp_vp8`).
* `initial_mtu = mtu.min(envelope_limit).max(1200)`.
* Верхняя граница Path MTU Discovery (`MtuDiscoveryConfig::upper_bound`) равна `envelope_limit.max(initial_mtu)` (`quic_settings.rs:141–145`).
* На клиенте `EndpointConfig::max_udp_payload_size(envelope_limit)` передаётся серверу в QUIC Transport Parameters (RFC 9000), поэтому сервер автоматически ограничивает размер Downlink-пакетов под маску и `[stealth]` каждого конкретного клиента без изменения `server.toml`.

### 4.4. Защита от вымывания NAT и таймауты (`keep_alive_interval_seconds`, `idle_timeout_seconds`)
* В `QuicConfig::default()` (`anet-common/src/quic_settings.rs:64–66`) заданы `keep_alive_interval_seconds = Some(20)` и `idle_timeout_seconds = Some(3600)` (в шаблонах `contrib/config/{client,server}.toml` стоит `idle_timeout_seconds = 21600`, `keep_alive_interval_seconds = 20`).
* В `anet-client-core/src/transport/quic.rs:97–99` остались ветки `.unwrap_or(7)` / `.unwrap_or(60)`, однако из-за `#[serde(default)]` и `Some(...)` в `QuicConfig::default()` они **не достигаются**, когда поля опущены в TOML — фактически действуют **`20 с` / `3600 с`** (если не заданы явно).

### 4.4.1. Почему `enable_gso` принудительно отключён
* Несмотря на `enable_gso = true` в `QuicConfig::default()` (`quic_settings.rs:63`) и шаблонах `contrib/config/*.toml`, функция `build_transport_config()` (`quic_settings.rs:124–126`) **безусловно вызывает `config.enable_segmentation_offload(false)`** и пишет в лог `QUIC GSO disabled: the encrypted UDP adapter requires per-datagram nonces.`
* Причина — **не** батчинг `COALESCE_BUDGET_BYTES = 65536` (он работает выше `quinn`, внутри QUIC-стрима), а по-датаграммная обработка на уровне `AsyncUdpSocket`: `AnetUdpSocket::try_send` (`anet-client-core/src/socket.rs:240`) и `MultiKeyAnetUdpSocket::try_send` (`anet-server/src/multikey_udp_socket.rs:208`) шифруют/оборачивают каждый `Transmit` целиком в один конверт (`seq++`, индивидуальный `nonce`, `padding`, `RTP/VP8` + `AAD` + Poly1305 tag). При включённом `UDP_SEGMENT` (GSO) ядро/NIC разрезает уже обёрнутый суперпакет, и все сегменты кроме первого теряют заголовок и тег.
* **TODO:** если QUIC когда-нибудь упрётся в PPS/syscall overhead, реализовывать в `AnetUdpSocket` / `MultiKeyAnetUdpSocket` батчинг через **`sendmmsg`** (нарезать `transmit.contents` по `segment_size`, независимо шифровать/оборачивать каждый сегмент своим `seq`/`nonce`/`padding`/`RTP/VP8` и отправлять пачкой), а **не** kernel `UDP_SEGMENT` (который несовместим со случайным `padding_step = "X..Y"` и всё равно требует per-segment шифрования в юзерспейсе).

### 4.5. Несвязываемая ротация UDP 5-tuple (`Port Hopping`)
Поскольку сервер поддерживает бесшовный NAT Rebinding (по предрасчитанному окну `hop_ssrc` для `rtp_vp8`, по HP-маске для `xor` и по `nonce_prefix` для `none`), клиент периодически меняет UDP 5-tuple без разрыва `quinn`-соединения и без сброса `TUN`:

1. **Базовый режим — прыжок клиентским `src_port` (`port_hop_interval = "120..300"`):**
   * **Не требует никаких изменений на сервере и не требует `iptables`!** Сервер продолжает слушать свой единственный `quic_bind_to`.
   * Каждый клиент самостоятельно выбирает случайный интервал из диапазона `port_hop_interval` (формат `"min..max"` в секундах, нижний защитный предел `5` с; `"0"` или `""` отключают).
   * В момент хопа (`AnetUdpSocket::perform_port_hop`):
     * Открывается новый локальный `UdpSocket` на случайном `src_port` (`0.0.0.0:0` или `[::]:0`) с тюнингом буферов `SO_RCVBUF`/`SO_SNDBUF` (4 МиБ) и атомарно подменяется в `ArcSwap<UdpSocket>` (`AnetUdpPoller` автоматически опрашивает новый сокет).
     * Старый локальный сокет переводится в `ArcSwapOption<DrainingSocket>` на **10 секунд** (длиннее `keep_alive_interval = 7s`), чтобы все пакеты в полёте и возможный серверный push в idle дошли до `quinn` и BBR не сбросил окно.
     * Инкрементируется `hop_epoch`, обновляется `active_ssrc = derive_hop_ssrc(new_epoch)` и вызывается `rtp_clock.reset_for_hop()` (полный сброс `SeqNum`, `Timestamp`, `PictureID` и счётчиков RTCP).
     * В режиме `udp_mask = "rtp_vp8"` первым пакетом по новому 5-tuple улетает чистый 28-байтный RFC 5389 `STUN Binding Request` с `FINGERPRINT` (0 байт сессии).
     * Сохраняемый `recv_waker` будит драйвер `quinn`, если соединение находилось в idle-состоянии на старом сокете.
   * На сервере (`ClientRegistry`) для каждой QUIC-сессии заранее регистрируется окно из `SSRC_HOP_LOOKAHEAD = 8` будущих эпох (`clients_by_ssrc`). При получении первого RTP-пакета новой эпохи `advance_client_hop_epoch` атомарно переключает Downlink `active_ssrc`, сбрасывает Downlink `rtp_clock`, расширяет lookahead вперёд и сохраняет `epoch - 1` в grace-окне для запоздалых пакетов.
   * Фоновая задача Port Hopping завершается автоматически по `connection.closed()` и через `ConnectionResult.shutdown_hook`.
2. **Расширенный опциональный режим — прыжок ещё и серверным `dst_port` (`port_hop_ports = "20000..30000"`):**
   * **Рекомендуется для `rtp_vp8`**, чтобы не светить фиксированный серверный порт и имитировать эфемерные WebRTC-медиапорты (`20000..30000` или `10000..60000`).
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
* При отсутствии искусственного джиттера (`!stealth.is_jitter_enabled()`, т.е. `jitter_ns = "0"` и `max_jitter_ns == 0`) воркер отправки вычитывает первый пакет из канала `rx.recv().await`, а затем в неблокирующем цикле `rx.try_recv()` добирает все ожидающие в очереди IP-пакеты в единый буфер `BytesMut` вплоть до бюджета **`COALESCE_BUDGET_BYTES = 65 536` байт** через `frame_packet_into(&mut buf, &packet)`.
* Весь накопленный батч записывается в `SendStream` одним вызовом `stream.write_all(&buf).await` без принудительного `flush()`, позволяя `quinn` максимально плотно упаковывать QUIC STREAM-фреймы в UDP-датаграммы.
* Если джиттер включён (`jitter_ns = "X..Y"`, алиас `jitter`, или legacy `min_jitter_ns` / `max_jitter_ns`), каждый пакет ставится в очередь задержки `FuturesUnordered` (до `MAX_PENDING_JITTER_PACKETS = 256` пакетов в полёте) на случайное время $\text{delay} \in [\text{min\_ns}, \text{max\_ns}]$.

### 5.2. Неблокирующий Backpressure, лимит конкурентных рукопожатий и вытеснение старых `writer_task` (`servers/quic.rs`)
1. **Ограничение числа параллельных рукопожатий (`QUIC_HANDSHAKE_CONCURRENCY_LIMIT = 128`):**
   * В `serve_udp_auth_layer` используется `Semaphore::new(QUIC_HANDSHAKE_CONCURRENCY_LIMIT)` (`try_acquire_owned()`), защищающий сервер от исчерпания памяти и CPU при всплесках одновременных подключений или UDP-флуде.
2. **Мгновенная отмена устаревшего `writer_task` при переподключении (`downlink_tasks: DashMap<String, (String, AbortHandle)>`):**
   * При открытии нового двунаправленного QUIC-стрима для уже выделенного туннельного `assigned_ip` сервер немедленно вызывает `old_handle.abort()` для предыдущей задачи записи этого же IP. По завершении сессии запись удаляется атомарно через `remove_if` с проверкой `session_id`.
3. **Таймаут рукопожатия/открытия стрима (`ASTP_AUTH_TIMEOUT`, `@b32822e`):**
   * В `anet-server/src/servers/quic.rs:135–154` ожидание `incoming.await` и `conn.accept_bi().await` обёрнуто в `tokio::time::timeout(ASTP_AUTH_TIMEOUT, ...)`, чтобы зависшие/полуоткрытые клиентские подключения не удерживали задачи сервера.
4. **Неблокирующая запись в TUN (`try_send`):**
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
# udp_mask = "rtp_vp8"                          # "none" | "xor" | "rtp_vp8" (переопределяет [quic_transport])
# port_hop_interval = "120..300"                # Опциональное переопределение интервала Port Hopping
# port_hop_ports = ""                           # Опциональное переопределение диапазона dst_port

[quic_transport]
algorithm = "bbr"                   # "bbr" (по умолчанию) или "cubic"
expected_rtt_ms = 60
bandwidth_down_mbps = 200
bandwidth_up_mbps = 100
enable_gso = false                  # GSO всегда принудительно отключён в коде (см. §4.4.1)
# Формула: envelope_limit = max(1200, min(max_mtu, 1450) - mask_overhead - pad_headroom)
#   mask_overhead = 38 (none/xor) | 49 (rtp_vp8); pad_headroom = 0 ("0"/"N") | min(Y, 48) ("X..Y")
max_mtu = 1400                      # По умолчанию 1400 (меняется); даёт 1362/1351 Б ("0") или 1314/1303 Б ("0..96"). Для 1412/1401/1364/1353 ставьте 1450..1500.
keep_alive_interval_seconds = 20    # Фактический дефолт в QuicConfig::default()
idle_timeout_seconds = 3600         # Фактический дефолт в QuicConfig::default() (в contrib/config/*.toml — 21600)

# Режим маскировки UDP-заголовка (настраивается только на клиенте, сервер определяет автоматически):
#   "none"    — классический ASTP без маскировки (+38 Б; при max_mtu=1400: 1362 Б / 1314 Б; при >=1450: 1412 / 1364 Б)
#   "xor"     — keyed Header Protection всех 12 байт nonce (0 статических байт; +38 Б; 1362/1314 Б или 1412/1364 Б)
#   "rtp_vp8" — [рекомендуемый] STUN FINGERPRINT -> DTLS 1.2 Handshake -> покадровый RTP/VP8 + RTCP SR/RR (+49 Б; 1351/1303 Б или 1401/1353 Б)
udp_mask = "rtp_vp8"

# Принудительная ротация UDP 5-tuple (Port Hopping):
port_hop_interval = "120..300"      # Интервал смены клиентского src_port (и SSRC в rtp_vp8) в сек ("0" или "" — откл.)
port_hop_ports = ""                 # Опциональный диапазон dst_port сервера (рек. "20000..30000" при DNAT)

[stealth]
padding_step = "0"                  # "0" (выкл.) | "0..96" (случайный диапазон против DPI) | "64" (шаг; алиас `padding`)
jitter_ns = "0"                     # "0" (выкл.) | "1000000..5000000" (1..5 ms; алиас `jitter`; legacy min/max_jitter_ns поддержаны)
frag_enabled = false                # ASTP-фрагментация UDP-датаграмм хендшейка (Phase I / Phase III)
frag_chunks = "2..4"                # Диапазон числа чанков в стиле Xcore (приоритет над min/max)
frag_min_chunks = 2
frag_max_chunks = 4
```

> **Примечание о зондировании нод (`probe_quic`):** `anet-common/src/probe_nodes.rs` автоматически читает `udp_mask` из `[quic_transport]`, `[[servers]]` и `?mask=...` в `dsn` и оборачивает проверочные пакеты `TransportProbeRequest` / `DhClientExchange` в запись `DTLS 1.2 Handshake` (`0x16 0xfe 0xfd`) для режима `rtp_vp8`.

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
padding_step = "0"                  # "0" (выкл.) | "0..96" (случайный диапазон) | "64" (шаг выравнивания; алиас `padding`)
jitter_ns = "0"                     # "0" (выкл.) | "1000000..5000000" (алиас `jitter`; legacy min/max_jitter_ns поддержаны)
```

> **Примечания:**
> * **Автоопределение на сервере:** `server.toml` не требует указания `udp_mask` или включения базового `Port Hopping` — сервер обслуживает клиентов в режимах `none`, `xor` и `rtp_vp8` одновременно на одном `quic_bind_to`, автоматически распознаёт `STUN Binding`, `DTLS 1.2 Handshake`, покадровый `RTP/VP8`, `RTCP SR/RR` и ротацию `hop_ssrc`.
> * **Сертификат `quic_cert`:** Клиент **не использует** системные корневые УЦ при проверке TLS внутри QUIC. Сервер передаёт свой PEM-сертификат `quic_cert` внутри зашифрованного и аутентифицированного ответа `AuthResponse` (Phase IV), а клиент добавляет ровно этот сертификат в изолированный `rustls::RootCertStore` и подключается с фиксированным SNI `"alco"`.

---

## Обновление @072b0b1: Устранение артефактов `rtp_vp8`, MTU-потолка и STUN/DTLS-тайминга

1. **Независимый Downlink SSRC (без RFC 3550 SSRC collision):**
   * В `anet-common/src/encryption.rs` добавлен `Cipher::derive_hop_ssrc_downlink(hop_epoch)` (доменный байт `0x03`), а сервер (`ClientTransportInfo::active_downlink_ssrc` + `MultiKeyAnetUdpSocket`) подставляет его в исходящие RTP- и RTCP SR/RR-пакеты. Uplink и Downlink больше не используют одинаковый `SSRC`.
2. **Честные 90 кГц RTP-часы и закрытие кадров без брошенных `M=0`:**
   * `RtpClockState` в `anet-common/src/udp_finalmask.rs` привязан к монотонному `Instant` (честные `90 000 Гц ± 45` тиков вместо фиксированного шага `30 fps` при burst-трафике).
   * При паузе `> 18 мс` внутри открытого кадра текущий кадр корректно закрывается маркером `M=1` (`S=0`) перед сменой `PictureID`, исключая «висячие» незакрытые кадры.
3. **Сквозной расчёт MTU с учётом `max_mtu`, маски и `[stealth].padding_step`:**
   * Добавлена единая функция `effective_quic_payload_limit(cfg, pad_headroom)` в `anet-common/src/quic_settings.rs`, вычитающая `udp_mask.total_overhead() + pad_headroom` из `min(cfg.max_mtu, PADDING_MTU)`. Применяется к `MtuDiscoveryConfig::upper_bound` и `EndpointConfig::max_udp_payload_size` на клиенте и сервере.
4. **Ожидание `STUN Binding Response` перед DTLS:**
   * В `UdpAuthChannel::send` (`anet-client-core/src/auth.rs`) клиент после отправки STUN Binding Request ждёт реальный `STUN Binding Response` от сервера (до `250 мс` с 1 повтором) плюс случайный джиттер `3..15 мс`, прежде чем посылать первый DTLS-фрагмент.

---

## 8. Живая проверка на сервере NL (27.12.2026)

- Production-сервер `NL` (`<NL_NEW_IP>`, `<NL_HOST>`) работает с `quic_bind_to = "<NL_NEW_IP>:4915"`, `[stealth] padding_step = "7..23"`, `frag_enabled = true`, `frag_chunks = "2..4"`, `[quic_transport] algorithm = "bbr"`, `max_mtu = 1400`, `keep_alive_interval_seconds = 20`, `idle_timeout_seconds = 21600`; перезапуск сервиса выполнялся 26.12.2026 до теста, в ходе проверки не перезапускался.
- Изолированный тестовый клиент (`pasta --config-net`, `anet-nl-test`, `route_for = ["<PROBE_IP>/32"]`, `udp_mask = "rtp_vp8"`, `max_mtu = 1400`) прошёл гибридный хендшейк `X25519 + ML-KEM-768 + HKDF-SHA256` и подключился: `[QUIC] Connection established`, `QUIC MTU initial 1351` (wire `max_mtu = 1400`, 49 Б оверхеда `rtp_vp8`), `Tunnel UP`, выдан `<TEST_VPN_IP>`. Сервер зафиксировал `QUIC Connected. Routed IP: <TEST_VPN_IP>` и `Finalized client <TEST_VPN_IP>`; запрос через туннель к `<PROBE_IP>` вернул `HTTP 301` (167 Б). Тестовый процесс и netns удалены.
- Проверка подтверждает работоспособность `udp_mask = "rtp_vp8"`, BBR, сквозного расчёта MTU и data plane на production-сервере. Ограничение: хост-сокеты `pasta` ушли через существующий production-туннель `anet-client` (сервер видел источник `<PROD_VPN_IP>`), поэтому сырой pcap QUIC/TLS на физическом интерфейсе не снимался; `X25519MLKEM768` в TLS-хендшейке QUIC подтверждается логом `Connection established`/сборкой `aws-lc-rs`, но не pcap.
