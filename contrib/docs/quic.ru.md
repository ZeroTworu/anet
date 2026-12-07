# Архитектура и спецификация транспорта `quic` (ASTP over Obfuscated QUIC)

> Актуально на @743a336

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `quic` (`dsn = "quic://host:port"`) — базовый высокопроизводительный UDP-транспорт ANet, сочетающий современный стек **QUIC (`quinn` + `rustls`)** с полным криптографическим сокрытием заголовков QUIC на уровне UDP-сокета (**Crypted QUIC / ASTP UDP Envelope**).

В отличие от стандартного RFC 9000 QUIC, где пакеты начинаются с узнаваемых флагов (`Long Header` с открытым `ClientHello` SNI/ALPN и версией `0x00000001`, либо `Short Header` с `Connection ID`), в ANet `quinn::Endpoint` работает поверх виртуального сокета (`AsyncUdpSocket` trait):
* На стороне клиента: `AnetUdpSocket` (`anet-client-core/src/socket.rs`).
* На стороне сервера: `MultiKeyAnetUdpSocket` (`anet-server/src/multikey_udp_socket.rs`).

Каждая UDP-датаграмма, выходящая из `quinn`, дополнительно упаковывается в конверт **ASTP** (ChaCha20-Poly1305) с выравниванием длины (`padding_step`). Для внешнего наблюдателя и систем DPI/ТСПУ на проводе присутствуют исключительно случайные UDP-датаграммы без сигнатур QUIC, TLS 1.3 или криптографических заголовков.

### 1.2. Ключевые особенности реализации
1. **Единый UDP-порт для Handshake и Data Plane:** Сервер слушает один UDP-сокет (`server.quic_bind_to`, по умолчанию `0.0.0.0:8443`). Демультиплексор в `MultiKeyAnetUdpSocket::poll_recv` за $O(1)$ отличает трафик активных QUIC-сессий по 4-байтному `nonce_prefix` от пакетов первичного рукопожатия ASTP (Phase I / Phase III).
2. **Поддержка UDP-фрагментации хендшейка (`DatagramReassembler`):** Первые пакеты рукопожатия (до появления сессионного ключа) могут дробиться клиентом на $N$ независимых UDP-фрагментов со случайными точками разреза и наносекундным джиттером (`[stealth] frag_enabled = true`) и собираться на сервере даже при перестановке датаграмм в сети.
3. **Zero-Copy дешифрация на месте (`unwrap_packet_in_place`):** Приём пакетов в `AnetUdpSocket` и `MultiKeyAnetUdpSocket` выполняется в стековом буфере без промежуточных аллокаций кучи, после чего чистый QUIC-пакет передаётся directamente в слайс `IoSliceMut` движка `quinn`.
4. **Адаптивный расчёт окон BDP и BBR/Cubic:** Модуль `anet-common/src/quic_settings.rs` автоматически вычисляет окна управления потоком (`receive_window`, `stream_receive_window`, `send_window`) по формуле $\text{BDP} \times 2.5$ с поддержкой алгоритмов контроля перегрузки **BBR** (по умолчанию) и **Cubic**.
5. **Бесшовная миграция адреса клиента (NAT Rebinding):** При смене внешнего IP/порта клиента (переход Wi-Fi $\leftrightarrow$ LTE или протухание NAT-таблицы) сервер находит сессию по `nonce_prefix`, вызывает `registry.update_client_addr(&client_info, remote_addr)` и прозрачно передаёт новый адрес в `quinn::RecvMeta`.

---

## 2. Схема установки соединения и мультиплексирования сокета

```text
+-----------------------------------+                         +---------------------------------------+
|            anet-client            |                         |              anet-server              |
|        (QuicTransport / UDP)      |                         |  (MultiKeyAnetUdpSocket + Quinn Ep)   |
+-----------------------------------+                         +---------------------------------------+
                  |                                                               |
                  | 1. Bind UdpSocket (0.0.0.0:0)                                 |
                  |    Wrap in UdpAuthChannel                                     |
                  |                                                               |
                  | 2. ASTP Phase I: DhClientExchange                             |
                  |    (Obfuscated with HandshakeKey = SHA256(ServerPubKey))      |
                  |    Optional UDP Fragmentation: [idx: u8][total: u8][chunk...] |
                  |-------------------------------------------------------------->|
                  |                                                               | 3. DatagramReassembler::feed()
                  |                                                               |    Verify Ed25519 signature,
                  | 4. ASTP Phase II: DhServerExchange                            |    derive X25519 shared_key,
                  |    (Server Ephemeral X25519 PubKey + Ed25519 Signature)       |    store TempDHInfo
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 5. ASTP Phase III: EncryptedAuthRequest                       |
                  |    (Double envelope: HandshakeCipher(SessionCipher(AuthReq))) |
                  |-------------------------------------------------------------->|
                  |                                                               | 6. AuthProvider::authenticate()
                  |                                                               |    Allocate VPN IP & 4B nonce_prefix
                  | 7. ASTP Phase IV: EncryptedAuthResponse                       |    Register in ClientRegistry
                  |    (ip, netmask, gateway, mtu, nonce_prefix, quic_cert, SEID) |
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 8. Wrap same UdpSocket into AnetUdpSocket                     |
                  |    (cipher = ChaCha20Poly1305(shared_key), nonce_prefix)      |
                  |                                                               |
                  | 9. Quinn Endpoint::connect(server_addr, SNI="alco")           |
                  |    TLS 1.3 pinned to dynamically received auth_response.cert  |
                  |<=============================================================>| 10. MultiKeyAnetUdpSocket matches
                  |                                                               |     raw_packet[0..4] == nonce_prefix,
                  | 11. connection.open_bi() -> QuicDuplexStream                  |     unwraps in-place & feeds Quinn
                  |<=============================================================>|
                  |     [u16 BE length][IPv4/IPv6 Packet] (Coalesced up to 64 KB) |
```

---

## 3. Структура пакетов на уровне сети (Wire Format)

### 3.1. Фрагментированный UDP-хендшейк (Phase I и Phase III)
В фазе аутентификации (`UdpAuthChannel::send` $\to$ `send_fragmented_datagrams` в `anet-common/src/handshake_fragmentation.rs`) каждое сообщение ASTP снабжается 2-байтным заголовком фрагментации:

```text
+-----------------------------------------------------------------------+
| L4: UDP Datagram (Client -> Server)                                   |
+-------------------+-------------------+-------------------------------+
| Frag Index (1 Б)  | Frag Total (1 Б)  | Срез пакета ASTP Handshake    |
| u8 (0 .. total-1) | u8 (1 .. N)       | [Nonce (12 Б)][Ciphertext+Tag]|
+-------------------+-------------------+-------------------------------+
```

* Если `frag_enabled = false`, отправляется одна датаграмма с заголовком `[0x00, 0x01]`.
* Если `frag_enabled = true`, пакет режется в случайных точках (`random_split_points` через `OsRng` без выравнивания по кратным границам) на число частей из диапазона `frag_chunks = "2..4"` (синтаксис `Xcore`, имеет приоритет над `frag_min_chunks..=frag_max_chunks`) с задержкой `min_jitter_ns..=max_jitter_ns` между отправками. *(Опция `tls_frag_enabled` / `tlshello` относится только к L4 TCP-рукопожатию в TLS-транспортах и на `quic` не влияет.)*
* На сервере `MultiKeyAnetUdpSocket` хранит `DashMap<SocketAddr, (Instant, DatagramReassembler)>` с таймаутом самоочистки `QUIC_REASSEMBLY_TIMEOUT = 5s` (`anet-common/src/consts.rs`). Как только все части собраны (`parts.len() == total`) и суммарная длина $\ge \text{MIN\_HANDSHAKE\_LEN}$ (`78` байт), собранный буфер отправляется в асинхронный воркер `serve_udp_auth_layer`.
* Ответы сервера (Phase II и Phase IV) отправляются одиночными UDP-датаграммами напрямую через `socket.send_to(&resp, remote_addr)`.

### 3.2. Конверт данных (Data Plane — `AnetUdpSocket` $\leftrightarrow$ `MultiKeyAnetUdpSocket`)
После завершения Phase IV все пакеты протокола QUIC упаковываются функцией `anet_common::transport::wrap_packet_slice`:

```text
+---------------------------------------------------------------------------------------------------+
|                                        L4: UDP Datagram                                           |
+-----------------------------------+-----------------------------------------------+---------------+
|            Nonce (12 Б)           |         Зашифрованный блок (ChaCha20)         | Poly1305 Tag  |
+----------------+------------------+---------------+---------------+---------------+---------------+
| Nonce Prefix   | Sequence         | Sequence      | QUIC Len      | QUIC Payload  | Zero Padding  |
| 4 Б (от серв.) | 8 Б (u64 BE)     | 8 Б (u64 BE)  | 2 Б (u16 BE)  | (N байт)      | (0..P байт)   |
+----------------+------------------+---------------+---------------+---------------+---------------+
| <--------- Открытый ------------> | <------------- Зашифровано ChaCha20 --------> | <-- 16 байт ->|
```

* **Суммарный оверхед конверта (`TRANSPORT_ENVELOPE_OVERHEAD`):**
  $$\text{12 (Nonce)} + \text{8 (Seq)} + \text{2 (Payload Len)} + \text{16 (Poly1305 Tag)} = 38\text{ байт}$$
* **Идентификация сессии на сервере:** Первые 4 байта датаграммы (`nonce[0..4]`) равны уникальному `nonce_prefix`, выданному клиенту в `AuthResponse`. Сервер за $O(1)$ извлекает `ClientTransportInfo` через `registry.get_by_prefix(&nonce_prefix)`, проверяет подлинность тега Poly1305 в `unwrap_packet_in_place` и отрезает выравнивающий паддинг по полю `QUIC Len (u16 BE)`.
* **Защита от превышения MTU при паддинге:** Выравнивание размера датаграммы до шага `stealth.padding_step` выполняется только если итоговый размер не превышает `PADDING_MTU = 1450` байт:
  ```rust
  let total_len = transmit.contents.len() + TRANSPORT_ENVELOPE_OVERHEAD;
  let padding = calculate_padding_needed(total_len, self.stealth_config.padding_step);
  let safe_padding = if total_len + (padding as usize) > PADDING_MTU { 0 } else { padding };
  ```

### 3.3. Фрейминг IP-пакетов внутри QUIC Bi-Stream (`stream_framing.rs`)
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

## 4. Тонкая настройка QUIC, BDP и MTU (`quic_settings.rs`)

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

### 4.3. Согласование MTU и PMTUD
Чтобы зашифрованный конверт (`+38` байт) гарантированно помещался в `PADDING_MTU = 1450` без IP-фрагментации во внешней сети:
* Верхний потолок для QUIC (`envelope_limit`) рассчитывается как:
  $$\text{envelope\_limit} = 1450 - 38 = 1412\text{ байт}$$
* `initial_mtu = mtu.min(1412).max(1200)`.
* Верхняя граница Path MTU Discovery (`MtuDiscoveryConfig::upper_bound`) ограничивается `cfg.max_mtu.min(1412).max(initial_mtu)`.

### 4.4. Защита от вымывания NAT на клиенте
В `anet-client-core/src/transport/quic.rs` клиент принудительно корректирует таймауты перед сборкой `TransportConfig`:
* `keep_alive_interval_seconds` зажимается сверху пределом **$\le 10$ секунд** (по умолчанию **7 секунд**), чтобы NAT-таблицы домашних роутеров и мобильных операторов (CGNAT) не закрывали UDP-трансляцию при простое.
* `idle_timeout_seconds` гарантированно устанавливается **$\ge 60$ секунд**, чтобы кратковременный сетевой джиттер или потеря 1–2 пингов не приводили к обрыву сессии.

---

## 5. Коалесценция пакетов, джиттер и защита от Bufferbloat

### 5.1. Пакетная запись в стрим (`COALESCE_BUDGET_BYTES = 64 КБ`)
Как на клиенте (`client.rs`), так и на сервере (`bridge_with_jitter` в `anet-common/src/jitter.rs`):
* При отсутствии искусственного джиттера (`max_jitter_ns <= min_jitter_ns`) воркер отправки вычитывает первый пакет из канала `rx.recv().await`, а затем в неблокирующем цикле `rx.try_recv()` добирает все ожидающие в очереди IP-пакеты в единый буфер `BytesMut` вплоть до бюджета **`COALESCE_BUDGET_BYTES = 65 536` байт** через `frame_packet_into(&mut buf, &packet)`.
* Весь накопленный батч записывается в `SendStream` одним вызовом `stream.write_all(&buf).await` без принудительного `flush()`, позволяя `quinn` максимально плотно упаковывать QUIC STREAM-фреймы в UDP-датаграммы.
* Если джиттер включён (`max_jitter_ns > min_jitter_ns`), каждый пакет ставится в очередь задержки `FuturesUnordered` (до `MAX_PENDING_JITTER_PACKETS = 256` пакетов в полёте) на случайное время $\text{delay} \in [\text{min\_jitter\_ns}, \text{max\_jitter\_ns}]$.

### 5.2. Неблокирующий Backpressure, лимит конкурентных рукопожатий и вытеснение старых `writer_task` (`servers/quic.rs`)
1. **Ограничение числа параллельных рукопожатий (`QUIC_HANDSHAKE_CONCURRENCY_LIMIT = 128`):**
   * В `serve_udp_auth_layer` и в цикле `endpoint.accept().await` используется `Semaphore::new(QUIC_HANDSHAKE_CONCURRENCY_LIMIT)` (`try_acquire_owned()`), защищающий сервер от исчерпания памяти и CPU при всплесках одновременных подключений или UDP-флуде.
2. **Мгновенная отмена устаревшего `writer_task` при переподключении (`active_writers: DashMap<IpAddr, AbortHandle>`):**
   * При открытии нового двунаправленного QUIC-стрима для уже выделенного туннельного `assigned_ip` сервер сохраняет `AbortHandle` новой задачи `writer_task` в `active_writers.insert(assigned_ip, writer_abort.clone())` и немедленно вызывает `old_abort.abort()` для предыдущей задачи записи этого же IP. По завершении сессии запись удаляется атомарно через `active_writers.remove_if(&assigned_ip, |_, h| h.id() == writer_abort.id())`. Это полностью исключает ситуацию, когда старая задача `bridge_with_jitter` перехватывает пакеты у нового соединения до срабатывания QUIC idle timeout.
3. **Неблокирующая запись в TUN (`try_send`):**
   * В задаче чтения потока от клиента (`reader_task` в `anet-server/src/servers/quic.rs`) запись в очередь TUN-интерфейса выполняется через **`t_tx.try_send(pkt)`**. Если очередь `client_pkt_tx` (`CHANNEL_BUFFER_SIZE = 4096`) заполнена, сервер **отбрасывает** пакет с предупреждением `[QUIC] TUN queue full, dropping uplink packet`, не приостанавливая чтение из QUIC-стрима. Это предотвращает раздувание буферов (Bufferbloat) и позволяет алгоритму BBR внутри туннеля вовремя отреагировать на потерю пакета.

---

## 6. Конфигурация

### 6.1. Настройка клиента (`client.toml`)
```toml
[[servers]]
name = "Frankfurt QUIC"
dsn = "quic://vpn.example.com:8443" # Если порт не указан (quic://host), по умолчанию используется 443
timeout_secs = 10
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>" # Опциональное переопределение глобального ключа

[quic_transport]
algorithm = "bbr"                   # "bbr" (по умолчанию) или "cubic"
expected_rtt_ms = 60
bandwidth_down_mbps = 200
bandwidth_up_mbps = 100
max_mtu = 1500                      # Автоматически зажимается до 1412 байт под крипто-конверт
keep_alive_interval_seconds = 7     # На клиенте ограничивается <= 10 сек
idle_timeout_seconds = 60           # На клиенте ограничивается >= 60 сек

[stealth]
padding_step = 64                   # Выравнивание размера UDP-датаграмм (до 1450 байт)
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = true                 # Старая ASTP-фрагментация UDP-датаграмм хендшейка (Phase I / Phase III)
frag_chunks = "2..4"                # Диапазон числа чанков в стиле Xcore (приоритет над min/max)
frag_min_chunks = 2
frag_max_chunks = 4
```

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
max_mtu = 1500
keep_alive_interval_seconds = 20
idle_timeout_seconds = 3600

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
```

> **Примечание о сертификате `quic_cert`:** Клиент **не использует** системные корневые УЦ при проверке TLS внутри QUIC. Сервер передаёт свой PEM-сертификат `quic_cert` внутри зашифрованного и аутентифицированного ответа `AuthResponse` (Phase IV), а клиент добавляет ровно этот сертификат в изолированный `rustls::RootCertStore` и подключается с фиксированным SNI `"alco"`.

---

## 7. Архитектурное ТЗ: обход двустороннего шейпинга ТСПУ (`UDP Finalmask` + `Port Hopping`)

> **Статус:** Согласованное архитектурное ТЗ для следующей итерации реализации.

### 7.1. Причина просадки скорости как на выгрузку (Uplink), так и на скачивание (Downlink)
По результатам замеров на российских провайдерах наблюдается симметричное срабатывание полисера ТСПУ на транспорте `QUIC` (`~64 Mbps` Downlink / `~65 Mbps` Uplink с ростом подгрузочного RTT до `313 ms`), тогда как транспорт `WRTC VIDEO` на том же канале выдаёт полную скорость (`~83.5 Mbps` / `~80.7 Mbps`, RTT `93 ms`).

Причина кроется в структуре заголовка датаграммы `AnetUdpSocket` (`anet-client-core/src/socket.rs`) и `MultiKeyAnetUdpSocket` (`anet-server/src/multikey_udp_socket.rs`):
1. **Открытый статический паттерн первых 12 байт (`Nonce`) в обе стороны:**
   * Каждая датаграмма начинается с `nonce[0..12] = [nonce_prefix(4B), 0x00, 0x00, 0x00, 0x00, seq(u32 BE)]`.
   * Первые **4 байта** (`nonce_prefix`) абсолютно одинаковы в каждом пакете сессии **как от клиента к серверу, так и от сервера к клиенту**.
   * Байты **`4..8`** всегда равны нулям (`00 00 00 00`), а байты **`8..12`** — монотонно растущий счётчик `00 00 00 01`, `00 00 00 02`...
2. **Stateful-классификация 5-tuple потока на ТСПУ:**
   * Классификатор ТСПУ отслеживает UDP-поток в обоих направлениях по 5-tuple `(client_ip, client_port, server_ip, server_port, udp)`.
   * Неизвестный высокоинтенсивный UDP-протокол без заголовков STUN/RTP/DTLS/QUIC v1 и с константными 8 байтами в начале каждого пакета попадает под эвристику *«Unknown Encrypted UDP Tunnel / Custom WireGuard-like»*.
   * Как только поток помечен классификатором, аппаратный policer ТСПУ режет полосу (применяет искусственный packet drop / token bucket) **на весь 5-tuple в обе стороны** (и на `Uplink`, и на `Downlink`).

### 7.2. Режимы `udp_mask` (`none` | `xor` | `rtp_vp8` | `stun`): конкретная разница и формат на проводе

Настройка задаётся **исключительно на клиенте** (`[quic_transport] udp_mask = "..."` / `[[servers]] udp_mask = "..."` или query-параметр `dsn`: `quic://host:port?mask=rtp_vp8`). Сервер (`MultiKeyAnetUdpSocket`) автоматически определяет режим по первым пакетам клиента и отвечает тем же форматом (полная обратная совместимость со старыми клиентами).

| Режим `udp_mask` | Оверхед конверта | `envelope_limit` (при MTU 1450) | Что видит DPI / ТСПУ на проводе | Когда выбирать |
| :--- | :---: | :---: | :--- | :--- |
| **`none`** | **+38 Б** | `1412 Б` | Классический ASTP: открытые `[nonce_prefix(4B), 0,0,0,0, seq(4B)]` + шифротекст + Poly1305 tag. | Старые серверы, локальные/доверенные каналы без ТСПУ, максимальный MTU. **Под ТСПУ триггерит полисер.** |
| **`xor`** | **+38 Б** | `1412 Б` | Тот же размер, что `none`, но байты `4..12` (`seq`) **динамически** XOR-ятся с `poly1305_tag[0..8]` (а не статичной маской!). Пропадают нули `00 00 00 00` и монотонный счётчик; статичным остаётся только 4-байтный `nonce_prefix` для $O(1)$ роутинга. | Нужен «чистый высокоэнтропийный шум» без потери MTU и без имитации конкретного протокола. Пробивает сигнатуры `00 00 00 00 + counter`, но **не попадает в белые списки ВКС**. |
| **`rtp_vp8`** *(рекомендуемый)* | **+53 Б** *(+15 Б к ASTP)* | `1397 Б` | **Хендшейк (Phase I–IV):** завёрнут в валидный `STUN Binding Request / Success Response` (`Magic Cookie 0x2112A442`, 0 лишних RTT).<br>**Data Plane:** валидный 12-байтный заголовок **RTP** (`0x80 0x60`, PT=96, честный `seq++`, реалистичный 90 kHz `timestamp += delta_ms * 90`, `SSRC = nonce_prefix` — по RFC 3550 обязан быть константой в потоке!) + 3-байтный **VP8 Payload Descriptor** + динамическое маскирование `seq ^ tag[0..8]` внутри ASTP. | **Основной режим против шейпинга ТСПУ.** Поток с первого пакета выглядит как WebRTC/ICE видеозвонок (STUN → RTP VP8) и проходит по профилю ВКС без включения полисера. |
| **`stun`** | **+58 Б** *(+20 Б к ASTP)* | `1392 Б` | **Все пакеты** (и хендшейк Phase I–IV, и весь Data Plane) завёрнуты в валидный 20-байтный заголовок `STUN Data Indication` с `Magic Cookie 0x2112A442` и динамической маской `seq ^ tag[0..8]` внутри. | Запасной режим для корпоративных/мобильных сетей, где жёстко пропускают STUN/TURN, но фильтруют «голый» RTP без внешнего SDP. |

#### Детали криптографического и протокольного оформления режимов:
1. **Динамическая маска `seq` с нулевым оверхедом (используется в `xor`, `rtp_vp8`, `stun`):**
   * *Почему нельзя XOR-ить на константную маску от `shared_key`:* при константной маске первые 8 байт `[nonce_prefix, 0, 0, 0, 0]` просто превращаются в другие 8 константных байт в каждом пакете сессии — классификатор инвариантного префикса всё равно это видит.
   * *Реализация:* сначала выполняется штатное шифрование `ChaCha20-Poly1305` с получением 16-байтного `tag` в конце датаграммы, после чего байты `4..12` (`seq`) на месте XOR-ятся с `tag[0..8]`:
     `wire_seq[0..8] = seq[0..8] ^ poly1305_tag[0..8]`.
   * Поскольку тег Poly1305 криптографически случаен на каждом пакете, счётчик и нули исчезают за 1 операцию XOR без лишних хешей и оверхеда. На приёме сервер до проверки AEAD снимает маску `seq = wire_seq ^ wire_tag[0..8]`, восстанавливает `nonce` и проверяет тег (поддельный пакет не пройдёт аутентификацию).
2. **Автоматическое определение режима на сервере (`MultiKeyAnetUdpSocket`):**
   * В `ClientTransportInfo` добавляется атомарное поле `detected_udp_mask: AtomicU8`.
   * При приёме пакета Data Plane в `MultiKeyAnetUdpSocket::poll_recv`:
     * `raw[0..2] == [0x80, 0x60]` (или `raw[0] & 0xC0 == 0x80`) и `ssrc = raw[8..12]` совпадает с `nonce_prefix` в `ClientRegistry` → `UdpMask::RtpVp8` (сервер снимает RTP+VP8 шапку и автоматически оборачивает все Downlink-пакеты этой сессии в `RTP VP8` со своим `seq++` и 90 kHz `timestamp`).
     * `raw[4..8] == [0x21, 0x12, 0xA4, 0x42]` (STUN Magic Cookie) → снятие 20-байтной STUN-шапки (если внутри `nonce_prefix` из `ClientRegistry` → `UdpMask::Stun`, иначе передача в `DatagramReassembler` как обёрнутый STUN-хендшейк Phase I/III и ответ сервера в `STUN Binding Success Response`).
     * `raw[0..4]` совпал с `nonce_prefix` напрямую → проверка сначала с обычным `seq` (`UdpMask::None`), при несовпадении тега — попытка снятия маски `seq ^ tag[0..8]` (`UdpMask::Xor`), с запоминанием режима в `detected_udp_mask` (чтобы не делать двойную проверку на следующих пакетах).
3. **Учёт увеличенного оверхеда в `quic_settings.rs`:**
   * `envelope_limit` рассчитывается динамически от выбранной маски (`1450 - 38 = 1412` для `none`/`xor`, `1450 - 53 = 1397` для `rtp_vp8`, `1450 - 58 = 1392` для `stun`), чтобы PMTUD никогда не приводил к IP-фрагментации.

### 7.3. `Port Hopping` (принудительная ротация UDP 5-tuple поверх NAT Rebinding)
Поскольку сервер уже поддерживает бесшовный NAT Rebinding по 4-байтному `nonce_prefix` (`registry.update_client_addr`), клиент может периодически принудительно менять UDP 5-tuple без разрыва `quinn`-соединения и без сброса `TUN`:

1. **Базовый режим — прыжок клиентским `src_port` (`port_hop_interval = "120..300"`):**
   * **Не требует никаких изменений на сервере и не требует `iptables`!** Сервер продолжает слушать свой единственный `quic_bind_to` (например, `:8443`).
   * Каждый клиент самостоятельно выбирает случайный интервал из диапазона `port_hop_interval` (формат `"min..max"` в секундах; `"0"` или `""` отключает).
   * В момент хопа `AnetUdpSocket` открывает новый локальный `UdpSocket` на случайном `src_port` (`0.0.0.0:0`):
     * Все новые исходящие пакеты начинают уходить с нового `src_port` → сервер мгновенно обновляет `remote_addr` в `ClientRegistry` и шлёт ответы на новый порт.
     * Старый локальный сокет остаётся открытым на чтение на переходный период **~2 секунды** (drain in-flight пакетов), чтобы ни один пакет в полёте не потерялся и BBR не сбросил окно.
     * В режиме `udp_mask = "rtp_vp8"` первым пакетом по новому 5-tuple улетает короткий валидный `STUN Binding Request` (с `nonce_prefix` клиента), чтобы ТСПУ сразу классифицировал новый 5-tuple как WebRTC.
2. **Расширенный опциональный режим — прыжок ещё и серверным `dst_port` (`port_hop_ports = "20000..30000"`):**
   * Если провайдер вешает ограничение не на 5-tuple, а на сам серверный порт (`server_ip:8443`), клиент при каждом хопе дополнительно выбирает случайный целевой порт из `port_hop_ports`.
   * **Прозрачность для `quinn`:** `AnetUdpSocket` на отправке подменяет `destination.port` на текущий активный порт, а в `poll_recv` возвращает в `RecvMeta.addr` исходный `server_addr`, благодаря чему `quinn` не дропает пакеты и не рвёт соединение.
   * **На сервере код `anet-server` не меняется** — достаточно одного правила DNAT (если режим не используется, правило не нужно):
     ```bash
     # iptables (Linux сервер, проброс диапазона 20000..30000 на локальный порт QUIC 8443):
     iptables -t nat -A PREROUTING -p udp --dport 20000:30000 -j REDIRECT --to-ports 8443

     # nftables (альтернатива):
     nft add rule ip nat prerouting udp dport 20000-30000 redirect to :8443
     ```

### 7.4. Планируемая конфигурация клиента (`client.toml`)
```toml
[[servers]]
name = "Frankfurt QUIC"
# Можно задавать и через query-параметры: quic://vpn.example.com:8443?mask=rtp_vp8&hop_interval=120..300
dsn = "quic://vpn.example.com:8443"
timeout_secs = 10
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[quic_transport]
algorithm = "bbr"                   # "bbr" (по умолчанию) или "cubic"
expected_rtt_ms = 60
bandwidth_down_mbps = 200
bandwidth_up_mbps = 100
max_mtu = 1500
keep_alive_interval_seconds = 7
idle_timeout_seconds = 60

# Режим маскировки UDP-заголовка (настраивается только на клиенте, сервер определяет автоматически):
#   "none"    — классический ASTP (+38 Б, макс. MTU; видны статичные первые 8 байт, триггерит полисер ТСПУ)
#   "xor"     — динамический XOR счётчика с тегом Poly1305 (+38 Б, чистый шум, без мимикрии под ВКС)
#   "rtp_vp8" — [рекомендуемый] STUN на хендшейке + RTP VP8 на Data Plane (+53 Б, профиль WebRTC/ВКС)
#   "stun"    — все пакеты в STUN Data Indication (+58 Б, для сетей с жёстким белым списком STUN/TURN)
udp_mask = "rtp_vp8"

# Принудительная ротация UDP 5-tuple (Port Hopping):
port_hop_interval = "120..300"      # Интервал смены клиентского src_port в сек ("0" или "" — отключить; на сервере ничего не нужно)
port_hop_ports = ""                 # Опциональный диапазон dst_port сервера (напр. "20000..30000" при наличии DNAT на сервере)
```
