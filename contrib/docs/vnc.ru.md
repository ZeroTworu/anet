# Архитектура и спецификация транспорта `vnc` (ASTP over RFB 3.8 / VNC Authentication)

> Актуально после внедрения двухслойного `VNC Authentication (SecurityType = 2)`, L4-фрагментации `RFB 003.008\n`, типизированного RFB-демультиплексора и клиентских фоновых decoy-сообщений.

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `vnc` (`dsn = "vnc://host:port"`) маскирует VPN-туннель ANet под защищённую паролем сессию удалённого рабочего стола **VNC (протокол RFB 003.008, RFC 6143)** поверх TCP (порт `5900` по умолчанию).

Соединение использует **двухслойную защиту**:
1. **Внешний слой (`VNC Authentication`, `SecurityType = 2`, RFC 6143 §7.2.2):** привратник (anti-probing gate) до ASTP. Сервер объявляет только `[0x01, 0x02]`, отправляет случайный 16-байтный `challenge` (`OsRng`) и проверяет 16-байтный ответ клиента (DES-ECB со стандартным для RFB побитовым разворотом каждого байта 8-байтного ключа). Любой сторонний VNC-клиент или активный сканер с неверным паролем получает штатный ответ `SecurityResult = 1 (Failed)` со строкой `"Authentication failed"` и корректное закрытие TCP-сокета, не доходя до `ClientInit`, `ServerInit` и ASTP.
2. **Внутренний слой (ASTP Phase I–IV + Data Plane):** сразу после `ServerInit` клиент отправляет стандартную стартовую связку реального VNC-клиента (`SetPixelFormat` + `SetEncodings` + `FramebufferUpdateRequest 1024x768`), после чего инкапсулирует пакеты ASTP и VPN-трафика:
   * **От клиента к серверу (`Client -> Server`):** полезная нагрузка в **`ClientCutText` (тип `6` / `0x06`)**, разбавленная периодическими фоновыми RFB-сообщениями (`PointerEvent`, `FramebufferUpdateRequest`, `KeyEvent`).
   * **От сервера к клиенту (`Server -> Client`):** на этапе ASTP-хендшейка — **`ServerCutText` (тип `3` / `0x03`)**; в фазе Data Plane — **`FramebufferUpdate` (тип `0` / `0x00`, Raw encoding `0`)**, маскирующий нисходящий поток под обновления пикселей рабочего стола.

### 1.2. Ключевые файлы реализации
* **RFB 3.8 кодек, DES-ECB VNC Auth, демультиплексор и decoy-генераторы:** `anet-common/src/vnc.rs` (`RFB_VERSION`, `SECURITY_TYPE_VNC_AUTH`, `derive_vnc_des_key`, `vnc_des_encrypt_challenge`, `verify_vnc_challenge_response`, `RfbClientMessage`, `read_client_rfb_message`, `read_next_client_cut_text`, `encode_client_startup_init`, `build_random_decoy_frame`, `encode_cut_text`, `encode_framebuffer_update`, `read_cut_text`).
* **Константы и нормализация настроек:** `anet-common/src/consts.rs` (`DEFAULT_VNC_DECOY_INTERVAL`, `normalize_vnc_password`), `anet-client-core/src/config.rs` (`effective_vnc_password`, `effective_vnc_decoy_interval_secs`), `anet-server/src/config.rs` (`ServerCoreConfig::vnc_password`).
* **Клиент:** `anet-client-core/src/transport/vnc.rs` (`VncTransport`, `VncAuthChannel`, `emulate_rfb_client_handshake`, `send_to_server`, `receive_from_server`).
* **Сервер:** `anet-server/src/servers/vnc.rs` (`run_vnc_server`, `emulate_rfb_server_handshake`, `handle_vnc_session`, `authenticate`, `receive_from_client`, `send_to_client`).
* **Проверка доступности нод:** `anet-common/src/probe_nodes.rs` (`probe_vnc`, `ProbeTarget::vnc_password`) и `anet-client-core/src/connectivity_monitor.rs`.

---

## 2. Схема рукопожатия RFB 3.8 (`SecurityType = 2`) и ASTP

```text
+-----------------------------------+                         +---------------------------------------+
|            anet-client            |                         |              anet-server              |
|           (VncTransport)          |                         |            (run_vnc_server)           |
+-----------------------------------+                         +---------------------------------------+
                  |                                                               |
                  | 1. TCP Connect (timeout = 15s, TCP_NODELAY = true)            |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 2. ProtocolVersion: "RFB 003.008\n" (write_fragmented)        |
                  |<--------------------------------------------------------------|
                  | 3. ProtocolVersion: "RFB 003.008\n" (write_fragmented)        |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 4. SecurityTypes: [count=1, type=2 (VNC Auth)] (2 байта)      |
                  |<--------------------------------------------------------------|
                  | 5. Selected SecurityType: 2 (VNC Auth) (1 байт)               |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 6. Challenge: 16 случайных байт (OsRng)                       |
                  |<--------------------------------------------------------------|
                  | 7. Response: DES-ECB(key8_bitrev, challenge[0..8||8..16])     |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 8a. Если неверно: SecurityResult=1 + len + "Authentication failed" -> close()
                  | 8b. Если верно:   SecurityResult = 0x00000000 (OK, 4 байта BE)|
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 9. ClientInit: shared_flag = 1 (1 байт)                       |
                  |-------------------------------------------------------------->|
                  | 10. ServerInit (28 байт):                                     |
                  |     1024x768, 32bpp, depth=24, LE, true-colour, name="Xvnc"   |
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 11. Client Startup RFB Sequence (54 байта):                   |
                  |     SetPixelFormat(0x00) + SetEncodings(0x02) +               |
                  |     FramebufferUpdateRequest(0x03, full 1024x768)             |
                  |-------------------------------------------------------------->| (потребляется демультиплексором)
                  |                                                               |
                  | 12. ASTP Handshake (authenticate_once via VncAuthChannel):    |
                  |     Client -> Server: ClientCutText (0x06) + write_fragmented |
                  |     Server -> Client: ServerCutText (0x03) (timeout = 30s)    |
                  |<=============================================================>|
                  |                                                               |
                  | 13. Data Plane (Coalesced up to 16 KB per TCP write):         |
                  |     Client -> Server: ClientCutText(0x06) + periodic decoys   |
                  |                       (PointerEvent / FBUR / KeyEvent)        |
                  |     Server -> Client: FramebufferUpdate(0x00, Raw rect)       |
                  |<=============================================================>|
```

---

## 3. Спецификация протокола и формат кадров (Wire Format)

### 3.1. Детерминированный вывод 8-байтного ключа VNC Authentication (без хардкодных солей)
Чтобы сохранить работу «из коробки» без обязательной ручной раздачи отдельного пароля и при этом дать возможность усилить периметр собственным паролем, 8-байтный DES-ключ выводится детерминированно из 32-байтного публичного ключа сервера (`server_pub_key`) и опционального `vnc_password`:
* Если `vnc_password` задан и непустой (после `trim()`):
  ```text
  key8 = SHA256(server_pub_key_32B || vnc_password.as_bytes())[0..8]
  ```
* Если `vnc_password` не задан или пуст:
  ```text
  key8 = SHA256(server_pub_key_32B)[0..8]
  ```
Никаких зашитых строковых солей в коде нет. Перед шифрованием каждого 8-байтного блока `challenge` в режиме **FIPS 46-3 DES-ECB** каждый байт `key8` подвергается стандартному для протокола RFB побитовому развороту (`byte.reverse_bits()`). На сервере сравнение ожидаемого и полученного 16-байтного ответа выполняется за константное время (`verify_vnc_challenge_response`).

### 3.2. Заголовок `ServerInit` (28 байт)
Сервер эмулирует стандартный ответ X11 VNC-сервера (`RFB_SERVER_INIT` в `anet-common/src/vnc.rs`):

```text
+-------------------+-------------------+-------------------------------------------+
| Поле              | Размер (байт)     | Значение в ANet                           |
+-------------------+-------------------+-------------------------------------------+
| framebuffer-width | 2 (u16 BE)        | 0x0400 (1024 px)                          |
| framebuffer-height| 2 (u16 BE)        | 0x0300 (768 px)                           |
| bits-per-pixel    | 1 (u8)            | 0x20 (32 bpp)                             |
| depth             | 1 (u8)            | 0x18 (24-bit color)                       |
| big-endian-flag   | 1 (u8)            | 0x00 (Little-Endian)                      |
| true-colour-flag  | 1 (u8)            | 0x01 (True Colour)                        |
| red-max           | 2 (u16 BE)        | 0x00FF (255)                              |
| green-max         | 2 (u16 BE)        | 0x00FF (255)                              |
| blue-max          | 2 (u16 BE)        | 0x00FF (255)                              |
| red-shift         | 1 (u8)            | 0x10 (16)                                 |
| green-shift       | 1 (u8)            | 0x08 (8)                                  |
| blue-shift        | 1 (u8)            | 0x00 (0)                                  |
| padding           | 3 (u8 x 3)        | [0x00, 0x00, 0x00]                        |
| name-length       | 4 (u32 BE)        | 0x00000004 (4 байта, макс. до 1024 на кл.)|
| name-string       | 4 (ASCII)         | "Xvnc"                                    |
+-------------------+-------------------+-------------------------------------------+
```

### 3.3. Формат кадров RFB 3.8 и типизированный клиентский демультиплексор
1. **От клиента к серверу (`Client -> Server`):**
   * Полезные пакеты ASTP и Data Plane упаковываются в **`ClientCutText` (`0x06`)** с 8-байтным заголовком RFC 6143 (`[0x06, 0, 0, 0, len_be32]`).
   * На сервере в `authenticate()` и `receive_from_client()` используется типизированный демультиплексор **`enum RfbClientMessage`** (`RfbClientMessageType::try_from(u8)` + `read_client_rfb_message` / `read_next_client_cut_text`):
     * `SetPixelFormat` (`0x00`, 20 байт) → вычитывается и игнорируется;
     * `SetEncodings` (`0x02`, `4 + 4 * num_encodings` байт, лимит `MAX_RFB_ENCODINGS = 256` против OOM) → вычитывается и игнорируется;
     * `FramebufferUpdateRequest` (`0x03`, 10 байт) → вычитывается и игнорируется;
     * `KeyEvent` (`0x04`, 8 байт) → вычитывается и игнорируется;
     * `PointerEvent` (`0x05`, 6 байт) → вычитывается и игнорируется;
     * `ClientCutText` (`0x06`, `8 + len` байт, лимит `MAX_CUT_TEXT_PAYLOAD = 4096` до аллокации) → передаётся в ASTP / дешифратор Data Plane;
     * Неизвестный тип сообщения → немедленная ошибка `InvalidData` и закрытие сессии.
2. **От сервера к клиенту (`Server -> Client`):**
   * В фазе Data Plane сервер кодирует пакеты как **`FramebufferUpdate` (`0x00`, Raw encoding `0`)** с 16-байтным заголовком одного прямоугольника (`rect_count = 1`, `x = 0`, `y = 0`, `width = payload_len (u16 BE)`, `height = 1`, `encoding = 0`):
     ```text
     +-------------------+-------------------+-------------------+-------------------+-------------------+
     | MsgType=0x00 (1 Б)| Pad=0x00 (1 Б)    | Rects=0x0001 (2 Б)| X=0, Y=0 (4 Б)    | Width=Len (2 Б BE)|
     +-------------------+-------------------+-------------------+-------------------+-------------------+
     | Height=0x0001(2 Б)| Encoding=0 (4 Б)  | Payload (ASTP Data Envelope: Nonce + ChaCha20 + Poly1305) |
     +-------------------+-------------------+-----------------------------------------------------------+
     ```
   * Парсер клиента (`read_cut_text(..., SERVER_CUT_TEXT)`) прозрачно принимает как `FramebufferUpdate (0x00)`, так и `ServerCutText (0x03)` (используется для ответов ASTP-хендшейка).
   * Чистый `EOF` допускается только на границе 1-го байта сообщения; обрыв внутри заголовка или тела возвращает `Err(UnexpectedEof)`.

---

## 4. Stealth-механизмы, коалесценция и имитация живой активности

### 4.1. Фрагментация `RFB 003.008\n` и стартового ASTP (`write_fragmented`)
При `stealth.frag_enabled = true` (и `TCP_NODELAY = true`) функция `write_fragmented` без добавления каких-либо служебных заголовков разрезает на случайные TCP-сегменты (число чанков из `frag_chunks = "2..4"` или `frag_min_chunks..=frag_max_chunks` с опциональным джиттером `min_jitter_ns..=max_jitter_ns`):
* открытый баннер `RFB 003.008\n` (на сервере и на клиенте);
* первый исходящий кадр ASTP `ClientCutText` на клиенте (`VncAuthChannel::send`).

### 4.2. Стартовая последовательность клиента и фоновые decoy-сообщения (`vnc_decoy_interval`)
1. **Стартовая инициализация (`encode_client_startup_init`):** сразу после чтения `ServerInit` клиент отправляет однократную стандартную связку реального VNC-клиента:
   * `SetPixelFormat (0x00)` (20 Б, 32bpp / 24-depth / LE / true-colour, согласован с `ServerInit`),
   * `SetEncodings (0x02)` (24 Б, ZRLE `16`, Tight `7`, CopyRect `1`, Raw `0`, DesktopSize `-223`),
   * `FramebufferUpdateRequest (0x03)` (10 Б, `incremental = 0`, `0,0 1024x768`).
2. **Периодические фоновые decoy-сообщения (`vnc_decoy_interval`):**
   * Настраиваются в формате диапазона секунд `"min..max"` (по умолчанию `"2..6"`; `"0"`, `""` или `"off"` отключают).
   * В воркере `send_to_server` работает таймер с миллисекундным джиттером (`min_s*1000 ..= max_s*1000`), который срабатывает и в простое, и под нагрузкой через общий `writer` (исключая перемешивание байтов внутри RFB-фреймов) и отправляет валидные мелкие сообщения (`build_random_decoy_frame`):
     * `PointerEvent (0x05)` — 6 Б, случайные координаты внутри `1024x768`;
     * `FramebufferUpdateRequest (0x03)` — 10 Б, `incremental = 1`, логично объясняющий поток `FramebufferUpdate` от сервера;
     * пара `KeyEvent (0x04)` (`down = 1` + `down = 0`) — 16 Б.

### 4.3. Плановая ротация сессии, коалесценция и Zero-Copy
* **Плановая ротация (`vnc_min_session_secs` .. `vnc_max_session_secs`):** каждые `480..1500` секунд (настраивается в `[[servers]]`, `0` — отключить) супервизор ставит `health_pause = true`, закрывает текущий TCP-сокет, выдерживает паузу `350..1200` мс и переподключается с `resume_session_id`, сохраняя туннельный IP без разрыва `TUN`.
* **Коалесценция (`CRYPTO_COALESCE_BUDGET_BYTES = 16 КБ`):** `send_to_server` и `send_to_client` объединяют готовые зашифрованные RFB-кадры (с выравниванием `padding_step` до `PADDING_MTU = 1450`) в общий `BytesMut` и отправляют одним вызовом `writer.write_all(&batch_buf)`.
* **Zero-Copy и Backpressure:** дешифрация `ChaCha20-Poly1305` выполняется in-place (`unwrap_packet_bytes_in_place`); на сервере запись в TUN идёт через неблокирующий `tun_tx.try_send(packet)`.

---

## 5. Конфигурация

### 5.1. Настройка клиента (`client.toml`)
Приоритет разрешения параметров VNC: query-параметры DSN (`?pass=...&decoy=...`) → поля конкретной ноды `[[servers]]` → глобальная секция `[transport]` → значения по умолчанию (`vnc_password = None`, `vnc_decoy_interval = "2..6"`).

```toml
[transport]
# Глобальные значения по умолчанию для всех VNC-нод (опционально)
# vnc_password = ""
# vnc_decoy_interval = "2..6"

[[servers]]
name = "VNC Node"
dsn = "vnc://vpn.example.com:5900"  # Или с query: "vnc://vpn.example.com:5900?pass=MySecret&decoy=2..6"
# vnc_password = ""                 # Опциональный пароль VNC Auth (должен совпадать с сервером; пусто -> SHA256(server_pub_key)[0..8])
# vnc_decoy_interval = "2..6"       # Интервал фоновых RFB-сообщений (сек; "0" или "" — отключить)
vnc_min_session_secs = 480          # Мин. время жизни VNC-сессии до плановой ротации (сек, 0 — отключить)
vnc_max_session_secs = 1500         # Макс. время жизни VNC-сессии до плановой ротации (сек, 0 — отключить)
timeout_secs = 15
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[stealth]
padding_step = 64                   # Выравнивание размера зашифрованного пакета внутри RFB-кадра
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = true                 # L4 TCP-фрагментация баннера RFB 003.008\n и первого ClientCutText ASTP
frag_chunks = "2..4"                # Диапазон числа чанков (имеет приоритет над frag_min_chunks / frag_max_chunks)
frag_min_chunks = 2
frag_max_chunks = 3
```

### 5.2. Настройка сервера (`server.toml`)
```toml
[server]
vnc_bind_to = "0.0.0.0:5900"        # Пустая строка "" отключает VNC-сервер (рекомендуется порт 5900..5909)
# vnc_password = ""                 # Опциональный пароль VNC Auth (пусто -> SHA256(server_pub_key)[0..8])

[crypto]
server_signing_key = "<BASE64_ED25519_PRIVATE_KEY>"

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = false                # true — дополнительно резать серверный баннер "RFB 003.008\n" на TCP-сегменты
frag_chunks = "2..4"
```

---

## 6. Верификация через `tcpdump` и тест защиты от активного зондирования

### 6.1. Проверка защиты от активного зондирования (`SecurityType = 2`)
Подключитесь обычным VNC-клиентом (`vncviewer <SERVER_IP>:5900`) с произвольным паролем либо выполните однострочник на Python, имитирующий активный сканер:
```bash
python3 -c '
import socket, struct
s = socket.create_connection(("<SERVER_IP>", 5900), timeout=5)
ver = s.recv(12); print("server_ver:", ver)
s.sendall(b"RFB 003.008\n")
cnt = s.recv(1)[0]; types = list(s.recv(cnt)); print("security_types:", types)
s.sendall(bytes([2]))
chal = s.recv(16); print("challenge_len:", len(chal), chal.hex())
s.sendall(b"\x00" * 16) # заведомо неверный DES-ответ
res = struct.unpack("!I", s.recv(4))[0]
rlen = struct.unpack("!I", s.recv(4))[0]
reason = s.recv(rlen)
print("security_result:", res, "reason:", reason)
print("after_close_eof:", s.recv(16))
'
```
**Ожидаемый результат:**
* `server_ver: b'RFB 003.008\n'`
* `security_types: [2]` (никакого `SecurityType = 1 (None)`!)
* `challenge_len: 16` (случайные 16 байт при каждом подключении)
* `security_result: 1 reason: b'Authentication failed'`
* `after_close_eof: b''` (сервер немедленно закрывает сокет, не отдавая `ServerInit`, чёрного экрана и ASTP).

### 6.2. Проверка фрагментации `RFB 003.008\n` и стартовых сообщений клиента в `tcpdump`
При включённом `frag_enabled = true` и `frag_chunks = "3..5"` на клиенте:
```bash
sudo tcpdump -nn -i any -X -c 16 \
  "tcp port 5900 and host <SERVER_IP> and (tcp[13] & 0x18) != 0 and ((ip[2:2] - ((ip[0]&0xf)<<2) - ((tcp[12]&0xf0)>>2)) > 0)"
```
**Что должно быть видно в дампе:**
1. Исходящий клиентский баннер `RFB 003.008\n` (12 байт) уходит **несколькими отдельными TCP PSH-сегментами** (например, 3–4 куска: `RFB `, `003.`, `008\n`).
2. Обмен `SecurityTypes` (`01 02`), выбор `02`, 16-байтный `challenge`, 16-байтный DES-ответ и `SecurityResult = 00 00 00 00`.
3. `ClientInit` (`01`), `ServerInit` (`... Xvnc`) и 54-байтная стартовая последовательность клиента (`00 00 00 00 20 18 ...` — `SetPixelFormat`, затем `02 00 00 05 ...` — `SetEncodings`, затем `03 00 00 00 ...` — `FramebufferUpdateRequest`).

### 6.3. Проверка фоновых decoy-сообщений и Data Plane
Оставьте установленный VNC-туннель в простое на 10–15 секунд (при дефолтном `vnc_decoy_interval = "2..6"`):
```bash
sudo tcpdump -nn -i any -X -c 10 \
  "tcp dst port 5900 and dst host <SERVER_IP> and (tcp[13] & 0x18) != 0 and ((ip[2:2] - ((ip[0]&0xf)<<2) - ((tcp[12]&0xf0)>>2)) > 0)"
```
Раз в 2–6 секунд в сторону сервера должны уходить короткие пакеты длиной:
* `6` байт, начинающиеся с `0x05` (`PointerEvent`),
* `10` байт, начинающиеся с `0x03 0x01` (`FramebufferUpdateRequest incremental=1`),
* `16` байт, начинающиеся с `0x04 0x01 ... 0x04 0x00 ...` (пара `KeyEvent` down/up).

Под активной нагрузкой в сторону клиента (`src port 5900`) трафик идёт фреймами `0x00 0x00 0x00 0x01 ...` (`FramebufferUpdate`), а в сторону сервера (`dst port 5900`) — смесью `0x06` (`ClientCutText`) и фоновых `0x03`/`0x04`/`0x05`.
