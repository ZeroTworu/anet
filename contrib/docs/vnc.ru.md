# Архитектура и спецификация транспорта `vnc` (ASTP over RFB 3.8 Clipboard Channel)

> Актуально на @743a336

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `vnc` (`dsn = "vnc://host:port"`) маскирует VPN-туннель ANet под сессию удалённого рабочего стола **VNC (протокол RFB 003.008, RFC 6143)** поверх TCP (порт `5900` по умолчанию).

Вместо передачи видеокадров фреймбуфера транспорт после выполнения абсолютно валидного рукопожатия RFB 3.8 (`SecurityType = None`, разрешение экрана `1024x768`, 32 bpp, имя рабочего стола `"Xvnc"`) инкапсулирует все пакеты рукопожатия ASTP и зашифрованные сетевые пакеты в стандартные сообщения синхронизации буфера обмена (Clipboard / CutText):
* **От клиента к серверу (`Client -> Server`):** сообщение **`ClientCutText` (тип `6` / `0x06`)**.
* **От сервера к клиенту (`Server -> Client`):** сообщение **`ServerCutText` (тип `3` / `0x03`)**.

Для внешних анализаторов трафика (DPI / ТСПУ / межсетевых экранов) соединение в начале сессии выглядит как подключение VNC-клиента к Xvnc-серверу, за которым следует двусторонний обмен бинарными буферами обмена по протоколу RFB 3.8.

### 1.2. Ключевые файлы реализации
* **Кодек и валидатор RFB 3.8 (`CutText`):** `anet-common/src/vnc.rs` (`RFB_VERSION`, `SECURITY_TYPE_NONE`, `CLIENT_CUT_TEXT`, `SERVER_CUT_TEXT`, `encode_cut_text`, `write_cut_text`, `read_cut_text`).
* **Клиент:** `anet-client-core/src/transport/vnc.rs` (`VncTransport`, `VncAuthChannel`, `emulate_rfb_client_handshake`, `send_to_server`, `receive_from_server`).
* **Сервер:** `anet-server/src/servers/vnc.rs` (`run_vnc_server`, `emulate_rfb_server_handshake`, `handle_vnc_session`, `receive_from_client`, `send_to_client`).

---

## 2. Схема рукопожатия RFB 3.8 и ASTP

```text
+-----------------------------------+                         +---------------------------------------+
|            anet-client            |                         |              anet-server              |
|           (VncTransport)          |                         |            (run_vnc_server)           |
+-----------------------------------+                         +---------------------------------------+
                  |                                                               |
                  | 1. TCP Connect (timeout = 15s, TCP_NODELAY = true)            |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 2. ProtocolVersion: "RFB 003.008\n" (12 байт)                 |
                  |<--------------------------------------------------------------|
                  | 3. ProtocolVersion: "RFB 003.008\n" (12 байт)                 |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 4. SecurityTypes: [count=1, type=1 (None)] (2 байта)          |
                  |<--------------------------------------------------------------|
                  | 5. Selected SecurityType: 1 (None) (1 байт)                   |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 6. SecurityResult: 0x00000000 (OK, 4 байта BE)                |
                  |<--------------------------------------------------------------|
                  | 7. ClientInit: shared_flag = 1 (1 байт)                       |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 8. ServerInit (28 байт):                                      |
                  |    width=1024, height=768, 32bpp, depth=24, true-colour,      |
                  |    red/green/blue max=255, shifts=16/8/0, name="Xvnc" (len=4) |
                  |<--------------------------------------------------------------|
                  |                                                               |
                  | 9. ASTP Handshake (authenticate_once via VncAuthChannel):     |
                  |    Client -> Server: ClientCutText (type=6) + write_fragmented|
                  |    Server -> Client: ServerCutText (type=3) (timeout = 30s)   |
                  |<=============================================================>|
                  |                                                               |
                  | 10. Data Plane (Coalesced up to 16 KB per TCP write):         |
                  |     Client -> Server: [ClientCutText(6)][ASTP Envelope]       |
                  |     Server -> Client: [ServerCutText(3)][ASTP Envelope]       |
                  |<=============================================================>|
```

---

## 3. Спецификация протокола и формат кадров (Wire Format)

### 3.1. Заголовок `ServerInit` (28 байт, отправляется сервером в шаге 8)
Сервер эмулирует стандартный ответ X11 VNC-сервера (`RFB_SERVER_INIT` в `anet-server/src/servers/vnc.rs`):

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

### 3.2. Формат кадров RFB 3.8 в ANet (`anet-common/src/vnc.rs`)
После завершения `ServerInit` и стартового обмена `SetPixelFormat` / `SetEncodings` / `FramebufferUpdateRequest` пакеты инкапсулируются в стандартные сообщения RFB 3.8:

1. **От клиента к серверу (`Client -> Server`):** сообщение **`ClientCutText` (тип `6` / `0x06`)** с 8-байтным заголовком RFC 6143:
   ```text
   +-------------------+-------------------+-------------------+---------------------------------------+
   | Message Type (1 Б)| Padding (3 байта) | Length (4 байта)  | Payload (ASTP Handshake или Data)     |
   | 0x06 (Client->Srv)| [0x00, 0x00, 0x00]| u32 Big-Endian    | [Nonce (12 Б)][ChaCha20 + Poly1305]   |
   +-------------------+-------------------+-------------------+---------------------------------------+
   ```
2. **От сервера к клиенту (`Server -> Client`):**
   * В фазе передачи данных (Data Plane) сервер кодирует пакеты как **`FramebufferUpdate` (тип `0` / `0x00`, Raw encoding `0`)** с 16-байтным заголовком одного прямоугольника (`rect_count = 1`, `x = 0`, `y = 0`, `width = payload_len (u16 BE)`, `height = 1`, `encoding = 0 (Raw)`):
     ```text
     +-------------------+-------------------+-------------------+-------------------+-------------------+
     | MsgType=0x00 (1 Б)| Pad=0x00 (1 Б)    | Rects=0x0001 (2 Б)| X=0, Y=0 (4 Б)    | Width=Len (2 Б BE)|
     +-------------------+-------------------+-------------------+-------------------+-------------------+
     | Height=0x0001(2 Б)| Encoding=0 (4 Б)  | Payload (ASTP Data Envelope: Nonce + ChaCha20 + Poly1305) |
     +-------------------+-------------------+-----------------------------------------------------------+
     ```
   * Для полной обратной совместимости парсер клиента (`read_server_rfb_frame` / `read_cut_text`) прозрачно принимает как `FramebufferUpdate (0x00)`, так и `ServerCutText (0x03)`.
   * Использование `FramebufferUpdate (0x00)` для нисходящего потока полностью имитирует реальную видеосессию VNC (где основной объём трафика от сервера к клиенту — обновления пикселей экрана, а не бесконечный гигабайтный буфер обмена `ServerCutText`), исключая срабатывание эвристик ТСПУ на аномальное соотношение `CutText` кадров.

### 3.3. Строгая валидация фреймов в `read_cut_text` / `read_rfb_frame`
Функции чтения фреймов в `anet-common/src/vnc.rs` защищают парсер от рассинхронизации потока и атак на исчерпание памяти (OOM):
1. **Корректная обработка чистого `EOF`:** Сначала читается ровно 1 первый байт (`header[..1]`). Если TCP-соединение закрыто (`UnexpectedEof` на границе фрейма), возвращается `Ok(None)`. Если же `UnexpectedEof` возникает при дочитывании остальных байт заголовка или тела пакета, возвращается ошибка `Err(UnexpectedEof)`.
2. **Проверка направления:** Клиент принимает `SERVER_FRAMEBUFFER_UPDATE (0)` и `SERVER_CUT_TEXT (3)`, сервер — `CLIENT_CUT_TEXT (6)` (а также корректно пропускает стандартные управляющие сообщения RFB во время инициализации).
3. **Защита от OOM до аллокации буфера:** Поле длины `payload_len` проверяется на `payload_len <= MAX_CUT_TEXT_PAYLOAD` (`MAX_PACKET_SIZE * 2 = 4096` байт) **до** вызова `vec![0; payload_len]`.

---

## 4. Особенности Data Plane, коалесценции и Stealth-режима

### 4.1. Отсутствие открытых маркеров фрагментации в TCP-потоке (`write_fragmented`) и плановая ротация
В отличие от UDP-транспорта, где датаграммы требуют 2-байтного заголовка `[frag_index, frag_total]`, в потоковом транспорте `VNC` (`VncAuthChannel::send`) используется **`write_fragmented(&mut *stream, &frame, fragmentation)`** без каких-либо дополнительных байтовых префиксов:
* При `frag_enabled = false` кадр `ClientCutText` отправляется одним вызовом `write_all` без сигнатурного маркера `[0x00, 0x01]`.
* При `frag_enabled = true` первый `ClientCutText`-фрейм разрезается на уровне TCP-сегментов (`TCP_NODELAY = true`) на количество частей из диапазона `frag_chunks = "2..4"` (или `frag_min_chunks..=frag_max_chunks`) со случайными границами и наносекундным джиттером, оставаясь на 100% валидным потоком RFB 3.8.
* **Плановая ротация сессии (`vnc_min_session_secs` .. `vnc_max_session_secs`):** чтобы исключить поведенческое обнаружение бесконечных TCP/VNC-сессий, клиентский супервизор каждые `480..1500` секунд (настраивается в `[[servers]]`, `0` — отключить) ставит `health_pause = true`, закрывает текущий сокет, выдерживает короткую паузу `350..1200` мс и переподключается с `resume_session_id` (`logical_session_id`), сохраняя прежний туннельный IP без разрыва `TUN`.

### 4.2. Правдоподобный стартовый кадр экрана и коалесценция RFB-фреймов (`CRYPTO_COALESCE_BUDGET_BYTES = 16 КБ`)
Сразу после обмена `ClientInit` / `ServerInit` клиент отправляет стандартные сообщения настройки сессии (`SetPixelFormat`, `SetEncodings`, `FramebufferUpdateRequest` на весь экран `1024x768`), а сервер в `emulate_rfb_server_handshake` отвечает полным первичным кадром `FramebufferUpdate (0x00)` с чёрным экраном (`VNC_RFB_BLACK_SCREEN_TOTAL_BYTES = 1024 * 768 * 4 = 3 145 728` байт, передаваемым чанками по `VNC_RFB_BLACK_SCREEN_CHUNK_SIZE = 65 536` байт).

Как в `send_to_server` (клиент), так и в `send_to_client` (сервер) реализован высокопроизводительный цикл пакетной отправки:
1. Воркер `tunnel_input` на клиенте вычитывает пакеты из внутреннего моста через жадный `FrameReader` (`64 КиБ` буфер + неблокирующий цикл `Poll::Ready` в `anet-common/src/stream_framing.rs`), подавая пачки пакетов в `packet_tx` без искусственного дробления на границах 8 КБ.
2. Каждый IP-пакет шифруется через `wrap_packet` с добавлением выравнивающего паддинга (`padding_step`, но не более `PADDING_MTU = 1450` байт).
3. Зашифрованный конверт оборачивается в RFB-кадр (`encode_cut_text` на клиенте / `encode_framebuffer_update` на сервере) и дописывается в общий буфер `batch_buf: BytesMut`.
4. В неблокирующем цикле `try_recv()` в этот же `batch_buf` добираются следующие готовые пакеты из очереди до достижения бюджета **`CRYPTO_COALESCE_BUDGET_BYTES = 16 384` байт (16 КиБ)**.
5. Весь буфер отправляется в `TcpStream` за один системный вызов `writer.write_all(&batch_buf).await` без принудительного `flush()`.

### 4.3. Zero-Copy дешифрация, Backpressure и атомарная очистка сессии
* **На приёме (`receive_from_server` и `receive_from_client`):** Полученный `Bytes` передаётся в `unwrap_packet_bytes_in_place(&cipher, encrypted)`, который расшифровывает `ChaCha20-Poly1305` прямо поверх выделенного буфера без повторной аллокации.
* **На сервере (`receive_from_client`):** Запись в канал TUN-интерфейса выполняется через неблокирующий `tun_tx.try_send(packet)`. При переполнении очереди TUN пакет отбрасывается (`[VNC] TUN queue full, dropping uplink packet`), исключая взаимную блокировку (Deadlock) TCP-чтения и записи. При закрытии соединения `ClientRegistry::remove_client` удаляет записи клиента атомарно с проверкой `session_id`.

---

## 5. Конфигурация

### 5.1. Настройка клиента (`client.toml`)
```toml
[[servers]]
name = "VNC Node"
dsn = "vnc://vpn.example.com:5900"  # Если порт не указан (vnc://host), по умолчанию используется стандартный порт 5900
vnc_min_session_secs = 480          # Мин. время жизни VNC-сессии до плановой ротации (сек, 0 — отключить)
vnc_max_session_secs = 1500         # Макс. время жизни VNC-сессии до плановой ротации (сек, 0 — отключить)
timeout_secs = 15
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[stealth]
padding_step = 64                   # Выравнивание размера зашифрованного пакета внутри RFB-кадра
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = true                 # Старая ASTP TCP-фрагментация пакетов рукопожатия ClientCutText
frag_chunks = "2..4"                # Диапазон числа чанков в стиле Xcore (имеет приоритет над min/max)
frag_min_chunks = 2
frag_max_chunks = 3
```

### 5.2. Настройка сервера (`server.toml`)
```toml
[server]
vnc_bind_to = "0.0.0.0:5900"        # Пустая строка "" отключает VNC-сервер (рекомендуется стандартный порт 5900..5909)

[crypto]
server_signing_key = "<BASE64_ED25519_PRIVATE_KEY>"

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
```

---

## 6. Верификация через `tcpdump` / Wireshark

Для проверки маскировки под протокол RFB 3.8 на порту `5900`:
```bash
sudo tcpdump -ni any "tcp port 5900" -c 30 -A
```
В начале TCP-потока будут видны стандартные ASCII-маркеры `RFB 003.008` и имя десктопа `Xvnc`, а последующие пакеты распознаются диссектором Wireshark (`VNC`) как сообщения `ClientCutText` и `FramebufferUpdate`.

---

## 7. Архитектурное ТЗ: `VNC Auth (SecurityType = 2)`, демультиплексор RFB и имитация живой активности

> **Статус:** Согласованное архитектурное ТЗ для следующей итерации реализации.

### 7.1. Выявленные демаскирующие факторы текущего состояния
1. **Открытый VNC без пароля (`SECURITY_TYPE_NONE`) + заглушка чёрного экрана:** в реальном интернете открытый VNC без пароля — редкость, а текущая заглушка `send_rfb_probe_black_screen` (мгновенная заливка 3 МБ нулей и резкий `shutdown()` на первый же запрос) выглядит аномально при активном сканировании.
2. **Нефрагментированный стартовый баннер `RFB 003.008\n`:** `emulate_rfb_client_handshake` и `emulate_rfb_server_handshake` шлют `RFB 003.008\n` цельным вызовом `write_all` (`write_fragmented` начинает работать только на этапе ASTP `ClientCutText`).
3. **Стерильный uplink из одного `ClientCutText`:** поскольку заголовки RFB на проводе не зашифрованы, поток от клиента сейчас состоит исключительно из сообщений `0x06 (ClientCutText)` без единого `FramebufferUpdateRequest`, `PointerEvent` или `KeyEvent`, а парсер сервера `read_cut_text` рвёт соединение при приходе любого другого типа RFB-сообщения.

### 7.2. Двухслойная аутентификация (`SecurityType = 2`, VNC Auth → ASTP) без хардкодных солей
Внешний `VNC Auth` выступает привратником (anti-probing gate) перед ASTP:
1. **Переход на `SecurityType = 2` (RFC 6143 §7.2.2):**
   * Сервер объявляет только `[0x01, 0x02]` (`SecurityType = 2`, VNC Authentication). `SECURITY_TYPE_NONE` и отправка чёрного экрана `send_rfb_probe_black_screen` полностью удаляются.
   * Сервер генерирует случайный 16-байтный `challenge` (`OsRng`) и отправляет клиенту.
   * Клиент шифрует 16-байтный `challenge` в режиме **DES-ECB** (два 8-байтных блока со стандартным для RFB побитовым разворотом каждого байта ключа) и возвращает 16-байтный ответ.
2. **Опциональный пароль `vnc_password` (без захардкоженных строковых солей):**
   * В `server.toml` (`[server] vnc_password = "..."`) и `client.toml` (`[[servers]] vnc_password = "..."`, либо query `?pass=...` в DSN) добавляется опциональное поле пароля.
   * Вывод 8-байтного ключа DES:
     * если `vnc_password` задан и непуст: `key = SHA256(server_pub_key || vnc_password.as_bytes())[0..8]`;
     * если `vnc_password` не задан (фолбэк): `key = SHA256(server_pub_key)[0..8]`.
3. **Поведение при активном зондировании:** сканер или обычный VNC-клиент с неверным паролем получает стандартный RFB-ответ `SecurityResult = 1 (Failed)` с текстом `"Authentication failed"` и корректное закрытие сокета. До `ClientInit`, `ServerInit` и ASTP чужак не доходит.
4. **Внутренний слой ASTP без изменений:** после `SecurityResult = 0 (OK)` и обмена `ClientInit`/`ServerInit` выполняется штатный ASTP Phase I–IV.

### 7.3. Фрагментация `RFB 003.008\n` и типизированный `enum`-демультиплексор RFB
* **Фрагментация стартового баннера:** отправка `RFB 003.008\n` на клиенте и сервере прогоняется через `write_fragmented` (при `stealth.frag_enabled = true`, `TCP_NODELAY = true`, `frag_chunks = "2..4"`).
* **Типизированный демультиплексор (`anet-common/src/vnc.rs`):** вместо хардкодных байтовых констант вводится аккуратный `enum RfbClientMessage` (с `TryFrom<u8>` и `match`-обработкой на сервере в `authenticate()` и `receive_from_client()`):
  * `SetPixelFormat` (`0x00`, 20 байт) → вычитать и проигнорировать;
  * `SetEncodings` (`0x02`, `4 + 4 * num_encodings` байт, с лимитом `num_encodings` против OOM) → вычитать и проигнорировать;
  * `FramebufferUpdateRequest` (`0x03`, 10 байт) → вычитать и проигнорировать;
  * `KeyEvent` (`0x04`, 8 байт) → вычитать и проигнорировать;
  * `PointerEvent` (`0x05`, 6 байт) → вычитать и проигнорировать;
  * `ClientCutText` (`0x06`, `8 + len` байт) → передать полезную нагрузку в ASTP / дешифратор Data Plane.

### 7.4. Имитация живой активности клиента (`vnc_decoy_interval = "2..6"`)
* **Стартовая инициализация:** сразу после получения `ServerInit` клиент отправляет однократную стандартную связку `SetPixelFormat` + `SetEncodings` + `FramebufferUpdateRequest` (`1024x768`), как реальный VNC-клиент.
* **Периодические decoy-сообщения (`vnc_decoy_interval`):**
  * Настраивается на клиенте в формате диапазона `"min..max"` секунд (по аналогии с `frag_chunks` / `tls_frag`, например `"2..6"`; значение `"0"` или `""` отключает).
  * По случайному таймеру из заданного диапазона (независимо от наличия полезного трафика) клиент подмешивает в исходящий TCP-поток валидные мелкие RFB-сообщения:
    * `FramebufferUpdateRequest` (`0x03`, 10 Б — логично объясняет поток `FramebufferUpdate` от сервера);
    * `PointerEvent` (`0x05`, 6 Б — случайные координаты внутри `1024x768`);
    * `KeyEvent` (`0x04`, 8 Б — имитация нажатия/отпускания клавиши).
  * Запись выполняется через тот же сериализованный writer-поток, что и `ClientCutText`, исключая перемешивание байтов внутри RFB-фреймов.

### 7.5. Синхронное обновление `probe_nodes` и планируемые параметры конфигурации
* Модуль проверки доступности нод (`anet-common/src/probe_nodes.rs`) переводится с `SECURITY_TYPE_NONE` на `SecurityType = 2 (VNC Auth)` с тем же выводом 8-байтного ключа из `server_pub_key` + `vnc_password`.

**Новые опциональные поля в `client.toml`:**
```toml
[[servers]]
name = "VNC Node"
dsn = "vnc://vpn.example.com:5900"
vnc_password = ""                   # Опциональный секрет для VNC Auth (должен совпадать с сервером; пусто -> SHA256(server_pub_key)[0..8])
vnc_decoy_interval = "2..6"         # Интервал отправки имитационных RFB-сообщений (сек, формат "min..max"; "0" или "" — отключить)
vnc_min_session_secs = 480
vnc_max_session_secs = 1500
```

**Новые опциональные поля в `server.toml`:**
```toml
[server]
vnc_bind_to = "0.0.0.0:5900"
vnc_password = ""                   # Опциональный секрет для VNC Auth (пусто -> SHA256(server_pub_key)[0..8])
```
