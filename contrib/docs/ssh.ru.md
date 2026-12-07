# Архитектура и спецификация транспорта `ssh` (ASTP over SSHv2 Exec Channel)

> Актуально на @743a336

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `ssh` (`dsn = "ssh://host:port"`) предназначен для туннелирования IP-трафика ANet внутри стандартного протокола **SSHv2 (RFC 4251–4254)** на базе асинхронной библиотеки **`russh`**.

Для внешних систем анализа трафика (DPI / ТСПУ / корпоративных межсетевых экранов) соединение выглядит как стандартная интерактивная или автоматизированная SSH-сессия администрирования сервера:
1. Открывается обычное TCP-соединение (по умолчанию порт `22` на клиенте при отсутствии порта в DSN, либо любой настроенный порт `server.ssh_bind_to`, например `822` или `22`).
2. Выполняется полноценный обмен версиями SSH-2.0, согласование алгоритмов (KEX) и проверка ключа хоста.
3. Клиент проходит SSH-аутентификацию (`none`) под заданным именем пользователя (`ssh_user`) и открывает сессионный канал (`channel_open_session`) с вызовом команды **`exec "anet-vpn"`**.
4. Внутри открытого SSH-канала поверх уже защищённого SSH-соединения выполняется стандартное криптографическое рукопожатие **ASTP** (Phase I–IV) и далее передаётся поток дополнительно зашифрованных пакетов (`ChaCha20-Poly1305` + `padding_step` + микробатчинг до `16 КБ`).

### 1.2. Ключевые файлы реализации
* **Клиент:** `anet-client-core/src/transport/ssh.rs` (`SshTransport`, `ClientHandler`, плановая ротация сессии).
* **Сервер:** `anet-server/src/servers/ssh.rs` (`run_ssh_server`, `AnetSshHandler`, `handle_ssh_vpn_session`).
* **Потоковый конвейер шифрования и батчинга:** `anet-common/src/jitter.rs` (`bridge_crypto_stream_with_jitter`, `receive_crypto_stream`), `anet-common/src/stream_framing.rs` (`frame_packet`, `frame_packet_into`, `read_next_packet`).

---

## 2. Жизненный цикл соединения и схема протокола

```text
+-----------------------------------+                         +---------------------------------------+
|            anet-client            |                         |              anet-server              |
|     (SshTransport / russh)        |                         |     (run_ssh_server / AnetSshHandler) |
+-----------------------------------+                         +---------------------------------------+
                  |                                                               |
                  | 1. TCP Connect (timeout = 15s, TCP_NODELAY = true)            |
                  |-------------------------------------------------------------->|
                  |                                                               |
                  | 2. SSH-2.0 Protocol Banner & KEX (russh)                      |
                  |<=============================================================>|
                  |                                                               |
                  | 3. SSH USERAUTH_REQUEST (method = "none", user = ssh_user)    |
                  |-------------------------------------------------------------->| 4. AnetSshHandler::auth_none()
                  |<--------------------------------------------------------------|    -> Auth::Accept
                  |                                                               |
                  | 5. SSH CHANNEL_OPEN ("session")                               |
                  |-------------------------------------------------------------->| 6. Store in pending_channels
                  |<--------------------------------------------------------------|    -> reply.accept()
                  |                                                               |
                  | 7. SSH CHANNEL_REQUEST (exec, command = "anet-vpn")           |
                  |-------------------------------------------------------------->| 8. Verify command == b"anet-vpn"
                  |<--------------------------------------------------------------|    (reject shell/other commands)
                  |                                                               |    -> channel_success + into_stream()
                  |                                                               |
                  | 9. ASTP Handshake (authenticate_once via StreamAuthChannel)   |
                  |    [u16 BE len][ASTP Phase I..IV]                             | 10. Server authenticate()
                  |<=============================================================>|     (timeout = 30s)
                  |                                                               |
                  | 11. Encrypted Data Plane (bridge_crypto_stream_with_jitter)   |
                  |     [u16 BE len][Nonce(12B) + ChaCha20(Seq+Len+IP+Pad) + Tag] |
                  |<=============================================================>|
```

### 2.1. Изоляция и защита от активного пробинга (`AnetSshHandler`)
Сервер `anet-server` реализует минималистичный и защищённый от активного пробинга (Active Probing) обработчик `russh::server::Handler`:
* **Запрет интерактивного шелла без баннера-заглушки:** Метод `shell_request` всегда отвечает `session.channel_failure(channel)` и немедленно закрывает канал `session.close(channel)` **без вывода** каких-либо нестандартных баннеров вроде `"Welcome to Simple SSH Server."`.
* **Строгий фильтр команд в `exec_request`:** Если запрошенная команда отлична от байтовой строки `b"anet-vpn"`, сервер удаляет канал из `pending_channels`, отправляет стандартный статус выхода `session.exit_status_request(channel, 127)`, `session.eof(channel)` и закрывает канал `session.close(channel)`, имитируя поведение обычного OpenSSH без интерактивного шелла.
* **Корректная обработка `channel_eof`:** При получении `SSH_MSG_CHANNEL_EOF` от клиента метод `AnetSshHandler::channel_eof` немедленно удаляет канал из `pending_channels` и вызывает `session.close(channel)`, гарантируя освобождение дескрипторов и завершение `handle_ssh_vpn_session` без зависших полуоткрытых потоков.
* **Двойная криптографическая верификация:** Хотя `auth_none` на уровне SSH возвращает `Auth::Accept`, а клиентский `ClientHandler::check_server_key` принимает любой SSH-ключ хоста (с таймаутом установки TCP-соединения `SSH_CONNECT_TIMEOUT = 15s`), доступ к VPN-сети невозможен без прохождения 4-фазного рукопожатия **ASTP** (с проверкой подписей Ed25519 обеих сторон и тайм-аутом `ASTP_AUTH_TIMEOUT = 30s`). Если клиент не завершает ASTP за 30 секунд, сессия принудительно разрывается.

### 2.2. Однократная попытка рукопожатия на потоке (`authenticate_once`) и отказ от внутренней фрагментации
В отличие от UDP/QUIC, где потеря датаграммы компенсируется повторными попытками (`authenticate`), для SSH используется `auth_handler.authenticate_once(&auth_channel)`:
* При отказе сервера или разрыве TCP/SSH-потока повторная отправка в тот же закрытый поток бессмысленна и лишь задерживает переключение на следующую ноду (failover).
* Поскольку канал внутри SSHv2 уже полностью зашифрован на уровне транспорта (`SSH_MSG_CHANNEL_DATA`), дробление `ASTP Phase I..IV` функцией `write_fragmented` внутри `StreamAuthChannel::send` невидимо на проводе и **удалено** — фрейм `[u16 BE len][ASTP payload]` отправляется напрямую одним `write_all + flush`. Для обхода DPI на проводе в SSH-транспорте используются маскировка баннера OpenSSH и плановая ротация TCP/SSH-сессий.

### 2.3. Плановая ротация сессии (`ssh_min_session_secs` .. `ssh_max_session_secs`)
Чтобы не держать одно долгоживущее TCP/SSH-соединение часами (что триггерит поведенческие детекторы ТСПУ), в `SshTransport` работает супервизор плановой ротации:
* По истечении случайного интервала `[ssh_min_session_secs..=ssh_max_session_secs]` (по умолчанию `480..1500` сек; `0` отключает ротацию) супервизор ставит `health_pause = true`, аккуратно останавливает текущую пару `outbound`/`inbound` воркеров с сохранением `tunnel_reader`, `tunnel_writer` и `FrameReader`.
* После короткой рандомизированной паузы (`350..1200` мс) клиент переподключается к тому же SSH-узлу с `AuthHandler::new_with_resume(..., Some(logical_session_id))`, сохраняя прежний туннельный IP/шлюз без сброса `TUN` и маршрутов.

---

## 3. Структура пакетов внутри SSH-канала (Wire Format)

После вызова `channel.into_stream()` канал `russh` предоставляет стандартный байтовый поток `AsyncRead + AsyncWrite`.

### 3.1. Фаза рукопожатия ASTP (Phase I–IV)
Каждое сообщение рукопожатия обрамляется 2-байтным префиксом длины (`frame_packet` в `anet-common/src/stream_framing.rs`):

```text
+-------------------------------------------------------------------------------+
| Поток данных внутри SSH Channel (SSH_MSG_CHANNEL_DATA)                        |
+------------------------+------------------------------------------------------+
| Length Prefix (2 байта)| Пакет рукопожатия ASTP                               |
| u16 Big-Endian         | [Nonce (12 Б)][Ciphertext (Protobuf Message) + Tag]  |
+------------------------+------------------------------------------------------+
```

### 3.2. Фаза передачи данных (Data Plane)
В фазе передачи трафика оба конца (`SshTransport` на клиенте и `handle_ssh_vpn_session` на сервере) используют `bridge_crypto_stream_with_jitter` (отправка) и `receive_crypto_stream` (приём). Каждый IP-пакет индивидуально шифруется сессионным ключом ASTP (`ChaCha20-Poly1305`) с выравниванием и оборачивается в 2-байтный фрейм длины:

```text
+------------------------------------------------------------------------------------------------------------+
|                              Поток данных внутри SSH Channel (SSH_MSG_CHANNEL_DATA)                        |
+----------------+---------------------------------------------------------------------------+---------------+
| Frame Len (2 Б)|                     ASTP Transport Envelope (ChaCha20-Poly1305)           |               |
| u16 Big-Endian +---------------+---------------+---------------+---------------+-----------+ Poly1305 Tag  |
| (= 38+N+P)     | Nonce (12 Б)  | Sequence (8 Б)| IP Len (2 Б)  | IP Packet     | Padding   | (16 байт)     |
|                | [Prefix4|Seq8]| u64 BE        | u16 BE (= N)  | (N байт)      | (P байт)  |               |
+----------------+---------------+---------------+---------------+---------------+-----------+---------------+
```

* На приёмной стороне `receive_crypto_stream` вычитывает фрейм через `read_next_packet(&mut reader)` и расшифровывает его **на месте без копирования** через `unwrap_packet_bytes_in_place(&cipher, encrypted)`.

---

## 4. Управление буферами, окнами SSH и коалесценцией

### 4.1. Параметры окна канала `russh` и `CRYPTO_COALESCE_BUDGET_BYTES`
На клиенте и сервере конфигурация `russh` задаётся идентичными константами:
* `SSH_CHANNEL_WINDOW_SIZE = 4 * 1024 * 1024` (**4 МиБ**) — окно управления потоком SSH-канала, позволяющее прокачивать сотни мегабит/с на линках с высоким RTT без остановки на `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
* `SSH_MAX_PACKET_SIZE = 32 * 1024` (**32 КиБ**) — максимальный размер одного SSH-пакета (`SSH_MSG_CHANNEL_DATA`).
* `nodelay = true` — отключение алгоритма Нейгла на уровне TCP и `russh`.

**Критическая деталь (`CRYPTO_COALESCE_BUDGET_BYTES = 16 КБ`):**
В функции `bridge_crypto_stream_with_jitter` (`anet-common/src/jitter.rs`) несколько исходящих IP-пакетов из очереди склеиваются в один буфер `BytesMut` перед вызовом `stream.write_all(&buf).await`. Бюджет коалесценции специально ограничен константой **`CRYPTO_COALESCE_BUDGET_BYTES = 16 * 1024` (16 КиБ)** (вместо 64 КиБ у чистого QUIC), чтобы:
1. Склеенный батч с учётом заголовков гарантированно помещался в `SSH_MAX_PACKET_SIZE (32 КиБ)` и не вызывал лишней фрагментации или паники перераспределения буфера `CryptoVec::resize` внутри `russh`.
2. Принудительный `stream.flush().await` после каждого `write_all` **удалён** — отправка происходит естественным образом по мере формирования пакетов `russh`, что снижает количество системных вызовов `sendto`/`write`.

### 4.2. Архитектура воркеров на клиенте, жадный `FrameReader` и устранение `MutexVpnStream`
В `anet-client-core/src/transport/ssh.rs`:
1. Создаётся внутренний полнодуплексный мост `tokio::io::duplex(MAX_PACKET_SIZE * 10)` между ядром клиента (`client.rs`) и фоновой задачей SSH-транспорта.
2. Половина `client_stream` передаётся в `ConnectionResult::vpn_stream` **напрямую (`Box::new(client_stream)`) без обёртки `Arc<Mutex<...>>`**, что полностью исключает аллокации `Box::pin(lock())` на каждом `poll_read` / `poll_write`.
3. Внутри фоновой задачи работают 4 асинхронных воркера под управлением `tokio::select!`:
   * `tunnel_input`: читает фреймированные IP-пакеты из `tunnel_reader` через жадный `FrameReader` (`64 КиБ` буфер + неблокирующий цикл `Poll::Ready` в `stream_framing.rs`) и передаёт в `packet_tx`, обеспечивая непрерывное наполнение батча до `CRYPTO_COALESCE_BUDGET_BYTES = 16 КБ`.
   * `outbound`: шифрует, выравнивает, коалесцирует (до 16 КБ) и пишет в `writer` SSH-канала (`bridge_crypto_stream_with_jitter`).
   * `inbound`: читает из `reader` SSH-канала, расшифровывает in-place и отправляет в `network_tx` (`receive_crypto_stream`).
   * `tunnel_output`: читает расшифрованные пакеты из `network_rx` и пишет во внутренний `tunnel_writer`.
4. **Безопасное завершение `tokio::select!` (`join_remaining_workers`):** Как только любой из 4 воркеров завершается (например, `Inbound` при закрытии канала сервером), его `JoinHandle` помечается как `finished_worker`, а `abort()` и `.await` вызываются **только для трёх остальных воркеров** (предотвращая панику Tokio `"JoinHandle polled after completion"`).
5. Сама структура `ssh_session` (`russh::client::Handle`) удерживается внутри задачи (`let _session_guard = ssh_session;`) на всё время жизни туннеля и автоматически закрывает SSH-соединение при завершении задачи.

### 4.3. Защита от переполнения очереди TUN на сервере и изолированный MTU
* В `anet-server/src/servers/ssh.rs` (`receive_from_client`) отправка расшифрованного пакета в TUN выполняется через неблокирующий `tun_tx.try_send(packet)`. При переполнении очереди (`TrySendError::Full`) пакет отбрасывается с логом `[SSH] TUN queue full, dropping uplink packet`, что не блокирует чтение TCP/SSH-сокета.
* Сессии `SSH` всегда получают полный серверный `[network] mtu` (например, `1400`), не зависящий от настроек `video_mtu_overhead` секции `[wrtc]`. При завершении или переподключении сессии `ClientRegistry::remove_client` удаляет маршруты атомарно по совпадению `session_id`.

---

## 5. Маскировка идентификационного баннера SSHv2 и защита от DPI/ТСПУ

### 5.1. Замена дефолтного баннера `SSH-2.0-russh_*` на `OpenSSH`
По умолчанию библиотека `russh` отправляет в первых открытых байтах TCP-потока нестандартную идентификационную строку `SSH-2.0-russh_0.54.0\r\n`. На нестандартных портах (например, `822`) эта строка легко выделяется сигнатурными правилами ТСПУ.

В `anet-client-core/src/transport/ssh.rs` и `anet-server/src/servers/ssh.rs` поля `russh::client::Config::client_id` и `russh::server::Config::server_id` принудительно переопределены на стандартный баннер Ubuntu OpenSSH:
* **Баннер по умолчанию:** `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5` (`SshId::Standard`).
* **Кастомный баннер:** может быть переопределён пользователем в `client.toml` (`[transport] ssh_banner = "..."` или в `[[servers]] ssh_banner = "..."`) и `server.toml` (`[server] ssh_banner = "..."`). При указании строки без префикса `SSH-2.0-` он добавляется автоматически.
* **Рекомендация по выбору порта:** при жёсткой фильтрации со стороны ТСПУ по матрице `Порт != Протокол` рекомендуется размещать SSH-транспорт на стандартном порту `22` (или пробрасывать порт `22` внешнего IP на `ssh_bind_to`).

---

## 6. Конфигурация

### 6.1. Настройка клиента (`client.toml`)
```toml
[transport]
ssh_user = "hanyuu"                 # Глобальное имя пользователя SSH по умолчанию (если не задано — "root")
ssh_banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" # Опциональное переопределение SSH-2.0 баннера клиента

[[servers]]
name = "SSH Node"
dsn = "ssh://vpn.example.com:22"    # Если порт не указан (ssh://host), по умолчанию используется порт 22
ssh_user = "deploy"                 # Опциональное переопределение пользователя SSH для конкретной ноды
# ssh_banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
ssh_min_session_secs = 480          # Мин. время жизни SSH-сессии до плановой ротации (сек, 0 — отключить)
ssh_max_session_secs = 1500         # Макс. время жизни SSH-сессии до плановой ротации (сек, 0 — отключить)
timeout_secs = 15
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[stealth]
padding_step = 64                   # Выравнивание каждого зашифрованного пакета внутри потока
min_jitter_ns = 0
max_jitter_ns = 0
# Внимание: frag_enabled (старая ASTP-фрагментация) в SSH не используется, т.к. канал уже зашифрован SSHv2.
# Опции frag_enabled / frag_chunks актуальны для QUIC/VNC, а tls_frag_enabled (tlshello) — для TLS-транспортов.
frag_enabled = false
```

### 6.2. Настройка сервера (`server.toml`)
```toml
[server]
ssh_bind_to = "0.0.0.0:822"         # Пустая строка "" отключает SSH-сервер (рекомендуется порт 22 или DNAT :22 -> :822)
ssh_host_key = "/etc/ssh/ssh_host_rsa_key" # Путь к приватному ключу хоста OpenSSH (RSA / Ed25519 / ECDSA)
ssh_banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5" # Строка идентификации SSH-сервера

[crypto]
server_signing_key = "<BASE64_ED25519_PRIVATE_KEY>"

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
```

### Генерация ключа хоста для сервера (если `/etc/ssh/ssh_host_rsa_key` отсутствует):
```bash
ssh-keygen -t ed25519 -f /etc/anet/ssh_host_ed25519_key -N ""
```
И укажите в `server.toml`:
```toml
[server]
ssh_host_key = "/etc/anet/ssh_host_ed25519_key"
```

---

## 7. Архитектурное ТЗ: анти-пробинг (`publickey`-привратник), профиль HASSH и фрагментация стартового хендшейка

> **Статус:** Согласованное архитектурное ТЗ для следующей итерации реализации.

### 7.1. Выявленные демаскирующие факторы текущего состояния
1. **Приём `auth_none` на сервере (`anet-server/src/servers/ssh.rs`):** по RFC 4252 любой стандартный SSH-клиент и сканер активного зондирования первым запросом отправляет `SSH_MSG_USERAUTH_REQUEST` с методом `"none"`, чтобы получить список доступных методов аутентификации. Сейчас сервер отвечает `Auth::Accept`, пуская без пароля и ключа любого сканера, после чего обрывает `shell_request` — это мгновенно выделяет сервер как нестандартный туннель/ханипот.
2. **Фингерпринт `KEXINIT` (HASSH) библиотеки `russh`:** порядок и состав алгоритмов `russh` по умолчанию отличается от реального `OpenSSH 9.x`, что позволяет пассивному DPI отличать `russh` даже при подменённом баннере `SSH-2.0-OpenSSH_...`.
3. **Нефрагментированный стартовый TCP-хендшейк:** `SSH-2.0-...` и `SSH_MSG_KEXINIT` отправляются в голый `TcpStream` цельными сегментами без применения `write_fragmented`.
4. **Захардкоженная команда `exec "anet-vpn"`:** имя команды запуска канала прошито в коде без возможности переопределения в конфиге.

### 7.2. Двухслойная аутентификация (`publickey`-привратник → ASTP) без хардкодных солей
Внешняя SSH-аутентификация (`publickey`) **не заменяет ASTP**, а служит непроходимым для сканеров порогом (anti-probing gate) перед открытием канала:
1. **Отказ от `auth_none`:** метод `AnetSshHandler::auth_none` всегда возвращает `Auth::Reject { proceed_with_methods: Some(MethodSet::PUBLICKEY) }` — поведение на 100% идентично реальному OpenSSH с `PasswordAuthentication no`.
2. **Опциональный секрет `ssh_auth_secret` (без захардкоженных строковых солей):**
   * В `server.toml` (`[server] ssh_auth_secret = "..."`) и `client.toml` (`[transport]` / `[[servers]] ssh_auth_secret = "..."`, либо query `?secret=...` в DSN) добавляется опциональное поле секрета.
   * Детерминированный вывод 32-байтного seed Ed25519-ключа привратника:
     * если `ssh_auth_secret` задан и непуст: `seed = SHA256(server_pub_key || ssh_auth_secret.as_bytes())`;
     * если `ssh_auth_secret` не задан (фолбэк): `seed = SHA256(server_pub_key)`.
   * Клиент использует приватную часть пары Ed25519 в `session.authenticate_publickey(user, key)` (стандартная RFC 4252 подпись `session_id` с защитой от replay).
   * Сервер при старте вычисляет и держит в памяти **только публичный ключ** (`expected_client_pubkey`) и проверяет его в `AnetSshHandler::auth_publickey`.
3. **Поведение при активном зондировании:** любой сканер, не знающий `server_pub_key` (и `ssh_auth_secret`), получает стандартный ответ `Permission denied (publickey)` и закрытие сокета по таймауту/лимиту попыток. До `channel_open_session`, `exec_request` и ASTP чужак вообще не доходит.
4. **Настраиваемая команда `ssh_exec_command`:** опциональное поле `ssh_exec_command` в `server.toml` и `client.toml` (если не задано — обратная совместимость с дефолтным значением; рекомендуется задавать нейтральную команду или `sftp`-подсистему).
5. **Внутренний слой ASTP без изменений:** после прохождения `auth_publickey` внутри шифрованного канала выполняется штатный ASTP Phase I–IV (персональная авторизация клиента, X25519 сессионный ключ, выделение VPN IP).

### 7.3. Профиль `KEXINIT` (OpenSSH HASSH) и фрагментация стартового хендшейка
* **Выравнивание HASSH:** на клиенте и сервере поле `preferred: russh::Preferred` настраивается под актуальный порядок алгоритмов `OpenSSH 9.x` (`curve25519-sha256`, `chacha20-poly1305@openssh.com`, `aes256-gcm@openssh.com`, `hmac-sha2-256-etm@openssh.com` и т.д., в рамках поддерживаемых `russh`).
* **Фрагментация `SSH-2.0` и `KEXINIT` на уровне TCP:** `TcpStream` перед передачей в `russh::client::connect_stream` и `russh::server::run_stream` оборачивается в легковесный `SshHandshakeFragStream` (`AsyncRead + AsyncWrite`). При `stealth.frag_enabled = true` первые стартовые записи (идентификационный баннер `SSH-2.0-...` и первый открытый пакет `SSH_MSG_KEXINIT`) разрезаются через `write_fragmented` (`TCP_NODELAY = true`, `frag_chunks = "2..4"` + джиттер), после чего обёртка переходит в zero-overhead pass-through.

### 7.4. Синхронное обновление `probe_nodes` и планируемые параметры конфигурации
* Модуль измерения доступности нод (`anet-common/src/probe_nodes.rs`) переводится с `authenticate_none` на `authenticate_publickey` с тем же выводом ключа из `server_pub_key` + `ssh_auth_secret`.

**Новые опциональные поля в `client.toml`:**
```toml
[transport]
ssh_user = "deploy"
ssh_banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
ssh_auth_secret = ""                # Опциональный секрет для publickey-привратника (должен совпадать с сервером; пусто -> SHA256(server_pub_key))
ssh_exec_command = ""               # Опциональное переопределение команды exec (должно совпадать с сервером)

[[servers]]
name = "SSH Node"
dsn = "ssh://vpn.example.com:22"
ssh_auth_secret = ""                # Опциональное переопределение секрета для конкретной ноды
ssh_exec_command = ""               # Опциональное переопределение команды exec для конкретной ноды

[stealth]
frag_enabled = true                 # Включает TCP-фрагментацию стартовых SSH-2.0 баннера и KEXINIT
frag_chunks = "2..4"
```

**Новые опциональные поля в `server.toml`:**
```toml
[server]
ssh_bind_to = "0.0.0.0:22"
ssh_host_key = "/etc/anet/ssh_host_ed25519_key"
ssh_banner = "SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5"
ssh_auth_secret = ""                # Опциональный секрет для publickey-привратника (пусто -> SHA256(server_pub_key))
ssh_exec_command = ""               # Опциональное переопределение ожидаемой команды exec
```
