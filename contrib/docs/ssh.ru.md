# Архитектура и спецификация транспорта `ssh` (ASTP over SSHv2 Exec Channel)

> Актуально на @7dcdad7

---

## 1. Введение и архитектурная концепция

### 1.1. Назначение
Транспорт `ssh` (`dsn = "ssh://host:port"`) предназначен для туннелирования IP-трафика ANet внутри стандартного протокола **SSHv2 (RFC 4251–4254)** на базе асинхронной библиотеки **`russh`**.

Для внешних систем анализа трафика (DPI / ТСПУ / корпоративных межсетевых экранов) и активных сканеров соединение неотличимо от штатной автоматизированной сессии OpenSSH 10.6p2 (аналог `git-upload-pack`, `rsync`, `borg serve`):
1. Открывается обычное TCP-соединение (по умолчанию порт `22` на клиенте при отсутствии порта в DSN, либо любой настроенный порт `server.ssh_bind_to`, например `822` или `22`). При `stealth.frag_enabled = true` стартовые открытые сообщения (`SSH-2.0-...` баннер и `SSH_MSG_KEXINIT`) фрагментируются на случайные TCP-сегменты на уровне L4 до шифрования.
2. Выполняется обмен версиями **OpenSSH 10.6p2** и согласование алгоритмов `SSH_MSG_KEXINIT` по профилю **OpenSSH HASSH / HASSH Server** с `mlkem768x25519-sha256` первым (без демаскирующего отпечатка `russh`).
3. Клиент проходит двухслойную аутентификацию:
   * **Слой 1 (внешний SSH `publickey`-привратник):** сервер **отклоняет `auth_none`** (`Permission denied (publickey)`) и принимает только детерминированный Ed25519-ключ клиента, выведенный из `server_pub_key` (и опционального `ssh_auth_secret`) без жёстко вшитых солей. Любой сканер активного зондирования отсекается до открытия каналов.
   * **Слой 2 (внутренний ASTP):** после прохождения `publickey`-привратника клиент открывает сессионный канал (`channel_open_session`), вызывает настраиваемую команду `exec` (`ssh_exec_command`, по умолчанию `"anet-vpn"`), и внутри зашифрованного SSH-канала выполняется полное 4-фазное криптографическое рукопожатие **ASTP** (Phase I–IV) с проверкой Ed25519-ключей пользователя/сервера, X25519 DH-обменом и передачей зашифрованных IP-пакетов (`ChaCha20-Poly1305` + `padding_step` + микробатчинг до `16 КБ`).

### 1.2. Ключевые файлы реализации
* **Общий стелс-модуль SSH:** `anet-common/src/ssh_stealth.rs` (`derive_ssh_gate_private_key_from_b64`, `derive_ssh_gate_public_key`, `openssh_preferred_client`, `openssh_preferred_server`, `SshHandshakeFragStream`).
* **Константы и нормализация:** `anet-common/src/consts.rs` (`DEFAULT_SSH_BANNER`, `normalize_ssh_banner`, `DEFAULT_SSH_EXEC_COMMAND`, `normalize_ssh_exec_command`, `normalize_ssh_auth_secret`).
* **Клиент:** `anet-client-core/src/transport/ssh.rs` (`SshTransport`, `ClientHandler`, плановая ротация сессии), `anet-client-core/src/config.rs` (`TransportConfig`, `ServerConfig::effective_ssh_*`).
* **Сервер:** `anet-server/src/servers/ssh.rs` (`run_ssh_server`, `AnetSshHandler`, `handle_ssh_vpn_session`), `anet-server/src/config.rs` (`ServerCoreConfig`).
* **Пробинг доступности нод:** `anet-common/src/probe_nodes.rs` (`probe_ssh`, `extract_probe_targets_from_toml`).
* **Потоковый конвейер шифрования и батчинга:** `anet-common/src/jitter.rs` (`bridge_crypto_stream_with_jitter`), `anet-common/src/stream_framing.rs` (`frame_packet`, `frame_packet_into`, `read_next_packet`).

---

## 2. Жизненный цикл соединения и схема протокола

```text
+--------------------------------------+                         +-----------------------------------------+
|             anet-client              |                         |               anet-server               |
| (SshTransport / SshHandshakeFrag...) |                         | (run_ssh_server / AnetSshHandler)       |
+--------------------------------------+                         +-----------------------------------------+
                   |                                                                   |
                   | 1. TCP Connect (timeout = 15s, TCP_NODELAY = true)                |
                   |    Wrap in SshHandshakeFragStream(stealth.frag_enabled)           |
                   |------------------------------------------------------------------>| Wrap in SshHandshakeFragStream
                   |                                                                   |
                   | 2. SSH-2.0 OpenSSH Banner & KEXINIT (OpenSSH 10.6p2 HASSH profile)|
                   |    [При frag_enabled=true: Banner и KEXINIT режутся на 2..4 TCP   |
                   |     сегмента со случайными границами -> далее zero-overhead]      |
                   |<=================================================================>|
                   |                                                                   |
                   | 3. SSH USERAUTH_REQUEST (method = "publickey", user = ssh_user,   |
                   |    key = Ed25519::from_seed(SHA256(server_pub_key [|| secret])))  |
                   |------------------------------------------------------------------>| 4. auth_none -> Reject(publickey)
                   |                                                                   |    auth_publickey_offered -> verify
                   |<------------------------------------------------------------------|    auth_publickey -> verify signature
                   |    (Любой чужой клиент/сканер получает USERAUTH_FAILURE:publickey)|    -> Auth::Accept (только свой ключ)
                   |                                                                   |
                   | 5. SSH CHANNEL_OPEN ("session")                                   |
                   |------------------------------------------------------------------>| 6. Store in pending_channels
                   |<------------------------------------------------------------------|    -> reply.accept()
                   |                                                                   |
                   | 7. SSH CHANNEL_REQUEST (exec, command = ssh_exec_command)         |
                   |------------------------------------------------------------------>| 8. Verify command == expected_exec
                   |<------------------------------------------------------------------|    (shell / чужой exec -> exit 127)
                   |                                                                   |    -> channel_success + into_stream()
                   |                                                                   |
                   | 9. ASTP Handshake (authenticate_once via StreamAuthChannel)       |
                   |    [u16 BE len][ASTP Phase I..IV]                                 | 10. Server authenticate()
                   |<=================================================================>|     (timeout = 30s)
                   |                                                                   |
                   | 11. Encrypted Data Plane (bridge_crypto_stream_with_jitter)       |
                   |     [u16 BE len][Nonce(12B) + ChaCha20(Seq+Len+IP+Pad) + Tag]     |
                   |<=================================================================>|
```

### 2.1. Двухслойная аутентификация (`publickey`-привратник → ASTP) и защита от активного зондирования
Внешняя SSH-аутентификация (`publickey`) **не заменяет ASTP**, а служит непроходимым для сканеров и ТСПУ порогом (anti-probing gate) до открытия любого SSH-канала:
* **Отказ от `auth_none` (100% поведение OpenSSH с `PasswordAuthentication no`):**
  * `RusshServerConfig` настроен с `methods = MethodSet::from(&[MethodKind::PublicKey][..])`, `auth_rejection_time_initial = Some(Duration::ZERO)` (мгновенный `USERAUTH_FAILURE` на стартовый `none`-зонд OpenSSH), `auth_rejection_time = 200ms` и `max_auth_attempts = 6` (аналог `MaxAuthTries 6`).
  * `AnetSshHandler::auth_none` всегда возвращает `Auth::Reject { proceed_with_methods: Some(MethodSet::PUBLICKEY), partial_success: false }`.
* **Детерминированный Ed25519-ключ привратника без жёстко вшитых солей:**
  * Если `ssh_auth_secret` задан и непуст (после `.trim()`): `seed = SHA256(server_pub_key_32B || ssh_auth_secret.as_bytes())`.
  * Если `ssh_auth_secret` не задан или пуст: `seed = SHA256(server_pub_key_32B)`.
  * Из `seed` детерминированно формируется Ed25519-пара `Ed25519Keypair::from_seed(&seed)`.
  * Клиент подписывает стандартный RFC 4252 `publickey`-запрос (`session_id` защищает от replay-атак).
  * Сервер при запуске вычисляет и хранит в памяти **только публичный ключ** `expected_client_pubkey` (приватный ключ привратника на сервере не хранится).
* **Защита от перебора/зонда ключей (`auth_publickey_offered` + `auth_publickey`):**
  * В `russh 0.65` метод `auth_publickey_offered` по умолчанию возвращает `Auth::Accept` (отправляя `SSH_MSG_USERAUTH_PK_OK` на любой ключ). В `AnetSshHandler` реализованы **оба** колбэка (`auth_publickey_offered` и `auth_publickey`), сверяющие `key_data() == expected_client_pubkey.key_data()`. Чужие ключи отклоняются немедленно без `PK_OK`, в точности как в реальном `sshd`.
* **Запрет интерактивного шелла и строгий фильтр `exec`:**
  * `shell_request` всегда отвечает `channel_failure` + `close` без демаскирующих баннеров.
  * `exec_request` сравнивает команду с `expected_exec_command` (`ssh_exec_command`, по умолчанию `"anet-vpn"`). При несовпадении возвращает стандартный код выхода `127`, `eof` и `close`.
* **Внутренний слой ASTP (`ASTP_AUTH_TIMEOUT = 30s`):**
  * Даже при компрометации `server_pub_key` доступ к VPN невозможен без персонального клиентского Ed25519-ключа и авторизации в `AuthProvider` на этапе ASTP Phase I–IV.

### 2.2. Однократная попытка рукопожатия на потоке (`authenticate_once`)
В отличие от UDP/QUIC, где потеря датаграммы компенсируется повторными попытками, для SSH используется `auth_handler.authenticate_once(&auth_channel)`:
* При отказе сервера или разрыве TCP/SSH-потока повторная отправка в закрытый поток не выполняется — клиент сразу переходит к failover на следующую ноду.
* Фрагментация `write_fragmented` **внутри** уже зашифрованного SSH-канала не применяется; вместо неё на уровне L4 TCP до шифрования работает `SshHandshakeFragStream` (см. раздел 5.3).

### 2.3. Плановая ротация сессии (`ssh_min_session_secs` .. `ssh_max_session_secs`)
Чтобы не держать одно долгоживущее TCP/SSH-соединение часами (что триггерит поведенческие детекторы ТСПУ), в `SshTransport` работает супервизор плановой ротации:
* По истечении случайного интервала `[ssh_min_session_secs..=ssh_max_session_secs]` (по умолчанию `480..1500` сек; `0` отключает ротацию) супервизор ставит `health_pause = true`, аккуратно останавливает пару `outbound`/`inbound` воркеров с сохранением `tunnel_reader`, `tunnel_writer` и `FrameReader`.
* После рандомизированной паузы (`350..1200` мс) клиент переподключается к тому же SSH-узлу с `AuthHandler::new_with_resume(..., Some(logical_session_id))`, сохраняя прежний туннельный IP/шлюз без сброса `TUN` и маршрутов.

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
В фазе передачи трафика оба конца (`send_to_server` / `receive_from_server` на клиенте и `bridge_crypto_stream_with_jitter` / `receive_from_client` на сервере) шифруют каждый IP-пакет сессионным ключом ASTP (`ChaCha20-Poly1305`) с выравниванием и оборачивают в 2-байтный фрейм длины:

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

* На приёмной стороне `FrameReader::read_next_packet` вычитывает фрейм и расшифровывает его **на месте без копирования** через `unwrap_packet_bytes_in_place(&cipher, encrypted)`.

---

## 4. Управление буферами, окнами SSH и коалесценцией

### 4.1. Параметры окна канала `russh` и `CRYPTO_COALESCE_BUDGET_BYTES`
На клиенте и сервере конфигурация `russh` задаётся идентичными константами:
* `SSH_CHANNEL_WINDOW_SIZE = 4 * 1024 * 1024` (**4 МиБ**) — окно управления потоком SSH-канала, позволяющее прокачивать сотни мегабит/с на линках с высоким RTT без остановки на `SSH_MSG_CHANNEL_WINDOW_ADJUST`.
* `SSH_MAX_PACKET_SIZE = 32 * 1024` (**32 КиБ**) — максимальный размер одного SSH-пакета (`SSH_MSG_CHANNEL_DATA`).
* `nodelay = true` — отключение алгоритма Нейгла на уровне TCP и `russh`.

**Критическая деталь (`CRYPTO_COALESCE_BUDGET_BYTES = 16 КБ`):**
Несколько исходящих IP-пакетов склеиваются в один буфер `BytesMut` перед вызовом `writer.write_all(&buf).await`. Бюджет коалесценции специально ограничен константой **`CRYPTO_COALESCE_BUDGET_BYTES = 16 * 1024` (16 КиБ)** (вместо 64 КиБ у чистого QUIC), чтобы:
1. Склеенный батч с учётом заголовков гарантированно помещался в `SSH_MAX_PACKET_SIZE (32 КиБ)` и не вызывал лишней фрагментации или перераспределений буфера `CryptoVec` внутри `russh`.
2. Принудительный `flush()` после каждого `write_all` не вызывается — отправка идёт естественно по мере наполнения фреймов, снижая количество системных вызовов.

### 4.2. Защита от переполнения очереди TUN на сервере и изолированный MTU
* В `anet-server/src/servers/ssh.rs` (`receive_from_client`) отправка расшифрованного пакета в TUN выполняется через неблокирующий `tun_tx.try_send(packet)`. При переполнении очереди (`TrySendError::Full`) пакет отбрасывается без блокировки чтения TCP/SSH-сокета.
* Сессии `SSH` всегда получают полный серверный `[network] mtu` (например, `1400`), не зависящий от `video_mtu_overhead` секции `[wrtc]`.

---

## 5. Маскировка отпечатков SSHv2 (Banner, HASSH, L4 Handshake Fragmentation)

### 5.1. Замена дефолтного баннера `SSH-2.0-russh_*` на `OpenSSH`
По умолчанию `russh` отправляет в первых открытых байтах TCP-потока `SSH-2.0-russh_0.65.0\r\n`, что мгновенно ловится сигнатурными правилами DPI/ТСПУ.

В клиенте, сервере и модуле `probe_nodes` идентификационная строка принудительно заменена на штатный баннер OpenSSH 10.6p2:
* **Баннер по умолчанию:** `SSH-2.0-OpenSSH_10.6p2` (`SshId::Standard`).
* **Кастомный баннер:** задаётся через `[server] ssh_banner` на сервере и `[transport] ssh_banner` / `[[servers]] ssh_banner` / `?banner=...` в DSN на клиенте. Префикс `SSH-2.0-` добавляется автоматически при его отсутствии.
* **Выбор порта:** при жёсткой фильтрации по матрице `Порт != Протокол` рекомендуется размещать SSH-транспорт на стандартном порту `22` (или настроить DNAT `:22 -> ssh_bind_to`).

### 5.2. Профиль `SSH_MSG_KEXINIT` под OpenSSH 10.x (HASSH / HASSH Server)
Стандартный `Preferred` в `russh 0.66.2` отправляет свой порядок алгоритмов (`diffie-hellman-group15/17-sha512`, `aes256-gcm` до `aes128-ctr`, `hmac-sha2-512` до `hmac-sha2-256`, ранний `zlib` и т.д.), по которому пассивный DPI вычисляет уникальный хэш **HASSH** и отличает `russh` от `OpenSSH` даже с подменённым баннером.

В `anet-common/src/ssh_stealth.rs` определены профили `openssh_preferred_client()` и `openssh_preferred_server()`, выровненные под штатный `ssh -G` OpenSSH 10.6p2 (используется поддерживаемое `russh 0.66.2` подмножество; неподдерживаемые `sntrup761x25519-sha512*` и UMAC опущены):
* **KEX:** `mlkem768x25519-sha256` (первым, по умолчанию), `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256`, `ecdh-sha2-nistp384`, `ecdh-sha2-nistp521`, `diffie-hellman-group-exchange-sha256`, `diffie-hellman-group16-sha512`, `diffie-hellman-group18-sha512`, `diffie-hellman-group14-sha256` + соответствующие клиентские/серверные расширения `ext-info-*` и `kex-strict-*-v00@openssh.com` (без `dh-group15/17` и legacy SHA-1 DH).
* **Host Key:** `ssh-ed25519`, `ecdsa-sha2-nistp256/384/521`, `sk-ssh-ed25519@openssh.com`, `sk-ecdsa-sha2-nistp256@openssh.com`, `rsa-sha2-512`, `rsa-sha2-256`, `ssh-mldsa44-ed25519` (без устаревшего SHA-1 `ssh-rsa`; сертификатные варианты не анонсируются).
* **Cipher:** `chacha20-poly1305@openssh.com`, `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`, `aes128-ctr`, `aes192-ctr`, `aes256-ctr`.
* **MAC:** `hmac-sha2-256-etm@openssh.com`, `hmac-sha2-512-etm@openssh.com`, `hmac-sha1-etm@openssh.com`, `hmac-sha2-256`, `hmac-sha2-512`, `hmac-sha1`.
* **Compression:** `none`, `zlib@openssh.com` (без раннего `zlib`).

### 5.3. L4 TCP-фрагментация стартового хендшейка (`SshHandshakeFragStream`)
Перед передачей `TcpStream` в `russh::client::connect_stream` и `russh::server::run_stream` сокет оборачивается в `SshHandshakeFragStream<TcpStream>` (`anet-common/src/ssh_stealth.rs`) с `TCP_NODELAY = true`:
* При `stealth.frag_enabled = false`: обёртка сразу создаётся в состоянии `Done` (прямой pass-through, 0 накладных расходов).
* При `stealth.frag_enabled = true`:
  1. Первая исходящая запись — идентификационный баннер `SSH-2.0-...\r\n` — разрезается на случайное число TCP-сегментов из диапазона `stealth.frag_chunks` (по умолчанию `"2..4"`) в случайных позициях с опциональной паузой `min_jitter_ns..=max_jitter_ns` (или yield между записями при `0`).
  2. Вторая исходящая открытая запись — бинарный пакет `SSH_MSG_KEXINIT` (тип `20` на байте `buf[5]`, общая длина `4 + u32::from_be_bytes(buf[0..4])`) — аналогично разрезается на `frag_chunks` случайных TCP-сегментов.
  3. Сразу после отправки последнего байта `SSH_MSG_KEXINIT` автомат необратимо переходит в состояние `Done` — дальнейший обмен ключами и весь VPN-трафик идут напрямую без какого-либо вмешательства.
* TCP-стек удалённой стороны (включая обычный OpenSSH и `russh`) прозрачно склеивает сегменты в единый байтовый поток; включать `frag_enabled = true` можно независимо на клиенте, на сервере или на обеих сторонах сразу.

---

## 6. Конфигурация

### 6.1. Настройка клиента (`client.toml`)
Приоритет разрешения SSH-параметров на клиенте: **query в DSN** (`?user=...&banner=...&secret=...&exec=...`) → поля конкретной ноды **`[[servers]]`** → глобальная секция **`[transport]`** → значения по умолчанию.

```toml
[transport]
ssh_user = "deploy"                                      # Глобальное имя пользователя SSH (по умолчанию "root")
ssh_banner = "SSH-2.0-OpenSSH_10.6p2"                   # Опциональный SSH-2.0 баннер клиента
ssh_auth_secret = ""                                     # Опциональный секрет publickey-привратника (пусто -> SHA256(server_pub_key))
ssh_exec_command = ""                                    # Опциональная команда exec (пусто -> "anet-vpn"; должна совпадать с сервером)

[[servers]]
name = "SSH Node"
# Можно переопределять параметры прямо в query DSN:
# dsn = "ssh://vpn.example.com:22?user=git&secret=mySecret&exec=git-upload-pack"
dsn = "ssh://vpn.example.com:22"                         # Если порт не указан (ssh://host), используется порт 22
ssh_user = "deploy"                                      # Переопределение пользователя SSH для этой ноды
# ssh_banner = "SSH-2.0-OpenSSH_10.6p2"
# ssh_auth_secret = ""                                   # Переопределение секрета publickey-привратника для этой ноды
# ssh_exec_command = ""                                  # Переопределение команды exec для этой ноды
ssh_min_session_secs = 480                               # Мин. время жизни SSH-сессии до плановой ротации (сек, 0 — отключить)
ssh_max_session_secs = 1500                              # Макс. время жизни SSH-сессии до плановой ротации (сек, 0 — отключить)
timeout_secs = 15
server_pub_key = "<BASE64_ED25519_PUBLIC_KEY>"

[stealth]
padding_step = 64                                        # Выравнивание каждого зашифрованного пакета внутри потока
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = true                                      # Включает L4 TCP-фрагментацию SSH-2.0 баннера и SSH_MSG_KEXINIT
frag_chunks = "2..4"                                     # Количество TCP-сегментов на каждое открытое стартовое сообщение
```

### 6.2. Настройка сервера (`server.toml`)
```toml
[server]
ssh_bind_to = "0.0.0.0:22"                               # Пустая строка "" отключает SSH-сервер (рекомендуется порт 22 или DNAT :22 -> :822)
ssh_host_key = "/etc/anet/ssh_host_ed25519_key"          # Путь к приватному ключу хоста OpenSSH (Ed25519 / ECDSA / RSA)
ssh_banner = "SSH-2.0-OpenSSH_10.6p2"                    # Строка идентификации SSH-сервера
ssh_auth_secret = ""                                     # Опциональный секрет publickey-привратника (должен совпадать с клиентом)
ssh_exec_command = ""                                    # Опциональная команда exec (пусто -> "anet-vpn"; должна совпадать с клиентом)

[crypto]
server_signing_key = "<BASE64_ED25519_PRIVATE_KEY>"

[stealth]
padding_step = 64
min_jitter_ns = 0
max_jitter_ns = 0
frag_enabled = false                                     # Опционально: true для TCP-фрагментации серверных Banner + KEXINIT
frag_chunks = "2..4"
```

### Генерация ключа хоста для сервера (если ключ отсутствует):
```bash
ssh-keygen -t ed25519 -f /etc/anet/ssh_host_ed25519_key -N ""
```

---

## 7. Проверка на проводе (`tcpdump`) и верификация анти-пробинга

Ниже приведены конкретные команды диагностики для проверки каждого режима SSH-транспорта на клиенте или сервере (замените `<SERVER_IP>` и `<SSH_PORT>`, например `822` или `22`, на ваши значения).

### 7.1. Базовый режим (`frag_enabled = false`): проверка баннера OpenSSH и HASSH `KEXINIT`
Снимаем первые 12 пакетов TCP-сессии с ASCII/Hex-дампом:
```bash
sudo tcpdump -nn -i any -X -c 12 "tcp port <SSH_PORT> and host <SERVER_IP>"
```
**Что должно быть в дампе:**
1. **3-way TCP handshake** (`[S]`, `[S.]`, `[.]`).
2. **Пакеты баннеров** (1 сегмент от клиента и 1 от сервера, длиной `24` байта для дефолтного баннера):
   ```text
   0x0000:  5353 482d 322e 302d 4f70 656e 5353 485f  SSH-2.0-OpenSSH_
   0x0010:  3130 2e36 7032 0d0a                     10.6p2..
   ```
   Строка **`russh` полностью отсутствует**.
3. **Пакеты `SSH_MSG_KEXINIT`** (открытые списки алгоритмов с типом `0x14` = `20` на 6-м байте TCP payload):
   * Первый KEX-алгоритм: `mlkem768x25519-sha256,curve25519-sha256,curve25519-sha256@libssh.org,...` (есть постквантовый `mlkem768x25519-sha256`, **нет** `dh-group15/17` и legacy SHA-1 DH).
   * Порядок шифров: `chacha20-poly1305@openssh.com,aes128-gcm@openssh.com,aes256-gcm@openssh.com,aes128-ctr,aes192-ctr,aes256-ctr`.
   * Порядок MAC: `hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com,hmac-sha1-etm@openssh.com,hmac-sha2-256,hmac-sha2-512,hmac-sha1`.
   * Сжатие: `none,zlib@openssh.com` (**нет** `zlib`).
4. **Дальше (`NEWKEYS` и далее):** весь трафик (`publickey`, `exec`, ASTP, IP-пакеты) полностью зашифрован на уровне SSH — в дампе не должно быть ни `ssh_exec_command`, ни `anet-vpn`, ни читаемого ASCII.

### 7.2. Режим `stealth.frag_enabled = true` (`frag_chunks = "2..4"`): проверка TCP-фрагментации хендшейка
Снимаем только пакеты с ненулевой полезной нагрузкой (`PSH`/data), чтобы увидеть реальные размеры TCP-сегментов:
```bash
sudo tcpdump -nn -i any -X -c 16 "tcp port <SSH_PORT> and host <SERVER_IP> and (tcp[13] & 0x18) != 0 and ((ip[2:2] - ((ip[0]&0xf)<<2) - ((tcp[12]&0xf0)>>2)) > 0)"
```
**Что должно быть в дампе (на стороне с `frag_enabled = true`):**
1. **Баннер `SSH-2.0-OpenSSH_10.6p2\r\n` (24 байта)** приходит **2–4 отдельными TCP-сегментами** случайной длины (например, `8`, `9`, `7` байт):
   ```text
   Out IP <CLIENT>.xxxxx > <SERVER>.<PORT>: Flags [P.], seq 1:9,   length 8  -> "SSH-2.0-"
   Out IP <CLIENT>.xxxxx > <SERVER>.<PORT>: Flags [P.], seq 9:18,  length 9  -> "OpenSSH_1"
   Out IP <CLIENT>.xxxxx > <SERVER>.<PORT>: Flags [P.], seq 18:25, length 7  -> "0.6p2\r\n"
   ```
2. **Пакет `SSH_MSG_KEXINIT` (~700–900 байт)** также разрезан на **2–4 отдельных TCP-сегмента** случайной длины (например, `184`, `341`, `267` байт), причём первый сегмент начинается с 4-байтной длины + `padding_len` + `0x14`.
3. **Все последующие пакеты** (`KEX_ECDH_INIT`, `NEWKEYS`, шифрованный трафик) идут **цельными сегментами без фрагментации** — `SshHandshakeFragStream` перешёл в `Done` (zero-overhead).

> Совет: при `min_jitter_ns = 0` ядро Linux на очень быстром loopback может иногда склеить два смежных сегмента в драйвере; на реальном сетевом интерфейсе с `TCP_NODELAY = true` или при `min_jitter_ns = 1000000` (1 мс) сегментация гарантированно видна в каждом пакете `tcpdump`.

### 7.3. Проверка `publickey`-привратника и имитации реального OpenSSH (анти-пробинг)
Проверяем реакцию сервера на попытки активного зондирования стандартным клиентом `ssh`:

1. **Зонд `auth_none` (как делают сканеры и первый запрос OpenSSH):**
   ```bash
   ssh -vvv -p <SSH_PORT> -o PreferredAuthentications=none -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@<SERVER_IP>
   ```
   **Ожидаемый результат:**
   * В логе `-vvv`: `Authentications that can continue: publickey`
   * Итог: `root@<SERVER_IP>: Permission denied (publickey).` (код возврата `255`).
   * В логах `anet-server`: **никакого** открытия канала, `exec` или ASTP.

2. **Зонд с чужим Ed25519-ключом (проверка `auth_publickey_offered` — отсутствие ложного `PK_OK`):**
   ```bash
   ssh-keygen -t ed25519 -f /tmp/fake_probe_key -N "" -q
   ssh -vvv -p <SSH_PORT> -i /tmp/fake_probe_key -o IdentitiesOnly=yes -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null root@<SERVER_IP>
   rm -f /tmp/fake_probe_key /tmp/fake_probe_key.pub
   ```
   **Ожидаемый результат:**
   * В логе `-vvv` **НЕ ДОЛЖНО быть** строки `Server accepts key: /tmp/fake_probe_key` (это подтверждает, что `auth_publickey_offered` отклонил ключ до проверки подписи, как настоящий `sshd`).
   * Итог: `Permission denied (publickey).`

3. **Проверка `ssh_auth_secret` и `ssh_exec_command`:**
   * Установите на сервере и клиенте одинаковые `ssh_auth_secret = "custom-gate-secret"` и `ssh_exec_command = "git-upload-pack"` (или передайте на клиенте через DSN: `ssh://<SERVER_IP>:<SSH_PORT>?secret=custom-gate-secret&exec=git-upload-pack`).
   * В логе клиента должно появиться:
     `[SSH] Publickey gate accepted; opening VPN exec channel` -> `[SSH] Exec channel accepted by server; channel stream opened` -> `[SSH] ASTP authenticated; assigned IP ...`.
   * Если намеренно изменить `ssh_auth_secret` на клиенте — клиент сразу получит ошибку:
     `SSH publickey gate authentication was rejected (check server_pub_key / ssh_auth_secret)`.
   * Если намеренно изменить `ssh_exec_command` только на клиенте — сервер закроет канал со статусом `127` до начала ASTP.

### 7.4. Отличить системный OpenSSH от ANet SSH на production-сервере (`ssh_bind_to = ""`)

При выключенном `ssh_bind_to` ANet не открывает SSH-листенер, а административный TCP-порт может обслуживать системный `sshd`:

```bash
grep -nE '^ssh_bind_to' /opt/anet/server.toml
ss -lntp | grep -E ':822 |:22 '
grep -nE '^Port |^ListenAddress' /etc/ssh/sshd_config /etc/ssh/sshd_config.d/* 2>/dev/null
ssh -vvv -p <SSH_PORT> -o BatchMode=yes -o IdentitiesOnly=yes -i ~/.ssh/id_rsa root@<SERVER_IP> true 2>&1 | \
  grep -E 'Remote protocol version|kex: algorithm|host key algorithm|cipher'
```

**Признаки:**
- Системный OpenSSH отдаёт баннер версии ОС (например, `SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`), KEX `mlkem768x25519-sha256`, host key `ssh-ed25519`, cipher `chacha20-poly1305@openssh.com`; в `ss` процесс `sshd`, в конфиге `Port <SSH_PORT>`.
- ANet SSH при включённом `ssh_bind_to` должен отдавать `SSH-2.0-OpenSSH_10.6p2` (или `[stealth].ssh_banner`) и профильный порядок `KEXINIT` (§7.1–7.2); в `ss` процесс `anet-server`, в логах `[SSH] Listening on <bind>`.
- Если `ssh_bind_to = ""`, ANet SSH на проводе отсутствует; для живой проверки нужен временный порт/стенд (и, при необходимости, временная подмена бинарника на актуальную сборку `dev/dtls`) с обязательным бэкапом и возвратом исходных `/opt/anet/server.toml` и `/opt/anet/anet-server`.

> **Живая проверка 27.12.2026 на `NL` (`<NL_NEW_IP>`):**
> - **Исходное состояние production:** `ssh_bind_to = ""`, в логах после перезапуска нет `[SSH] Listening`; TCP `822` обслуживал системный `sshd` (`OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`, `Port 822`), а не ANet-профиль `OpenSSH 10.6p2`. Временный listening-сокет ANet поднимался на свободном порту `22` (`ssh_bind_to = "0.0.0.0:22"`), системный `sshd` на `822` не затрагивался.
> - **Стенд и возврат:** `/opt/anet/server.toml` и `/opt/anet/anet-server` забэкаплены (`*.bak-ssh-test-*`). Исходный production-бинарник был старой сборки с баннером `SSH-2.0-OpenSSH_9.6p1 Ubuntu-3ubuntu13.5`, поэтому на время проверки на путь `/opt/anet/anet-server` положена сборка `dev/dtls` (`cc22edd`, musl release), в конфиге изменена только строка `ssh_bind_to`. После теста оба исходных файла возвращены (SHA-256 совпали с бэкапами), `anet-vpn.service` перезапущен: active, UDP `4915`, TCP `8080/8081` и системный `sshd` на `822` на месте, TCP `22` больше не слушается, `[SSH] Listening` в логах отсутствует.
> - **Клиент и wire-проверка:** изолированный клиент в `pasta --config-net` (`anet-nl-test`, `route_for = ["<PROBE_IP>/32"]`, `ssh_user = "hanyuu"`, `ssh_banner = "SSH-2.0-OpenSSH_10.6p2"`, `frag_enabled = true`, `frag_chunks = "2..4"`) подключился к `ssh://<NL_NEW_IP>:22`. В снятом на проводе pcap (сырой файл только в `/tmp/opencode`, не в git):
>   - обе стороны отдали баннер `SSH-2.0-OpenSSH_10.6p2`;
>   - клиентский баннер (24 Б) пришёл 3 TCP-сегментами `13+6+5` Б, клиентский `SSH_MSG_KEXINIT` (1048 Б) — 2 сегментами `335+713` Б; серверный `SSH_MSG_KEXINIT` (896 Б) — 2 сегментами `165+731` Б (первый сегмент `189` Б включал баннер `24` Б и первые `165` Б `KEXINIT`), т.е. `frag_chunks = "2..4"` реально разбивает стартовые открытые сообщения;
>   - профильный порядок `KEXINIT`: `mlkem768x25519-sha256` первым, далее `curve25519-sha256`, `curve25519-sha256@libssh.org`, `ecdh-sha2-nistp256/384/521`, DH group-exchange/16/18/14, `ext-info-c/s`, `kex-strict-c/s-v00@openssh.com`; первый cipher `chacha20-poly1305@openssh.com`, затем `aes128-gcm@openssh.com`, `aes256-gcm@openssh.com`, `aes128/192/256-ctr`; первый MAC `hmac-sha2-256-etm@openssh.com`, затем `hmac-sha2-512-etm@openssh.com`, `hmac-sha1-etm@openssh.com`, `hmac-sha2-256/512`, `hmac-sha1`; compression `none,zlib@openssh.com`; серверный host-key список `rsa-sha2-512,rsa-sha2-256` (использован RSA host key из `ssh_host_key`), клиент предлагал Ed25519/ECDSA/SK/RSA/`ssh-mldsa44-ed25519`;
>   - `tshark` распознал гибридный KEX `mlkem768x25519-sha256`; `publickey`-привратник принят, `exec`-канал открыт, ASTP прошёл hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, выдан `<TEST_VPN_IP>`, `Tunnel UP`, запрос через туннель к `<PROBE_IP>` вернул `HTTP 301` (167 Б); сервер зафиксировал `[SSH] Listening on 0.0.0.0:22 (auth: publickey gate, handshake_frag: true)`, `[SSH] ASTP authenticated for <CLIENT_IP>:<PORT>; assigned IP <TEST_VPN_IP>` и `[Registry] Finalized client <TEST_VPN_IP>`. После остановки тестового клиента сервер удалил `<TEST_VPN_IP>`; тестовые процессы/netns удалены, production-маршруты не изменялись.
