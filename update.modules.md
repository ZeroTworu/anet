# План обновления зависимостей ANet (`update.modules.md`)

> **Статус (25.12.2026): Шаги 1–3 выполнены.**
> - Шаг 1 (`base64 0.22.1` → `0.23.1`, `anet-common` на `{ workspace = true }`) — `@5fb9c2e`.
> - Шаг 2 (`russh 0.65.0` → `0.66.2`, `default-features` сохранены) — `@33b2d53`.
> - Шаг 3 (7-крейтовая крипто-связка + `aes-gcm`/`aead` в workspace, `anet-common`/`anet-server` на `{ workspace = true }`) — `@b7c0886`; доводка под `hybrid-array` — `@075f2ad` (`(&*tag_bytes).try_into()` в `anet-common/src/encryption.rs`) и `@480cde9` (`hex_encode` для SHA-256 ETag в `anet-auth/src/api/compiled_rules.rs`).
> - Сопутствующие тесты crypto/auth — `@d5e627f`, `@9bafdc1`, `@3579de0`, `@4da7ece`, `@9846f5b`; в `@671ff30` патч-крейты исключены из корневого workspace для standalone-тестов `rtc-dtls`.

> **Важно (правило для разработчика и LLM-агентов):**
> - Этот файл — рабочий план и техническая спецификация. С 26.12.2026 версионируется в git (решение пользователя; ранее был исключён из коммитов).
> - Все версии, фичи и места использования в этом документе сверены с репозиторием `ZeroTworu/anet` и метаданными `crates.io` (декабрь 2026).
> - В `webrtc`/`rtc` и локальные патчи (`patches/rtc-turn`, `patches/reqwest-boring`) в рамках этого плана **не лезем**. При обновлении `Cargo.lock` обязательно учитывать CI-команду `cargo update -p rtc-turn -p reqwest-boring` (см. `.github/workflows/build-components.yaml`).
> - Перед выполнением шагов проверить актуальное состояние `Cargo.toml` в своей ветке (локальный слепок может отличаться версиями `webrtc`/`rtc`/`netdev`/`tokio-tungstenite`, но набор и версии целевых крейтов ниже совпадают).

---

## 1. Целевой список обновлений

| Крейт | Текущая версия | Целевая версия | Группа | MSRV |
|---|---:|---:|---|---|
| `base64` | `0.22.1` (+ хардкод в `anet-common`) | `0.23.1` | Шаг 1 (изолированный) | 1.71 |
| `russh` | `0.65.0` | `0.66.2` | Шаг 2 (изолированный) | **1.89** |
| `sha2` | `0.10.9` (+ `"0.10"` в `anet-server`) | `0.11.3` | Шаг 3 (крипто-связка) | 1.88 |
| `x25519-dalek` | `2.0.1` (`["static_secrets"]`) | `3.0.0` | Шаг 3 (крипто-связка) | 1.85 |
| `ed25519-dalek` | `2.1.1` (`["std", "rand_core"]`) | `3.0.0` (`["alloc", "rand_core"]`) | Шаг 3 (крипто-связка) | 1.85 |
| `rand` | `0.8` (`["std"]`) | `0.10.5` | Шаг 3 (крипто-связка) | 1.85 |
| `aead` | `0.5.2` (`["getrandom"]`, только в `anet-common`) | `0.6.1` (`["getrandom"]`) | Шаг 3 (крипто-связка) | 1.85 |
| `aes-gcm` | `0.10.3` (только в `anet-common`) | `0.11.1` | Шаг 3 (крипто-связка) | 1.85 |
| `chacha20poly1305` | `0.10.1` | `0.11.0` | Шаг 3 (крипто-связка) | 1.85 |

**Минимальная версия Rust для сборки после обновления:** `>= 1.89` (требование `russh 0.66.2`). В CI везде используется `toolchain: "stable"`, локальный тулчейн тоже должен быть не ниже 1.89.

---

## 2. Ключевые архитектурные рассуждения (почему именно так)

### 2.1. Почему Шаг 3 нужно делать атомарно, а не по одному крейту
Зависимости в Шаге 3 жёстко связаны общими трейтами и типами (`rand_core`, `digest`, `signature`, `aead`, `hybrid-array`):

1. `rand 0.10.5` реэкспортирует `rand_core ^0.10.0` (и `getrandom ^0.4.0`).
2. `x25519-dalek 3.0.0` требует `rand_core ^0.10` (`curve25519-dalek ^5.0.0`).
3. `ed25519-dalek 3.0.0` требует `sha2 ^0.11`, `curve25519-dalek ^5.0.0`, `signature ^3`, опционально `rand_core ^0.10`.
4. `sha2 0.11.3` переехал на `digest ^0.11` (с `hybrid-array` вместо `generic-array 0.14`).
5. `aead 0.6.1` (`features = ["getrandom"]`) переехал на `crypto-common 0.2` (`hybrid-array`) и `rand_core ^0.10` (`common/rand_core`).
6. `chacha20poly1305 0.11.0` и `aes-gcm 0.11.1` оба требуют `aead ^0.6` и `cipher ^0.5`.

**Следствие:**
- Если обновить только `rand` до `0.10`, отвалятся `x25519-dalek 2.0` и `ed25519-dalek 2.1` (они ждут `rand_core 0.6` из `rand 0.8`).
- Если обновить только `ed25519-dalek 3.0`, он потребует `rand_core 0.10` и `sha2 0.11`.
- Если обновить только `chacha20poly1305 0.11`, он потребует `aead 0.6`, а `anet-common` одновременно тянет `aead 0.5.2` и `aes-gcm 0.10.3`.

Поэтому вся крипто-связка Шага 3 обновляется **одним согласованным этапом**.

### 2.2. Схлопывание крипто-дубликатов в `Cargo.lock`
До обновления `russh 0.65.0` внутри себя **уже** сидел на новой ветке (`rand ^0.10`, `rand_core ^0.10`, `sha2 ^0.11`, `ed25519-dalek ^3`, `curve25519-dalek ^5`, `getrandom ^0.4`), в то время как сам `anet` сидел на старой (`rand 0.8`, `sha2 0.10`, `ed25519-dalek 2.1`, `x25519-dalek 2.0`).
Шаг 3 (`@b7c0886`) убрал двойную криптографию между `russh` и крейтами `anet-*`: ветки `rand 0.10` / `rand_core 0.10` / `sha2 0.11` / `ed25519-dalek 3` / `curve25519-dalek 5` унифицированы по всему дереву. В `Cargo.lock` остатки старых версий допустимы только как транзитивные зависимости внешних крейтов (`webrtc`/`rtc` и др.).

### 2.3. Чистка захардкоженных версий в подкрейтах (выполнено)
До обновления в `Cargo.toml` подкрейтов были обходы `[workspace.dependencies]`:
- `anet-common/Cargo.toml`:
  - `aes-gcm = "0.10.3"` (нет в `[workspace.dependencies]`)
  - `aead = { version = "0.5.2", features = ["getrandom"] }` (нет в `[workspace.dependencies]`)
  - `base64 = "0.22.1"` (хотя в корне `base64` уже объявлен в `[workspace.dependencies]`)
- `anet-server/Cargo.toml`:
  - `sha2 = "0.10"` (хотя в корне `sha2` уже объявлен в `[workspace.dependencies]`)

В `@5fb9c2e` и `@b7c0886` `aes-gcm` и `aead` вынесены в корневой `[workspace.dependencies]`, а в `anet-common/Cargo.toml` и `anet-server/Cargo.toml` все перечисленные зависимости переведены на `{ workspace = true }`.

### 2.4. Что НЕ обновлять в этой задаче
- **`russh 0.67.x`** — пропускаем сознательно (см. п. 3.2).
- **`webrtc` / `rtc` / `patches/rtc-turn`** — отдельная ветка задач (стабильность под `iperf3` и `SendError` при смерти `PeerConnectionDriver`).
- **Криптопровайдер `russh` (`aws-lc-rs` -> `ring`)** — не менять одновременно с бампами версий, чтобы не смешивать риски C-линковки на musl/Windows/Android.

---

## 3. Пошаговый план миграции

### Шаг 1. Обновление `base64`: `0.22.1` -> `0.23.1` — выполнено в `@5fb9c2e`

**Зачем отдельно:** API для `Engine`, `prelude::*`, `STANDARD`, `URL_SAFE_NO_PAD` не ломается; заодно `patches/reqwest-boring/Cargo.toml` уже использует `base64 = "0.23"` — версии сойдутся в одну `0.23.1`.

**Изменения в манифестах:**
1. `Cargo.toml` (`[workspace.dependencies]`):
   ```toml
   base64 = "0.23.1"
   ```
2. `anet-common/Cargo.toml`:
   Заменить `base64 = "0.22.1"` на:
   ```toml
   base64 = { workspace = true }
   ```

**Что изменилось в `base64 0.23.1` (риски):**
- Добавлены SIMD-движки за default-on фичей `simd-unsafe` (`AVX2` на `x86_64`, `NEON` на `aarch64` с runtime-детектом и fallback на `GeneralPurpose`). Для desktop/server/Android NDK это безопасно; при нестандартной cross/`no_std`-сборке иметь в виду `default-features = false, features = ["std"]`.
- `DecodeError::InvalidLastSymbol` уточняет вывод декодированного символа (если в тестах матчится точная строка ошибки — проверить `cargo test`).
- В `0.23.1` исправлена сборка тестов на non-SIMD архитектурах.

**Проверка Шага 1:**
```bash
cargo update -p base64
cargo test --package anet-common --package anet-filter-core --package anet-client-core --package anet-client-cli --package anet-server --package anet-auth --package anet-keygen --package anet-ebpf-common
```

---

### Шаг 2. Обновление `russh`: `0.65.0` -> `0.66.2` — выполнено в `@33b2d53`

**Почему именно `0.66.2`, а не `0.67.1`:**
- В `0.65.1..0.65.4` закрыты security-баги:
  - `GHSA-7qgr-cjxw-6vjf` (принятие `CHANNEL_OPEN_CONFIRMATION`/`FAILURE` для неожиданных каналов),
  - `GHSA-m6v5-wqxv-mffh` (вызовы `Handler` после `channel_close`),
  - `GHSA-ppq4-8rhp-9xrq` (неограниченный рост очереди `Reply`),
  - `GHSA-66vf-xq4p-pg7q` (несоответствие алгоритма host key/signature согласованному `Preferred::key`),
  - `GHSA-9264-jvgf-6w2f` (вызов `kex_done` до верификации host key),
  - `GHSA-xm3f-jwj9-3x8m` (инъекция аргументов в `ProxyCommand` в `russh-config`).
- В `0.66.0..0.66.2` опциональные алгоритмы вынесены в crate features, `russh` перестал включать `tokio/rt-multi-thread`, исправлена проверка конца zlib-потока внутри пакета (`#855`), а `0.66.2` перешёл с `ssh-key = "=0.7.0-rc.11"` на стабильный `ssh-key = "^0.7"` и `ssh-encoding = "^0.4.1"`.
- В `0.67.1` есть крупные поведенческие breaking changes:
  - refill receive window только по мере чтения `Channel` (риск stall при изменении логики чтения),
  - изменение семантики `channel_buffer_size`,
  - `client::Handler::check_server_key` вызывается только на первом KEX, на rekey добавлен `check_server_key_rekey`,
  - новый лимит `max_channels` (default 1024),
  - отказ от `server_channel_open_*` по умолчанию.
  Это нужно выносить в отдельную задачу с живым тестированием SSH-туннеля.

**Изменение в манифесте:**
- `Cargo.toml`:
  ```toml
  russh = "0.66.2"
  ```

**Что проверить в коде (места использования `russh`):**
1. `anet-common/src/ssh_stealth.rs`:
   - `use russh::keys::ssh_key::private::Ed25519Keypair;`
   - `use russh::keys::{Algorithm, EcdsaCurve, HashAlg, PrivateKey, PublicKey};`
   - `use russh::{cipher, compression, kex, mac, Preferred};`
   - `OPENSSH_CLIENT_KEX_ORDER` / `OPENSSH_SERVER_KEX_ORDER` используют `ECDH_SHA2_NISTP*`, `DH_GEX_SHA256`, `DH_G14/16/18_SHA*`, шифры AES-GCM/CTR/CBC, MAC HMAC-SHA1/SHA2. В `russh 0.66.2` `default` features включают `cipher-aes-cbc`, `cipher-aes-ctr`, `cipher-aes-gcm`, `kex-dh`, `kex-ecdh`, `kex-mlkem`, `kex-mlkem-nistp`, `key-ecdsa`, `key-mldsa`, `key-rsa`, `key-encryption`, `hash-sha1`. **НЕ отключать `default-features` у `russh`**, иначе константы в `ssh_stealth.rs` пропадут.
2. `anet-common/src/probe_nodes.rs`:
   - `russh::client::{connect_stream, Config, Handler}`, `russh::keys::{PrivateKeyWithHashAlg, PublicKeyOrCertificate}`, `russh::{Disconnect, Error, SshId}`.
3. `anet-client-core/src/transport/ssh.rs`:
   - `russh::client::{connect_stream, Config as RusshClientConfig, Handle as RusshHandle, Handler}`, `PrivateKeyWithHashAlg`, `PublicKeyOrCertificate`, `SshId`.
   - В `Cargo.toml` у `tokio` задано `features = ["full"]`, поэтому удаление `rt-multi-thread` из `russh 0.66.0` нас не заденет.
4. `anet-server/src/servers/ssh.rs`:
   - `russh::keys::{load_secret_key, PublicKey}`, `russh::server::{run_stream, Auth, ChannelOpenHandle, Config as RusshServerConfig, Handler, Msg, PublicKeyOffer, Session, VerifiedPublicKey}`, `russh::{Channel, ChannelId, MethodKind, MethodSet, SshId}`.

**На что обратить внимание при кросс-сборке:**
- `russh 0.66.2` (как и `0.65.0`) по умолчанию включает фичу `aws-lc-rs`. Проверить `x86_64-unknown-linux-musl`, Windows и Android NDK сборки.

**Проверка Шага 2:**
```bash
cargo update -p russh
cargo test --package anet-common --package anet-client-core --package anet-server
```

---

### Шаг 3. Атомарная миграция крипто-связки — выполнено в `@b7c0886` (+ фиксы `@075f2ad`, `@480cde9`)

Затрагивает 7 крейтов: `rand`, `sha2`, `x25519-dalek`, `ed25519-dalek`, `aead`, `aes-gcm`, `chacha20poly1305`.

#### 3.1. Правки `Cargo.toml`

1. `Cargo.toml` (`[workspace.dependencies]`):
   ```toml
   rand = "0.10.5"
   chacha20poly1305 = "0.11.0"
   aes-gcm = "0.11.1"
   aead = { version = "0.6.1", features = ["getrandom"] }
   x25519-dalek = { version = "3.0.0", features = ["static_secrets"] }
   ed25519-dalek = { version = "3.0.0", features = ["alloc", "rand_core"] }
   sha2 = "0.11.3"
   ```
   > **Критическая ловушка:** в `ed25519-dalek 3.0.0` **нет фичи `"std"`** (доступны `alloc`, `rand_core`, `pkcs8`, `pem`, `digest`, `fast`, `zeroize`, `batch`, `serde`, `hazmat`, `legacy_compatibility`). Если оставить `"std"`, Cargo сразу упадёт на этапе резолва.
   > У `rand 0.10.5` в `default` features уже входят `["std", "std_rng", "sys_rng", "thread_rng"]`.

2. `anet-common/Cargo.toml`:
   ```toml
   aes-gcm = { workspace = true }
   aead = { workspace = true }
   ```
   (вместо `"0.10.3"` и `"0.5.2"`).

3. `anet-server/Cargo.toml`:
   ```toml
   sha2 = { workspace = true }
   ```
   (вместо `"0.10"`).

---

#### 3.2. Breaking changes и точные рецепты миграции в коде

##### A) `rand 0.8` -> `0.10.5` (включая изменения `0.9` и `0.10`)

Основные изменения API:
1. **`rand::thread_rng()` удалён -> `rand::rng()`** (возвращает `ThreadRng`, реализующий `Rng + CryptoRng + RngExt`).
2. **`rand::rngs::OsRng` переименован в `rand::rngs::SysRng`** (экспорт из `getrandom::SysRng`).
   - **Важно:** `SysRng` реализует `TryRng + TryCryptoRng`, но **НЕ реализует `Rng`/`RngExt`/`CryptoRng`** напрямую (`try_fill_bytes` возвращает `Result<(), SysError>`).
   - Для infallibly `Rng` / `RngExt` / `CryptoRng`:
     - Прямой системный CSPRNG:
       ```rust
       use rand::rand_core::UnwrapErr;
       use rand::rngs::SysRng;
       let mut rng = UnwrapErr(SysRng); // impl Rng + CryptoRng + RngExt
       ```
       Либо разовое заполнение байтов: `SysRng.try_fill_bytes(&mut buf).expect("SysRng failed")` (с `use rand::TryRng;`).
     - Быстрый поточный CSPRNG (`ChaCha12`, засеянный из `SysRng`): `rand::rng()` (или свободные функции `rand::random::<T>()`, `rand::random_range(lo..=hi)`, `rand::random_bool(p)`, `rand::fill(&mut buf)`).
   - **Рекомендация по безопасности и производительности для ANet:**
     - В крипто-критичных местах (генерация ключей Ed25519/X25519, криптографические nonce/префиксы/токены: `auth_handler.rs`, `auth.rs`, `probe_nodes.rs`, `utils.rs`, `anet-auth/*`, `anet-keygen/src/main.rs`, `updater.rs`, `servers/vnc.rs`) использовать `UnwrapErr(SysRng)` или `SysRng.try_fill_bytes(...)`.
     - В стелс-таймингах, паддингах, фрагментации и генерации имён (`handshake_fragmentation.rs`, `ssh_stealth.rs`, `udp_finalmask.rs`, `config.rs`, `websocket.rs`, `ahttp.rs`, `boring_tls.rs`, `padding_utils.rs`, `http_help.rs`, `wrtc/*`) заменять `OsRng` / `thread_rng()` на `rand::rng()` или `rand::random_range(...)` — это криптостойкий `ChaCha12`, но без сисколла на каждый пакет.
3. **Переименование трейтов и методов:**
   - Старый `rand::Rng` -> **`rand::RngExt`** (`.random()`, `.random_range()`, `.random_bool()`, `.fill()`).
   - Старый `rand::RngCore` -> **`rand::Rng`** (`.next_u32()`, `.next_u64()`, `.fill_bytes()`).
   - `rng.r#gen::<T>()` / `rng.gen::<T>()` -> **`rng.random::<T>()`** (не конфликтует с ключевым словом `gen` в Rust 2024).
   - `rng.gen_range(a..=b)` -> **`rng.random_range(a..=b)`**.
   - `rng.gen_bool(p)` -> **`rng.random_bool(p)`**.
4. **`StdRng::from_entropy()` удалён -> `rand::make_rng::<StdRng>()`** (встроен в `rand 0.10`; альтернатива — `StdRng::from_rng(&mut UnwrapErr(SysRng))`).
   - Проверено: `StdRng` в коде **не клонируется** — удаление `Clone` у `StdRng` в `0.10.0` нас не ломает.
   - `StdRng::seed_from_u64(...)` в тестах остаётся в `SeedableRng`.
5. **Непрямой импорт `chacha20poly1305::aead::rand_core::RngCore` в `anet-server/src/utils.rs:3`:**
   - Удалить и импортировать напрямую `use rand::{Rng, TryRng};` + `use rand::rngs::SysRng;` (или `UnwrapErr(SysRng)`).

**Полный список файлов для правки под `rand 0.10.5`:**
- `anet-auth/src/api/api.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/api/user_auth.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/crypto.rs` (`OsRng`, `RngCore`)
- `anet-auth/src/keygen.rs` (`OsRng`, `SigningKey::generate`)
- `anet-client-core/src/auth.rs` (`OsRng`, `Rng`, `RngCore`, `gen_range`, `StaticSecret::random_from_rng`)
- `anet-client-core/src/config.rs` (`OsRng.gen_range`)
- `anet-client-core/src/transport/ahttp.rs:165` (`rand::rngs::OsRng.gen_range`)
- `anet-client-core/src/transport/imap.rs` (`OsRng`, `RngCore`)
- `anet-client-core/src/transport/quic.rs` (`OsRng`, `Rng`)
- `anet-client-core/src/transport/ssh.rs` (`OsRng`, `StdRng::from_entropy`, `Rng`, `SeedableRng`)
- `anet-client-core/src/transport/vnc.rs` (`OsRng`, `StdRng::from_entropy`, `Rng`, `SeedableRng`)
- `anet-client-core/src/transport/websocket.rs` (`rand::rngs::OsRng.gen_range`, `.r#gen()`)
- `anet-client-core/src/transport/wrtc.rs` (`rand::random` — ок, проверить импорты)
- `anet-client-core/src/updater.rs` (`OsRng.fill_bytes`)
- `anet-common/src/boring_tls.rs` (`thread_rng().gen_range`)
- `anet-common/src/handshake_fragmentation.rs` (`OsRng.gen_range`)
- `anet-common/src/http_help.rs` (`thread_rng()`, `r#gen()`)
- `anet-common/src/imap_conn.rs` (`thread_rng().fill_bytes`, `RngCore`)
- `anet-common/src/jitter.rs` (`StdRng::from_entropy()`, `gen_range`)
- `anet-common/src/padding_utils.rs` (`thread_rng()`, `gen_range`)
- `anet-common/src/probe_nodes.rs` (`thread_rng().fill_bytes`, `OsRng.fill_bytes`, `StaticSecret::random_from_rng(OsRng)`)
- `anet-common/src/ssh_stealth.rs` (`OsRng.gen_range`)
- `anet-common/src/udp_finalmask.rs` (`OsRng.{fill_bytes, gen_range, gen_bool, next_u32}`)
- `anet-common/src/vnc.rs` (`Rng`, `gen_range`; тесты `StdRng::seed_from_u64` — ок)
- `anet-common/src/wrtc/colibri.rs`, `peer.rs` (`rand::random()` — ок)
- `anet-common/src/wrtc/providers/ktalk.rs` (`thread_rng()`, `gen_range`)
- `anet-common/src/wrtc/stealth.rs` (`thread_rng()`, `gen_range`, `fill`)
- `anet-common/src/wrtc/xmpp.rs` (`thread_rng()`, `r#gen()`, `rand::random()`)
- `anet-keygen/src/main.rs` (`OsRng`, `SigningKey::generate`)
- `anet-server/src/auth_handler.rs` (`OsRng.fill_bytes`, `StaticSecret::random_from_rng`, тесты `SigningKey::generate(&mut OsRng)`)
- `anet-server/src/config.rs` (`OsRng.gen_range`)
- `anet-server/src/servers/vnc.rs` (`OsRng.fill_bytes`, `StdRng::from_entropy()`, `gen_range`)
- `anet-server/src/servers/websocket.rs` (`OsRng.r#gen`)
- `anet-server/src/utils.rs` (`thread_rng()`, `OsRng`, `chacha20poly1305::aead::rand_core::RngCore`)

---

##### B) `x25519-dalek`: `2.0.1` -> `3.0.0`

**Изменения API (проверено по `x25519-dalek-3.0.0/src/x25519.rs`):**
- `StaticSecret::random_from_rng` изменил сигнатуру:
  - Было (`2.0.1`): `pub fn random_from_rng<T: RngCore + CryptoRng>(mut csprng: T) -> Self` (по значению).
  - Стало (`3.0.0`): `pub fn random_from_rng<R: CryptoRng + ?Sized>(csprng: &mut R) -> Self` (по **`&mut R`**, и `CryptoRng` из `rand_core 0.10`, поэтому голый `SysRng` без `UnwrapErr` не пройдёт).
- Также в `3.0.0` появился `StaticSecret::random()` при включении фичи `"getrandom"` у `x25519-dalek` (внутри сам использует `SysRng`).

**Как менять в коде (`StaticSecret::random_from_rng(OsRng)`):**
- Вариант 1: `StaticSecret::random_from_rng(&mut UnwrapErr(SysRng))` (или `&mut rand::rng()` в тестах).
- Вариант 2: включить `x25519-dalek = { version = "3.0.0", features = ["static_secrets", "getrandom"] }` и вызывать `StaticSecret::random()`.

**Затронутые файлы:**
- `anet-server/src/auth_handler.rs:468`
- `anet-client-core/src/auth.rs:253`
- `anet-client-core/src/auth.rs:730` (тест)
- `anet-common/src/probe_nodes.rs:394`

---

##### C) `ed25519-dalek`: `2.1.1` -> `3.0.0`

**Изменения API (проверено по `ed25519-dalek-3.0.0/src/signing.rs`):**
- `SigningKey::generate<R: CryptoRng + ?Sized>(csprng: &mut R) -> SigningKey` (из `rand_core 0.10`).
- `SigningKey::from_bytes`, `to_bytes`, `verifying_key`, `VerifyingKey::from_bytes`, `to_bytes`, `Signature::from_bytes`, `sign`, `verify` — сохраняются (в `anet-common/src/crypto_utils.rs` `signature.try_into()?` уже даёт `[u8; 64]`).
- `SigningKey::generate(&mut OsRng)` заменить на `SigningKey::generate(&mut UnwrapErr(SysRng))` (в тестах можно `&mut rand::rng()`).

**Затронутые файлы:**
- `anet-keygen/src/main.rs:27`
- `anet-auth/src/keygen.rs:13-14`
- `anet-server/src/auth_handler.rs` (тесты: строки 105, 106, 173, 174, 225, 226)
- Проверить компиляцией без изменений: `anet-common/src/crypto_utils.rs`, `anet-common/src/wrtc/colibri.rs`, `anet-client-core/src/auth.rs`, `anet-client-core/src/client.rs`, `anet-keygen/src/check_key.rs`, `anet-server/src/server.rs`, `anet-server/src/servers/imap.rs`, `anet-server/src/servers/wrtc.rs`.

---

##### D) `aead 0.6.1` + `aes-gcm 0.11.1` + `chacha20poly1305 0.11.0` + `sha2 0.11.3`

**Изменения API (проверено по `aead 0.6.1` и `hybrid-array`):**
1. Вся линейка переехала с `generic-array 0.14` на **`hybrid-array`** (`Array<u8, N>`).
2. В `hybrid-array` метод `Array::from_slice` **помечен `#[deprecated]`** (рекомендуется `TryFrom`!).
3. **Затронутый файл:** практически один — `anet-common/src/encryption.rs`:
   - `let key_generic: &Key<CryptoAlgorithm> = key.try_into().expect(...);` — продолжит работать через `TryFrom<&[u8]>`.
   - Заменить `Nonce::<CryptoAlgorithm>::from_slice(nonce_bytes)` на `TryInto`:
     ```rust
     let nonce: &Nonce<CryptoAlgorithm> = nonce_bytes
         .try_into()
         .map_err(|_| EncryptionError::EncryptionFailed)?; // или DecryptionFailed в decrypt*
     ```
     (В `header_protection_mask`: `(&sample_tag[4..16]).try_into().expect("12-byte nonce")`).
   - Заменить `Tag::<CryptoAlgorithm>::from_slice(tag_bytes)` на:
     ```rust
     let tag: &Tag<CryptoAlgorithm> = tag_bytes
         .try_into()
         .map_err(|_| EncryptionError::DecryptionFailed)?;
     ```
   - Импорт `use aes_gcm::Key;` в `anet-common/src/encryption.rs:2` можно оставить (если `aes-gcm` остаётся ради возможного переключения `CryptoAlgorithm = Aes256Gcm`) или брать `Key` напрямую из `aead::Key` / `chacha20poly1305::Key`.
4. `sha2 0.11.3`:
   - `Sha256::new()`, `.update(...)`, `.finalize()` возвращают `Array<u8, U32>`, у которого сохраняется `.into() -> [u8; 32]` и индексация `&hash[..16]` (`Deref<Target = [u8]>`). Перекомпиляция затронутых файлов должна пройти без правок кода, но проверить warnings от `hybrid-array`.

---

## 4. Итоговый чеклист верификации после каждого шага и в конце

1. **Проверить дубликаты зависимостей** (особенно `rand`, `rand_core`, `sha2`, `ed25519-dalek`, `curve25519-dalek`, `aead`, `getrandom`):
   ```bash
   cargo tree -d -p anet-server -p anet-client-core -p anet-common
   ```
   Убедиться, что крейты `anet-*` больше не сидят на старой ветке (`rand 0.8` / `sha2 0.10` / `ed25519-dalek 2`). Остатки допустимы только от внешних транзитивных зависимостей (если их ещё тянут `webrtc`/`rtc` и др.).

2. **Прогнать полный набор тестов и сборок из CI (`.github/workflows/build-components.yaml`):**
   ```bash
   cargo update -p rtc-turn -p reqwest-boring
   cargo test --package anet-common --package anet-filter-core --package anet-client-core --package anet-client-cli --package anet-server --package anet-auth --package anet-keygen --package anet-ebpf-common
   cargo check --workspace --exclude anet-ebpf
   ```
   *(Если окружение позволяет — дополнительно проверить feature-флаги: `--package anet-client-cli --features per-app`, `--package anet-client-gui --features per-app`.)*

3. **Проверить чистоту перед коммитом:**
   ```bash
   git status
   ```
   - Файл `update.modules.md` **НЕ должен** попадать в индекс / коммит.
   - В `patches/rtc-turn` и `patches/reqwest-boring` не должно быть нежелательных правок.
   - Коммитить по шагам (1 — `base64`, 2 — `russh`, 3 — крипто-связка), чтобы при любой регрессии легко откатиться точечно.

---

## 5. Фактический результат выполнения (25.12.2026)

- **Шаги 1–3 закоммичены раздельно:** `@5fb9c2e` (`base64 0.23.1`), `@33b2d53` (`russh 0.66.2`), `@b7c0886` (7-крейтовая крипто-связка + чистка хардкодов). Коммиты шагов не содержат `Cargo.lock`: актуальный обновлённый `Cargo.lock` находится в рабочем дереве.
- **Фиксы компиляции после миграции:** `@075f2ad` (`anet-common/src/encryption.rs` — reborrow `(&*tag_bytes)` для `TryFrom` в `hybrid-array`), `@480cde9` (`anet-auth/src/api/compiled_rules.rs` — SHA-256 ETag через `hex_encode`).
- **Сопутствующие тесты crypto/auth:** `@d5e627f` (baseline unit/e2e для `anet-auth`, `anet-keygen`, `anet-common`, `anet-client-core`, `anet-server`), `@9bafdc1` (transient deny при пустом `auth_servers`), `@3579de0` (HTTP `AuthProvider`, socket/stream-каналы, replay/resume-hijack и конкурентные хендшейки, jitter-мост), `@4da7ece` (reassembly 2-байтных UDP-фрагментов в DTLS loopback), `@9846f5b` (удалены нерабочий HTTP `AuthProvider` mock и избыточный UDP/DTLS loopback-тест).
- **CI/патчи:** `@671ff30` — `patches/h2`, `patches/reqwest-boring`, `patches/rtc-dtls`, `patches/rtc-turn` исключены из корневого workspace (`exclude = [...]`) для standalone-тестов `rtc-dtls`.

### Дополнение 26.12.2026: `webrtc`/`rtc` `0.22.0-alpha.2`, DTLS 1.3 + `X25519MLKEM768` и живой захват Chrome 159 (ветка `dev/dtls`, рабочее дерево)

- **Миграция WRTC:** `Cargo.toml`/`Cargo.lock` и `anet-common/src/wrtc/peer.rs` переведены на `webrtc`/`rtc`/`rtc-dtls`/`rtc-turn` `0.22.0-alpha.2` (коммит `f9d22b8` + незакоммиченные правки рабочего дерева). Локальный SNI-фикс перенесён в `patches/rtc-dtls`; `patches/rtc-turn` сохраняет `ANET_RTC_TURN_PATCHED`, `addrs()`, пропуск non-public `CreatePermission`, обработку `437` и повтор `ChannelBind` после таймаута (в тесте исправлены адреса на публичные `198.51.100.0/24`, иначе локальный фильтр их пропускает).
- **DTLS 1.3 / PQC:** `rtc-dtls 0.22` включает DTLS 1.3 с fallback на 1.2 и `X25519MLKEM768`; в `webrtc::SettingEngineBuilder` доступны `with_dtls_version_range` и `with_dtls_named_curves`; статистика `tls_version` различает `FEFC`/`FEFD`.
- **Тесты/сборка:** `patches/rtc-dtls` — `347` unit + интеграционные (`certificate_chains` 4, `client_flight_verified_once` 2, `completed_handshake` 2, `crypto_only_in_rtc_crypto` 3, `dtls12_wire` 7, `dtls13` 3, `retransmission_timer` 11, `rsa_pss` 2, `srtp_profile_selection` 2; `openssl_dtls13` 5 ignored); `patches/rtc-turn` — `176+1 passed`; `cargo test -p anet-common wrtc` — `11 passed`; `cargo check --workspace --exclude anet-ebpf --all-targets` — успешно.
- **Живой захват Chrome `159.0.8154.112`** (обезличенный отчёт `contrib/docs/chrome159_live_capture.ru.md`, профиль WS — в `contrib/docs/wss.ru.md`):
  - TLS 1.3 + `TLS_AES_256_GCM_SHA384 (0x1302)` + `X25519MLKEM768` (key_share 1120 байт), `ALPS 0x44cd`, `compress_certificate 0x001b` (Brotli), `ech_grease 0xfe0d`, `pre_shared_key` на одном `h2`-потоке; JA4 `t13d1517h2_8daaf6152771_cb7bf5808d99`.
  - H2: client SETTINGS `1:65536, 2:0, 4:6291456, 6:262144`, pseudo-header order `m,a,s,p`, **0 кадров RFC 7540 `PRIORITY`** (только RFC 9218 `priority`, значения вариативны), 2 клиентских `PING` со счётчиком, `GOAWAY NO_ERROR`.
  - DTLS: Chrome предложил `DTLS 1.3 (0xfefc)` + 1.2 и `X25519MLKEM768` + `x25519`, сервер выбрал **DTLS 1.2 + `x25519`** + `0xc02b` (fallback подтверждён; для DTLS 1.3 нужен отдельный локальный WebRTC-тест).
  - WS: HTTP/1.1 Upgrade поверх TLS `http/1.1`, `permessage-deflate; client_max_window_bits`, без клиентских Ping, Pong ~0.1 мс, Close `1001`, subprotocol `xmpp`.
- **Не закрыто/требует решения:** `trust_anchors 0xca34` (Chrome шлёт len 186, в ANet по умолчанию выключен), `mldsa44:mldsa65:mldsa87` в `CHROME_SIGALGS`, вариативный `priority` вместо фиксированного `"u=1, i"`, живая проверка DTLS 1.3 на peer с поддержкой 1.3; Firefox 162 (сверен 27.12.2026, отчёт `contrib/docs/firefox162_live_capture.ru.md`) — `delegated_credentials 0x0022`, `record_size_limit 0x001c`, `te: trailers` и контекстный `h2_headers_order`; Safari 27.2 — желательное направление, но недоступно для съёма (нет macOS/iOS — «достать его негде»). Сырые pcap/keylog/netlog в git не добавляются.

### Дополнение 26.12.2026: закрытие QUIC/SSH (PQC) и статус VNC (ветка `dev/dtls`, рабочее дерево)

- **QUIC (`rustls`/`quinn` → `aws-lc-rs`):** в корневом `Cargo.toml` `rustls` переведён на `default-features = false` + `aws_lc_rs`, `std`, `tls12`, `logging`, `prefer-post-quantum`; `quinn` — на `rustls-aws-lc-rs`; `anet-common/Cargo.toml` — `tokio-rustls` на `aws_lc_rs`. В `anet-server/src/main.rs`, `anet-client-core/src/vpn.rs`, `anet-client-core/src/transport/quic.rs` и `anet-server/src/servers/quic.rs` провайдер `rustls::crypto::aws_lc_rs::default_provider()` задаётся явно, чтобы не зависеть от feature-унификации и дать `X25519MLKEM768` в TLS 1.3 QUIC. Генерация серверных `quic_cert`/`quic_key` в `contrib/docs/anet.ru.md` переведена на **ECDSA P-384** (`secp384r1`) с альтернативой **RSA-3072**. Проверено: `cargo check --workspace --exclude anet-ebpf --all-targets` (glibc) — успешно; `ring` в `anet-server` остаётся через `rtc-crypto`/`webrtc`, а в workspace фичу `ring` у `rustls` дополнительно включает `sqlx` (`anet-auth`), поэтому явный провайдер критичен.
  - **Риск линковки:** `aws-lc-sys` и `boring-sys` (BoringSSL) присутствуют в одном бинарнике. Проверено сборкой `cargo build --release -p anet-server -p anet-client-cli` (glibc) и `cargo build --release -p anet-server -p anet-client-cli --target x86_64-unknown-linux-musl` — обе успешно, конфликта линковки нет.
- **SSH-мимикрия (OpenSSH 10.6p2):** `anet-common/src/ssh_stealth.rs` переведён на профиль OpenSSH 10.6p2: `mlkem768x25519-sha256` первым, `curve25519-sha256*`, `ecdh-sha2-nistp256/384/521`, `dh-group-exchange-sha256`/`group16/18-sha512`/`group14-sha256`, cipher `chacha20-poly1305@openssh.com`, `aes128/256-gcm@openssh.com`, `aes128/192/256-ctr`, MAC `hmac-sha2-256/512-etm`, `hmac-sha1-etm`, `hmac-sha2-256/512`, `hmac-sha1`, host keys Ed25519/ECDSA P-256/384/521/SK/RSA SHA-2/`ssh-mldsa44-ed25519`, compression `none,zlib@openssh.com`; неподдерживаемые `russh 0.66.2` `sntrup761x25519-sha512*` и UMAC опущены. `DEFAULT_SSH_BANNER = "SSH-2.0-OpenSSH_10.6p2"`, шаблоны `contrib/client_template.toml`/`contrib/config/*.toml` и `contrib/docs/ssh.ru.md` синхронизированы. Тест `openssh_preferred_matches_openssh10_profile` и `cargo test -p anet-common --lib` (108 passed) проходят.
- **VNC:** отдельная доработка не требуется — транспорт подтверждён на локальной VM 26.12.2026 в режимах `hybrid_only` + PSK и `auto` без PSK (ping в обе стороны, 0% loss; см. `roadmap.ru.md` §Local VM tests).

### Дополнение 26.12.2026: живая проверка WRTC на новом IP NL

- Пользователь сменил IP `NL` на `<NL_NEW_IP>:822` (`<NL_HOST>`); `anet-vpn.service` active. Сервер не перезапускался и не изменялся; production-клиент и его маршруты не затрагивались.
- Исходящая доступность Контура с нового IP восстановилась (TLS-хосты Контура и `<KTALK_HOST>:443` отвечают; DNS `<KTALK_HOST> → <KTALK_XMPP_IP>`), внешняя блокировка §19.3 `wrtc.bugs.md` была привязана к старому IP.
- Live WRTC `media_video` в изолированном `pasta --config-net` netns (`anet-nl-test`, `route_for`, bind-mount `/etc/resolv.conf`): XMPP WS `HTTP 101`, MUC join, `PeerConnection Connected`, входящий/исходящий video SSRC получены, ASTP hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, выдан `<TEST_VPN_IP>`, `Tunnel UP`, `curl http_code=200 size_download=12288` (`traffic_rc=0`). Тестовые процессы и интерфейс очищены, production-маршруты на месте.
- Получен валидный непрерывный unfiltered whole-session дамп (`/tmp/opencode/client-live/whole-dumps/wrtc/`): `pcap 201 647 Б`, `txt 890 076 Б`, `707 packets captured`, `0 dropped`; в pcap только адреса тестовой сессии, включая JVB-медиа (UDP `10003`). Старый невалидный WRTC-дамп и промежуточные артефакты заменены/удалены; валидные `whole-dumps/{wss,ahttp}` сохранены без изменений. Подробности — `wrtc.bugs.md` §19.4.
- QUIC на новом IP проверен 27.12.2026: `/opt/anet/server.toml` уже содержит `quic_bind_to = "<NL_NEW_IP>:4915"` (сервис перезапущен 26.12.2026 15:32 UTC до теста), `anet-server` слушает UDP `4915`. Тестовый клиент в изолированном `pasta --config-net` (`anet-nl-test`, `route_for`, `udp_mask = "rtp_vp8"`, `max_mtu = 1400`) прошёл гибридный хендшейк `X25519 + ML-KEM-768 + HKDF-SHA256`: `[QUIC] Connection established`, `QUIC MTU initial 1351`, `Tunnel UP`, выдан `<TEST_VPN_IP>`; сервер зафиксировал `QUIC Connected. Routed IP: <TEST_VPN_IP>` и `Finalized client <TEST_VPN_IP>`. Запрос через туннель к `<PROBE_IP>` вернул `HTTP 301` (167 Б). Тестовый процесс и netns удалены, production-маршруты не менялись. Сырой pcap QUIC на физическом интерфейсе не снимался: хост-сокеты `pasta` ушли через существующий production-маршрут `anet-client`, и сервер видел источник `<PROD_VPN_IP>`; wire-отпечаток `X25519MLKEM768` подтверждается логом handshake/сборкой `aws-lc-rs`, а не pcap.
- SSH на новом IP (27.12.2026): исходно `ssh_bind_to = ""` — ANet SSH выключен, TCP `822` обслуживает системный `/usr/sbin/sshd` (`Port 822`, баннер `SSH-2.0-OpenSSH_10.2p1 Ubuntu-2ubuntu3.8`, KEX `mlkem768x25519-sha256`, host key `ssh-ed25519`, cipher `chacha20-poly1305@openssh.com`, вход по `publickey`). Для живой проверки с бэкапом `/opt/anet/server.toml` и `/opt/anet/anet-server` временно включён `ssh_bind_to = "0.0.0.0:22"` и положена сборка `dev/dtls` (`cc22edd`, musl release; исходный production-бинарник отдавал старый `OpenSSH_9.6p1`); изолированный клиент в `pasta --config-net` (`anet-nl-test`, `ssh_banner = "SSH-2.0-OpenSSH_10.6p2"`, `frag_enabled = true`, `frag_chunks = "2..4"`) прошёл баннер `OpenSSH 10.6p2`, `KEXINIT` с первым `mlkem768x25519-sha256` / `chacha20-poly1305@openssh.com` / `hmac-sha2-256-etm@openssh.com`, L4-фрагментацию баннера/`KEXINIT` (2–4 TCP-сегмента), `publickey`-привратник, `exec`-канал, ASTP hybrid v1 `X25519 + ML-KEM-768 + HKDF-SHA256`, выдан `<TEST_VPN_IP>`, `Tunnel UP`, `HTTP 301` (167 Б) через туннель к `<PROBE_IP>`; сервер зафиксировал `[SSH] Listening on 0.0.0.0:22`, `ASTP authenticated` и `Finalized client <TEST_VPN_IP>`. После теста исходные `/opt/anet/server.toml` (`ssh_bind_to = ""`) и `/opt/anet/anet-server` восстановлены, сервис перезапущен (UDP `4915`, TCP `8080/8081`, `sshd` на `822`, TCP `22` не слушается), production-маршруты на месте; подробности — `contrib/docs/ssh.ru.md` §7.4.
