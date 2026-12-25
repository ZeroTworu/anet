# ANet: Сеть Друзей

![Language](https://img.shields.io/badge/rust-1.98%2B-orange)
![Protocol](https://img.shields.io/badge/protocol-ASTP_v0.6-blue)
<p>
<img src="./anet-webui/public/anet-logo.png" height="80" />
<img src="./anet-webui/public/ai-powered.png" height="120" />
</p>

**ANet** — это инструмент для организации приватного, защищенного информационного пространства между близкими людьми. Мы строим цифровые мосты там, где обычные пути недоступны.

Это не сервис. Это технология для связи тех, кто доверяет друг другу.

## Особенности

В основе проекта лежит собственный транспортный протокол **ASTP (ANet Secure Transport Protocol)**, разработанный с фокусом на:

*   **Приватность:** Полное сквозное шифрование (ChaCha20Poly1305 / X25519).
*   **Устойчивость:** Стабильная работа в сетях с высокими потерями пакетов и нестабильным соединением.
*   **Мимикрия:** Транспортный уровень неотличим от случайного шума (High-entropy UDP stream).
*   **Кроссплатформенность:** Клиенты для Linux, Windows и Android.

## Структура проекта

Проект написан на Rust и разделен на модули:

*   `anet-auth` — Узел координации.
*   `anet-server` — Сам сервер (может работать без `anet-auth`).
*   `anet-client-core` — Непосредственно клиент.
*   `anet-client-cli` — Консольный клиент для Linux/Headless систем.
*   `anet-client-gui` — Графический клиент (Windows/Linux) с минималистичным интерфейсом.
*   `anet-mobile` — Библиотека и JNI-биндинги для Android.
*   `anet-common` — Реализация протокола ASTP и криптографии.
*   `anet-keygen` — Утилита для генерации ключей доступа.
*   `anet-webui` — Админ панель.

Как мог накидал: [Документацию](./contrib/docs/anet.ru.md)

А это уже полностью нейронка: [AUTH HTTP API](./contrib/docs/http.api.ru.md)

## Сборка

Требуется установленный Rust (cargo).

```bash
# Сборка всех компонентов
make all

# Сборка статичных бинарников с musl
make musl

# Сборка библиотеки для Android
make mob

# Сборка под macOS
# Build macOS CLI client
make macos

# Build macOS GUI client
make macos-gui

# Build universal macOS binaries (Intel + Apple Silicon)
make macos-universal

# Генерация сертификата для QUIC
make cert
```
[Android src](https://github.com/ZeroTworu/anet-android)

[TG Channel](https://t.me/anet_org)

[Donate](https://dalink.to/anet_project)

Тут некто [Lisenblsh](https://github.com/Lisenblsh) завернул всё это в docker - [anet-docker](https://github.com/Lisenblsh/anet-docker)

Лично я не проверял, но с первого взгляда выглядит нормально.

**WARNINING!**

Это не мой друг-знакомый, так что "на свой страх и риск", обсуждение [тут](https://github.com/ZeroTworu/anet/issues/36).

## Скриншоты интерфейса


### Desktop Windows Application
<p align="center">
<img src=".assets/desktop-1.png" height="380" alt="Интерфейс отключен" />
<img src=".assets/desktop-2.png" height="380" alt="Процесс подключения" />
<img src=".assets/desktop-3.png" height="380" alt="Успешное соединение" />
<img src=".assets/desktop-4.png" height="380" alt="Управление приложениями" />
<img src=".assets/desktop-5.png" height="380" alt="Обновления" />
<img src=".assets/desktop-6.png" height="380" alt="Управление настройками" />
<img src=".assets/desktop-7.png" height="380" alt="Выбор ноды" />
<img src=".assets/desktop-7.png" height="380" alt="Исключение адресов из туннелирования" />
</p>


### Mobile Android Application
<p align="center">
<img src=".assets/mobile_1.png" height="380" alt="Базовое окно" />
<img src=".assets/mobile_4.png" height="380" alt="Процесс соединения" />
<img src=".assets/mobile_5.png" height="380" alt="Успешное соединение" />
<img src=".assets/mobile_3.png" height="380" alt="Окно выбора приложений для туннелирования" />
<img src=".assets/mobile_2.png" height="380" alt="Окно обновления" />
<img src=".assets/mobile_6.png" height="380" alt="Выбор ноды" />
<img src=".assets/mobile_7.png" height="380" alt="Выбор конфига" />
<img src=".assets/mobile_8.png" height="380" alt="Редактирование конфига" />
<img src=".assets/mobile_9.png" height="380" alt="Удаление конфига" />

</p>


### Web Admin
<p align="center">
<img src=".assets/web_admin_1.png" height="380" />
<img src=".assets/web_admin_2.png" height="380" a />
<img src=".assets/web_admin_3.png" height="380" alt="Успешное соединение" />
<img src=".assets/web_admin_4.png" height="380"  />
<img src=".assets/web_admin_5.png" height="380" />
</p>