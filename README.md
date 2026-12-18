# zaret-tg-youtube-insta

Android-приложение на базе `VpnService` + нативного ядра на **Rust** для одновременной маршрутизации **YouTube**, **Discord**, **Instagram** и **Telegram**.

## Как распределяется трафик

| Сервис | Режим работы |
| --- | --- |
| **YouTube** | Локальный DPI bypass (сегментация TLS ClientHello + разделение внутри SNI) |
| **Discord** | Локальный DPI bypass (TCP/TLS) |
| **Instagram** | Внешний upstream-прокси **SOCKS5 / HTTP CONNECT** (настраивается в приложении; есть опциональный резерв через DPI bypass) |
| **Telegram** | По умолчанию исключён из VPN (split tunneling), чтобы `tg-ws-proxy-android` мог работать одновременно |

## Структура репозитория

- `rust-core/` — нативный движок маршрутизации на Rust (`libnetrouter.so`):
  - `src/config.rs` — JSON-конфигурация DPI, upstream-прокси и правил маршрутизации
  - `src/tls_sni.rs` — парсер SNI из TLS ClientHello и `Host:` из HTTP
  - `src/router.rs` — маршрутизация по доменам (пресеты YouTube / Discord / Instagram + пользовательские правила)
  - `src/dpi.rs` — TCP-сегментация пакетов (`TCP_NODELAY`)
  - `src/upstream.rs` — клиенты SOCKS5 (RFC 1928/1929) и HTTP CONNECT
  - `src/socks_server.rs` — локальный SOCKS5-сервер с SNI-сниффингом для IP-подключений
  - `src/state.rs` — статистика, кольцевой буфер логов, `VpnService.protect(fd)` callback
  - `src/lib.rs` — C ABI экспорты под JNA
- `app/` — Android-клиент на Kotlin / Jetpack Compose (Material 3):
  - `RouterVpnService.kt` — `VpnService` с TUN-интерфейсом, split tunneling по пакетам и foreground-уведомлением
  - `NativeRouter.kt` — JNA-обёртка над `libnetrouter.so`
  - `SettingsStore.kt` — хранение настроек и сборка JSON-конфига для Rust
  - `MainActivity.kt` — интерфейс из 4 вкладок (**Главная**, **Прокси**, **Сервисы**, **Логи**)
- `.github/workflows/build-apk.yml` — автоматическое тестирование Rust и сборка готовых APK через GitHub Actions

## Сборка APK онлайн (GitHub Actions)

1. Откройте вкладку **Actions** в этом репозитории.
2. Сборка запускается автоматически при `push` в ветку `main` (либо вручную через **Run workflow**).
3. После завершения скачайте архив `zaret-tg-youtube-insta-apks` из блока **Artifacts**.
4. Внутри находятся готовые к установке APK (`arm64` и `universal`, подписанные debug-ключом).

## Локальные тесты Rust-ядра

```bash
cd rust-core
cargo test
```

## Локальная сборка APK

Требуются JDK 17, Android SDK 35, Android NDK r27c, `cargo-ndk` и Rust targets (`aarch64-linux-android`, `armv7-linux-androideabi`):

```bash
cd rust-core
cargo ndk -t arm64-v8a -t armeabi-v7a -o ../app/src/main/jniLibs build --release
cd ..
gradle assembleArm64Debug assembleUniversalDebug
```

## Ограничения текущей версии (v0.1.0)

- `RouterVpnService` создаёт TUN-интерфейс, настраивает split tunneling, защищает исходящие сокеты через `VpnService.protect(fd)` и запускает локальный SOCKS5-сервер на `127.0.0.1:10808`.
- Для пересылки сырых IP-пакетов из TUN `ParcelFileDescriptor` в `127.0.0.1:10808` (и поддержки UDP для голосовых каналов Discord) на следующем этапе необходимо подключить `tun2socks`-мост (например, `hev-socks5-tunnel` или `badvpn-tun2socks`).
- Для стабильной работы Instagram нужен собственный upstream SOCKS5/HTTP-прокси.
