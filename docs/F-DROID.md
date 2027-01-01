# RoadShield — F-Droid / IzzyOnDroid / Obtainium (P2.11)

## Что уже подготовлено в репозитории

- `LICENSE` — MIT (обязательное условие для F-Droid; совместимо с MIT-сайдкаром `usque`).
- `fastlane/metadata/android/en-US/`:
  - `title.txt`, `short_description.txt`, `full_description.txt`;
  - `changelogs/35.txt` (versionCode 35 / 3.1.0);
  - `images/phoneScreenshots/1.png`, `2.png` (рендеры Roborazzi — см. P1.8).
- `scripts/build-libbox.sh` и `scripts/build-usque-android.sh` — сборка обеих нативных
  зависимостей (`libbox.aar`, `libusque.so`) из исходного кода (Linux/macOS/CI), без
  использования закоммиченных бинарников.
- Рецепт для `fdroiddata`: `docs/fdroiddata/com.roadshield.app.yml`.
- Подпись: release APK подписывается production-keystore (GitHub Secrets) в
  `.github/workflows/release.yml`; для F-Droid APK пересобирается и подписывается F-Droid.

## Как добавить в F-Droid

1. Опубликовать репозиторий как FOSS (репозиторий должен быть публичным — сейчас
   `thodstein/roadshield` приватный; приватность блокирует F-Droid и Obtainium без токена).
2. Сделать форк `https://gitlab.com/fdroid/fdroiddata`, скопировать туда
   `docs/fdroiddata/com.roadshield.app.yml` в `metadata/com.roadshield.app.yml`.
3. Создать MR «New App: com.roadshield.app». Buildserver должен иметь:
   - Go 1.27.5 (`go version`), `golang.org/x/mobile` ставится скриптом;
   - Android SDK с `platforms;android-36`, `build-tools;36.0.0` и NDK `30.0.16248370`
     (`ANDROID_NDK_HOME`);
   - JDK 21;
   - сеть до `github.com` (patch-репозиторий `hb5588973/sing-box-ext-build`,
     `hb5588973/wireguard-go-awg`, `Diniboy1123/usque` v5.0.0).
4. `prebuild` рецепта собирает `app/src/main/jniLibs/arm64-v8a/libusque.so` и
   `app/libs/libbox.aar` из исходников, после чего `assembleRelease` собирает APK.
5. После приёма MR обновления версий идут через `UpdateCheckMode: Tags`
   (теги вида `vX.Y.Z`) и `AutoUpdateMode: Version`.

## IzzyOnDroid и Obtainium

- **IzzyOnDroid** принимает уже подписанные APK из GitHub Releases: достаточно
  добавить приложение через issue в `izzysoft/izzyondroid` (репозиторий должен быть
  публичным; APK — подписанный `roadshield-release.apk`).
- **Obtainium** работает с публичными GitHub Releases без дополнительной настройки:
  Add App → URL `https://github.com/thodstein/roadshield` → выбирать
  `roadshield-release.apk` (field `apkUrl` в зеркале обновлений указывает на тот же файл).

## Проверка метаданных локально

```powershell
node scripts/gen-ui-translations.mjs --check
node scripts/vpn-gates.mjs
node scripts/check-android-platform-apis.mjs
```

Changelog `fastlane/metadata/android/en-US/changelogs/35.txt` соответствует versionCode 35;
при выпуске следующей версии добавить файл `<versionCode>.txt` и обновить рецепт.
