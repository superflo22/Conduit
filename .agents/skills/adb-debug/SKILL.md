# Android Full Flavor Device Debugging

Use this skill when installing and debugging Conduit on a physical Android device with `adb`, especially for the `full` flavor.

## Preconditions

- Run commands from the repository root.
- Use `nix develop -c ...` for Flutter, Java, Gradle, and Android tooling.
- Confirm the device is attached and authorized:

```sh
nix develop -c adb devices -l
```

The Pixel 7 used during setup appeared as model `Pixel_7`, product/device `panther`.

## Flavor Choice

Default to the `full` flavor for local device debugging.

- Flavor: `full`
- Debug APK task: `assembleFullDebug`
- Package ID: `com.gwitko.conduit.full`
- Main activity: `com.gwitko.conduit.MainActivity`
- APK path: `build/app/outputs/flutter-apk/app-full-debug.apk`

The `play` flavor uses package ID `com.gwitko.conduit` and disables full-storage behavior. Do not switch to `play` unless explicitly requested.

## Build

```sh
nix develop -c flutter build apk --debug --flavor full
```

Expected successful output includes:

```text
Built build/app/outputs/flutter-apk/app-full-debug.apk
```

## Install

```sh
nix develop -c adb install -r build/app/outputs/flutter-apk/app-full-debug.apk
```

Expected successful output includes:

```text
Performing Streamed Install
Success
```

## Launch

Launch with the package manager so Android resolves the launcher activity:

```sh
nix develop -c adb shell monkey -p com.gwitko.conduit.full -c android.intent.category.LAUNCHER 1
```

If an explicit component is needed, use:

```sh
nix develop -c adb shell am start -n com.gwitko.conduit.full/com.gwitko.conduit.MainActivity
```

## Debug Logs

Clear logs before launch when investigating startup failures:

```sh
nix develop -c adb logcat -c
```

Then capture relevant logs after launch:

```sh
nix develop -c adb logcat -d --pid=$(nix develop -c adb shell pidof com.gwitko.conduit.full | tr -d '\r')
```

If the process exits too quickly for `pidof`, capture crash and Flutter-related lines instead:

```sh
nix develop -c adb logcat -d | rg 'com\.gwitko\.conduit\.full|AndroidRuntime|FATAL EXCEPTION|Flutter|Dart|conduit'
```

## Verification Checklist

1. `nix develop -c adb devices -l` shows an authorized device.
2. `nix develop -c flutter build apk --debug --flavor full` exits 0.
3. `nix develop -c adb install -r build/app/outputs/flutter-apk/app-full-debug.apk` prints `Success`.
4. The app launches as `com.gwitko.conduit.full`.
5. `adb logcat` shows no startup crash or fatal exception.

## Notes

- A bare `flutter` command may not exist on `PATH`; prefer `nix develop -c flutter ...`.
- The project's `android/local.properties` may point at a cached Flutter SDK, but the Nix shell is the intended reproducible route.
- The worktree may be dirty with unrelated changes. Do not revert or modify unrelated files while debugging device installs.
