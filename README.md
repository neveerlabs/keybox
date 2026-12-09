# Keybox

Keybox is a local-first desktop passkey vault for Linux and Windows. Vault data
is kept in a single encrypted `.vault` file; the app has no cloud dependency.

## Architecture

- Flutter/Dart provides the compact desktop UI, tray integration, lifecycle,
  auto-lock, import/export, and vault management.
- The vault service stores accounts and passkeys in an authenticated encrypted
  payload. Native C uses libsodium for Argon2id key derivation, AES-256-GCM,
  and secure memory clearing; key material stays out of Dart.
- On Linux, a native CTAP2 engine exposes the authenticator through `/dev/uhid`
  and uses OpenSSL for ES256 keys and signatures.
- Windows currently provides the desktop vault application. A Windows
  virtual-authenticator driver or WebAuthn bridge is not included.

## Linux

Install Flutter with Linux desktop support, then install the native build
dependencies (Debian/Ubuntu):

```sh
sudo apt update
sudo apt install clang cmake ninja-build pkg-config libgtk-3-dev \
  libsodium-dev libssl-dev libdbus-1-dev
flutter config --enable-linux-desktop
flutter pub get
flutter run -d linux
```

To use the Linux virtual authenticator, allow your user to access `/dev/uhid`.
The following creates a system group and a udev rule; log out and back in after
adding your user to the group:

```sh
getent group keybox >/dev/null || sudo groupadd --system keybox
sudo usermod -aG keybox "$USER"
echo 'KERNEL=="uhid", GROUP="keybox", MODE="0660"' | \
  sudo tee /etc/udev/rules.d/70-keybox-uhid.rules
sudo modprobe uhid
sudo udevadm control --reload-rules
sudo udevadm trigger --sysname-match=uhid
```

## Windows

Install the Flutter Windows desktop prerequisites, including Visual Studio
2022 with the **Desktop development with C++** workload, CMake, and vcpkg.
Set `VCPKG_ROOT` to the vcpkg installation directory; the repository's vcpkg
manifest installs libsodium.

From PowerShell:

```powershell
flutter config --enable-windows-desktop
flutter pub get
flutter run -d windows
```

## Native tests

The standalone native CMake project can be built and tested on Linux:

```sh
cmake -S . -B build-native
cmake --build build-native
ctest --test-dir build-native --output-on-failure
```
