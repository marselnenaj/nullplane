# Nullplane Desktop

Native C++20/Qt6 dynamically linked desktop companion for the `nullplane` deterministic local Agent Egress Firewall. Built with C++20, Qt 6 Quick, and native `QSystemTrayIcon` support for Linux, macOS, and Windows.

- Zero cloud egress and zero telemetry (enforced by a fail-closed QML `QQmlNetworkAccessManagerFactory`)
- Strict non-shell `QProcess` execution with explicit allowlisted arguments and bounded stdout/stderr caps
- Offline 3-second agent exposure scanner (`nullplane scan --json`) and in-place config protector (`nullplane protect <agent> --json`)
- Offline SHA-256 hash-chain audit verification (`nullplane verify-audit`)
- Safe YOLO Mode one-click protected session launcher and offline 3 ms shield self-test (`nullplane demo --json`)

## Prerequisites

- CMake 3.22+
- Ninja (recommended)
- C++20 compiler (`g++`, `clang++`, or MSVC 2022)
- Qt 6.4+ (`Core`, `Gui`, `Quick`, `QuickControls2`, `Widgets`, `Network`)
- `nullplane` binary installed in `PATH`, `~/.local/bin/nullplane`, `/opt/homebrew/bin/nullplane`, `/usr/local/bin/nullplane`, `%LOCALAPPDATA%\Nullplane\bin\nullplane.exe`, or set via `NULLPLANE_BIN`

## Build on Linux

```sh
cmake --preset release
cmake --build --preset release
./build/nullplane-desktop
```

Manual invocation without presets:

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
./build/nullplane-desktop
```

To install the binary, desktop entry, icon, and license notices:

```sh
cmake --install build --prefix ~/.local
```

## Build on macOS (`.app` Bundle)

Install Qt 6 via Homebrew:

```sh
brew install qt cmake ninja
export CMAKE_PREFIX_PATH="$(brew --prefix qt)"
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build -j 4
open build/nullplane-desktop.app
```

To build a menubar-only bundle (`LSUIElement = true`, hidden from the Dock):

```sh
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DNULLPLANE_MACOS_LSUIELEMENT=ON
cmake --build build -j 4
```

## Build on Windows (`.exe`)

Install Qt 6, CMake, and Ninja (via Qt Online Installer or `winget`):

```powershell
winget install Kitware.CMake Ninja-build.Ninja
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DCMAKE_PREFIX_PATH="C:\Qt\6.8.0\msvc2022_64"
cmake --build build -j 4
.\build\nullplane-desktop.exe
```

## Headless Visual Verification

Capture all four tabs to PNG offscreen in a private temporary directory:

```sh
OUT_DIR="$(mktemp -d)"
QT_QPA_PLATFORM=offscreen QT_SCALE_FACTOR=2 ./build/nullplane-desktop --demo-showcase --screenshot-dir "$OUT_DIR"
```

Set `NULLPLANE_BIN=/path/to/nullplane` to override automatic binary discovery.

## Licensing & Compliance (Apache-2.0 · Qt 6 LGPLv3 · SIL OFL 1.1)

- **Nullplane Desktop (`desktop/`):** Licensed under the **Apache License, Version 2.0** (`../LICENSES/Apache-2.0.txt`).
- **Qt 6 Libraries:** Dynamically linked under the **GNU Lesser General Public License, Version 3.0 (`LGPL-3.0-only`)** (`../LICENSES/LGPL-3.0-only.txt`, `../LICENSES/GPL-3.0-only.txt`). Per LGPLv3 Section 4(d)(1), Qt 6 is linked strictly via shared libraries/frameworks so users can substitute or relink compatible modified Qt 6 builds. Static Qt builds emit a CMake compliance warning.
- **Bundled Fonts:** `Geist`, `Geist Mono`, and `Nullplane Display` are bundled under the **SIL Open Font License, Version 1.1 (`OFL-1.1`)** (`../LICENSES/OFL-1.1.txt`).
- **Third-Party Notices:** Full attributions and corresponding source offers are installed from `../THIRD_PARTY_NOTICES.md`.
