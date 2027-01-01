# Third-Party Notices & Attributions (`Nullplane`)

This file provides third-party attribution notices and verbatim license references for components statically linked in Nullplane release binaries, bundled in container images, or dynamically linked / bundled in the optional Nullplane Desktop companion (`desktop/`).

> **Note:** This file satisfies third-party attribution and notice obligations for static musl Linux builds, container images, bundled fonts, and dynamically linked Qt 6 desktop libraries. It does **not** modify [`LICENSE`](LICENSE) (`Apache-2.0`), which governs Nullplane Open Core.

---

## 1. Rust Supply Chain (`Cargo.lock`) & Static Musl Container Runtime

**Third-Party Rust Crates: `0` (Zero External Dependencies).**

The `#![forbid(unsafe_code)]` Nullplane codebase (`src/`, `tests/`, `Cargo.toml`, `Cargo.lock`) uses **only the Rust standard library (`std`)**. Zero external crates from `crates.io`, Git repositories, or third-party registries are linked into `nullplane`. This invariant is enforced offline by [`deny.toml`](deny.toml) and [`scripts/check-licenses.sh`](scripts/check-licenses.sh).

### Statically Linked `musl libc` (`MIT`) in Static Linux & Container Builds

Static Linux release binaries (`*-musl`) and container images built from [`Dockerfile`](Dockerfile) (`FROM scratch`, compiled with `-C target-feature=+crt-static`) statically link **musl libc** (`https://musl.libc.org/`), licensed under the standard MIT License (verbatim copyright and permission notice reproduced below).

**Verbatim `musl libc` Copyright & Permission Notice:**

```text
musl as a whole is licensed under the following standard MIT license:

----------------------------------------------------------------------
Copyright © 2005-2020 Rich Felker, et al.

Permission is hereby granted, free of charge, to any person obtaining
a copy of this software and associated documentation files (the
"Software"), to deal in the Software without restriction, including
without limitation the rights to use, copy, modify, merge, publish,
distribute, sublicense, and/or sell copies of the Software, and to
permit persons to whom the Software is furnished to do so, subject to
the following conditions:

The above copyright notice and this permission notice shall be
included in all copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND,
EXPRESS OR IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF
MERCHANTABILITY, FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT.
IN NO EVENT SHALL THE AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY
CLAIM, DAMAGES OR OTHER LIABILITY, WHETHER IN AN ACTION OF CONTRACT,
TORT OR OTHERWISE, ARISING FROM, OUT OF OR IN CONNECTION WITH THE
SOFTWARE OR THE USE OR OTHER DEALINGS IN THE SOFTWARE.
----------------------------------------------------------------------
```

Container images built from [`Dockerfile`](Dockerfile) are `FROM scratch` non-root (`65532:65532`) images containing only the statically linked `nullplane` binary (`Apache-2.0` + `musl libc` `MIT`). Because Nullplane ships zero built-in TLS/encryption and delegates external TLS to Envoy, Caddy, Nginx, HAProxy, or WireGuard, no CA certificate bundle (`MPL-2.0`) is bundled in the container image.

---

## 2. Bundled Fonts (`SIL Open Font License 1.1`)

Nullplane Desktop (`desktop/`) and documentation/web assets bundle the following font software under the **SIL Open Font License, Version 1.1 (`OFL-1.1`)**:

1. **`Geist`**
   - Copyright (c) Vercel Inc. and Basement.studio (`https://vercel.com/font`, `https://github.com/vercel/geist-font`)
   - License: SIL Open Font License, Version 1.1 ([`LICENSES/OFL-1.1.txt`](LICENSES/OFL-1.1.txt))
2. **`Geist Mono`**
   - Copyright (c) Vercel Inc. and Basement.studio (`https://vercel.com/font`, `https://github.com/vercel/geist-font`)
   - License: SIL Open Font License, Version 1.1 ([`LICENSES/OFL-1.1.txt`](LICENSES/OFL-1.1.txt))
3. **`Nullplane Display`** (Modified Version derived from `Inter`)
   - Original Font Software: Copyright (c) 2016 The Inter Project Authors (`https://github.com/rsms/inter`)
   - Modifications: Copyright (c) 2026 Marsel Nenaj (Nullplane)
   - License: SIL Open Font License, Version 1.1 ([`LICENSES/OFL-1.1.txt`](LICENSES/OFL-1.1.txt))
   - Per OFL-1.1 Section 3, this Modified Version does not use the Reserved Font Name `Inter`.

---

## 3. Dynamically Linked Qt 6 Libraries (`GNU LGPLv3`) in Nullplane Desktop (`desktop/`)

The optional native desktop companion in `desktop/` dynamically links **Qt 6** (`Qt6Core`, `Qt6Gui`, `Qt6Quick`, `Qt6QuickControls2`, `Qt6Widgets`, and `Qt6Network`, as declared in `desktop/CMakeLists.txt`, together with transitive `Qt6Qml` required by `Qt6Quick` and standard Qt 6 QML runtime plugins; `Qt6Svg` is not linked directly by `desktop/CMakeLists.txt` and is present only when deployed by `windeployqt` / `macdeployqt` for standard Qt icon/imageformat plugins):

- Copyright (c) The Qt Company Ltd. and other contributors (`https://www.qt.io/`)
- License: **GNU Lesser General Public License, Version 3.0 (`LGPL-3.0-only`)**, incorporating the GNU General Public License, Version 3.0 (`GPL-3.0-only`).
- Full verbatim license texts: [`LICENSES/LGPL-3.0-only.txt`](LICENSES/LGPL-3.0-only.txt) and [`LICENSES/GPL-3.0-only.txt`](LICENSES/GPL-3.0-only.txt)
- **Relinking Notice (LGPLv3 Section 4(d)(1)):** Nullplane Desktop links Qt 6 exclusively via dynamic shared libraries / frameworks (never statically). Users may substitute or relink compatible modified versions of the Qt 6 shared libraries (via standard OS shared-library paths such as `LD_LIBRARY_PATH` on Linux, bundle Frameworks replacement on macOS, or sibling `.dll` replacement on Windows) and may debug modifications to those libraries.
- **macOS Local Relinking Command (LGPLv3):** After replacing `Contents/Frameworks/Qt*.framework` inside `Nullplane.app` with a compatible user-built Qt 6 framework, re-apply a local ad-hoc signature so macOS executes the modified bundle:

  ```sh
  codesign --force --deep --sign - Nullplane.app
  ```

- **Corresponding Qt 6 Source Offer:** Official Windows and macOS Nullplane Desktop release artifacts are pinned to unmodified upstream **Qt 6.8.2** (`https://download.qt.io/official_releases/qt/6.8/6.8.2/single/` and `https://code.qt.io/`). Complete corresponding source code for the Qt 6 libraries used in official Nullplane Desktop builds will also be provided upon written request to [legal@nullplane.dev](mailto:legal@nullplane.dev) for at least three (3) years from the date of distribution.

---

## 4. Apache License, Version 2.0

The full verbatim text of the Apache License, Version 2.0 is shipped in [`LICENSE`](LICENSE) and [`LICENSES/Apache-2.0.txt`](LICENSES/Apache-2.0.txt).
