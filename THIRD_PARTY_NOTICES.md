# Third-Party Notices

PocketPAM itself is licensed under the [MIT License](LICENSE). This file records
third-party software embedded in, fetched by, or used to build PocketPAM.

## Embedded and Source-Fetched Components (Android)

### `java-noise` (MIT License)

Fetched into `android/third_party/java-noise` (not committed) by
`android/fetch_java_noise.sh` at commit
`4de5aefbf2bb19bf2efcfbe97d3d13231e693488` from
<https://github.com/jchambers/java-noise>, compiled into `:core` with
`android/java_noise_android.patch` applied.

```text
Copyright (c) 2024 Jon Chambers

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

### Lucide Icons and Feather Icons (ISC License / MIT License)

Vector stroke icons in
`android/pocketpam/src/main/kotlin/dev/pocketpam/app/Icons.kt` are derived from
Lucide (<https://lucide.dev>), which incorporates portions of Feather
(<https://feathericons.com>).

```text
ISC License

Copyright (c) for portions of Lucide are held by Cole Bemis 2013-2022 as part
of Feather (MIT). All other copyright (c) for Lucide are held by Lucide
Contributors 2022.

Permission to use, copy, modify, and/or distribute this software for any
purpose with or without fee is hereby granted, provided that the above
copyright notice and this permission notice appear in all copies.

THE SOFTWARE IS PROVIDED "AS IS" AND THE AUTHOR DISCLAIMS ALL WARRANTIES
WITH REGARD TO THIS SOFTWARE INCLUDING ALL IMPLIED WARRANTIES OF
MERCHANTABILITY AND FITNESS. IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY
SPECIAL, DIRECT, INDIRECT, OR CONSEQUENTIAL DAMAGES OR ANY DAMAGES
WHATSOEVER RESULTING FROM LOSS OF USE, DATA OR PROFITS, WHETHER IN AN ACTION
OF CONTRACT, NEGLIGENCE OR OTHER TORTIOUS ACTION, ARISING OUT OF OR IN
CONNECTION WITH THE USE OR PERFORMANCE OF THIS SOFTWARE.
```

### ZXing Core (`com.google.zxing:core`) (Apache License 2.0)

Used by `android/pocketpam` for pairing QR code decoding
(<https://github.com/zxing/zxing>), licensed under the Apache License, Version
2.0 (<https://www.apache.org/licenses/LICENSE-2.0>).

## Dependency License Summary

### Rust Workspace (`Cargo.toml` / `Cargo.lock`)

Direct dependencies of the host crates (`crates/auth_core`, `crates/daemon`,
`crates/transport_codec`, `crates/transport_helper`):

- `snow` — `Apache-2.0 OR MIT`
- `sha2`, `hkdf`, `p256`, `zeroize` (RustCrypto) — `MIT OR Apache-2.0`
- `tokio`, `futures-util` — `MIT` / `MIT OR Apache-2.0`
- `zbus` — `MIT`
- `qrcode` — `MIT OR Apache-2.0`
- `libc`, `thiserror`, `async-trait` — `MIT OR Apache-2.0`
- Dev-only: `serde_json`, `tempfile` — `MIT OR Apache-2.0`

All transitive crates in `Cargo.lock` use permissive MIT-compatible licenses
(`MIT`, `MIT OR Apache-2.0`, `Apache-2.0`, `Apache-2.0 WITH LLVM-exception`,
`BSD-3-Clause`, `Unlicense OR MIT`, `Unicode-3.0`, and dual-licensed equivalents).

### Android / Gradle (`android/gradle/libs.versions.toml`)

- AndroidX (`activity-compose`, `biometric`, `compose-*`, `core-ktx`,
  `fragment-ktx`, `lifecycle-runtime-compose`, `camera-*`, `test-*`) —
  `Apache-2.0`
- `com.google.zxing:core` — `Apache-2.0`
- `com.google.code.findbugs:jsr305` (compile-only) — `Apache-2.0`
- `junit:junit` (test-only) — `EPL-1.0`
- `org.json:json` (test-only, `20260814`) — Public Domain

## Attribution

PocketPAM was inspired by [HMAKT99/UnTouchID](https://github.com/HMAKT99/UnTouchID)
("TouchBridge", MIT License), which targets macOS. No upstream code is copied.
