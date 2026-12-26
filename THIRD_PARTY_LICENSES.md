# Third-Party Licenses & Notices

Twine itself is licensed under the **GNU General Public License v3.0 only (GPL-3.0-only)** — see [LICENSE](LICENSE).

Release builds of Twine bundle unmodified third-party proxy cores as separate executables and statically link open-source Rust crates listed below. Full texts of copyleft third-party licenses are included in [LICENSES/](LICENSES/).

---

## 1. Bundled External Proxy Cores & Routing Data

These binaries are executed by Twine as **separate OS processes** (communicating via stdin JSON configuration and localhost APIs) and are **not** linked as libraries into 	wine.exe or 	wine-svc.exe.

| Component | Pinned Version | License | Upstream Source | Bundled File(s) |
|---|---|---|---|---|
| **sing-box** | 1.14.10 | GPL-3.0-or-later ([LICENSES/GPL-3.0.txt](LICENSES/GPL-3.0.txt)) | https://github.com/SagerNet/sing-box/releases/tag/v1.14.10 | endor/cores/sing-box.exe |
| **Xray-core** | 26.12.22 | MPL-2.0 ([LICENSES/MPL-2.0.txt](LICENSES/MPL-2.0.txt)) | https://github.com/XTLS/Xray-core/releases/tag/v26.12.22 | endor/cores/xray.exe |
| **v2fly domain-list-community** (geosite.dat) | bundled with Xray 26.12.22 | MIT | https://github.com/v2fly/domain-list-community | endor/cores/geosite.dat |
| **Loyalsoldier GeoIP** (geoip.dat) | bundled with Xray 26.12.22 | CC-BY-SA-4.0 / GeoLite2 | https://github.com/Loyalsoldier/geoip | endor/cores/geoip.dat |

> **GeoLite2 Attribution:** geoip.dat includes GeoLite2 data created by MaxMind, available from https://www.maxmind.com.
>
> **Corresponding Source (GPL-3.0 / MPL-2.0):** Twine distributes completely unmodified official Windows x64 binaries of sing-box v1.14.10 (SHA-256 60b7336156e510111d69ebe58a82d3cef4f96450ee1c4aa65927bd2c4bf4f663) and Xray-core v26.12.22 (SHA-256 e822a90c80378365c4656b6606b3f226d36aa7cd4c1255c37fb8f031fcab3eb). Exact source archives are available at the upstream release tags above; Twine is an independent project and is not affiliated with or endorsed by SagerNet or Project X (XTLS).

---

## 2. UI Framework

- **Slint (1.19.1)** — statically linked into 	wine.exe, used under **GPL-3.0-only** (GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0).
  - Copyright © SixtyFPS GmbH
  - Upstream: https://github.com/slint-ui/slint

---

## 3. Rust Crate Dependencies (x86_64-pc-windows-msvc, 422 crates)

### License Summary

| License Expression | Crate Count |
|---|---:|
| `MIT OR Apache-2.0` | 218 |
| `MIT` | 61 |
| `Apache-2.0 OR MIT` | 33 |
| `Unicode-3.0` | 27 |
| `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | 13 |
| `Apache-2.0` | 12 |
| `MIT/Apache-2.0` | 11 |
| `MIT OR Apache-2.0 OR Zlib` | 6 |
| `Zlib` | 4 |
| `BSD-3-Clause` | 4 |
| `Unlicense OR MIT` | 3 |
| `Zlib OR Apache-2.0 OR MIT` | 3 |
| `ISC` | 3 |
| `BSD-3-Clause OR MIT OR Apache-2.0` | 2 |
| `MIT OR Zlib OR Apache-2.0` | 2 |
| `BSD-3-Clause OR Apache-2.0` | 2 |
| `Apache-2.0 OR ISC OR MIT` | 2 |
| `Apache-2.0/MIT` | 2 |
| `BSD-2-Clause OR Apache-2.0 OR MIT` | 2 |
| `BSL-1.0` | 2 |
| `Apache-2.0 AND ISC` | 1 |
| `Apache-2.0 OR BSL-1.0` | 1 |
| `(Apache-2.0 OR MIT) AND BSD-3-Clause` | 1 |
| `CDLA-Permissive-2.0` | 1 |
| `(MIT OR Apache-2.0) AND Unicode-3.0` | 1 |
| `CC0-1.0 OR Apache-2.0` | 1 |
| `Apache-2.0 / MIT` | 1 |
| `Apache-2.0 AND MIT` | 1 |
| `0BSD OR MIT OR Apache-2.0` | 1 |
| `BSD-2-Clause` | 1 |

### Full Crate Inventory

| Crate | Version | License | Repository |
|---|---|---|---|
| `accesskit` | `0.25.2` | `MIT OR Apache-2.0` | https://github.com/AccessKit/accesskit |
| `accesskit_consumer` | `0.39.3` | `MIT OR Apache-2.0` | https://github.com/AccessKit/accesskit |
| `accesskit_windows` | `0.35.3` | `MIT OR Apache-2.0` | https://github.com/AccessKit/accesskit |
| `accesskit_winit` | `0.34.3` | `Apache-2.0` | https://github.com/AccessKit/accesskit |
| `adler2` | `2.0.1` | `0BSD OR MIT OR Apache-2.0` | https://github.com/oyvindln/adler2 |
| `aho-corasick` | `1.1.5` | `Unlicense OR MIT` | https://github.com/BurntSushi/aho-corasick |
| `allocator-api2` | `0.2.22` | `MIT OR Apache-2.0` | https://github.com/zakarumych/allocator-api2 |
| `annotate-snippets` | `0.12.18` | `MIT OR Apache-2.0` | https://github.com/rust-lang/annotate-snippets-rs |
| `anstyle` | `1.0.15` | `MIT OR Apache-2.0` | https://github.com/rust-cli/anstyle.git |
| `anyhow` | `1.0.105` | `MIT OR Apache-2.0` | https://github.com/dtolnay/anyhow |
| `arboard` | `3.7.0` | `MIT OR Apache-2.0` | https://github.com/1Password/arboard |
| `arrayref` | `0.3.9` | `BSD-2-Clause` | https://github.com/droundy/arrayref |
| `arrayvec` | `0.7.9` | `MIT OR Apache-2.0` | https://github.com/bluss/arrayvec |
| `ash` | `0.38.0+1.3.281` | `MIT OR Apache-2.0` | https://github.com/ash-rs/ash |
| `async-compression` | `0.4.54` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `atomic-waker` | `1.1.2` | `Apache-2.0 OR MIT` | https://github.com/smol-rs/atomic-waker |
| `autocfg` | `1.5.2` | `Apache-2.0 OR MIT` | https://github.com/cuviper/autocfg |
| `base64` | `0.22.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `base64` | `0.23.1` | `MIT OR Apache-2.0` | https://github.com/marshallpierce/rust-base64 |
| `bincode` | `2.0.1` | `MIT` | https://github.com/bincode-org/bincode |
| `bindgen` | `0.73.2` | `BSD-3-Clause` | https://github.com/rust-lang/rust-bindgen |
| `bitflags` | `2.13.2` | `MIT OR Apache-2.0` | https://github.com/bitflags/bitflags |
| `bit-set` | `0.10.0` | `Apache-2.0 OR MIT` | https://github.com/contain-rs/bit-set |
| `bit-vec` | `0.9.1` | `Apache-2.0 OR MIT` | https://github.com/contain-rs/bit-vec |
| `block-buffer` | `0.10.4` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `borsh` | `1.9.0` | `MIT OR Apache-2.0` | https://github.com/near/borsh-rs |
| `by_address` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/mbrubeck/by_address |
| `bytemuck` | `1.25.2` | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/bytemuck |
| `bytemuck_derive` | `1.12.1` | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/bytemuck |
| `byteorder-lite` | `0.1.0` | `Unlicense OR MIT` | https://github.com/image-rs/byteorder-lite |
| `bytes` | `1.12.2` | `MIT` | https://github.com/tokio-rs/bytes |
| `cc` | `1.15.0` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `cexpr` | `0.6.0` | `Apache-2.0/MIT` | https://github.com/jethrogb/rust-cexpr |
| `cfg_aliases` | `0.2.2` | `MIT` | https://github.com/katharostech/cfg_aliases |
| `cfg-if` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cfg-if |
| `chacha20` | `0.10.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/stream-ciphers |
| `chrono` | `0.4.46` | `MIT OR Apache-2.0` | https://github.com/chronotope/chrono |
| `clang-sys` | `1.9.1` | `Apache-2.0` | https://github.com/KyleMayes/clang-sys |
| `clipboard-win` | `5.5.0` | `BSL-1.0` | https://github.com/DoumanAsh/clipboard-win |
| `clru` | `0.6.3` | `MIT` | https://github.com/marmeladema/clru-rs |
| `codespan-reporting` | `0.13.1` | `Apache-2.0` | https://github.com/brendanzab/codespan |
| `color_quant` | `1.1.0` | `MIT` | https://github.com/image-rs/color_quant.git |
| `compression-codecs` | `0.4.49` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `compression-core` | `0.4.34` | `MIT OR Apache-2.0` | https://github.com/Nullus157/async-compression |
| `const-field-offset` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/slint-ui/slint |
| `const-field-offset-macro` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/slint-ui/slint |
| `convert_case` | `0.10.0` | `MIT` | https://github.com/rutrum/convert-case |
| `core_detect` | `1.0.0` | `MIT/Apache-2.0` | https://github.com/thomcc/core_detect |
| `countme` | `3.0.1` | `MIT OR Apache-2.0` | https://github.com/matklad/countme |
| `cpufeatures` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `cpufeatures` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/utils |
| `crc32fast` | `1.5.6` | `MIT OR Apache-2.0` | https://github.com/srijs/rust-crc32fast |
| `critical-section` | `1.2.0` | `MIT OR Apache-2.0` | https://github.com/rust-embedded/critical-section |
| `crossbeam-channel` | `0.5.17` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-deque` | `0.8.8` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-epoch` | `0.9.21` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crossbeam-utils` | `0.8.23` | `MIT OR Apache-2.0` | https://github.com/crossbeam-rs/crossbeam |
| `crypto-common` | `0.1.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `cursor-icon` | `1.2.0` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/rust-windowing/cursor-icon |
| `data-encoding` | `2.11.1` | `MIT` | https://github.com/ia0/data-encoding |
| `data-url` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `derive_more` | `2.1.1` | `MIT` | https://github.com/JelteF/derive_more |
| `derive_more-impl` | `2.1.1` | `MIT` | https://github.com/JelteF/derive_more |
| `digest` | `0.10.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/traits |
| `displaydoc` | `0.2.7` | `MIT OR Apache-2.0` | https://github.com/yaahc/displaydoc |
| `document-features` | `0.2.12` | `MIT OR Apache-2.0` | https://github.com/slint-ui/document-features |
| `dpi` | `0.1.2` | `Apache-2.0 AND MIT` | https://github.com/rust-windowing/winit |
| `either` | `1.19.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/either |
| `encoding_rs` | `0.8.44` | `(Apache-2.0 OR MIT) AND BSD-3-Clause` | https://github.com/hsivonen/encoding_rs |
| `equivalent` | `1.0.3` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/equivalent |
| `error-code` | `3.4.0` | `BSL-1.0` | https://github.com/DoumanAsh/error-code |
| `euclid` | `0.22.14` | `MIT OR Apache-2.0` | https://github.com/servo/euclid |
| `fdeflate` | `0.3.7` | `MIT OR Apache-2.0` | https://github.com/image-rs/fdeflate |
| `femtovg` | `0.28.0` | `MIT OR Apache-2.0` | https://github.com/femtovg/femtovg |
| `field-offset` | `0.3.7` | `MIT OR Apache-2.0` | https://github.com/Diggsey/rust-field-offset |
| `filetime` | `0.2.30` | `MIT/Apache-2.0` | https://github.com/alexcrichton/filetime |
| `find-msvc-tools` | `0.1.18` | `MIT OR Apache-2.0` | https://github.com/rust-lang/cc-rs |
| `fixed_decimal` | `0.7.3` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `flate2` | `1.1.11` | `MIT OR Apache-2.0` | https://github.com/rust-lang/flate2-rs |
| `float-cmp` | `0.9.0` | `MIT` | https://github.com/mikedilger/float-cmp |
| `fnv` | `1.0.7` | `Apache-2.0 / MIT` | https://github.com/servo/rust-fnv |
| `foldhash` | `0.1.5` | `Zlib` | https://github.com/orlp/foldhash |
| `foldhash` | `0.2.0` | `Zlib` | https://github.com/orlp/foldhash |
| `fontdb` | `0.24.0` | `MIT` | https://github.com/RazrFalcon/fontdb |
| `fontique` | `0.12.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/parley |
| `font-types` | `0.12.7` | `MIT OR Apache-2.0` | https://github.com/googlefonts/fontations |
| `form_urlencoded` | `1.2.3` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `futures-channel` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-core` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-io` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-macro` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-sink` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-task` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `futures-util` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/futures-rs |
| `g2gen` | `1.2.2` | `MIT/Apache-2.0` | https://github.com/WanzenBug/g2p |
| `g2p` | `1.2.2` | `MIT/Apache-2.0` | https://github.com/WanzenBug/g2p |
| `g2poly` | `1.2.2` | `MIT/Apache-2.0` | https://github.com/WanzenBug/g2p |
| `generic-array` | `0.14.7` | `MIT` | https://github.com/fizyk20/generic-array.git |
| `getrandom` | `0.2.17` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `getrandom` | `0.3.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `getrandom` | `0.4.4` | `MIT OR Apache-2.0` | https://github.com/rust-random/getrandom |
| `gif` | `0.14.2` | `MIT OR Apache-2.0` | https://github.com/image-rs/image-gif |
| `gl_generator` | `0.14.0` | `Apache-2.0` | https://github.com/brendanzab/gl-rs/ |
| `glob` | `0.3.4` | `MIT OR Apache-2.0` | https://github.com/rust-lang/glob |
| `glow` | `0.18.0` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/grovesNL/glow |
| `glutin` | `0.32.3` | `Apache-2.0` | https://github.com/rust-windowing/glutin |
| `glutin_egl_sys` | `0.7.1` | `Apache-2.0` | https://github.com/rust-windowing/glutin |
| `glutin_wgl_sys` | `0.6.1` | `Apache-2.0` | https://github.com/rust-windowing/glutin |
| `glutin-winit` | `0.5.0` | `MIT` | https://github.com/rust-windowing/glutin |
| `gpu-allocator` | `0.28.0` | `MIT OR Apache-2.0` | https://github.com/Traverse-Research/gpu-allocator |
| `h2` | `0.4.21` | `MIT` | https://github.com/hyperium/h2 |
| `half` | `2.7.1` | `MIT OR Apache-2.0` | https://github.com/VoidStarKat/half-rs |
| `harfrust` | `0.12.0` | `MIT` | https://github.com/harfbuzz/harfrust |
| `hashbrown` | `0.14.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.15.5` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.16.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `hashbrown` | `0.17.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/hashbrown |
| `heck` | `0.5.0` | `MIT OR Apache-2.0` | https://github.com/withoutboats/heck |
| `htmlparser` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/jdrouet/htmlparser.git |
| `http` | `1.6.0` | `MIT OR Apache-2.0` | https://github.com/hyperium/http |
| `httparse` | `1.10.1` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/httparse |
| `http-body` | `1.1.0` | `MIT` | https://github.com/hyperium/http-body |
| `http-body-util` | `0.1.5` | `MIT` | https://github.com/hyperium/http-body |
| `hyper` | `1.13.1` | `MIT` | https://github.com/hyperium/hyper |
| `hyper-rustls` | `0.27.11` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/hyper-rustls |
| `hyper-util` | `0.1.22` | `MIT` | https://github.com/hyperium/hyper-util |
| `icu_collections` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_decimal` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_decimal_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_core` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_locale_fallback_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_normalizer_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_plurals` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_plurals_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_properties_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_provider` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_segmenter` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `icu_segmenter_data` | `2.4.0` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `idna` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `idna_adapter` | `1.2.2` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/idna_adapter |
| `image` | `0.25.10` | `MIT OR Apache-2.0` | https://github.com/image-rs/image |
| `imagesize` | `0.15.0` | `MIT` | https://github.com/Roughsketch/imagesize |
| `image-webp` | `0.2.5` | `MIT OR Apache-2.0` | https://github.com/image-rs/image-webp |
| `imgref` | `1.12.3` | `CC0-1.0 OR Apache-2.0` | https://github.com/kornelski/imgref |
| `indexmap` | `2.15.0` | `Apache-2.0 OR MIT` | https://github.com/indexmap-rs/indexmap |
| `ipnet` | `2.12.3` | `MIT OR Apache-2.0` | https://github.com/krisprice/ipnet |
| `i-slint-backend-selector` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-backend-testing` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-backend-winit` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-common` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-compiler` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-core` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-core-macros` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-renderer-femtovg` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-renderer-skia` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `i-slint-renderer-software` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `itertools` | `0.15.0` | `MIT OR Apache-2.0` | https://github.com/rust-itertools/itertools |
| `itoa` | `1.0.19` | `MIT OR Apache-2.0` | https://github.com/dtolnay/itoa |
| `jobserver` | `0.1.36` | `MIT OR Apache-2.0` | https://github.com/rust-lang/jobserver-rs |
| `keyboard-types` | `0.8.3` | `MIT OR Apache-2.0` | https://github.com/rust-windowing/keyboard-types |
| `khronos_api` | `3.1.0` | `Apache-2.0` | https://github.com/brendanzab/gl-rs/ |
| `kurbo` | `0.13.2` | `Apache-2.0 OR MIT` | https://github.com/linebender/kurbo |
| `lazy_static` | `1.5.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang-nursery/lazy-static.rs |
| `libc` | `0.2.192` | `MIT OR Apache-2.0` | https://github.com/rust-lang/libc |
| `libloading` | `0.8.9` | `ISC` | https://github.com/nagisa/rust_libloading/ |
| `libm` | `0.2.16` | `MIT` | https://github.com/rust-lang/compiler-builtins |
| `linebender_resource_handle` | `0.1.1` | `Apache-2.0 OR MIT` | https://github.com/linebender/raw_resource_handle |
| `litemap` | `0.8.3` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `litrs` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/LukasKalbertodt/litrs |
| `lock_api` | `0.4.14` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `log` | `0.4.35` | `MIT OR Apache-2.0` | https://github.com/rust-lang/log |
| `lru` | `0.12.5` | `MIT` | https://github.com/jeromefroe/lru-rs.git |
| `lru-slab` | `0.1.3` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/Ralith/lru-slab |
| `lyon_algorithms` | `1.0.22` | `MIT OR Apache-2.0` | https://github.com/nical/lyon |
| `lyon_extra` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/nical/lyon |
| `lyon_geom` | `1.0.20` | `MIT OR Apache-2.0` | https://github.com/nical/lyon |
| `lyon_path` | `1.0.19` | `MIT OR Apache-2.0` | https://github.com/nical/lyon |
| `memchr` | `2.8.4` | `Unlicense OR MIT` | https://github.com/BurntSushi/memchr |
| `memmap2` | `0.9.12` | `MIT OR Apache-2.0` | https://github.com/RazrFalcon/memmap2-rs |
| `memoffset` | `0.9.1` | `MIT` | https://github.com/Gilnaa/memoffset |
| `mime` | `0.3.18` | `MIT OR Apache-2.0` | https://github.com/hyperium/mime |
| `minimal-lexical` | `0.2.1` | `MIT/Apache-2.0` | https://github.com/Alexhuszagh/minimal-lexical |
| `miniz_oxide` | `0.8.9` | `MIT OR Zlib OR Apache-2.0` | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `miniz_oxide` | `0.9.1` | `MIT OR Zlib OR Apache-2.0` | https://github.com/Frommi/miniz_oxide/tree/master/miniz_oxide |
| `mio` | `1.2.6` | `MIT` | https://github.com/tokio-rs/mio |
| `moxcms` | `0.8.2` | `BSD-3-Clause OR Apache-2.0` | https://github.com/awxkee/moxcms.git |
| `muda` | `0.21.2` | `Apache-2.0 OR MIT` | https://github.com/tauri-apps/muda |
| `multiversion_no_op` | `1.0.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/multiversion_no_op |
| `naga` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `naga-types` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `natord` | `1.0.9` | `MIT` | https://github.com/lifthrasiir/rust-natord |
| `nom` | `7.1.3` | `MIT` | https://github.com/Geal/nom |
| `num_enum` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | https://github.com/illicitonion/num_enum |
| `num_enum_derive` | `0.7.6` | `BSD-3-Clause OR MIT OR Apache-2.0` | https://github.com/illicitonion/num_enum |
| `num-traits` | `0.2.19` | `MIT OR Apache-2.0` | https://github.com/rust-num/num-traits |
| `once_cell` | `1.21.4` | `MIT OR Apache-2.0` | https://github.com/matklad/once_cell |
| `ordered-float` | `5.5.1` | `MIT` | https://github.com/reem/rust-ordered-float |
| `parking_lot` | `0.12.5` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `parking_lot_core` | `0.9.12` | `MIT OR Apache-2.0` | https://github.com/Amanieu/parking_lot |
| `parlance` | `0.1.2` | `Apache-2.0 OR MIT` | https://github.com/linebender/parley |
| `parley` | `0.12.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/parley |
| `parley_data` | `0.12.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/parley |
| `parley_emoji` | `0.12.0` | `MIT` | https://github.com/linebender/parley |
| `parley_engine` | `0.12.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/parley |
| `percent-encoding` | `2.3.2` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url/ |
| `pico-args` | `0.5.0` | `MIT` | https://github.com/RazrFalcon/pico-args |
| `pin-project` | `1.2.0` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project |
| `pin-project-internal` | `1.2.0` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project |
| `pin-project-lite` | `0.2.19` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/pin-project-lite |
| `pin-utils` | `0.1.1` | `MIT OR Apache-2.0` | https://github.com/rust-lang/pin-utils |
| `pin-weak` | `1.1.0` | `MIT` | https://github.com/sixtyfpsui/pin-weak |
| `pkg-config` | `0.3.34` | `MIT OR Apache-2.0` | https://github.com/rust-lang/pkg-config-rs |
| `png` | `0.18.1` | `MIT OR Apache-2.0` | https://github.com/image-rs/image-png |
| `polycool` | `0.4.0` | `MIT OR Apache-2.0` | https://github.com/linebender/kurbo |
| `portable-atomic` | `1.15.0` | `Apache-2.0 OR MIT` | https://github.com/taiki-e/portable-atomic |
| `potential_utf` | `0.1.6` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `ppv-lite86` | `0.2.21` | `MIT OR Apache-2.0` | https://github.com/cryptocorrosion/cryptocorrosion |
| `presser` | `0.3.1` | `MIT OR Apache-2.0` | https://github.com/EmbarkStudios/presser |
| `prettyplease` | `0.3.0` | `MIT OR Apache-2.0` | https://github.com/dtolnay/prettyplease |
| `proc-macro2` | `1.0.107` | `MIT OR Apache-2.0` | https://github.com/dtolnay/proc-macro2 |
| `proc-macro-crate` | `3.5.0` | `MIT OR Apache-2.0` | https://github.com/bkchr/proc-macro-crate |
| `profiling` | `1.0.18` | `MIT OR Apache-2.0` | https://github.com/aclysma/profiling |
| `pulldown-cmark` | `0.13.6` | `MIT` | https://github.com/raphlinus/pulldown-cmark |
| `pxfm` | `0.2.3` | `BSD-3-Clause OR Apache-2.0` | https://github.com/awxkee/pxfm |
| `qrcode` | `0.14.1` | `MIT OR Apache-2.0` | https://github.com/kennytm/qrcode-rust |
| `quick-error` | `2.0.1` | `MIT/Apache-2.0` | http://github.com/tailhook/quick-error |
| `quinn` | `0.11.12` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-proto` | `0.11.19` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quinn-udp` | `0.5.16` | `MIT OR Apache-2.0` | https://github.com/quinn-rs/quinn |
| `quote` | `1.0.47` | `MIT OR Apache-2.0` | https://github.com/dtolnay/quote |
| `rand` | `0.10.5` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand` | `0.9.5` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_chacha` | `0.9.0` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_core` | `0.10.1` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand_core |
| `rand_core` | `0.9.5` | `MIT OR Apache-2.0` | https://github.com/rust-random/rand |
| `rand_pcg` | `0.10.3` | `MIT OR Apache-2.0` | https://github.com/rust-random/rngs |
| `range-alloc` | `0.1.5` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/range-alloc |
| `raw-window-handle` | `0.6.2` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/rust-windowing/raw-window-handle |
| `rayon` | `1.12.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/rayon |
| `rayon-core` | `1.13.0` | `MIT OR Apache-2.0` | https://github.com/rayon-rs/rayon |
| `read-fonts` | `0.41.0` | `MIT OR Apache-2.0` | https://github.com/googlefonts/fontations |
| `read-fonts` | `0.47.0` | `MIT OR Apache-2.0` | https://github.com/googlefonts/fontations |
| `regex` | `1.13.2` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-automata` | `0.4.19` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `regex-syntax` | `0.8.12` | `MIT OR Apache-2.0` | https://github.com/rust-lang/regex |
| `renderdoc-sys` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/ebkalderon/renderdoc-rs |
| `reqwest` | `0.12.28` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/reqwest |
| `resvg` | `0.49.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/resvg |
| `rgb` | `0.8.53` | `MIT` | https://github.com/kornelski/rust-rgb |
| `ring` | `0.17.14` | `Apache-2.0 AND ISC` | https://github.com/briansmith/ring |
| `rowan` | `0.17.0` | `MIT OR Apache-2.0` | https://github.com/rust-analyzer/rowan |
| `roxmltree` | `0.21.3` | `MIT OR Apache-2.0` | https://github.com/RazrFalcon/roxmltree |
| `rqrr` | `0.8.0` | `MIT OR Apache-2.0` | https://github.com/WanzenBug/rqrr |
| `rspolib` | `0.1.2` | `MIT` | https://github.com/mondeja/rspolib |
| `rustc_version` | `0.4.1` | `MIT OR Apache-2.0` | https://github.com/djc/rustc-version-rs |
| `rustc-hash` | `1.1.0` | `Apache-2.0/MIT` | https://github.com/rust-lang-nursery/rustc-hash |
| `rustc-hash` | `2.1.5` | `Apache-2.0 OR MIT` | https://github.com/rust-lang/rustc-hash |
| `rustls` | `0.23.49` | `Apache-2.0 OR ISC OR MIT` | https://github.com/rustls/rustls |
| `rustls-pki-types` | `1.16.0` | `MIT OR Apache-2.0` | https://github.com/rustls/pki-types |
| `rustls-webpki` | `0.103.17` | `ISC` | https://github.com/rustls/webpki |
| `rustversion` | `1.0.23` | `MIT OR Apache-2.0` | https://github.com/dtolnay/rustversion |
| `ryu` | `1.0.23` | `Apache-2.0 OR BSL-1.0` | https://github.com/dtolnay/ryu |
| `scoped-tls-hkt` | `0.1.5` | `MIT/Apache-2.0` | https://github.com/Diggsey/scoped-tls-hkt |
| `scopeguard` | `1.2.0` | `MIT OR Apache-2.0` | https://github.com/bluss/scopeguard |
| `semver` | `1.0.28` | `MIT OR Apache-2.0` | https://github.com/dtolnay/semver |
| `serde` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_core` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_derive` | `1.0.230` | `MIT OR Apache-2.0` | https://github.com/serde-rs/serde |
| `serde_json` | `1.0.157` | `MIT OR Apache-2.0` | https://github.com/serde-rs/json |
| `serde_spanned` | `1.1.3` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `serde_urlencoded` | `0.7.1` | `MIT/Apache-2.0` | https://github.com/nox/serde_urlencoded |
| `serde_yaml_ng` | `0.10.0` | `MIT` | https://github.com/acatton/serde-yaml-ng |
| `sha1` | `0.10.7` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `sha2` | `0.10.9` | `MIT OR Apache-2.0` | https://github.com/RustCrypto/hashes |
| `shlex` | `2.0.1` | `MIT OR Apache-2.0` | https://github.com/comex/rust-shlex |
| `simd-adler32` | `0.3.10` | `MIT` | https://github.com/mcountryman/simd-adler32 |
| `simdutf8` | `0.1.5` | `MIT OR Apache-2.0` | https://github.com/rusticstuff/simdutf8 |
| `simplecss` | `0.2.2` | `Apache-2.0 OR MIT` | https://github.com/linebender/simplecss |
| `siphasher` | `1.0.5` | `MIT OR Apache-2.0` | https://github.com/jedisct1/rust-siphash |
| `skia-bindings` | `0.157.0` | `MIT` | https://github.com/rust-skia/rust-skia |
| `skia-safe` | `0.157.0` | `MIT` | https://github.com/rust-skia/rust-skia |
| `skrifa` | `0.44.0` | `MIT OR Apache-2.0` | https://github.com/googlefonts/fontations |
| `skrifa` | `0.50.0` | `MIT OR Apache-2.0` | https://github.com/googlefonts/fontations |
| `slab` | `0.4.12` | `MIT` | https://github.com/tokio-rs/slab |
| `slint` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `slint-build` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `slint-macros` | `1.19.1` | `GPL-3.0-only OR LicenseRef-Slint-Royalty-free-2.0 OR LicenseRef-Slint-Software-3.0` | https://github.com/slint-ui/slint |
| `slotmap` | `1.1.1` | `Zlib` | https://github.com/orlp/slotmap |
| `smallvec` | `1.16.7` | `MIT OR Apache-2.0` | https://github.com/smallvec/smallvec |
| `smol_str` | `0.2.2` | `MIT OR Apache-2.0` | https://github.com/rust-analyzer/smol_str |
| `smol_str` | `0.3.7` | `MIT OR Apache-2.0` | https://github.com/rust-lang/rust-analyzer/tree/master/lib/smol_str |
| `snafu` | `0.8.9` | `MIT OR Apache-2.0` | https://github.com/shepmaster/snafu |
| `snafu-derive` | `0.8.9` | `MIT OR Apache-2.0` | https://github.com/shepmaster/snafu |
| `socket2` | `0.6.7` | `MIT OR Apache-2.0` | https://github.com/rust-lang/socket2 |
| `softbuffer` | `0.4.8` | `MIT OR Apache-2.0` | https://github.com/rust-windowing/softbuffer |
| `spin_on` | `0.1.1` | `Apache-2.0 OR MIT` | https://crates.io/crates/spin_on |
| `spirv` | `0.4.0+sdk-1.4.341.0` | `Apache-2.0` | https://github.com/gfx-rs/rspirv |
| `stable_deref_trait` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/storyyeller/stable_deref_trait |
| `static_assertions` | `1.1.0` | `MIT OR Apache-2.0` | https://github.com/nvzqz/static-assertions-rs |
| `strict-num` | `0.1.1` | `MIT` | https://github.com/RazrFalcon/strict-num |
| `strum` | `0.28.0` | `MIT` | https://github.com/Peternator7/strum |
| `strum_macros` | `0.28.0` | `MIT` | https://github.com/Peternator7/strum |
| `subtle` | `2.6.1` | `BSD-3-Clause` | https://github.com/dalek-cryptography/subtle |
| `svgtypes` | `0.16.2` | `Apache-2.0 OR MIT` | https://github.com/linebender/svgtypes |
| `swash` | `0.2.11` | `Apache-2.0 OR MIT` | https://github.com/dfrg/swash |
| `syn` | `2.0.119` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `syn` | `3.0.10` | `MIT OR Apache-2.0` | https://github.com/dtolnay/syn |
| `sync_wrapper` | `1.0.3` | `Apache-2.0` | https://github.com/Actyx/sync_wrapper |
| `synstructure` | `0.14.0` | `MIT` | https://github.com/mystor/synstructure |
| `sys-locale` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/1Password/sys-locale |
| `taffy` | `0.15.1` | `MIT` | https://github.com/DioxusLabs/taffy |
| `tar` | `0.4.47` | `MIT OR Apache-2.0` | https://github.com/composefs/tar-rs |
| `text-size` | `1.1.1` | `MIT OR Apache-2.0` | https://github.com/rust-analyzer/text-size |
| `thiserror` | `2.0.24` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `thiserror-impl` | `2.0.24` | `MIT OR Apache-2.0` | https://github.com/dtolnay/thiserror |
| `tiny-skia` | `0.12.0` | `BSD-3-Clause` | https://github.com/linebender/tiny-skia |
| `tiny-skia-path` | `0.12.0` | `BSD-3-Clause` | https://github.com/linebender/tiny-skia/tree/master/path |
| `tinystr` | `0.8.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `tinyvec` | `1.13.3` | `Zlib OR Apache-2.0 OR MIT` | https://github.com/Lokathor/tinyvec |
| `tokio` | `1.55.0` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-macros` | `2.7.2` | `MIT` | https://github.com/tokio-rs/tokio |
| `tokio-rustls` | `0.26.6` | `MIT OR Apache-2.0` | https://github.com/rustls/tokio-rustls |
| `tokio-tungstenite` | `0.26.2` | `MIT` | https://github.com/snapview/tokio-tungstenite |
| `tokio-util` | `0.7.20` | `MIT` | https://github.com/tokio-rs/tokio |
| `toml` | `1.2.3+spec-1.1.0` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_datetime` | `1.1.3+spec-1.1.0` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_edit` | `0.25.22+spec-1.1.0` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_parser` | `1.1.7+spec-1.1.0` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `toml_writer` | `1.2.0+spec-1.1.0` | `MIT OR Apache-2.0` | https://github.com/toml-rs/toml |
| `tower` | `0.5.3` | `MIT` | https://github.com/tower-rs/tower |
| `tower-http` | `0.6.11` | `MIT` | https://github.com/tower-rs/tower-http |
| `tower-layer` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower |
| `tower-service` | `0.3.3` | `MIT` | https://github.com/tower-rs/tower |
| `tracing` | `0.1.45` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-attributes` | `0.1.32` | `MIT` | https://github.com/tokio-rs/tracing |
| `tracing-core` | `0.1.37` | `MIT` | https://github.com/tokio-rs/tracing |
| `try-lock` | `0.2.5` | `MIT` | https://github.com/seanmonstar/try-lock |
| `tungstenite` | `0.26.2` | `MIT OR Apache-2.0` | https://github.com/snapview/tungstenite-rs |
| `typed-index-collections` | `3.5.0` | `MIT OR Apache-2.0` | https://github.com/zheland/typed-index-collections |
| `typenum` | `1.20.1` | `MIT OR Apache-2.0` | https://github.com/paholg/typenum |
| `unicase` | `2.10.0` | `MIT OR Apache-2.0` | https://github.com/seanmonstar/unicase |
| `unicode-bidi` | `0.3.18` | `MIT OR Apache-2.0` | https://github.com/servo/unicode-bidi |
| `unicode-ident` | `1.0.27` | `(MIT OR Apache-2.0) AND Unicode-3.0` | https://github.com/dtolnay/unicode-ident |
| `unicode-linebreak` | `0.1.5` | `Apache-2.0` | https://github.com/axelf4/unicode-linebreak |
| `unicode-script` | `0.5.9` | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-script |
| `unicode-segmentation` | `1.14.0` | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-segmentation |
| `unicode-vo` | `0.1.0` | `MIT/Apache-2.0` | https://github.com/RazrFalcon/unicode-vo |
| `unicode-width` | `0.2.3` | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-width |
| `unicode-xid` | `0.2.6` | `MIT OR Apache-2.0` | https://github.com/unicode-rs/unicode-xid |
| `unsafe-libyaml` | `0.2.11` | `MIT` | https://github.com/dtolnay/unsafe-libyaml |
| `untrusted` | `0.9.0` | `ISC` | https://github.com/briansmith/untrusted |
| `unty` | `0.0.4` | `MIT OR Apache-2.0` | https://github.com/bincode-org/unty |
| `url` | `2.5.9` | `MIT OR Apache-2.0` | https://github.com/servo/rust-url |
| `usvg` | `0.49.0` | `Apache-2.0 OR MIT` | https://github.com/linebender/resvg |
| `utf_types` | `1.0.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf_types |
| `utf-8` | `0.7.6` | `MIT OR Apache-2.0` | https://github.com/SimonSapin/rust-utf8 |
| `utf8_iter` | `1.1.0` | `Apache-2.0 OR MIT` | https://github.com/hsivonen/utf8_iter |
| `uuid` | `1.30.0` | `Apache-2.0 OR MIT` | https://github.com/uuid-rs/uuid |
| `version_check` | `0.9.5` | `MIT/Apache-2.0` | https://github.com/SergioBenitez/version_check |
| `vtable` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/slint-ui/slint |
| `vtable-macro` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/slint-ui/slint |
| `want` | `0.3.2` | `MIT` | https://github.com/seanmonstar/want |
| `webbrowser` | `1.2.8` | `MIT OR Apache-2.0` | https://github.com/amodm/webbrowser-rs |
| `webpki-roots` | `1.0.12` | `CDLA-Permissive-2.0` | https://github.com/rustls/webpki-roots |
| `weezl` | `0.1.12` | `MIT OR Apache-2.0` | https://github.com/image-rs/weezl |
| `wgpu` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `wgpu-core` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `wgpu-core-deps-windows-linux-android` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `wgpu-hal` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `wgpu-naga-bridge` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `wgpu-types` | `30.0.2` | `MIT OR Apache-2.0` | https://github.com/gfx-rs/wgpu |
| `widestring` | `1.2.1` | `MIT OR Apache-2.0` | https://github.com/VoidStarKat/widestring-rs |
| `windows` | `0.61.3` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows` | `0.62.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows_x86_64_msvc` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-collections` | `0.2.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-collections` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.61.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-core` | `0.62.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-future` | `0.3.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-implement` | `0.60.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-interface` | `0.59.3` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.1.3` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.101.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-link` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.2.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-numerics` | `0.3.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.3.4` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-result` | `0.4.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-service` | `0.8.1` | `MIT OR Apache-2.0` | https://github.com/mullvad/windows-service-rs |
| `windows-strings` | `0.4.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-strings` | `0.5.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.52.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-sys` | `0.61.2` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-targets` | `0.52.6` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.1.0` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `windows-threading` | `0.2.1` | `MIT OR Apache-2.0` | https://github.com/microsoft/windows-rs |
| `winit` | `0.30.13` | `Apache-2.0` | https://github.com/rust-windowing/winit |
| `winnow` | `1.0.5` | `MIT` | https://github.com/winnow-rs/winnow |
| `writeable` | `0.6.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `xml-rs` | `0.8.29` | `MIT` | https://github.com/kornelski/xml-rs |
| `xmlwriter` | `0.1.0` | `MIT` | https://github.com/RazrFalcon/xmlwriter |
| `yazi` | `0.2.2` | `Apache-2.0 OR MIT` | https://github.com/dfrg/yazi |
| `yoke` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `yoke-derive` | `0.8.4` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zeno` | `0.3.3` | `Apache-2.0 OR MIT` | https://github.com/dfrg/zeno |
| `zerocopy` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerocopy-derive` | `0.8.66` | `BSD-2-Clause OR Apache-2.0 OR MIT` | https://github.com/google/zerocopy |
| `zerofrom` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerofrom-derive` | `0.1.8` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zeroize` | `1.9.2` | `Apache-2.0 OR MIT` | https://github.com/RustCrypto/utils |
| `zerotrie` | `0.2.5` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec` | `0.11.9` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zerovec-derive` | `0.11.7` | `Unicode-3.0` | https://github.com/unicode-org/icu4x |
| `zlib-rs` | `0.6.10` | `Zlib` | https://github.com/trifectatechfoundation/zlib-rs |
| `zmij` | `1.0.23` | `MIT` | https://github.com/dtolnay/zmij |
| `zune-core` | `0.5.6` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/etemesi254/zune-image |
| `zune-jpeg` | `0.5.19` | `MIT OR Apache-2.0 OR Zlib` | https://github.com/etemesi254/zune-image/tree/dev/crates/zune-jpeg |
