# Third-party notices

CoreFlow itself is licensed under the Apache License 2.0 (see `LICENSE`).

Release packages may also contain the following third-party programs. They are distributed
**unmodified, as separate executables** that CoreFlow launches as child processes; they are not
linked into CoreFlow. Each remains under its own license.

| Component | Copyright | License | License text in this package | Source code |
|---|---|---|---|---|
| sing-box | SagerNet and contributors | GPL-3.0-or-later | `licenses/GPL-3.0.txt` | <https://github.com/SagerNet/sing-box> |
| Mihomo | MetaCubeX and contributors | GPL-3.0 | `licenses/GPL-3.0.txt` | <https://github.com/MetaCubeX/mihomo> |
| Xray-core | Project X (XTLS) and contributors | MPL-2.0 | `licenses/MPL-2.0.txt` | <https://github.com/XTLS/Xray-core> |
| Wintun (`wintun.dll`, Windows only) | WireGuard LLC | Wintun Prebuilt Binaries License | `licenses/wintun-LICENSE.txt` | <https://www.wintun.net> |

## Corresponding source for the GPL-licensed cores

The bundled sing-box and Mihomo binaries are the official, unmodified release builds. Run
`sing-box version` or `mihomo -v` (in the `cores` directory of the package) to see the exact
version; the corresponding source code is the matching release tag in the upstream repository
listed above.

For at least three years after each CoreFlow release, the CoreFlow maintainers will also provide
the complete corresponding source code of the bundled GPL components on request, free of charge:
open an issue in the CoreFlow repository that published the release.

## Rust crates

The CoreFlow executables are built from open-source Rust crates. Their names, versions and
declared licenses are listed in `licenses/RUST_DEPENDENCIES.md` (regenerated with
`cargo xtask licenses`).
