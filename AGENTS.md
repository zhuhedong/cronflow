# CoreFlow agent notes

## Build & verification
- Toolchain is pinned by `rust-toolchain.toml` (1.100.1, MSRV 1.92). Use the `cargo xtask` alias for packaging tasks.
- Before finishing a change: `cargo fmt --all`, `cargo clippy --workspace --all-targets -- -D warnings`, `cargo test --workspace`.
- After changing `Cargo.lock`: `cargo xtask licenses` (CI runs `cargo xtask licenses --check`).
- Real-core config tests: `python3 scripts/ci/fetch_cores.py --os <macos|linux|windows> --arch <arm64|amd64> --out cores`, then run tests with `COREFLOW_TEST_CORES_DIR=$PWD/cores` (sing-box `check`, `mihomo -t`, `xray run -test`; Xray needs `geoip.dat`/`geosite.dat` next to its binary).
- A green macOS build does not prove Windows/Linux compile. On macOS, type-check other targets with `cargo clippy --target x86_64-pc-windows-msvc` / `x86_64-unknown-linux-musl` using a fake C compiler (`CC_<target>` pointing at a script that creates an empty object); full GUI builds for those targets need `llvm-rc` (Windows) and fontconfig (Linux) and are verified by CI.

## Conventions
- Backend user-facing messages are bilingual: `coreflow_ir::trf!(zh, en, args...)` / `coreflow_ir::i18n::tr(zh, en)`; daemon logs are English. Data keywords (region names, placeholder node names) stay untranslated.
- The privileged daemon must not do client work (subscriptions, WebDAV, IP checks, update checks, arbitrary TCPing): it answers `HANDLED_BY_CLIENT`.
- Compiled core configs in privileged mode always pass through `coreflow-adapter::config_policy`.
- CI: `.github/workflows/ci.yml` calls the three reusable platform workflows and publishes only when all succeed; actions are pinned by commit SHA.
