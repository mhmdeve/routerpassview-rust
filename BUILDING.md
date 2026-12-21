# Building RouterPassView

Developed by **Muhammad Hamza Mushtaq (mhmdeve)**. Apache-2.0.

## Prerequisites

- Rust stable (install from <https://rustup.rs>)
- GUI build only: a desktop with OpenGL (Linux: X11 or Wayland)

```bash
git clone https://github.com/mhmdeve/routerpassview-rust.git
cd routerpassview-rust
cargo build --release            # CLI + GUI
cargo build --release --no-default-features   # CLI only, no GUI deps
cargo test
```

Binaries land in `target/release/`:

- `routerpassview` — CLI (`info` / `extract` / `raw` / `profiles`)
- `routerpassview-gui` — desktop app

## Linux

Native build works out of the box. For the GUI you may need the usual
windowing libraries from your distro (X11/Wayland, libGL, libxkbcommon),
which most desktops already have.

### Debian / Ubuntu package (.deb)

Option A — no extra tools, uses `dpkg-deb`:

```bash
cargo build --release
bash packaging/build-deb.sh
sudo apt install ./target/debian/routerpassview_*.deb
```

Option B — `cargo-deb` (metadata is already in `Cargo.toml`):

```bash
cargo install cargo-deb
cargo deb
sudo apt install ./target/debian/routerpassview_*.deb
```

The package installs both binaries to `/usr/bin`, a launcher entry
(`RouterPassView`) and icons under `/usr/share/icons/hicolor/`.

### Other Linux architectures (ARM64 etc.)

```bash
rustup target add aarch64-unknown-linux-gnu
# install a cross linker, e.g. gcc-aarch64-linux-gnu, then:
cargo build --release --target aarch64-unknown-linux-gnu
```

For a fully static CLI (musl), GUI excluded:

```bash
rustup target add x86_64-unknown-linux-musl
cargo build --release --no-default-features --target x86_64-unknown-linux-musl
```

## macOS

```bash
# Apple Silicon
cargo build --release --target aarch64-apple-darwin
# Intel
cargo build --release --target x86_64-apple-darwin
# Universal binary (both)
rustup target add aarch64-apple-darwin x86_64-apple-darwin
cargo build --release --target aarch64-apple-darwin
cargo build --release --target x86_64-apple-darwin
lipo -create -output routerpassview-gui \
  target/aarch64-apple-darwin/release/routerpassview-gui \
  target/x86_64-apple-darwin/release/routerpassview-gui
```

Unsigned builds need right-click → Open on first launch (Gatekeeper),
or sign/notarize with your own Apple Developer ID.

## Windows

Native (on Windows, with the MSVC toolchain from rustup):

```powershell
cargo build --release
# target\release\routerpassview.exe and routerpassview-gui.exe
```

Cross-compile from Linux with MinGW:

```bash
sudo apt install gcc-mingw-w64-x86-64
rustup target add x86_64-pc-windows-gnu
cargo build --release --target x86_64-pc-windows-gnu
# target/x86_64-pc-windows-gnu/release/routerpassview-gui.exe
```

## Notes

- The app icon ships as base64 text in `assets/*.b64`; `build.rs`
  materialises the PNGs during the build.
- No network access is used at runtime, on any platform.
- Decryption keys are supplied by the user and never saved.
