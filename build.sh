#!/usr/bin/env bash
# Prueba y compila Hardware Guard para este equipo en la carpeta dist/.
# Los binarios para Windows y macOS los genera GitHub Actions al publicar
# una versión (ver .github/workflows/release.yml).
set -euo pipefail
cd "$(dirname "$0")"
[ -f "$HOME/.cargo/env" ] && . "$HOME/.cargo/env"
cargo fmt --check
cargo clippy --all-targets -- -D warnings
cargo test
cargo build --release
case "$(uname -m)" in
  aarch64|arm64) ARCH=arm64 ;;
  *) ARCH=amd64 ;;
esac
mkdir -p dist
# Copia a un temporal y renombra: funciona aunque el programa esté abierto.
cp target/release/hardware-guard "dist/.nuevo" && mv -f "dist/.nuevo" "dist/hardware-guard-linux-$ARCH"
echo "  dist/hardware-guard-linux-$ARCH"
# Windows (opcional): sudo apt install gcc-mingw-w64-x86-64 && rustup target add x86_64-pc-windows-gnu
if command -v x86_64-w64-mingw32-gcc >/dev/null && rustup target list --installed | grep -q x86_64-pc-windows-gnu; then
  cargo build --release --target x86_64-pc-windows-gnu
  cp target/x86_64-pc-windows-gnu/release/hardware-guard.exe dist/hardware-guard-windows-amd64.exe
  echo "  dist/hardware-guard-windows-amd64.exe"
fi
