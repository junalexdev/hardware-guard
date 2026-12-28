#!/usr/bin/env bash
# Lanzador para Linux: abre Hardware Guard con permisos de administrador
# y al terminar muestra el reporte en el navegador.
DIR="$(cd "$(dirname "$(readlink -f "$0")")" && pwd)"
case "$(uname -m)" in
  aarch64|arm64) ARCH=arm64 ;;
  *) ARCH=amd64 ;;
esac
BIN="$DIR/dist/hardware-guard-linux-$ARCH"
if [ ! -x "$BIN" ]; then
  echo "No encontré $BIN. Ejecuta ./build.sh primero."
  read -rp "Presiona Enter para salir..." _
  exit 1
fi
echo "Hardware Guard necesita permisos de administrador para leer los números"
echo "de serie de la placa, la RAM y las horas de uso del disco."
echo
# Los permisos se piden aparte: así un código de salida distinto de 0 del
# programa (3 = cambios críticos) no se confunde con una contraseña rechazada.
if sudo -v; then
  # Solo se pasan las variables necesarias para abrir el reporte en el navegador.
  sudo --preserve-env=DISPLAY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR,DBUS_SESSION_BUS_ADDRESS "$BIN" "$@"
else
  echo
  echo "No se obtuvieron permisos de administrador: se ejecutará con datos limitados."
  "$BIN" "$@"
fi
