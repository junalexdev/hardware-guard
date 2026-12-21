# Cambios

## 0.3.0 — 2026-12-21

### Interfaz e idiomas

- Español, inglés y portugués en toda la interfaz, la ayuda de la línea de comandos,
  los reportes y los avisos (detección automática, `--idioma`, opción 8 del menú).
- El menú ya no se cierra tras cada acción; nuevas opciones: ver registros guardados,
  información del programa (huella SHA-256), ayuda e idioma.
- Nuevo comando `info` (alias `about`).
- Vigilancia: aviso diario opcional de "todo bien" (`--latido`) e idioma de los avisos.

### Veracidad del resultado

- Las piezas que no se pudieron leer se marcan como **no comparadas** (antes, sin sudo,
  la RAM aparecía como "ya no está" y como cambio crítico).
- Actualizar la BIOS o el firmware es un aviso, no un cambio de pieza; un cambio de
  controlador es informativo.
- Se ignoran las variaciones de medición de la capacidad de diseño de la batería (≤ 3 %).
- Un dato que el primer registro no tenía (versión anterior del programa) es informativo.
- Se detectan las máquinas virtuales y se avisa si el programa que escaneó cambió.
- Capacidades en Windows con las mismas unidades que en Linux (GB, Wh).

### Seguridad

- Reportes HTML verificables byte por byte (`verificar reporte.html`), que además
  contienen el registro.
- Números de serie con letras parecidas de otros alfabetos se muestran escapados.
- Límites de tamaño, de piezas y de detalles; solo se leen archivos normales.
- Windows: PowerShell solo con módulos de System32; datos de la vigilancia en
  `Program Files`; detección de administrador con `fltmc`; comillas tipográficas
  escapadas al relanzar como administrador.
- systemd: más restricciones para el servicio de vigilancia.
- Pruebas de seguridad (`tests/seguridad.rs`) y de punta a punta (`tests/cli.rs`);
  auditoría en `docs/AUDITORIA.md`.

## 0.2.0 — 2026-12-19

Reescritura completa en Rust.

- Las piezas se emparejan por número de serie: un disco que cambia de nombre
  (`sda` → `sdb`) ya no se reporta como reemplazo; un módulo de RAM movido de
  ranura se marca como aviso.
- Un primer escaneo hecho sin permisos de administrador ya no produce falsos
  "cambios críticos" al comparar con uno hecho como administrador.
- Las memorias USB, tarjetas SD y discos externos no se registran.
- El escaneo hecho al comparar se guarda como `despues-*.json`, así no aparece
  en la lista de registros "antes" del menú.
- Aviso si los escaneos son de equipos con distinto nombre.
- Nueva opción del menú: verificar un registro. El código se valida al escribirlo.
- Reporte HTML con modo oscuro y botón para imprimir / guardar como PDF.
- Capacidad de batería en Wh en Linux; adaptadores de red USB detectados como externos.
- Soporte experimental para macOS.
- Lee los registros creados por la versión 0.1 (Go).
- Binarios para Windows, Linux y macOS (amd64 y arm64) generados en GitHub Actions.

### Modo vigilancia

- `vigilar instalar | ejecutar | estado | probar | aceptar | desinstalar`, y opción 4 del menú.
- Revisión al encender, al volver de suspensión y cada 6 horas (systemd, Programador de
  tareas de Windows con batería e inicio rápido, launchd).
- Avisos por ntfy (con reenvío opcional a correo) y Telegram, sin números de serie,
  sin repetir el mismo problema y con reintentos si no hay internet.
- Aceptar cambios o desinstalar la vigilancia también envía un aviso.

### Seguridad

- Los archivos se crean sin sobrescribir ni seguir enlaces simbólicos (`O_EXCL`) y se
  entregan al usuario real con `fchown`: corrige una posible escalada de privilegios al
  ejecutar con sudo en una carpeta compartida.
- Se eliminan los caracteres de control de todo texto del hardware y de los archivos
  (evita resultados falsos dibujados con secuencias de escape en la terminal).
- El registro "después" también se verifica; nueva opción `--codigo-despues`.
- El código del usuario es la autoridad: confirma los datos aunque se editen los campos
  de huella; sin código, el resultado se marca como no verificado.
- Las pantallas internas de laptop se distinguen de los monitores externos: cambiarlas es
  un cambio crítico.
- Programas del sistema solo por ruta absoluta (nunca por el PATH) y, en Unix, solo si
  son de root.
- Límite de tamaño de archivos, rechazo de formatos futuros, `#![forbid(unsafe_code)]` y
  comprobación de desbordamientos también en la versión final.
- Reporte HTML con política CSP; `sudo` solo conserva las variables necesarias.
- CI con `cargo audit`; Releases con atestación de origen de GitHub.

## 0.1.0

- Primera versión (Go): CLI y menú, Windows y Linux, reporte HTML, código de verificación.
