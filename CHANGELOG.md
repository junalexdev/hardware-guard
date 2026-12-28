# Cambios

## 0.3.5 — 2026-12-28

- `verificar` comprueba también el registro «después» de una comparación, con la opción nueva
  `--codigo-despues`. Antes daba por bueno lo que decía el propio reporte (el código que traía o
  que el escaneo fue en vivo) y terminaba en 0. **Cambia el código de salida:** en un reporte de
  comparación, sin `--codigo-despues` o si no coincide, ahora termina en 3.
- Respaldo: después de escanear, el menú ofrece copiar el reporte a una memoria USB o abrir su
  carpeta para adjuntarlo a un correo. En la línea de comandos: `escanear --respaldo <carpeta>`.
- Vigilancia: una revisión automática ya no puede coincidir con `aceptar`, reinstalar o
  desinstalar. Si coincidían, podía perderse un aviso o llegar uno falso de «registro base
  modificado».
- Vigilancia: los archivos se guardan de forma más segura ante un corte de luz, y si el estado
  está dañado se dice en el registro del sistema en lugar de ignorarlo.
- Los tokens de Telegram y ntfy se pueden escribir sin que se vean ni queden en el historial:
  usa `--telegram-token` o `--ntfy-token` sin valor. También se leen de la entrada estándar.
- Vigilancia: `ejecutar`, `aceptar` y `probar` dicen claramente si no está instalada.
- En inglés: `--code`, `--after-code` y `--backup` equivalen a `--codigo`, `--codigo-despues` y
  `--respaldo`.
- Pantallas que solo informan el año del modelo ya no muestran «semana 255».
- Linux: aviso si no se pueden leer las horas de uso de un disco a pesar de tener permisos.
- Linux: una dirección MAC aleatoria ya no se registra como si fuera la de fábrica.
- Para compilar hace falta Rust 1.89 o superior (las dependencias ya pedían más de 1.80).

## 0.3.4 — incluida en la 0.3.5

- Batería: que la misma batería informe otra capacidad de diseño (hasta un 10 %) ya no sale
  como cambio si el resto de sus datos coincide y los ciclos no bajaron. Caso real: 34.5 y
  35.6 Wh con ocho días de diferencia.
- El escaneo lista las **piezas para fotografiar**: las que no informan número de serie o lo
  comparten con otra.
- BIOS: si la nueva es más antigua que la anterior, el aviso lo dice.
- README: qué hacer con el token de Telegram antes de entregar el equipo, y descripción
  correcta de `--latido`.

## 0.3.3 — 2026-12-27

- Vigilancia: los errores al enviar un aviso se explican en el idioma del usuario y dicen
  qué revisar (sin internet, token no válido, chat equivocado, fecha del equipo…). Antes
  salían en inglés: "io: Connection refused (os error 111)".

## 0.3.2 — 2026-12-27

Correcciones de una revisión completa del código.

### Comparación

- Comparar escaneos hechos desde sistemas operativos distintos (por ejemplo, Windows
  y una USB de Linux) daba siempre "cambios importantes". Ahora solo se compara lo que
  ambos informan igual y el veredicto es "comparación parcial"; un cambio comprobable
  (número de serie de la RAM, IDs PCI, tamaño del disco…) sigue siendo crítico.
- Un nombre distinto de la tarjeta gráfica o de red con los mismos IDs PCI (al actualizar
  `pci.ids` o el controlador) es informativo; antes era crítico.
- Conectar otro monitor externo en el mismo puerto es un aviso y no genera alerta.
- Las notas de "posible reemplazo" no repiten el fabricante, revelan letras parecidas de
  otros alfabetos y se limitan a 4 candidatos por pieza.
- Linux: una tarjeta SD en un lector integrado ya no se registra como disco interno.

### Vigilancia

- Aceptar cambios sin internet ya no pierde el aviso ni borra los que estaban pendientes.
- Reinstalar avisa al canal que había antes y conserva sus avisos pendientes.
- El mismo problema ya no se repite en cada revisión porque suban las horas de uso del
  disco, ni por usar `--latido` (que ahora lo recuerda una vez al día).
- Los avisos se guardan antes de enviarlos, y la espera sin internet es de 10 minutos en
  total, no por cada aviso.
- Una redirección del servidor de avisos ya no cuenta como "aviso enviado".

### Mensajes

- Los errores al guardar archivos y los de registros dañados se muestran en el idioma del
  usuario (antes: "Permission denied (os error 13)").

### Lanzador

- `iniciar.sh` ya no repite el programa sin permisos cuando hay cambios críticos.

## 0.3.1 — 2026-12-22

Correcciones de un análisis QA con el programa real.

- **Veracidad:** si un tipo de pieza (por ejemplo, la RAM sin sudo) no se pudo leer
  en ninguno de los dos escaneos, el resultado decía "sin cambios". Ahora aparece
  como "no se pudo comparar" y el veredicto es "comparación incompleta".
- Una comparación en la que algún escaneo se hizo sin permisos de administrador
  nunca se da por completa, y ya no se afirma que una pieza "no informa número de
  serie" cuando en realidad no se pudo leer.
- Si el código escrito difiere en 1 o 2 caracteres, se sugiere revisar la foto.
- Mensajes de error del sistema y de la línea de comandos traducidos (antes
  salían en inglés: "No such file or directory", "unrecognized subcommand"…), con
  sugerencias para comandos mal escritos.
- Ayuda de la línea de comandos traducida por completo ("Uso", "Opciones"…).
- Menú: una opción no válida muestra un aviso en lugar de pedir "Enter".
- Los nombres no repiten el fabricante ("HP HP Laptop" → "HP Laptop";
  "AuthenticAMD" → "AMD").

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
