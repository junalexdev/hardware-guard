# Hardware Guard

[![CI](../../actions/workflows/ci.yml/badge.svg)](../../actions/workflows/ci.yml)
![Rust](https://img.shields.io/badge/hecho%20con-Rust-orange)
![Plataformas](https://img.shields.io/badge/plataformas-Windows%20%7C%20Linux%20%7C%20macOS-blue)
![Licencia](https://img.shields.io/badge/licencia-MIT-green)

Registra el hardware de tu computadora **antes** de llevarla al servicio técnico
y, al recogerla, te dice si alguna pieza fue cambiada. Con el **modo vigilancia**,
además, te avisa al celular o al correo en cuanto una pieza cambia.

Es un solo ejecutable, sin instalación y sin conexión a internet: llévalo en una
memoria USB, ejecútalo antes de entregar el equipo y otra vez al recogerlo.

Disponible en **español, inglés y portugués** (se elige solo según el idioma del
sistema; también con la opción 8 del menú o `--idioma es|en|pt`).

## Cómo se usa

1. **Antes de entregarla:** abre `hardware-guard` y elige **1) Escanear**.
   - Se guarda `escaneo-<equipo>-<fecha>.json` y un reporte `.html`.
   - Aparece un **código de verificación** como `S176-4BHF-NYWF-BNWN`.
   - **Tómale una foto con el celular** (o anótalo). No hace falta ninguna app.
   - El menú te ofrece **copiar el reporte a una memoria USB** o abrir su carpeta para
     adjuntarlo a un correo. Con ese único `.html` y la foto del código basta para comparar.
2. **Al recogerla:** abre `hardware-guard`, elige **2) Comparar** y escribe el código de la foto.
3. Se abre un reporte con el resultado: ✅ sin cambios · ⚠️ revisar · ❌ cambios importantes.
   Si faltaron permisos para leer alguna pieza, el resultado dice **comparación
   incompleta**: nunca "sin cambios".

El menú también permite verificar registros y reportes, ver los registros guardados,
consultar la huella del programa, leer la ayuda y cambiar el idioma.

### Reportes que no se pueden editar sin que se note

Cada reporte `.html` lleva dentro los datos exactos con los que se generó. Con
`hardware-guard verificar reporte.html --codigo XXXX-…` el programa lo vuelve a
generar y lo compara **byte por byte**: si alguien cambió una sola letra de lo que se
ve (el veredicto, un número de serie…), lo detecta. El reporte del escaneo, además,
sirve como registro: basta con guardar ese único archivo.

> **Consejo:** ejecútalo desde una **memoria USB**: los registros se guardan junto al
> ejecutable, o sea, fuera de la computadora que vas a entregar.

### ¿Por qué el código protege el registro?

El código es una huella (SHA-256) del contenido del escaneo. Si alguien edita el
archivo o lo reemplaza por uno nuevo, la huella cambia y ya no coincide con la foto
que tienes en tu celular. Así la foto sustituye a una app móvil o a un servidor.

## Modo vigilancia: avisos al celular

Además del escaneo manual, Hardware Guard puede quedarse vigilando el equipo:
**en cada encendido, al volver de suspensión y cada 6 horas** compara el hardware con
un registro base y te avisa al celular (y si quieres, al correo) cuando algo cambia.
Si el técnico cambia la RAM y enciende el equipo con internet, te enteras en el momento.

```bash
sudo hardware-guard vigilar instalar --ntfy                       # avisos con la app ntfy
sudo hardware-guard vigilar instalar --ntfy --correo tu@correo.com # y también al correo
sudo hardware-guard vigilar instalar --telegram-token --telegram-chat 123456
```

El token de Telegram (o el de un servidor ntfy privado, `--ntfy-token`) se pide sin mostrarlo.
No lo escribas en el comando: quedaría en el historial de la terminal y en el registro de
`sudo`, que el técnico puede leer. En un script, pásalo por la entrada estándar:
`... --telegram-token --telegram-chat 123456 < token.txt`.

También se activa desde el menú (opción 4). Luego instala la app
[ntfy](https://ntfy.sh) (Android/iPhone, gratis, sin cuenta) y suscríbete al tema que
te muestra el programa. El tema se genera al azar y funciona como una contraseña.

| Comando | Qué hace |
|---|---|
| `vigilar estado` | Configuración, código base y última revisión |
| `vigilar probar` | Envía un aviso de prueba |
| `vigilar aceptar` | Acepta el hardware actual como nuevo registro base (tras una reparación que autorizaste) |
| `vigilar desinstalar` | Desactiva la vigilancia |

Detalles:

- Los avisos dicen **qué** cambió ("Memoria RAM (DIMM A): cambió: Número de serie"),
  pero nunca incluyen números de serie.
- El mismo problema no se repite en cada revisión; sí se avisa cuando aparece uno nuevo
  o cuando todo vuelve a la normalidad. Con `--siempre` avisa en cada revisión.
- Con `--latido` llega un aviso al día aunque todo esté bien (y recuerda los problemas sin
  resolver). **Si deja de llegar, desconfía**: el equipo está apagado, sin internet, o
  alguien quitó la vigilancia o cambió el disco. Nadie te avisará de esa falta: hay que notarla.
- El token de Telegram o de ntfy se guarda en el equipo, en un archivo que solo lee el
  administrador, y el técnico puede serlo. Usa un bot creado solo para esto y, al recoger el
  equipo, cambia el token con `/revoke` en @BotFather.
- Conectar, desconectar o cambiar un monitor externo o un adaptador USB no genera avisos.
- Si no hay internet, el aviso se reintenta durante 10 minutos y queda pendiente para la
  siguiente revisión, aunque apaguen el equipo mientras tanto.
- **Aceptar cambios, reinstalar y desinstalar también te avisan**: si otra persona lo hace,
  te enteras. Al reinstalar se avisa al canal que había antes. Sin internet, el aviso queda
  pendiente, salvo al desinstalar: ahí ya no queda nada en el equipo que pueda enviarlo
  (para detectarlo sirve `--latido`).
- Cada aviso incluye el código del registro base: si cambia sin que tú hayas aceptado
  cambios, alguien alteró la vigilancia.

Funciona con systemd en Linux, con el Programador de tareas en Windows (también con
batería y con el "inicio rápido") y con launchd en macOS (experimental).

## Descarga

Descarga el ejecutable de tu sistema desde la página de
[**Releases**](../../releases/latest):

| Sistema | Archivo |
|---|---|
| Windows 10/11 (Intel/AMD) | `hardware-guard-windows-amd64.exe` |
| Windows en ARM | `hardware-guard-windows-arm64.exe` |
| Linux (Intel/AMD) | `hardware-guard-linux-amd64` |
| Linux ARM (Raspberry Pi 4/5…) | `hardware-guard-linux-arm64` |
| macOS Apple Silicon *(experimental)* | `hardware-guard-macos-arm64` |
| macOS Intel *(experimental)* | `hardware-guard-macos-amd64` |

- **Windows:** doble clic; el programa ofrece reabrirse como administrador.
- **Linux:** `chmod +x hardware-guard-linux-amd64 && sudo ./hardware-guard-linux-amd64`.
  Conviene instalar `smartmontools` (horas de uso de los discos) y `dmidecode` (módulos de RAM).
- **macOS:** `chmod +x hardware-guard-macos-arm64 && ./hardware-guard-macos-arm64`
  (la primera vez: clic derecho → Abrir, porque el binario no está firmado).

## Qué detecta

| Pieza | Datos registrados |
|---|---|
| Equipo / placa madre / BIOS | fabricante, modelo, número de serie, UUID, versión |
| Procesador | modelo, familia, stepping, núcleos |
| RAM (cada módulo) | ranura, fabricante, número de parte, número de serie, tamaño |
| Discos internos | modelo, número de serie, tamaño, **horas de uso y encendidos (SMART)** |
| Tarjeta gráfica | modelo, IDs PCI y del fabricante de la tarjeta |
| Red | modelo y dirección MAC permanente (nunca una aleatoria) |
| Batería | fabricante, número de serie, capacidad de diseño, ciclos de carga |
| Pantalla | fabricante, modelo y número de serie (EDID) |

Reglas de comparación:

- **Contadores de uso** (horas del disco, ciclos de batería): si bajan, la pieza es
  otra aunque el número de serie coincida. Si el disco suma más horas de las que
  pasaron entre escaneos, también se marca, porque es imposible con el mismo disco.
- Las piezas se emparejan **por número de serie** y luego por posición: un disco que
  cambió de nombre (`sda` → `sdb`) se reconoce como el mismo; un módulo de RAM que
  cambió de ranura se marca como *movido*.
- Una pieza que "falta" y otra "nueva" del mismo tipo se reportan como **posible reemplazo**.
- Las memorias USB, tarjetas SD y discos externos no se registran: no son parte del equipo.
- Si un escaneo se hizo sin permisos de administrador, los datos que faltan se
  reportan como aviso, no como cambio; y las piezas que no se pudieron leer se
  marcan como **no comparadas**, no como "ya no está".
- Si los escaneos se hicieron desde **sistemas operativos distintos**, solo se compara lo
  que ambos informan igual, y el resultado dice **comparación parcial**: nunca "sin cambios".
- Si los IDs PCI coinciden, un nombre distinto de la tarjeta gráfica o de red es solo
  informativo: lo que cambió es la base de datos de nombres del sistema.
- Conectar otro monitor externo en el mismo puerto es un aviso, no un cambio crítico.
- Actualizar la BIOS o el firmware de un disco es un aviso (no un cambio de pieza);
  un cambio de controlador (software) es solo informativo.
- Un escaneo hecho dentro de una **máquina virtual** se marca: sus datos no son de hardware real.
- Si el programa que escaneó al recoger no es el mismo archivo que escaneó al entregar,
  se avisa (podría ser una copia manipulada).
- Las piezas sin número de serie propio se listan al escanear, para que les hagas fotos.
- Los números de serie de relleno ("To Be Filled By O.E.M.", "00000000"…) se ignoran.

## Línea de comandos

```bash
hardware-guard                                   # menú interactivo
sudo hardware-guard escanear                     # guarda el registro "antes"
sudo hardware-guard comparar escaneo-....json --codigo XXXX-XXXX-XXXX-XXXX
hardware-guard comparar antes.json despues.json  # compara dos registros
hardware-guard comparar antes.json despues.json -c XXXX-... --codigo-despues YYYY-...
hardware-guard verificar escaneo-....json --codigo XXXX-XXXX-XXXX-XXXX
hardware-guard verificar comparacion-....html -c XXXX-... --codigo-despues YYYY-...
sudo hardware-guard escanear --respaldo /media/yo/MI-USB   # copia el reporte a la USB
hardware-guard info                              # versión y huella SHA-256 del programa
hardware-guard --idioma en scan                  # en inglés (también: pt)
sudo hardware-guard vigilar instalar --ntfy       # ver "Modo vigilancia"
hardware-guard --help
```

Opciones útiles: `--salida <carpeta>` (dónde guardar) y `--abrir` (abre el reporte HTML).

`comparar` termina con **código de salida 3** si encuentra cambios críticos, y `verificar` si
algún registro o el reporte no se pudo confirmar como auténtico. Es útil para scripts o talleres.

Para verificar después un reporte de comparación, anota también el código del «después» que
aparece al comparar: que fue un «escaneo en vivo» solo lo dice el reporte.

## Compilar desde el código

Requisitos: [Rust](https://rustup.rs) estable (1.89 o superior) y, en Linux, un
compilador de C para enlazar (`sudo apt install build-essential`).

```bash
cargo test                 # pruebas (unitarias, de seguridad y de punta a punta)
cargo run -- escanear      # ejecutar sin compilar en modo release
./build.sh                 # fmt + clippy + pruebas + binario en dist/
```

En Linux, `iniciar.sh` abre el menú con `sudo` y muestra el reporte en el navegador;
se puede usar como lanzador de escritorio.

### Publicar una versión

1. Sube la versión en `Cargo.toml` y anota los cambios en `CHANGELOG.md`.
2. `git tag v0.2.0 && git push origin v0.2.0`
3. GitHub Actions compila los ejecutables para los 6 sistemas y crea el Release con
   sus sumas SHA-256.

### Estructura

```
src/main.rs              CLI (clap) y menú interactivo
src/model.rs             estructuras de datos
src/collector/           lectura de hardware
  linux.rs               /sys, /proc, dmidecode, lsblk, smartctl, lspci, ip
  windows.rs             WMI vía PowerShell
  macos.rs               system_profiler, networksetup (experimental)
  edid.rs                identificación de pantallas
src/snapshot.rs          archivo de registro, huella, código e integridad
src/backup.rs            copia del reporte a una memoria USB
src/util.rs              escritura segura de archivos, limpieza de texto, programas del sistema
src/watch/               modo vigilancia: configuración, avisos (ntfy/Telegram) y arranque automático
src/compare.rs           reglas de comparación
src/identity.rs          identidad de una pieza entre sistemas (IDs PCI, series)
src/report/              reporte en terminal y HTML verificable (evidence.rs: datos incluidos)
src/i18n.rs              idiomas (español, inglés, portugués)
tests/seguridad.rs       ataques simulados contra registros y reportes
tests/cli.rs             pruebas de punta a punta con el programa real
docs/AUDITORIA.md        auditoría de seguridad y hallazgos
```

## Hoja de ruta

- [x] CLI + menú, Windows y Linux, reporte HTML, código de verificación.
- [x] Reescritura en Rust, emparejado por número de serie, soporte experimental para macOS.
- [x] Modo vigilancia con avisos al celular y al correo; endurecimiento de seguridad.
- [x] Español, inglés y portugués; reportes HTML verificables; auditoría de seguridad.
- [ ] Probar y ajustar en más marcas de equipos (HP, Lenovo, Dell, Asus, Acer).
- [ ] Interfaz gráfica sencilla.
- [ ] Plataforma para talleres: escaneo al recibir y al entregar, con historial compartido con el cliente.

¿Lo probaste en tu equipo? Abre un *issue* con el reporte (puedes borrar los números
de serie) para mejorar la detección.

## Seguridad

Qué protege Hardware Guard y cómo:

| Ataque | Defensa |
|---|---|
| Editar el registro "antes" (por ejemplo, cambiar un número de serie) | Huella SHA-256 interna: el archivo queda marcado como **ALTERADO** |
| Reemplazar el registro por uno nuevo, con una huella válida | El código de 80 bits de tu foto ya no coincide |
| Hacer pasar una copia del "antes" por el registro "después" | Si el "después" no está verificado con código, se marca como **sin verificar** |
| Fabricar una comparación que incluya su propio código o diga que fue "en vivo" | `verificar` solo acepta los códigos que escribes tú (`--codigo` y `--codigo-despues`) |
| Disco con el número de serie falsificado | Contadores SMART: si las horas bajan, o suben más de lo posible, se marca |
| Nombre de un dispositivo USB con secuencias de escape que "dibujen" un `[OK]` falso | Se eliminan los caracteres de control de todo texto leído del hardware o de archivos |
| Texto con HTML o JavaScript en un nombre de pieza | Todo se escapa, y el reporte tiene una política CSP que solo permite el script de imprimir |
| Enlace simbólico plantado para que, con sudo, se sobrescriba un archivo del sistema | Los archivos se crean con `O_EXCL` (nunca se sobrescribe ni se sigue un enlace) |
| Programa falso en el PATH (`dmidecode`, `powershell`...) ejecutado como administrador | Los programas se ejecutan solo desde carpetas del sistema, por ruta absoluta y, en Unix, solo si son de root |
| Plantar un registro base o una configuración falsos en la vigilancia | Carpeta solo para administradores; en Unix se rechaza si no es de root con permisos `0700`/`0600` |
| Robar la contraseña del correo guardada en el equipo | No se guarda ninguna: los avisos van por ntfy o Telegram, y el correo lo reenvía ntfy |
| Desviar los avisos a otro servidor | Solo HTTPS, con certificados incluidos en el programa y sin seguir redirecciones |
| Editar un reporte HTML (cambiar el veredicto o un dato) | El reporte lleva sus datos dentro: `verificar` lo regenera y lo compara byte por byte |
| Ejecutar el escaneo "después" sin permisos para ocultar piezas | Las piezas no leídas se marcan como **no comparadas** y el resultado es "comparación incompleta" |
| Escanear dentro de una máquina virtual que imita el hardware | Se detecta el hipervisor y se marca como crítico |
| Número de serie con letras de otro alfabeto que se ven iguales | Se muestran como `\u{...}` y cuentan como cambio |
| Módulo de PowerShell plantado en la carpeta del usuario (Windows) | Solo se cargan módulos de System32 |
| Carpeta de la vigilancia creada antes por otro usuario (Windows) | Los datos van en `Program Files`, donde solo el administrador puede crear carpetas |
| Archivos gigantes o anidados para colgar el programa | Límites de tamaño, de piezas y de profundidad |
| Binario modificado al descargarlo | Releases con sumas SHA-256 y atestación de origen de GitHub (`gh attestation verify`); `hardware-guard info` muestra la huella |

Lo que **no** puede evitar (y nadie podría desde software):

- Quien tenga permisos de administrador en el equipo puede desactivar la vigilancia. Si
  cambian el disco, el programa no está en el disco nuevo y no avisará. Por eso el aviso
  de desinstalación, el código base en cada mensaje y, sobre todo, **el escaneo manual
  con la foto del código** siguen siendo la prueba fuerte.
- Un firmware modificado puede informar números de serie falsos.
- Piezas sin identificación electrónica (teclados internos de laptop, carcasas, tornillos)
  no se pueden distinguir de un repuesto igual.
- El ejecutable que llevas en la USB debe seguir siendo tuyo: no dejes la USB con el equipo.

- Si el técnico controla el sistema operativo, podría falsear lo que ve el programa.
  Para máxima seguridad, arranca desde una **USB de Linux "live"** con una copia de
  Hardware Guard descargada de GitHub y haz desde ella **los dos escaneos** (antes y
  después): entre Windows y Linux la comparación es solo parcial.
- Un reporte de comparación prueba que *esos* registros dan *ese* resultado; el
  "después" solo vale si hiciste tú la comparación al recoger el equipo.

El detalle de la auditoría, con cada hallazgo y su estado, está en
[docs/AUDITORIA.md](docs/AUDITORIA.md). ¿Encontraste una vulnerabilidad? Lee [SECURITY.md](SECURITY.md).

## Limitaciones conocidas

- Los procesadores modernos no tienen número de serie accesible: se compara modelo y stepping.
- Algunos fabricantes no graban números de serie en placa o RAM; en ese caso se compara modelo y características.
- Si alguien modifica el firmware para falsificar números de serie, los contadores SMART ayudan, pero no hay garantía absoluta.
- El registro "antes" que queda en la computadora no es de fiar por sí solo: lo que lo protege es el código que fotografiaste.
- Si el reloj del equipo se adelanta a propósito, la regla de "horas imposibles" del disco pierde fuerza (la de horas que retroceden no).

## Licencia

[MIT](LICENSE)
