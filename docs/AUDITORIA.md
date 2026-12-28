# Auditoría de seguridad — Hardware Guard 0.3.5

Fecha: 2026-12-21, ampliada el 2026-12-28. Revisión del código completo (versiones 0.2 y 0.3), pruebas de
ataques simulados y prueba real en un HP 15 con Ubuntu.

## Modelo de amenaza

**Atacante:** el técnico (o cualquiera con acceso físico al equipo mientras está en
reparación). Puede tener la contraseña de administrador, editar archivos, cambiar
piezas, reinstalar programas y conocer este código fuente.

**Lo que se protege:**

1. Que el usuario sepa si cambiaron piezas.
2. Que un registro o un reporte no se pueda modificar sin que se note.
3. Que el programa no pueda ser usado para dañar el equipo al ejecutarse como administrador.

**Ancla de confianza:** el código de verificación que el usuario fotografía antes de
entregar el equipo. Todo lo demás (archivos en el equipo, huellas internas) se
considera manipulable.

## Metodología

- Lectura de todo el código buscando entradas no confiables: hardware (nombres de
  dispositivos, números de serie), archivos (registros y reportes), variables de
  entorno, programas externos y red.
- Pruebas automáticas de cada ataque (`tests/seguridad.rs`, 14 pruebas), entre ellas
  5000 mutaciones aleatorias de un registro.
- Pruebas de punta a punta con el binario real (`tests/cli.rs`): escanear, verificar,
  comparar y alterar archivos.
- `cargo clippy -D warnings` en Linux, Windows y macOS; `cargo audit` en cada cambio (CI).
- Prueba real comparando un registro del 19/12 con el equipo dos días después.

## Hallazgos

Gravedad: **Alta** = permite engañar al usuario o dañar el sistema; **Media** = lo
permite en condiciones particulares; **Baja** = robustez o defensa en profundidad;
**Veracidad** = el programa mostraba algo incorrecto sin que hubiera ataque.

| # | Gravedad | Hallazgo | Estado |
|---|---|---|---|
| 1 | Alta | Con sudo, los archivos se escribían siguiendo enlaces simbólicos y se entregaban al usuario con `chown`: se podía sobrescribir y adueñarse de `/etc/shadow`. | Corregido (0.2): creación con `O_EXCL` y `fchown` sobre el archivo abierto |
| 2 | Alta | Un nombre de dispositivo USB con secuencias de escape podía "dibujar" un `[OK] SIN CAMBIOS` falso en la terminal. | Corregido (0.2): se eliminan caracteres de control e invisibles |
| 3 | Alta | Al comparar dos archivos, el registro "después" no se verificaba: bastaba copiar el "antes". | Corregido (0.2): se verifica y, sin código, se marca "sin verificar" |
| 4 | Alta | Un reporte HTML se podía editar (por ejemplo, el veredicto) sin forma de detectarlo. | Corregido (0.3): reportes con sus datos incluidos y verificación byte por byte |
| 5 | Alta | Ejecutar el "después" sin permisos ocultaba la RAM y daba un resultado confuso. | Corregido (0.3): piezas "no comparadas" y veredicto "comparación incompleta" |
| 6 | Media | El cambio de la pantalla interna de una laptop solo daba un aviso. | Corregido (0.2): se detecta la pantalla interna en los 3 sistemas |
| 7 | Media | Los programas del sistema se buscaban en el PATH: con permisos de administrador podía ejecutarse uno falso. | Corregido (0.2): ruta absoluta, y en Unix solo si son de root |
| 8 | Media | Windows: un módulo de PowerShell plantado en Documentos podía reemplazar `Get-PhysicalDisk` y falsear números de serie. | Corregido (0.3): solo módulos de System32 |
| 9 | Media | Windows: la carpeta de la vigilancia en `ProgramData` podía crearla antes otro usuario, quedar como dueño y editar el registro base. | Corregido (0.3): datos dentro de `Program Files` |
| 10 | Media | Un escaneo dentro de una máquina virtual que imite el hardware no se distinguía. | Corregido (0.3): detección del hipervisor; crítico al comparar |
| 11 | Media | Un número de serie con letras cirílicas iguales a las latinas se veía idéntico al original. | Corregido (0.3): se muestran como `\u{...}` |
| 12 | Baja | Archivos con miles de piezas podían hacer muy lenta la comparación; un FIFO o `/dev/zero` podía bloquear la lectura. | Corregido (0.3): límites y solo archivos normales |
| 13 | Baja | Windows: comillas tipográficas en la ruta del programa podían romper el comando de PowerShell al relanzar como administrador. | Corregido (0.3) |
| 14 | Baja | Windows: `net session` fallaba como administrador si el servicio "Servidor" estaba desactivado. | Corregido (0.3): `fltmc` primero |
| 15 | Baja | Una copia manipulada del programa no se podía distinguir de la oficial. | Mitigado (0.3): `info` muestra la huella SHA-256 y se avisa si el programa cambió entre escaneos |
| 16 | Baja | Si alguien apaga la vigilancia sin desinstalarla, no llega ningún aviso. | Mitigado (0.3): aviso diario opcional; si deja de llegar, algo pasa |
| 17 | Veracidad | Actualizar la BIOS se reportaba como cambio crítico de pieza. | Corregido (0.3): aviso con explicación |
| 18 | Veracidad | La capacidad de diseño de la batería varía unas décimas entre lecturas en Linux (encontrado en la prueba real). | Corregido (0.3): tolerancia del 3 % |
| 19 | Veracidad | Un dato que el registro antiguo no tenía (agregado por una versión más nueva) aparecía como cambio (encontrado en la prueba real). | Corregido (0.3): se informa sin subir la gravedad |
| 20 | Veracidad | Un cambio de controlador (software) se reportaba como aviso de hardware. | Corregido (0.3): informativo |
| 21 | Veracidad | Con dos escaneos sin sudo, la RAM no se leyó en ninguno y el veredicto era "sin cambios" (análisis QA, 0.3.1). | Corregido (0.3.1): fila "no se pudo comparar" y veredicto "incompleta" |
| 22 | Veracidad | Sin permisos, se afirmaba que la placa "no informa número de serie" cuando no se pudo leer. | Corregido (0.3.1): el texto dice lo que se sabe |
| 23 | Baja | Mensajes de error del sistema y de clap en inglés en la interfaz en español y portugués. | Corregido (0.3.1) |
| 24 | Baja | Un error de 1 carácter al escribir el código se presentaba solo como "registro reemplazado". | Corregido (0.3.1): pista para revisar la foto (sin debilitar la verificación) |
| 25 | Media | Vigilancia: aceptar cambios sin internet perdía el aviso y borraba los pendientes, y reinstalar cambiaba el registro base y el canal sin avisar al anterior. | Corregido (0.3.2): los avisos quedan pendientes y la reinstalación avisa al canal anterior |
| 26 | Media | Vigilancia: el estado se guardaba después de los reintentos; apagar el equipo sin internet perdía el aviso. | Corregido (0.3.2): se guarda antes de enviar, con una espera total de 10 minutos |
| 27 | Media | Una redirección (HTTP 3xx) del servidor de avisos contaba como aviso entregado. | Corregido (0.3.2): solo se acepta 2xx |
| 28 | Veracidad | Comparar entre Windows y Linux daba siempre cambios críticos. | Corregido (0.3.2): "comparación parcial" con lo que ambos informan igual |
| 29 | Veracidad | Un nombre nuevo en `pci.ids` para la misma tarjeta era un cambio crítico. | Corregido (0.3.2): deciden los IDs PCI |
| 30 | Veracidad | Otro monitor externo en el mismo puerto era un cambio crítico. | Corregido (0.3.2): aviso, sin alerta |
| 31 | Baja | Vigilancia: el mismo problema se avisaba en cada revisión si subían las horas del disco o con el aviso diario activado. | Corregido (0.3.2) |
| 32 | Baja | `iniciar.sh` confundía el código de salida 3 con un fallo de permisos y repetía el programa sin sudo. | Corregido (0.3.2) |
| 33 | Baja | Dos registros fabricados al límite de 512 piezas generaban unos 800 MB de notas de "posible reemplazo". | Corregido (0.3.2): 4 candidatos por pieza |
| 34 | Baja | Los errores del sistema al guardar archivos y los de registros dañados salían en inglés. | Corregido (0.3.2) |
| 35 | Baja | Las notas de reemplazo mostraban el número de serie sin revelar letras parecidas (ver el 11) y repetían el fabricante. | Corregido (0.3.2) |
| 36 | Veracidad | Linux: una tarjeta SD en un lector integrado podía registrarse como disco interno. | Corregido (0.3.2): se reconoce por su tipo en `/sys`; falta probarlo con un lector real |
| 37 | Baja | Vigilancia: los errores de red al enviar un aviso salían en inglés y sin decir qué revisar. | Corregido (0.3.3) |
| 38 | Media | `verificar` aceptaba lo que el propio reporte decía del "después" (su código, o que fue un escaneo en vivo) y terminaba en 0: una comparación fabricada parecía auténtica. | Corregido (0.3.5): solo cuentan los códigos que escribe el usuario; salida 3 si falta o no coincide |
| 39 | Baja | Vigilancia: una revisión automática simultánea con `aceptar` o una reinstalación podía pisar el estado (y perder un aviso) o avisar de una manipulación que no hubo. | Corregido (0.3.5): candado del sistema operativo, que no sigue enlaces ni se retiene durante los envíos. Si dos envíos coinciden, un aviso puede llegar repetido |
| 40 | Baja | Vigilancia: un estado dañado o con permisos inseguros se descartaba en silencio, con sus avisos pendientes. | Corregido (0.3.5): se dice en el registro del sistema |
| 41 | Baja | Vigilancia: tras un corte de luz podía volver el archivo anterior, porque no se guardaba la carpeta. | Corregido (0.3.5): `fsync` de la carpeta en Linux y macOS |
| 42 | Baja | Los tokens solo se podían pasar escritos en el comando (historial, lista de procesos y registro de `sudo`), y el menú los mostraba en pantalla. | Corregido (0.3.5): se piden sin mostrarlos o por la entrada estándar; en el comando se avisa |
| 43 | Veracidad | Linux: con permisos, no poder leer SMART no se decía. | Corregido (0.3.5): aviso con el comando para ver la causa |
| 44 | Veracidad | Linux: si no se podía leer la MAC de fábrica, se registraba la aleatoria y el siguiente escaneo daba un cambio crítico falso. | Corregido (0.3.5): no se registra y se avisa |

**Total: 44 hallazgos** (5 altos, 10 medios, 17 bajos, 12 de veracidad). Todos corregidos
o mitigados; ninguno conocido queda abierto.

## Riesgos aceptados (límites que ningún programa puede eliminar)

| Riesgo | Por qué se acepta | Recomendación al usuario |
|---|---|---|
| Fabricar un registro falso con el mismo código de 80 bits | Requiere en promedio 2^80 cálculos de SHA-256: millones de años de GPU | Ninguna |
| Un sistema operativo manipulado (controlador o núcleo modificado) puede mentirle al programa | El programa confía en lo que le dice el sistema | Comparar arrancando desde una USB de Linux "live" |
| Un firmware modificado puede informar números de serie falsos | Igual que el anterior; los contadores SMART lo dificultan | Revisar también las horas de uso del disco |
| Quien es administrador puede desactivar la vigilancia | Es su equipo mientras lo tiene | Escaneo manual con la foto del código; aviso diario |
| Un reporte de comparación con un "después" fabricado es coherente consigo mismo | El "después" solo es auténtico si lo hizo el usuario: por eso `verificar` termina en 3 sin `--codigo-despues` | Hacer siempre la comparación uno mismo y anotar el código que muestra; nunca copiarlo del reporte que se quiere verificar |
| Una memoria USB defectuosa puede perder el respaldo sin dar error al copiar | El sistema confirma la escritura, pero no se puede releer la unidad sin desconectarla | Reconectar la USB y usar `verificar` con el código |
| Piezas sin identificación electrónica (teclado interno, carcasa) | No informan número de serie | Inspección visual |

## Cómo repetir las pruebas

```bash
cargo test                    # 148 pruebas: unitarias, de seguridad y de punta a punta
cargo test --test seguridad   # solo los ataques simulados
cargo clippy --all-targets -- -D warnings
cargo install cargo-audit && cargo audit
```
