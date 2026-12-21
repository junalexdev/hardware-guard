# Política de seguridad

Hardware Guard existe para proteger a personas que dejan su equipo en manos de
otros, así que los fallos de seguridad son prioridad.

## Cómo reportar una vulnerabilidad

**No abras un issue público.** Usa el reporte privado de GitHub:
pestaña *Security* → *Report a vulnerability* de este repositorio.

Incluye, si puedes:

- versión (`hardware-guard --version`) y sistema operativo;
- pasos para reproducirlo y qué consigue un atacante (por ejemplo: "un registro
  alterado pasa como verificado");
- un registro de ejemplo, con los números de serie borrados.

Responderemos en un plazo de 7 días y avisaremos cuando haya una versión corregida.

## Qué se considera vulnerabilidad

- Que un registro modificado o reemplazado pase como verificado.
- Que un cambio de pieza interna no se detecte cuando el hardware sí informa el cambio.
- Ejecución de código, escritura de archivos fuera de la carpeta elegida o escalada
  de privilegios al ejecutar como administrador.
- Fugas del tema de ntfy, del token de Telegram o de números de serie en los avisos.

Las limitaciones descritas en la sección *Seguridad* del README (administrador
que desactiva la vigilancia, firmware que falsifica números de serie, piezas sin
identificación electrónica) no se consideran vulnerabilidades.
