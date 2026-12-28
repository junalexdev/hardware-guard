//! Datos incluidos dentro de los reportes HTML.
//!
//! Cada reporte lleva, en un bloque que el navegador no ejecuta, los datos
//! exactos con los que se generó (los registros, el idioma, la zona horaria y
//! los códigos que escribió el usuario). Gracias a eso:
//!
//! 1. El reporte de escaneo es también el registro: basta guardar un archivo.
//! 2. `hardware-guard verificar reporte.html` vuelve a generar el reporte a
//!    partir de esos datos y lo compara byte por byte con el archivo. Si
//!    alguien cambió una sola letra de lo que se ve (el veredicto, un número de
//!    serie...), ya no coincide.
//!
//! Los datos van en base64 para que ningún texto pueda cerrar la etiqueta
//! `<script>` ni inyectar HTML.

use crate::i18n::Lang;
use crate::{t, tf};
use anyhow::{anyhow, bail, Result};
use chrono::{DateTime, FixedOffset, Utc};
use serde::{Deserialize, Serialize};

/// Marca de apertura del bloque de datos.
pub const OPEN: &str = "<script type=\"application/octet-stream\" id=\"hg-datos\">";
/// Marca de cierre del bloque de datos.
pub const CLOSE: &str = "</script>";

/// Datos de un reporte de escaneo.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanData {
    /// Versión del programa que generó el reporte.
    pub version: String,
    pub idioma: Lang,
    /// Diferencia con UTC en segundos (para mostrar las horas locales).
    pub zona: i32,
    /// Nombre del archivo .json que se guardó junto al reporte.
    pub archivo: String,
    /// Contenido completo del registro (.json), con su código de verificación.
    pub registro: String,
}

/// Datos de un reporte de comparación.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ComparisonData {
    pub version: String,
    pub idioma: Lang,
    pub zona: i32,
    pub generado: DateTime<Utc>,
    /// Registro "antes" completo.
    pub antes: String,
    /// Registro "después" completo.
    pub despues: String,
    /// Código que escribió el usuario para el registro "antes" (si escribió uno).
    #[serde(default)]
    pub codigo_antes: Option<String>,
    /// Código que escribió el usuario para el registro "después".
    #[serde(default)]
    pub codigo_despues: Option<String>,
    /// El "después" fue un escaneo en vivo hecho al comparar.
    pub despues_en_vivo: bool,
}

/// Contenido del bloque de datos de un reporte.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "tipo")]
pub enum Payload {
    #[serde(rename = "escaneo")]
    Scan(ScanData),
    #[serde(rename = "comparacion")]
    Comparison(ComparisonData),
}

impl Payload {
    /// Bytes que se incluyen en el reporte.
    pub fn to_bytes(&self) -> Vec<u8> {
        serde_json::to_vec(self).expect("serializar datos del reporte")
    }

    /// Interpreta los bytes incluidos en un reporte.
    pub fn from_bytes(b: &[u8]) -> Result<Payload> {
        serde_json::from_slice(b).map_err(|e| {
            let e = crate::snapshot::describe_inner_json(&e);
            anyhow!(tf!(
                "los datos del reporte están dañados ({e})",
                "the report's data is damaged ({e})",
                "os dados do relatório estão danificados ({e})"
            ))
        })
    }

    /// Extrae y lee los datos de un reporte HTML.
    pub fn from_html(html: &str) -> Result<Payload> {
        Payload::from_bytes(&extract(html)?)
    }
}

/// Bloque HTML con los datos (no se ejecuta: no es JavaScript).
pub fn block(payload: &[u8]) -> String {
    format!("{OPEN}{}{CLOSE}", crate::util::base64(payload))
}

/// Extrae los bytes del bloque de datos. Debe haber exactamente uno: un
/// segundo bloque podría usarse para que el programa leyera unos datos y el
/// navegador mostrara otros.
pub fn extract(html: &str) -> Result<Vec<u8>> {
    let not_report = || {
        anyhow!(t!(
            "el archivo no es un reporte de Hardware Guard (no contiene sus datos)",
            "the file is not a Hardware Guard report (it does not contain its data)",
            "o arquivo não é um relatório do Hardware Guard (não contém seus dados)"
        ))
    };
    let mut parts = html.split(OPEN);
    let _before = parts.next();
    let inner = parts.next().ok_or_else(not_report)?;
    if parts.next().is_some() {
        bail!(t!(
            "el reporte contiene más de un bloque de datos: fue manipulado",
            "the report contains more than one data block: it was tampered with",
            "o relatório contém mais de um bloco de dados: foi manipulado"
        ));
    }
    let b64 = inner.split(CLOSE).next().ok_or_else(not_report)?;
    crate::util::base64_decode(b64).ok_or_else(|| {
        anyhow!(t!(
            "los datos del reporte están dañados",
            "the report's data is damaged",
            "os dados do relatório estão danificados"
        ))
    })
}

/// Zona horaria guardada en el reporte (o UTC si el valor es imposible).
pub fn offset(seconds: i32) -> FixedOffset {
    FixedOffset::east_opt(seconds).unwrap_or_else(|| FixedOffset::east_opt(0).expect("UTC"))
}

/// Zona horaria local actual, en segundos respecto de UTC.
pub fn local_offset() -> i32 {
    use chrono::Offset;
    chrono::Local::now().offset().fix().local_minus_utc()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> Payload {
        Payload::Scan(ScanData {
            version: "0".into(),
            idioma: Lang::Es,
            zona: -18000,
            archivo: "a.json".into(),
            registro: "</script><img src=x onerror=alert(1)>".into(),
        })
    }

    #[test]
    fn block_round_trip_and_cannot_break_out() {
        let bytes = sample().to_bytes();
        let html = format!("<html>{}</html>", block(&bytes));
        // El texto peligroso no aparece en claro dentro del HTML.
        assert!(!html.contains("<img"));
        assert_eq!(html.matches("</script>").count(), 1);
        assert_eq!(extract(&html).unwrap(), bytes);
    }

    #[test]
    fn rejects_duplicate_or_missing_blocks() {
        let b = block(&sample().to_bytes());
        assert!(extract(&format!("{b}{b}")).is_err());
        assert!(extract("<html></html>").is_err());
        assert!(extract(&format!("{OPEN}no-es-base64!{CLOSE}")).is_err());
    }

    #[test]
    fn absurd_offset_falls_back_to_utc() {
        assert_eq!(offset(10_000_000).local_minus_utc(), 0);
        assert_eq!(offset(-18000).local_minus_utc(), -18000);
    }
}
