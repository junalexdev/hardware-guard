//! Reportes en la terminal y en HTML, y la evaluación completa de una
//! comparación (integridad de ambos registros + diferencias de hardware).
//!
//! La evaluación vive aquí, y no en la interfaz, para que el reporte HTML y
//! su verificación posterior usen exactamente la misma lógica.

pub mod evidence;
pub mod html;
pub mod terminal;

use crate::compare::{self, Report, Severity};
use crate::snapshot::{self, Integrity, Loaded};
use crate::{t, tf};
use anyhow::Result;
use chrono::{DateTime, FixedOffset, Utc};
use evidence::ComparisonData;

/// Fecha y hora en el formato del idioma activo.
pub fn format_time(t: &DateTime<Utc>, off: FixedOffset) -> String {
    let local = t.with_timezone(&off);
    match crate::i18n::get() {
        // En inglés se usa el formato ISO: "12/01" sería ambiguo (¿1 de dic. o 12 de ene.?).
        crate::i18n::Lang::En => local.format("%Y-%m-%d %H:%M").to_string(),
        _ => local.format("%d/%m/%Y %H:%M").to_string(),
    }
}

/// Comparación evaluada, lista para mostrar.
#[derive(Debug, Clone)]
pub struct Evaluated {
    pub report: Report,
    /// Filas de "integridad": (registro, resultado de la verificación).
    pub rows: Vec<(String, String)>,
    pub before: Loaded,
    pub after: Loaded,
    pub before_check: Integrity,
    /// Verificación del "después" (None si fue un escaneo en vivo).
    pub after_check: Option<Integrity>,
}

/// Evalúa una comparación: verifica ambos registros con los códigos del
/// usuario y compara el hardware. Un registro no verificado o alterado sube la
/// gravedad del reporte: un resultado "sin cambios" sobre un registro falso no
/// vale nada.
pub fn evaluate(d: &ComparisonData) -> Result<Evaluated> {
    let before = snapshot::parse(&d.antes)?;
    let after = snapshot::parse(&d.despues)?;
    let label_before = t!("Registro «antes»", "«Before» record", "Registro «antes»").to_string();
    let label_after = t!("Registro «después»", "«After» record", "Registro «depois»").to_string();

    let before_check = snapshot::check(&before, d.codigo_antes.as_deref());
    let mut rows = vec![(label_before.clone(), before_check.text.clone())];

    let after_check = if d.despues_en_vivo {
        let code = &after.code;
        rows.push((
            label_after.clone(),
            tf!(
                "Escaneo en vivo de este equipo al comparar (código {code})",
                "Live scan of this computer made when comparing (code {code})",
                "Varredura ao vivo deste computador feita ao comparar (código {code})"
            ),
        ));
        None
    } else {
        // Un "después" en archivo también puede ser falso (una copia del
        // "antes" con otra fecha): se verifica igual.
        let mut c = snapshot::check(&after, d.codigo_despues.as_deref());
        if d.codigo_despues.is_none() && c.severity == Severity::Warning {
            let code = &after.code;
            c.text = tf!(
                "No verificado con código: no se puede descartar que sea una copia. Usa --codigo-despues. (código del archivo: {code})",
                "Not verified with a code: it could be a copy. Use --codigo-despues. (file code: {code})",
                "Não verificado com código: pode ser uma cópia. Use --codigo-despues. (código do arquivo: {code})"
            );
        }
        rows.push((label_after.clone(), c.text.clone()));
        Some(c)
    };

    let mut report = compare::compare(&before.snapshot, &after.snapshot);
    let checks = [
        (label_before, Some(&before_check)),
        (label_after, after_check.as_ref()),
    ];
    for (name, c) in checks.iter().rev() {
        let Some(c) = c else { continue };
        let text = &c.text;
        if c.severity == Severity::Critical {
            report.flag(
                tf!(
                    "Integridad del {name}: {text}",
                    "Integrity of the {name}: {text}",
                    "Integridade do {name}: {text}"
                ),
                c.severity,
            );
        } else if !c.verified {
            report.flag(
                tf!(
                    "{name} sin verificar: {text}",
                    "{name} not verified: {text}",
                    "{name} não verificado: {text}"
                ),
                c.severity,
            );
        }
    }
    Ok(Evaluated {
        report,
        rows,
        before,
        after,
        before_check,
        after_check,
    })
}

/// Por qué conviene fotografiar las piezas sin número de serie propio.
pub fn photo_advice() -> &'static str {
    crate::t!(
        "Estas piezas no tienen un número de serie propio: si las cambian por otras iguales, el programa podría no notarlo. Fotografía sus etiquetas y su aspecto, sin abrir el equipo si no sabes hacerlo.",
        "These parts have no serial number of their own: if they are swapped for identical ones, the program might not notice. Photograph their labels and appearance; do not open the computer if you do not know how.",
        "Estas peças não têm um número de série próprio: se forem trocadas por outras iguais, o programa pode não perceber. Fotografe as etiquetas e a aparência delas, sem abrir o computador se você não souber."
    )
}
