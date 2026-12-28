//! Respaldo del reporte `.html` fuera del equipo. Ese único archivo contiene
//! también el registro completo, así que basta copiarlo a una memoria USB (y
//! tener la foto del código) para poder comparar después. Sin cuentas ni
//! servidores: nada sale por internet.

use crate::{collector, t, tf, util};
use anyhow::{Context, Result};
use std::path::{Path, PathBuf};

/// Unidades que se ofrecen como máximo.
const MAX_DRIVES: usize = 5;

/// Unidad extraíble conectada y con permiso de escritura.
#[derive(Debug, Clone, PartialEq)]
pub struct Drive {
    pub path: PathBuf,
    /// Nombre que le puso el usuario ("" si no tiene).
    pub label: String,
}

/// Memorias USB y unidades extraíbles montadas en este momento.
pub fn drives() -> Vec<Drive> {
    let mut v = collector::removable_drives();
    v.retain(|d| util::writable(&d.path));
    v.truncate(MAX_DRIVES);
    v
}

/// El archivo ya está en esa unidad (el programa se ejecutó desde la USB).
pub fn is_on(file: &Path, drive: &Drive) -> bool {
    match (file.canonicalize(), drive.path.canonicalize()) {
        (Ok(f), Ok(d)) => f.starts_with(d),
        _ => false,
    }
}

/// Copia el reporte a `dir` sin sobrescribir nada y espera a que el sistema lo
/// escriba en la unidad. Devuelve la ruta de la copia.
///
/// No se vuelve a leer para "comprobarla": el sistema la devolvería desde la
/// memoria RAM y no desde la unidad, así que no detectaría una USB defectuosa.
/// Para eso hay que reconectarla (ver [`advice`]).
pub fn copy(report: &Path, dir: &Path) -> Result<PathBuf> {
    let shown = util::show_path(dir);
    let failed = || {
        tf!(
            "no se pudo guardar el respaldo en {shown}",
            "the backup could not be saved to {shown}",
            "não foi possível salvar o backup em {shown}"
        )
    };
    let data = util::read_limited(report).with_context(failed)?;
    let stem = report.file_stem().unwrap_or_default().to_string_lossy();
    util::create_unique(dir, &stem, "html", data.as_bytes()).with_context(failed)
}

/// Recordatorio después de copiar.
pub fn advice() -> &'static str {
    t!(
        "Expulsa la unidad antes de retirarla y llévatela: no la dejes con el equipo.\nPara comprobar la copia, vuelve a conectarla y verifica ese archivo con tu código (opción 3 del menú).",
        "Eject the drive before unplugging it and take it with you: do not leave it with the computer.\nTo check the copy, plug it in again and verify that file with your code (menu option 3).",
        "Ejete a unidade antes de retirá-la e leve-a com você: não a deixe com o computador.\nPara conferir a cópia, conecte-a de novo e verifique esse arquivo com o seu código (opção 3 do menu)."
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn copies_without_overwriting() {
        let dir = std::env::temp_dir().join(format!("hg-respaldo-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let usb = dir.join("usb");
        std::fs::create_dir_all(&usb).unwrap();
        let report = dir.join("escaneo-pc.html");
        std::fs::write(&report, "<html>ñ</html>").unwrap();
        std::fs::write(usb.join("escaneo-pc.html"), "otro").unwrap();

        let c = copy(&report, &usb).unwrap();
        assert_eq!(c, usb.join("escaneo-pc-2.html"));
        assert_eq!(std::fs::read(&c).unwrap(), std::fs::read(&report).unwrap());
        assert_eq!(
            std::fs::read(usb.join("escaneo-pc.html")).unwrap(),
            b"otro",
            "no se toca lo que ya había"
        );
        let e = copy(&report, &dir.join("no-existe")).unwrap_err();
        assert!(e.to_string().contains("respaldo"), "{e}");

        let drive = Drive {
            path: usb,
            label: String::new(),
        };
        assert!(is_on(&c, &drive));
        assert!(!is_on(&report, &drive));
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
