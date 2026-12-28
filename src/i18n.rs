//! Idiomas de la interfaz: español, inglés y portugués.
//!
//! Las traducciones viven junto al código que las usa, con las macros [`t!`]
//! (texto fijo) y [`tf!`] (texto con formato). Así cada mensaje se lee en su
//! contexto y es imposible olvidar una traducción: si falta un idioma, el
//! programa no compila.
//!
//! El idioma activo es global para el programa, pero cada hilo puede fijar el
//! suyo temporalmente con [`with`]. Eso permite volver a generar un reporte en
//! el idioma en que se creó (para verificarlo) sin cambiar el de la pantalla,
//! y que las pruebas en paralelo no se pisen entre sí.

use serde::{Deserialize, Serialize};
use std::cell::Cell;
use std::sync::atomic::{AtomicU8, Ordering};

/// Idioma de la interfaz.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
pub enum Lang {
    #[default]
    #[serde(rename = "es")]
    Es,
    #[serde(rename = "en")]
    En,
    #[serde(rename = "pt")]
    Pt,
}

/// Todos los idiomas disponibles, en el orden en que se ofrecen.
pub const ALL: [Lang; 3] = [Lang::Es, Lang::En, Lang::Pt];

impl Lang {
    /// Código ISO 639-1 (para `<html lang>` y `--idioma`).
    pub fn code(self) -> &'static str {
        match self {
            Lang::Es => "es",
            Lang::En => "en",
            Lang::Pt => "pt",
        }
    }

    /// Nombre del idioma escrito en ese mismo idioma.
    pub fn native_name(self) -> &'static str {
        match self {
            Lang::Es => "Español",
            Lang::En => "English",
            Lang::Pt => "Português",
        }
    }

    /// Interpreta un código o una variable de entorno de idioma
    /// ("es", "es_MX.UTF-8", "pt-BR", "English"...).
    pub fn parse(s: &str) -> Option<Lang> {
        let s = s.trim().to_ascii_lowercase();
        let base: String = s.chars().take_while(|c| c.is_ascii_alphabetic()).collect();
        match base.as_str() {
            "es" | "spa" | "espanol" | "spanish" => Some(Lang::Es),
            "en" | "eng" | "english" | "ingles" => Some(Lang::En),
            "pt" | "por" | "portugues" | "portuguese" => Some(Lang::Pt),
            // "español" / "português" escritos con tilde.
            _ if s.starts_with("espa") => Some(Lang::Es),
            _ if s.starts_with("portu") => Some(Lang::Pt),
            _ => None,
        }
    }

    fn from_u8(v: u8) -> Lang {
        match v {
            1 => Lang::En,
            2 => Lang::Pt,
            _ => Lang::Es,
        }
    }

    fn to_u8(self) -> u8 {
        match self {
            Lang::Es => 0,
            Lang::En => 1,
            Lang::Pt => 2,
        }
    }
}

/// Idioma de todo el programa.
static GLOBAL: AtomicU8 = AtomicU8::new(0);

thread_local! {
    /// Idioma fijado temporalmente en este hilo (tiene prioridad sobre el global).
    static LOCAL: Cell<Option<Lang>> = const { Cell::new(None) };
}

/// Idioma activo en este hilo.
pub fn get() -> Lang {
    LOCAL
        .with(Cell::get)
        .unwrap_or_else(|| Lang::from_u8(GLOBAL.load(Ordering::Relaxed)))
}

/// Cambia el idioma de todo el programa.
pub fn set(l: Lang) {
    GLOBAL.store(l.to_u8(), Ordering::Relaxed);
}

/// Ejecuta `f` con el idioma `l` en este hilo y luego restaura el anterior.
pub fn with<R>(l: Lang, f: impl FnOnce() -> R) -> R {
    let prev = LOCAL.with(|c| c.replace(Some(l)));
    // Restaura el idioma aunque `f` falle con un pánico.
    struct Restore(Option<Lang>);
    impl Drop for Restore {
        fn drop(&mut self) {
            LOCAL.with(|c| c.set(self.0));
        }
    }
    let _restore = Restore(prev);
    f()
}

/// Detecta el idioma del sistema. Orden: variable `HARDWARE_GUARD_LANG`,
/// variables de locale (`LC_ALL`, `LC_MESSAGES`, `LANG`, `LANGUAGE`) y, en
/// Windows, la configuración regional del usuario. Si el idioma del sistema
/// no está traducido, se usa inglés.
pub fn detect() -> Lang {
    for var in [
        "HARDWARE_GUARD_LANG",
        "LC_ALL",
        "LC_MESSAGES",
        "LANG",
        "LANGUAGE",
    ] {
        if let Some(v) = std::env::var(var).ok().filter(|v| !v.is_empty()) {
            // "C" y "POSIX" no indican un idioma: se sigue buscando.
            if v == "C" || v == "POSIX" || v.starts_with("C.") {
                continue;
            }
            return Lang::parse(&v).unwrap_or(Lang::En);
        }
    }
    #[cfg(windows)]
    if let Some(l) = windows_locale() {
        return l;
    }
    Lang::Es
}

/// Lee el idioma regional del usuario en Windows (`reg.exe`, sin PowerShell
/// para que arrancar el programa sea instantáneo).
#[cfg(windows)]
fn windows_locale() -> Option<Lang> {
    let out = crate::collector::command("reg")?
        .args([
            "query",
            "HKCU\\Control Panel\\International",
            "/v",
            "LocaleName",
        ])
        .output()
        .ok()?;
    let text = String::from_utf8_lossy(&out.stdout);
    let value = text
        .lines()
        .find(|l| l.contains("LocaleName"))?
        .split_whitespace()
        .last()?;
    Some(Lang::parse(value).unwrap_or(Lang::En))
}

/// Elige el texto del idioma activo.
///
/// ```
/// # use hardware_guard::t;
/// let s: &str = t!("Hola", "Hello", "Olá");
/// ```
#[macro_export]
macro_rules! t {
    ($es:expr, $en:expr, $pt:expr $(,)?) => {
        match $crate::i18n::get() {
            $crate::i18n::Lang::Es => $es,
            $crate::i18n::Lang::En => $en,
            $crate::i18n::Lang::Pt => $pt,
        }
    };
}

/// Como `format!`, con una cadena por idioma. Cada cadena debe usar los mismos
/// argumentos (se recomiendan capturas por nombre: `"{equipo}"`).
#[macro_export]
macro_rules! tf {
    ($es:literal, $en:literal, $pt:literal $(, $($arg:tt)*)?) => {
        match $crate::i18n::get() {
            $crate::i18n::Lang::Es => format!($es $(, $($arg)*)?),
            $crate::i18n::Lang::En => format!($en $(, $($arg)*)?),
            $crate::i18n::Lang::Pt => format!($pt $(, $($arg)*)?),
        }
    };
}

/// Muestra un valor guardado en el registro en el idioma activo. Los
/// registros guardan algunos valores fijos en español ("interna",
/// "semana 10 de 2020"): aquí se traducen solo para mostrarlos, sin cambiar
/// los datos (que forman parte del código de verificación).
pub fn display_value(key: &str, value: &str) -> String {
    match (key, value) {
        ("conexion", "interna") => t!("interna", "internal", "interna").into(),
        ("conexion", "integrada") => t!("integrada", "built-in", "integrada").into(),
        ("fabricado", v) => {
            // "semana 10 de 2020"
            let parts: Vec<&str> = v.split_whitespace().collect();
            match parts.as_slice() {
                // En el EDID, 255 = el año es el del modelo; 0 = sin semana.
                ["semana", "255", "de", y] => {
                    tf!("modelo de {y}", "{y} model", "modelo de {y}")
                }
                ["semana", "0", "de", y] => y.to_string(),
                ["semana", w, "de", y] => {
                    tf!("semana {w} de {y}", "week {w} of {y}", "semana {w} de {y}")
                }
                _ => v.to_string(),
            }
        }
        _ => value.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_locales() {
        assert_eq!(Lang::parse("es_MX.UTF-8"), Some(Lang::Es));
        assert_eq!(Lang::parse("pt-BR"), Some(Lang::Pt));
        assert_eq!(Lang::parse("en_US"), Some(Lang::En));
        assert_eq!(Lang::parse("Español"), Some(Lang::Es));
        assert_eq!(Lang::parse("português"), Some(Lang::Pt));
        assert_eq!(Lang::parse("fr_FR"), None);
        assert_eq!(Lang::parse(""), None);
    }

    #[test]
    fn thread_override_is_restored() {
        assert_eq!(get(), Lang::Es);
        let inner = with(Lang::Pt, || {
            assert_eq!(t!("a", "b", "c"), "c");
            with(Lang::En, get)
        });
        assert_eq!(inner, Lang::En);
        assert_eq!(get(), Lang::Es);
    }

    #[test]
    fn formats_in_every_language() {
        let equipo = "pc";
        for (l, want) in [
            (Lang::Es, "equipo pc"),
            (Lang::En, "computer pc"),
            (Lang::Pt, "computador pc"),
        ] {
            let got = with(l, || {
                tf!(
                    "equipo {equipo}",
                    "computer {equipo}",
                    "computador {equipo}"
                )
            });
            assert_eq!(got, want);
        }
    }

    #[test]
    fn translates_stored_values() {
        with(Lang::En, || {
            assert_eq!(display_value("conexion", "interna"), "internal");
            assert_eq!(
                display_value("fabricado", "semana 10 de 2020"),
                "week 10 of 2020"
            );
            assert_eq!(
                display_value("fabricado", "semana 255 de 2020"),
                "2020 model"
            );
            assert_eq!(display_value("fabricado", "semana 0 de 2020"), "2020");
            assert_eq!(display_value("tamaño", "8 GB"), "8 GB");
        });
    }
}
