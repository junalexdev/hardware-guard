//! Guarda y carga escaneos, y calcula su código de verificación.
//!
//! El código de verificación son los primeros 80 bits del SHA-256 del escaneo,
//! escritos en base32 Crockford (sin letras confusas: I, L, O, U). El usuario lo
//! fotografía o lo anota ANTES de entregar el equipo: si alguien modifica el
//! archivo después, el código ya no coincide.
//!
//! ¿Por qué 80 bits y no los 256 completos? Porque una persona tiene que poder
//! copiarlo a mano. Para engañarlo, alguien tendría que fabricar un registro
//! falso cuyo SHA-256 empiece con esos mismos 80 bits: en promedio 2^80
//! intentos, del orden de millones de años de cálculo con una GPU moderna.
//!
//! La huella se calcula sobre los bytes exactos del escaneo tal como están en
//! el archivo (solo se ignoran los espacios fuera de las cadenas, para que
//! reindentar el archivo no lo invalide). No se vuelve a serializar nada antes
//! de calcularla: lo que se verifica es exactamente lo que se lee.

use crate::compare::Severity;
use crate::model::{Snapshot, FORMAT_VERSION};
use crate::{t, tf};
use anyhow::{anyhow, bail, Context, Result};
use serde::{Deserialize, Serialize};
use serde_json::value::RawValue;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};

const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// Formato del archivo en disco.
#[derive(Serialize)]
struct FileOut<'a> {
    escaneo: &'a Snapshot,
    sha256: String,
    codigo_verificacion: &'a str,
    nota: &'a str,
}

/// Lectura del archivo: el escaneo se guarda como texto crudo para calcular
/// la huella sobre los bytes originales.
#[derive(Deserialize)]
struct FileIn<'a> {
    #[serde(borrow)]
    escaneo: Option<&'a RawValue>,
    #[serde(default)]
    sha256: String,
    #[serde(default)]
    codigo_verificacion: String,
}

/// Escaneo leído desde disco junto con su estado de integridad.
#[derive(Debug, Clone)]
pub struct Loaded {
    pub snapshot: Snapshot,
    /// Código calculado a partir del contenido real.
    pub code: String,
    /// El contenido coincide con la huella guardada en el propio archivo.
    /// (Solo detecta ediciones torpes: quien sabe, recalcula la huella. Por
    /// eso lo que manda es el código que anotó el usuario.)
    pub intact: bool,
}

/// Base32 Crockford sin relleno.
fn base32(bytes: &[u8]) -> String {
    let mut out = String::new();
    let (mut buf, mut bits) = (0u32, 0u32);
    for &b in bytes {
        buf = (buf << 8) | b as u32;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(CROCKFORD[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(CROCKFORD[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

/// "ABCDEFGHJKMNPQRS" → "ABCD-EFGH-JKMN-PQRS". Requiere 16 caracteres ASCII.
fn group(c: &str) -> String {
    format!("{}-{}-{}-{}", &c[0..4], &c[4..8], &c[8..12], &c[12..16])
}

/// Devuelve (sha256 en hexadecimal, código de verificación).
fn digest(canonical: &[u8]) -> (String, String) {
    let h = Sha256::digest(canonical);
    (crate::util::hex(&h), group(&base32(&h[..10])))
}

/// Quita los espacios fuera de las cadenas: la forma canónica que se firma.
/// Es compatible con los archivos generados por la versión anterior (Go).
fn compact(json: &str) -> Vec<u8> {
    let mut out = Vec::with_capacity(json.len());
    let (mut in_str, mut escaped) = (false, false);
    for &b in json.as_bytes() {
        if in_str {
            out.push(b);
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_str = false;
            }
        } else if !matches!(b, b' ' | b'\t' | b'\n' | b'\r') {
            if b == b'"' {
                in_str = true;
            }
            out.push(b);
        }
    }
    out
}

/// Serializa el escaneo y devuelve (contenido del archivo, código).
pub fn seal(s: &Snapshot) -> Result<(String, String)> {
    let canonical = serde_json::to_vec(s)?;
    let (sha256, code) = digest(&canonical);
    let note = t!(
        "No modifiques este archivo. Compara el código de verificación con el que anotaste o fotografiaste.",
        "Do not modify this file. Compare the verification code with the one you wrote down or photographed.",
        "Não modifique este arquivo. Compare o código de verificação com o que você anotou ou fotografou."
    );
    let data = serde_json::to_string_pretty(&FileOut {
        escaneo: s,
        sha256,
        codigo_verificacion: &code,
        nota: note,
    })?;
    Ok((data, code))
}

/// Nombre base de los archivos de un escaneo: "escaneo-equipo-20261219-075052".
pub fn file_stem(s: &Snapshot, prefix: &str) -> String {
    format!(
        "{prefix}-{}-{}",
        sanitize(&s.host),
        s.created
            .with_timezone(&chrono::Local)
            .format("%Y%m%d-%H%M%S")
    )
}

/// Escribe un registro ya sellado en `dir` y devuelve la ruta. Nunca
/// sobrescribe un archivo existente ni sigue enlaces simbólicos.
pub fn save_sealed(dir: &Path, stem: &str, data: &str) -> Result<PathBuf> {
    crate::util::create_unique(dir, stem, "json", data.as_bytes()).with_context(|| {
        tf!(
            "no se pudo escribir el registro en {}",
            "could not write the record to {}",
            "não foi possível gravar o registro em {}",
            crate::util::show_path(dir)
        )
    })
}

/// Interpreta el contenido de un archivo de escaneo (JSON).
pub fn parse(data: &str) -> Result<Loaded> {
    if data.len() as u64 > crate::util::MAX_FILE_BYTES {
        bail!(t!(
            "el archivo es demasiado grande para ser un registro",
            "the file is too large to be a record",
            "o arquivo é grande demais para ser um registro"
        ));
    }
    let data = data.trim_start_matches('\u{feff}');
    let f: FileIn = serde_json::from_str(data).map_err(|e| {
        let e = describe_json(&e);
        anyhow!(tf!(
            "el archivo no es un registro válido ({e})",
            "the file is not a valid record ({e})",
            "o arquivo não é um registro válido ({e})"
        ))
    })?;
    let Some(raw) = f.escaneo else {
        bail!(t!(
            "el archivo no contiene un escaneo",
            "the file does not contain a scan",
            "o arquivo não contém uma varredura"
        ));
    };
    let canonical = compact(raw.get());
    let (sum, code) = digest(&canonical);
    let mut snapshot: Snapshot = serde_json::from_slice(&canonical).map_err(|e| {
        let e = describe_inner_json(&e);
        anyhow!(tf!(
            "el escaneo está dañado ({e})",
            "the scan is damaged ({e})",
            "a varredura está danificada ({e})"
        ))
    })?;
    if snapshot.format == 0 || snapshot.format > FORMAT_VERSION {
        let (got, max) = (snapshot.format, FORMAT_VERSION);
        bail!(tf!(
            "el registro tiene el formato {got} y esta versión solo entiende hasta el {max}: actualiza Hardware Guard",
            "the record uses format {got} and this version only understands up to {max}: update Hardware Guard",
            "o registro usa o formato {got} e esta versão só entende até o {max}: atualize o Hardware Guard"
        ));
    }
    snapshot.check_limits().map_err(|e| {
        anyhow!(tf!(
            "el registro tiene un tamaño imposible para un equipo real ({e})",
            "the record has an impossible size for a real computer ({e})",
            "o registro tem um tamanho impossível para um computador real ({e})"
        ))
    })?;
    // La huella ya se calculó sobre el contenido original; aquí solo se limpia
    // el texto para mostrarlo y compararlo igual que un escaneo en vivo.
    snapshot.sanitize();
    let intact = sum == f.sha256 && code == f.codigo_verificacion;
    Ok(Loaded {
        snapshot,
        code,
        intact,
    })
}

/// El texto parece un documento HTML (un reporte) y no un JSON.
pub fn is_html(data: &str) -> bool {
    data.trim_start_matches('\u{feff}')
        .trim_start()
        .starts_with('<')
}

/// Interpreta un registro en JSON o el registro incluido en un reporte HTML
/// de escaneo (así basta con guardar un solo archivo).
pub fn parse_any(data: &str) -> Result<Loaded> {
    parse(&record_text(data)?)
}

/// Devuelve el texto del registro (.json): el propio contenido, o el registro
/// incluido en un reporte HTML de escaneo.
pub fn record_text(data: &str) -> Result<String> {
    if !is_html(data) {
        return Ok(data.to_string());
    }
    match crate::report::evidence::Payload::from_html(data)? {
        crate::report::evidence::Payload::Scan(s) => Ok(s.registro),
        crate::report::evidence::Payload::Comparison(_) => bail!(t!(
            "es un reporte de comparación, no un registro de escaneo (para comprobarlo usa «verificar»)",
            "this is a comparison report, not a scan record (use «verify» to check it)",
            "é um relatório de comparação, não um registro de varredura (use «verificar» para conferi-lo)"
        )),
    }
}

/// Explica un error de JSON en el idioma del usuario, con su posición.
pub fn describe_json(e: &serde_json::Error) -> String {
    use serde_json::error::Category;
    let (line, col) = (e.line(), e.column());
    match e.classify() {
        Category::Eof if line <= 1 && col == 0 => {
            t!("está vacío", "it is empty", "está vazio").into()
        }
        Category::Eof => t!(
            "está incompleto: se cortó antes de terminar",
            "it is incomplete: it was cut off before the end",
            "está incompleto: foi cortado antes do fim"
        )
        .into(),
        Category::Syntax => tf!(
            "formato no válido en la línea {line}, columna {col}",
            "invalid format at line {line}, column {col}",
            "formato inválido na linha {line}, coluna {col}"
        ),
        Category::Data => tf!(
            "un dato no tiene el tipo esperado en la línea {line}, columna {col}",
            "a value does not have the expected type at line {line}, column {col}",
            "um dado não tem o tipo esperado na linha {line}, coluna {col}"
        ),
        Category::Io => e.to_string(),
    }
}

/// Como [`describe_json`], para datos que están dentro de otro archivo: la
/// línea y la columna no corresponden a nada que el usuario pueda buscar.
pub fn describe_inner_json(e: &serde_json::Error) -> &'static str {
    if e.is_data() {
        t!(
            "falta un dato o no tiene el tipo esperado",
            "a value is missing or does not have the expected type",
            "falta um dado ou ele não tem o tipo esperado"
        )
    } else {
        t!("formato no válido", "invalid format", "formato inválido")
    }
}

/// Lee un archivo de escaneo (.json o reporte .html).
pub fn load(path: &Path) -> Result<Loaded> {
    let shown = crate::util::show_path(path);
    let data = crate::util::read_limited(path).map_err(|e| {
        let e = crate::util::describe_io(&e);
        anyhow!(tf!(
            "no se pudo leer {shown}: {e}",
            "could not read {shown}: {e}",
            "não foi possível ler {shown}: {e}"
        ))
    })?;
    parse_any(&data).with_context(|| {
        tf!(
            "no se pudo interpretar {shown}",
            "could not interpret {shown}",
            "não foi possível interpretar {shown}"
        )
    })
}

/// Resultado de comprobar la integridad de un registro.
#[derive(Debug, Clone, PartialEq)]
pub struct Integrity {
    pub text: String,
    pub severity: Severity,
    /// El contenido está confirmado con el código que anotó el usuario.
    pub verified: bool,
}

/// Comprueba un registro contra el código que anotó el usuario.
///
/// El código del usuario manda: si coincide con el contenido real, el
/// contenido es auténtico aunque alguien haya tocado los campos de huella del
/// archivo. Sin código, solo se puede detectar una edición torpe del archivo.
pub fn check(l: &Loaded, user_code: Option<&str>) -> Integrity {
    let user_code = user_code.map(str::trim).filter(|c| !c.is_empty());
    let code = &l.code;
    let (text, severity, verified) = match user_code {
        Some(c) if codes_match(c, code) => (
            if l.intact {
                tf!(
                    "Verificado: coincide con tu código {code}",
                    "Verified: matches your code {code}",
                    "Verificado: coincide com o seu código {code}"
                )
            } else {
                tf!(
                    "Verificado: el contenido coincide con tu código {code} (los campos de huella del archivo fueron editados, pero los datos son auténticos)",
                    "Verified: the content matches your code {code} (the file's checksum fields were edited, but the data is authentic)",
                    "Verificado: o conteúdo coincide com o seu código {code} (os campos de impressão digital do arquivo foram editados, mas os dados são autênticos)"
                )
            },
            Severity::Ok,
            true,
        ),
        Some(c) => {
            let typed = normalize_code(c);
            let mut msg = tf!(
                "NO coincide: anotaste {typed} pero el archivo da {code}. El registro fue reemplazado o modificado",
                "Does NOT match: you wrote down {typed} but the file gives {code}. The record was replaced or modified",
                "NÃO coincide: você anotou {typed} mas o arquivo dá {code}. O registro foi substituído ou modificado"
            );
            // Uno o dos caracteres distintos: casi seguro es un error al
            // copiar. Falsificar un registro con un código tan parecido es
            // tan imposible como con uno igual, así que la pista es segura.
            let n = typed.chars().zip(code.chars()).filter(|(a, b)| a != b).count();
            if n == 1 {
                msg.push_str(t!(
                    " (solo difiere 1 carácter: revisa la foto por si te equivocaste al escribirlo)",
                    " (only 1 character differs: check your photo in case you mistyped it)",
                    " (só 1 caractere difere: confira a foto caso tenha digitado errado)"
                ));
            } else if n == 2 {
                msg.push_str(t!(
                    " (solo difieren 2 caracteres: revisa la foto por si te equivocaste al escribirlo)",
                    " (only 2 characters differ: check your photo in case you mistyped it)",
                    " (só 2 caracteres diferem: confira a foto caso tenha digitado errado)"
                ));
            }
            (
                msg,
                Severity::Critical,
                false,
            )
        }
        None if !l.intact => (
            t!(
                "ALTERADO: el contenido del archivo no coincide con su huella interna",
                "ALTERED: the file's content does not match its internal checksum",
                "ALTERADO: o conteúdo do arquivo não coincide com sua impressão digital interna"
            )
            .into(),
            Severity::Critical,
            false,
        ),
        None => (
            tf!(
                "NO VERIFICADO: no escribiste tu código, así que no se puede descartar que el registro haya sido reemplazado (código del archivo: {code})",
                "NOT VERIFIED: you did not enter your code, so it cannot be ruled out that the record was replaced (file code: {code})",
                "NÃO VERIFICADO: você não digitou seu código, então não dá para descartar que o registro tenha sido substituído (código do arquivo: {code})"
            ),
            Severity::Warning,
            false,
        ),
    };
    Integrity {
        text,
        severity,
        verified,
    }
}

/// Limpia un código escrito por el usuario: acepta minúsculas, espacios,
/// guiones y las confusiones típicas O→0, I/L→1 (Crockford no usa esas letras).
pub fn normalize_code(c: &str) -> String {
    let c: String = c
        .trim()
        .to_uppercase()
        .chars()
        .filter(|c| !matches!(c, '-' | ' ' | '.' | '_'))
        .map(|c| match c {
            'O' => '0',
            'I' | 'L' => '1',
            other => other,
        })
        .collect();
    if c.chars().count() == 16 && c.is_ascii() {
        group(&c)
    } else {
        crate::util::clean_text(&c)
    }
}

/// El código tiene la forma correcta (16 caracteres Crockford).
pub fn is_valid_code(c: &str) -> bool {
    let n = normalize_code(c).replace('-', "");
    n.len() == 16 && n.bytes().all(|b| CROCKFORD.contains(&b))
}

/// Compara el código anotado por el usuario con el calculado.
pub fn codes_match(user_code: &str, computed: &str) -> bool {
    normalize_code(user_code) == computed
}

/// Nombre de equipo apto para un nombre de archivo (sin "../", ni ":" ni nada raro).
fn sanitize(s: &str) -> String {
    let out: String = s
        .chars()
        .filter(|c| c.is_ascii_alphanumeric() || *c == '-' || *c == '_')
        .take(40)
        .collect();
    if out.is_empty() {
        "equipo".into()
    } else {
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, Kind};
    use chrono::TimeZone;

    fn sample() -> Snapshot {
        let mut s = Snapshot::new("pc".into());
        s.created = chrono::Utc
            .with_ymd_and_hms(2026, 12, 16, 12, 0, 0)
            .unwrap();
        s.tool = "Hardware Guard test".into();
        s.add(
            Component::new(Kind::Disco, "sda")
                .model("Disco <SSD> & co \"rápido\"")
                .serial("ABC123")
                .detail("tamaño", "256 GB"),
        );
        s
    }

    #[test]
    fn round_trip_keeps_code() {
        let (data, code) = seal(&sample()).unwrap();
        let l = parse(&data).unwrap();
        assert!(l.intact);
        assert_eq!(l.code, code);
        assert_eq!(l.snapshot, sample());
    }

    #[test]
    fn tampering_detected() {
        let (data, code) = seal(&sample()).unwrap();
        // El técnico edita el número de serie en el archivo...
        let l = parse(&data.replacen("ABC123", "XYZ999", 1)).unwrap();
        assert!(!l.intact, "edición directa no detectada");
        // ...o regenera el archivo completo con una huella nueva.
        let mut s = sample();
        s.components[0].serial = "XYZ999".into();
        let (forged, _) = seal(&s).unwrap();
        let lf = parse(&forged).unwrap();
        assert!(lf.intact);
        assert!(
            !codes_match(&code, &lf.code),
            "el código del usuario debería delatarlo"
        );
    }

    #[test]
    fn whitespace_reformatting_is_not_tampering() {
        let (data, code) = seal(&sample()).unwrap();
        let reindented = data.replace("\n  ", "\n\t");
        let l = parse(&reindented).unwrap();
        assert!(l.intact);
        assert_eq!(l.code, code);
    }

    #[test]
    fn reads_go_era_files() {
        // Archivo con el formato y la forma canónica de la versión 0.1 (Go).
        let canonical = r#"{"formato":1,"herramienta":"Hardware Guard 0.1.0","fecha":"2026-12-16T12:00:00Z","equipo":"pc","sistema":"linux/amd64","privilegios_admin":true,"componentes":[{"tipo":"disco","ranura":"sda","modelo":"SSD \u003cX\u003e","serie":"ABC123"}]}"#;
        let (sum, code) = digest(canonical.as_bytes());
        let file = format!(
            "{{\n  \"escaneo\": {canonical},\n  \"sha256\": \"{sum}\",\n  \"codigo_verificacion\": \"{code}\",\n  \"nota\": \"x\"\n}}"
        );
        let l = parse(&file).unwrap();
        assert!(l.intact);
        assert_eq!(l.snapshot.components[0].model, "SSD <X>");
    }

    #[test]
    fn integrity_rules() {
        let (data, code) = seal(&sample()).unwrap();
        let l = parse(&data).unwrap();
        assert!(check(&l, Some(&code)).verified);
        assert_eq!(check(&l, None).severity, Severity::Warning);
        assert_eq!(
            check(&l, Some("AAAA-BBBB-CCCC-DDDD")).severity,
            Severity::Critical
        );
        // Solo se editó el campo de huella: el código del usuario confirma los datos.
        let edited = data.replacen("\"sha256\": \"", "\"sha256\": \"0", 1);
        let le = parse(&edited).unwrap();
        assert!(!le.intact);
        assert!(check(&le, Some(&code)).verified);
        assert_eq!(check(&le, None).severity, Severity::Critical);
    }

    #[test]
    fn rejects_future_format_and_huge_files() {
        let mut s = sample();
        s.format = FORMAT_VERSION + 1;
        let (data, _) = seal(&s).unwrap();
        assert!(parse(&data).is_err());
        assert!(parse(&" ".repeat(5 * 1024 * 1024)).is_err());
    }

    #[test]
    fn damaged_scan_is_explained_in_the_users_language() {
        let e = parse(r#"{"escaneo":{"formato":"uno"}}"#).unwrap_err();
        assert_eq!(
            e.to_string(),
            "el escaneo está dañado (falta un dato o no tiene el tipo esperado)"
        );
    }

    #[test]
    fn control_chars_are_cleaned_on_load() {
        let mut s = sample();
        s.components[0].model = "SSD\u{1b}[2J falso".into();
        let (data, _) = seal(&s).unwrap();
        assert_eq!(
            parse(&data).unwrap().snapshot.components[0].model,
            "SSD[2J falso"
        );
    }

    #[test]
    fn base32_known_vector() {
        // RFC 4648 "foobar" con el alfabeto Crockford.
        assert_eq!(base32(b"foobar"), "CSQPYRK1E8");
    }

    #[test]
    fn normalize_accepts_sloppy_input() {
        let (_, code) = seal(&sample()).unwrap();
        let sloppy = format!(
            "{} {}{}-{}",
            &code[..4],
            &code[5..9],
            &code[10..14],
            &code[15..]
        )
        .to_lowercase();
        assert!(codes_match(&sloppy, &code));
        assert_eq!(normalize_code("abcd-oil0-0000-1111"), "ABCD-0110-0000-1111");
        assert!(is_valid_code("abcd-oil0-0000-1111"));
        assert!(!is_valid_code("ABCD-0000"));
        assert!(!is_valid_code("ABCD-0000-0000-000U"));
        // Caracteres no ASCII no rompen el agrupado (no hay pánico).
        assert!(!is_valid_code("ÁÁÁÁ-ÁÁÁÁ-ÁÁÁÁ-ÁÁÁÁ"));
    }

    #[test]
    fn file_names_are_safe() {
        assert_eq!(sanitize("../../etc/passwd"), "etcpasswd");
        assert_eq!(sanitize("C:\\Windows"), "CWindows");
        assert_eq!(sanitize(""), "equipo");
        assert_eq!(sanitize(&"a".repeat(100)).len(), 40);
    }
}
