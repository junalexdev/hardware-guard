//! Utilidades con foco en seguridad: escritura de archivos que no sigue
//! enlaces simbólicos, limpieza de texto no confiable, ejecución de programas
//! solo desde carpetas del sistema y codificaciones (base64, hexadecimal).

use crate::t;
use std::fs::{File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

/// Tamaño máximo de un archivo de registro o reporte. Un escaneo real ocupa
/// unos 10 KB y un reporte HTML unos 60 KB; el límite evita que un archivo
/// gigante agote la memoria.
pub const MAX_FILE_BYTES: u64 = 4 * 1024 * 1024;

// ---------- texto ----------

/// Quita caracteres de control (secuencias de escape de terminal, saltos de
/// línea, caracteres bidireccionales...) de un texto que viene del hardware o de
/// un archivo. Un nombre de dispositivo USB malicioso no puede así "dibujar" un
/// resultado falso en la terminal ni partir una línea del reporte.
pub fn clean_text(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_control() && !is_bidi_or_invisible(*c))
        .collect::<String>()
        .trim()
        .to_string()
}

/// Caracteres invisibles o que invierten la dirección del texto: permiten que
/// "ABC" y "A​BC" se vean iguales siendo distintos, o que un texto se lea al revés.
fn is_bidi_or_invisible(c: char) -> bool {
    matches!(c,
        '\u{00AD}' | '\u{061C}' | '\u{180E}' |
        '\u{200B}'..='\u{200F}' | '\u{202A}'..='\u{202E}' | '\u{2060}'..='\u{2064}' |
        '\u{2066}'..='\u{2069}' | '\u{FEFF}')
}

/// Muestra un texto de forma que dos valores distintos nunca se vean iguales:
/// los caracteres que no son ASCII se escriben como `\u{...}`. Se usa al
/// mostrar un número de serie que cambió, para que una letra cirílica "А" no
/// pase por una "A" latina.
pub fn reveal(s: &str) -> String {
    if s.is_ascii() {
        return s.to_string();
    }
    s.chars()
        .map(|c| {
            if c.is_ascii() {
                c.to_string()
            } else {
                format!("\\u{{{:04X}}}", c as u32)
            }
        })
        .collect()
}

/// Ruta lista para mostrar en pantalla, sin caracteres de control (el nombre
/// de una carpeta también puede venir de una memoria USB preparada).
pub fn show_path(p: &Path) -> String {
    clean_text(&p.to_string_lossy())
}

// ---------- codificaciones ----------

const B64: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

/// Base64 estándar (PowerShell -EncodedCommand, hashes CSP y datos de los reportes).
pub fn base64(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len().div_ceil(3) * 4);
    for chunk in bytes.chunks(3) {
        let n = chunk
            .iter()
            .enumerate()
            .fold(0u32, |acc, (i, &b)| acc | (b as u32) << (16 - 8 * i));
        for i in 0..4 {
            if i <= chunk.len() {
                out.push(B64[(n >> (18 - 6 * i) & 63) as usize] as char);
            } else {
                out.push('=');
            }
        }
    }
    out
}

/// Decodifica base64 estándar. Es estricto: rechaza caracteres extraños,
/// relleno mal puesto y bits sobrantes, para que cada texto tenga una sola
/// forma válida (sin eso, se podrían crear dos reportes "distintos" con los
/// mismos datos).
pub fn base64_decode(s: &str) -> Option<Vec<u8>> {
    let s = s.as_bytes();
    if !s.len().is_multiple_of(4) {
        return None;
    }
    let val = |c: u8| B64.iter().position(|&x| x == c).map(|p| p as u32);
    let mut out = Vec::with_capacity(s.len() / 4 * 3);
    for (ci, chunk) in s.chunks(4).enumerate() {
        let last = ci == s.len() / 4 - 1;
        let pad = chunk.iter().rev().take_while(|&&c| c == b'=').count();
        if pad > 2 || (pad > 0 && !last) {
            return None;
        }
        let mut n = 0u32;
        for &c in &chunk[..4 - pad] {
            n = (n << 6) | val(c)?;
        }
        n <<= 6 * pad as u32;
        let bytes = [(n >> 16) as u8, (n >> 8) as u8, n as u8];
        // Los bits que no forman un byte completo deben ser cero (forma canónica).
        let keep = 3 - pad;
        if pad > 0 && (n & ((1 << (8 * pad)) - 1)) != 0 {
            return None;
        }
        out.extend_from_slice(&bytes[..keep]);
    }
    Some(out)
}

/// Bytes en hexadecimal (minúsculas).
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// Bytes aleatorios del sistema operativo.
pub fn random_bytes<const N: usize>() -> io::Result<[u8; N]> {
    let mut b = [0u8; N];
    getrandom::fill(&mut b).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(b)
}

/// SHA-256 del programa en ejecución (vacío si no se puede leer). Permite
/// comprobar que el ejecutable es el publicado en GitHub (archivo SHA256SUMS)
/// y detectar si cambió entre el escaneo "antes" y el "después".
pub fn self_sha256() -> String {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let Ok(exe) = std::env::current_exe() else {
        return String::new();
    };
    let Ok(f) = File::open(exe) else {
        return String::new();
    };
    let mut h = Sha256::new();
    let mut buf = [0u8; 64 * 1024];
    // Límite de 256 MB por si el "ejecutable" fuera algo raro (un FIFO...).
    let mut r = f.take(256 * 1024 * 1024);
    loop {
        match r.read(&mut buf) {
            Ok(0) => break,
            Ok(n) => h.update(&buf[..n]),
            Err(_) => return String::new(),
        }
    }
    hex(&h.finalize())
}

// ---------- archivos ----------

/// Crea un archivo NUEVO y escribe `data`. Falla si ya existe algo con ese
/// nombre, incluido un enlace simbólico (O_CREAT|O_EXCL): así, ejecutando como
/// administrador, nadie puede redirigir la escritura a un archivo del sistema.
/// Con sudo, el archivo queda a nombre del usuario real.
pub fn write_new(path: &Path, data: &[u8]) -> io::Result<()> {
    let mut f = OpenOptions::new().write(true).create_new(true).open(path)?;
    f.write_all(data)?;
    give_to_sudo_user(&f);
    f.sync_all()?;
    // También la carpeta: el archivo suele ir a una USB que se retira enseguida.
    sync_dir(match path.parent() {
        Some(d) if !d.as_os_str().is_empty() => d,
        _ => Path::new("."),
    });
    Ok(())
}

/// Crea `dir/stem.ext` o, si existe, `stem-2.ext`, `stem-3.ext`... sin
/// sobrescribir nunca un archivo existente. Devuelve la ruta creada.
pub fn create_unique(dir: &Path, stem: &str, ext: &str, data: &[u8]) -> io::Result<PathBuf> {
    for n in 1..1000 {
        let name = if n == 1 {
            format!("{stem}.{ext}")
        } else {
            format!("{stem}-{n}.{ext}")
        };
        let path = dir.join(name);
        match write_new(&path, data) {
            Ok(()) => return Ok(path),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(io::Error::other("too many files with the same name"))
}

/// Reemplaza un archivo de forma atómica (archivo temporal + rename) con
/// permisos solo para el dueño. Para la carpeta protegida del modo vigilancia.
/// Guarda también la carpeta: sin eso, un corte de luz justo después puede
/// dejar el archivo anterior aunque el programa ya haya seguido adelante.
pub fn write_private(path: &Path, data: &[u8]) -> io::Result<()> {
    let dir = path.parent().unwrap_or(Path::new("."));
    let tmp = dir.join(format!(".tmp-{}", hex(&random_bytes::<8>()?)));
    let mut opts = OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let result = (|| {
        let mut f = opts.open(&tmp)?;
        f.write_all(data)?;
        f.sync_all()?;
        std::fs::rename(&tmp, path)
    })();
    match &result {
        Ok(()) => sync_dir(dir),
        Err(_) => {
            let _ = std::fs::remove_file(&tmp);
        }
    }
    result
}

/// Pide al sistema que guarde en el disco los cambios de nombre de una carpeta.
/// Si no puede (hay sistemas de archivos que no lo permiten) no es un error: el
/// archivo ya está completo en su sitio. En Windows no existe esta operación.
fn sync_dir(dir: &Path) {
    #[cfg(unix)]
    if let Ok(d) = File::open(dir) {
        let _ = d.sync_all();
    }
    #[cfg(not(unix))]
    let _ = dir;
}

/// Lee un archivo de texto con límite de tamaño. Solo acepta archivos
/// normales: abrir un FIFO o un dispositivo podría bloquear el programa. Se
/// comprueba antes de abrir (por el bloqueo) y otra vez sobre el archivo ya
/// abierto, por si lo cambiaron por otro entre medias.
pub fn read_limited(path: &Path) -> io::Result<String> {
    use std::io::Read;
    let check = |meta: std::fs::Metadata| {
        if !meta.is_file() {
            return Err(io::Error::new(io::ErrorKind::InvalidInput, NOT_REGULAR));
        }
        if meta.len() > MAX_FILE_BYTES {
            return Err(io::Error::new(io::ErrorKind::InvalidData, TOO_LARGE));
        }
        Ok(())
    };
    check(std::fs::metadata(path)?)?;
    let f = File::open(path)?;
    check(f.metadata()?)?;
    let mut s = String::new();
    f.take(MAX_FILE_BYTES + 1).read_to_string(&mut s)?;
    if s.len() as u64 > MAX_FILE_BYTES {
        return Err(io::Error::new(io::ErrorKind::InvalidData, TOO_LARGE));
    }
    Ok(s)
}

/// Explica en el idioma del usuario por qué no se pudo leer un archivo (los
/// mensajes del sistema operativo vienen en inglés o en el idioma del sistema).
pub fn describe_io(e: &io::Error) -> String {
    use io::ErrorKind as K;
    let text = e.to_string();
    match e.kind() {
        K::NotFound => t!(
            "el archivo no existe",
            "the file does not exist",
            "o arquivo não existe"
        )
        .into(),
        K::PermissionDenied => t!(
            "no hay permiso para leerlo",
            "permission denied",
            "sem permissão para lê-lo"
        )
        .into(),
        K::InvalidInput if text == NOT_REGULAR => t!(
            "no es un archivo normal (¿es una carpeta?)",
            "it is not a regular file (is it a folder?)",
            "não é um arquivo comum (é uma pasta?)"
        )
        .into(),
        K::InvalidData if text == TOO_LARGE => t!(
            "es demasiado grande para ser un registro o un reporte",
            "it is too large to be a record or a report",
            "é grande demais para ser um registro ou relatório"
        )
        .into(),
        K::InvalidData => t!(
            "no es un archivo de texto",
            "it is not a text file",
            "não é um arquivo de texto"
        )
        .into(),
        _ => text,
    }
}

/// Explica un error del sistema al crear, guardar o borrar archivos.
fn describe_os(e: &io::Error) -> String {
    use io::ErrorKind as K;
    // Códigos sin un ErrorKind disponible en la versión mínima de Rust (1.89).
    let (full, read_only): (&[i32], &[i32]) = if cfg!(windows) {
        (&[39, 112], &[19])
    } else {
        (&[28], &[30])
    };
    match (e.kind(), e.raw_os_error()) {
        (_, Some(c)) if full.contains(&c) => t!(
            "no queda espacio en el disco",
            "there is no space left on the disk",
            "não há mais espaço no disco"
        )
        .into(),
        (_, Some(c)) if read_only.contains(&c) => t!(
            "el disco es de solo lectura",
            "the disk is read-only",
            "o disco é somente leitura"
        )
        .into(),
        (K::NotFound, _) => t!(
            "el archivo o la carpeta no existe",
            "the file or folder does not exist",
            "o arquivo ou a pasta não existe"
        )
        .into(),
        (K::PermissionDenied, _) => {
            t!("permiso denegado", "permission denied", "permissão negada").into()
        }
        (K::AlreadyExists, _) => t!(
            "ya existe un archivo con ese nombre",
            "a file with that name already exists",
            "já existe um arquivo com esse nome"
        )
        .into(),
        _ => describe_io(e),
    }
}

/// Texto de un error con todas sus causas, en el idioma del usuario: traduce
/// las que vienen del sistema operativo o del lector de JSON.
pub fn describe_error(e: &anyhow::Error) -> String {
    let parts: Vec<String> = e
        .chain()
        .map(|cause| {
            if let Some(e) = cause.downcast_ref::<io::Error>() {
                describe_os(e)
            } else if let Some(e) = cause.downcast_ref::<serde_json::Error>() {
                crate::snapshot::describe_json(e)
            } else {
                cause.to_string()
            }
        })
        .collect();
    clean_text(&parts.join(": "))
}

const NOT_REGULAR: &str = "not a regular file";
const TOO_LARGE: &str = "file too large";

/// La carpeta permite crear archivos (prueba con un nombre aleatorio).
pub fn writable(dir: &Path) -> bool {
    let Ok(r) = random_bytes::<6>() else {
        return false;
    };
    let probe = dir.join(format!(".hg-prueba-{}", hex(&r)));
    let ok = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&probe)
        .is_ok();
    if ok {
        let _ = std::fs::remove_file(&probe);
    }
    ok
}

/// Con sudo, entrega el archivo (ya abierto, sin volver a resolver la ruta)
/// al usuario que ejecutó sudo, para que pueda moverlo o borrarlo.
fn give_to_sudo_user(f: &File) {
    #[cfg(unix)]
    {
        let id = |k: &str| std::env::var(k).ok().and_then(|v| v.parse::<u32>().ok());
        if let (Some(uid), Some(gid)) = (id("SUDO_UID"), id("SUDO_GID")) {
            let _ = std::os::unix::fs::fchown(f, Some(uid), Some(gid));
        }
    }
    #[cfg(not(unix))]
    let _ = f;
}

// ---------- programas ----------

#[cfg(unix)]
const TRUSTED_DIRS: &[&str] = &[
    "/usr/sbin",
    "/usr/bin",
    "/sbin",
    "/bin",
    "/usr/local/sbin",
    "/usr/local/bin",
    "/opt/homebrew/sbin",
    "/opt/homebrew/bin",
];

/// Ruta absoluta de un programa del sistema. No se usa el PATH: con permisos
/// de administrador, un PATH manipulado haría ejecutar un programa falso.
/// En Unix, el programa debe ser de root y no modificable por otros usuarios.
pub fn system_program(prog: &str) -> Option<PathBuf> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        TRUSTED_DIRS
            .iter()
            .map(|d| Path::new(d).join(prog))
            .find(|p| match std::fs::metadata(p) {
                Ok(m) => m.is_file() && m.uid() == 0 && m.mode() & 0o022 == 0,
                Err(_) => false,
            })
    }
    #[cfg(windows)]
    {
        let exe = format!("{prog}.exe");
        let sys32 = windows_dir().join("System32");
        [
            sys32.join(&exe),
            sys32.join("WindowsPowerShell").join("v1.0").join(&exe),
        ]
        .into_iter()
        .find(|p| p.is_file())
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = prog;
        None
    }
}

/// Carpeta de Windows. Solo se acepta un valor de `SystemRoot` con forma de
/// ruta absoluta local ("C:\Windows"); si no, se usa el valor por defecto.
#[cfg(windows)]
pub fn windows_dir() -> PathBuf {
    let root = std::env::var("SystemRoot").unwrap_or_default();
    let b = root.as_bytes();
    let looks_local = b.len() >= 3 && b[0].is_ascii_alphabetic() && &b[1..3] == b":\\";
    if looks_local {
        PathBuf::from(root)
    } else {
        PathBuf::from("C:\\Windows")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_terminal_escapes() {
        assert_eq!(
            clean_text("Disk\x1b[2K\r[OK] SIN CAMBIOS"),
            "Disk[2K[OK] SIN CAMBIOS"
        );
        assert_eq!(clean_text("abc\u{202E}fed"), "abcfed");
        assert_eq!(clean_text("A\u{2060}B\u{00AD}C"), "ABC");
        assert_eq!(clean_text("  Samsung SSD 980  "), "Samsung SSD 980");
    }

    #[test]
    fn reveal_shows_lookalikes() {
        assert_eq!(reveal("ABC123"), "ABC123");
        // "А" cirílica (U+0410) en lugar de "A" latina.
        assert_eq!(reveal("\u{0410}BC"), "\\u{0410}BC");
    }

    #[test]
    fn base64_vectors() {
        for (raw, enc) in [
            (&b""[..], ""),
            (b"f", "Zg=="),
            (b"fo", "Zm8="),
            (b"foo", "Zm9v"),
            (b"foobar", "Zm9vYmFy"),
            (&[0x61, 0, 0x62, 0], "YQBiAA=="),
            (&[0xff, 0xfe, 0xfd], "//79"),
        ] {
            assert_eq!(base64(raw), enc);
            assert_eq!(base64_decode(enc).as_deref(), Some(raw));
        }
    }

    #[test]
    fn base64_decode_is_strict() {
        for bad in ["Zg=", "Zg==Zg==", "Zh==", "Z===", "Zm9v\n", "Zm9*", "===="] {
            assert_eq!(base64_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn base64_round_trip_random() {
        for len in 0..64 {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + len) as u8).collect();
            assert_eq!(base64_decode(&base64(&data)).unwrap(), data);
        }
    }

    #[test]
    fn self_hash_is_hex() {
        let h = self_sha256();
        assert_eq!(h.len(), 64);
        assert!(h.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn system_errors_are_translated() {
        use crate::i18n::{with, Lang};
        use anyhow::Context;
        let denied = || -> anyhow::Error {
            let e = io::Error::from(io::ErrorKind::PermissionDenied);
            Err::<(), _>(e).context("no se pudo guardar").unwrap_err()
        };
        assert_eq!(
            describe_error(&denied()),
            "no se pudo guardar: permiso denegado"
        );
        with(Lang::Pt, || {
            assert!(describe_error(&denied()).ends_with("permissão negada"))
        });
        let full = io::Error::from_raw_os_error(if cfg!(windows) { 112 } else { 28 });
        assert_eq!(describe_error(&full.into()), "no queda espacio en el disco");
        let json = serde_json::from_str::<u8>("{").unwrap_err();
        assert!(!describe_error(&json.into()).contains("EOF"));
    }

    #[test]
    fn never_overwrites() {
        let dir = std::env::temp_dir().join(format!("hg-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let a = create_unique(&dir, "x", "json", b"1").unwrap();
        let b = create_unique(&dir, "x", "json", b"2").unwrap();
        assert_ne!(a, b);
        assert_eq!(std::fs::read(&a).unwrap(), b"1");
        std::fs::remove_dir_all(&dir).unwrap();
    }

    #[test]
    fn read_limited_rejects_directories() {
        assert!(read_limited(&std::env::temp_dir()).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn refuses_symlinks() {
        let dir = std::env::temp_dir().join(format!("hg-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let target = dir.join("victima");
        std::fs::write(&target, b"original").unwrap();
        std::os::unix::fs::symlink(&target, dir.join("x.json")).unwrap();
        std::os::unix::fs::symlink(dir.join("no-existe"), dir.join("y.json")).unwrap();
        assert!(write_new(&dir.join("x.json"), b"ataque").is_err());
        assert!(write_new(&dir.join("y.json"), b"ataque").is_err());
        assert_eq!(std::fs::read(&target).unwrap(), b"original");
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
