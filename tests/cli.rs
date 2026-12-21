//! Pruebas de punta a punta con el programa real: escanea este equipo, verifica,
//! compara, altera archivos y comprueba los códigos de salida y los idiomas.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn bin() -> Command {
    let mut c = Command::new(env!("CARGO_BIN_EXE_hardware-guard"));
    // Español fijo: las pruebas buscan textos en español y los servidores de CI
    // (sobre todo Windows) tienen el sistema en inglés. Una prueba puede volver
    // a poner LANG para comprobar la detección de otro idioma.
    c.env("NO_COLOR", "1")
        .env_remove("HARDWARE_GUARD_LANG")
        .env_remove("LC_ALL")
        .env_remove("LC_MESSAGES")
        .env_remove("LANGUAGE")
        .env("LANG", "es_MX.UTF-8");
    c
}

fn run(args: &[&str]) -> Output {
    bin().args(args).output().unwrap()
}

fn stdout(o: &Output) -> String {
    String::from_utf8_lossy(&o.stdout).into_owned()
}

fn temp_dir(name: &str) -> PathBuf {
    let d = std::env::temp_dir().join(format!("hg-cli-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&d);
    std::fs::create_dir_all(&d).unwrap();
    d
}

fn find(dir: &Path, prefix: &str, ext: &str) -> PathBuf {
    std::fs::read_dir(dir)
        .unwrap()
        .flatten()
        .map(|e| e.path())
        .find(|p| {
            let n = p.file_name().unwrap().to_string_lossy();
            n.starts_with(prefix) && n.ends_with(ext)
        })
        .unwrap_or_else(|| panic!("no hay {prefix}*{ext}"))
}

/// Código de verificación impreso por "escanear".
fn code_from(out: &str) -> String {
    out.split_whitespace()
        .find(|w| w.len() == 19 && w.matches('-').count() == 3)
        .expect("código en la salida")
        .to_string()
}

#[test]
fn full_flow_scan_verify_compare_and_tamper() {
    let dir = temp_dir("flujo");
    let d = dir.to_str().unwrap();
    let o = run(&["--idioma", "es", "escanear", "--salida", d]);
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    let code = code_from(&stdout(&o));
    let json = find(&dir, "escaneo-", ".json");
    let page = find(&dir, "escaneo-", ".html");

    // Verificar con el código correcto: OK (salida 0), tanto el .json como el .html.
    for f in [&json, &page] {
        let o = run(&["verificar", f.to_str().unwrap(), "--codigo", &code]);
        assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    }
    // Código equivocado: salida 3.
    let o = run(&[
        "verificar",
        json.to_str().unwrap(),
        "--codigo",
        "AAAA-BBBB-CCCC-DDDD",
    ]);
    assert_eq!(o.status.code(), Some(3));

    // Comparar con el equipo ahora usando el reporte HTML como "antes".
    let o = run(&[
        "comparar",
        page.to_str().unwrap(),
        "--codigo",
        &code,
        "--salida",
        d,
    ]);
    let out = stdout(&o);
    assert_ne!(
        o.status.code(),
        Some(1),
        "{out}{}",
        String::from_utf8_lossy(&o.stderr)
    );
    assert!(out.contains("Verificado"), "{out}");
    let comparison = find(&dir, "comparacion-", ".html");
    let o = run(&["verificar", comparison.to_str().unwrap(), "--codigo", &code]);
    assert!(stdout(&o).contains("no fue editado"), "{}", stdout(&o));

    // Alterar el reporte de comparación: se detecta (salida 3).
    let text = std::fs::read_to_string(&comparison).unwrap();
    let edited = dir.join("editado.html");
    std::fs::write(&edited, text.replacen("<h1>", "<h1 class=\"x\">", 1)).unwrap();
    let o = run(&["verificar", edited.to_str().unwrap(), "--codigo", &code]);
    assert_eq!(o.status.code(), Some(3));
    assert!(stdout(&o).contains("EDITADO"));

    // Alterar el registro .json: se detecta (salida 3).
    let text = std::fs::read_to_string(&json).unwrap();
    let tampered = dir.join("alterado.json");
    std::fs::write(
        &tampered,
        text.replacen("\"equipo\": \"", "\"equipo\": \"X", 1),
    )
    .unwrap();
    let o = run(&["verificar", tampered.to_str().unwrap(), "--codigo", &code]);
    assert_eq!(o.status.code(), Some(3));

    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn speaks_three_languages() {
    for (lang, word) in [("es", "Escanea"), ("en", "Scan"), ("pt", "varredura")] {
        let o = run(&["--idioma", lang, "--help"]);
        assert!(stdout(&o).contains(word), "{lang}: {}", stdout(&o));
    }
    let o = bin()
        .env("LANG", "pt_BR.UTF-8")
        .arg("info")
        .output()
        .unwrap();
    assert!(stdout(&o).contains("Idioma: Português"), "{}", stdout(&o));
}

#[test]
fn info_shows_own_fingerprint() {
    let o = run(&["info"]);
    let out = stdout(&o);
    let line = out.lines().find(|l| l.starts_with("SHA-256:")).unwrap();
    assert_eq!(line.split_whitespace().last().unwrap().len(), 64);
}

#[test]
fn bad_input_is_rejected_cleanly() {
    let o = run(&[
        "verificar",
        "/no/existe.json",
        "--codigo",
        "AAAA-BBBB-CCCC-DDDD",
    ]);
    assert_eq!(o.status.code(), Some(1));
    let o = run(&["verificar", "Cargo.toml", "--codigo", "corto"]);
    assert_eq!(o.status.code(), Some(1));
    #[cfg(unix)]
    {
        // Un directorio o un dispositivo no se intentan leer (no se cuelga).
        let o = run(&["verificar", "/dev/zero", "--codigo", "AAAA-BBBB-CCCC-DDDD"]);
        assert_eq!(o.status.code(), Some(1));
    }
}
