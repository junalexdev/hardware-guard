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
    // Que el "después" fue en vivo solo lo dice el reporte: sin su código no
    // se confirma (salida 3); con el que mostró la comparación, sí.
    assert_eq!(o.status.code(), Some(3), "{}", stdout(&o));
    assert!(stdout(&o).contains("SIN CONFIRMAR"), "{}", stdout(&o));
    let live_code = &out.split("(código ").nth(1).unwrap()[..19];
    let o = run(&[
        "verify",
        comparison.to_str().unwrap(),
        "--code",
        &code,
        "--after-code",
        live_code,
    ]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));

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

/// Verificar una comparación entre dos archivos exige también el código del
/// "después": sin él, o si no coincide, la salida es 3.
#[test]
fn verifying_a_two_file_comparison_checks_the_after_record() {
    let dir = temp_dir("dos-archivos");
    let scan = |name: &str| {
        let d = dir.join(name);
        let o = run(&["escanear", "--salida", d.to_str().unwrap()]);
        assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
        (find(&d, "escaneo-", ".json"), code_from(&stdout(&o)))
    };
    let (before, code) = scan("antes");
    let (after, code_after) = scan("despues");
    let d = dir.to_str().unwrap();
    let (b, a) = (before.to_str().unwrap(), after.to_str().unwrap());
    let codes = ["--codigo", &code, "--codigo-despues", &code_after];
    let o = run(&[&["comparar", b, a, "--salida", d][..], &codes].concat());
    assert_ne!(o.status.code(), Some(1), "{}", stdout(&o));
    let page = find(&dir, "comparacion-", ".html");
    let page = page.to_str().unwrap();

    let o = run(&[&["verificar", page][..], &codes].concat());
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    let o = run(&["verificar", page, "--codigo", &code]);
    assert_eq!(o.status.code(), Some(3), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("[!]  Registro «después»"),
        "{}",
        stdout(&o)
    );
    let wrong = ["--codigo", &code, "--codigo-despues", "AAAA-BBBB-CCCC-DDDD"];
    let o = run(&[&["verificar", page][..], &wrong].concat());
    assert_eq!(o.status.code(), Some(3), "{}", stdout(&o));
    assert!(
        stdout(&o).contains("[X]  Registro «después»"),
        "{}",
        stdout(&o)
    );
    // En un registro suelto esa opción no tiene sentido: se dice, no se ignora.
    let o = run(&["verificar", b, "--codigo-despues", &code_after]);
    assert_eq!(o.status.code(), Some(1));
    std::fs::remove_dir_all(&dir).unwrap();
}

#[test]
fn scan_can_back_up_the_report() {
    let dir = temp_dir("respaldo");
    let usb = dir.join("usb");
    std::fs::create_dir_all(&usb).unwrap();
    let (d, u) = (dir.to_str().unwrap(), usb.to_str().unwrap());
    let o = run(&["escanear", "--salida", d, "--respaldo", u]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    // Esa única copia basta para verificar.
    let copy = find(&usb, "escaneo-", ".html");
    let code = code_from(&stdout(&o));
    let o = run(&["verificar", copy.to_str().unwrap(), "--codigo", &code]);
    assert_eq!(o.status.code(), Some(0), "{}", stdout(&o));
    // Si no se pudo respaldar, no termina como si todo estuviera bien.
    let missing = dir.join("no-existe");
    let o = run(&[
        "escanear",
        "--salida",
        d,
        "--respaldo",
        missing.to_str().unwrap(),
    ]);
    assert_ne!(o.status.code(), Some(0));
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

#[test]
fn errors_speak_the_users_language() {
    let stderr = |o: &Output| String::from_utf8_lossy(&o.stderr).into_owned();
    // Errores de clap traducidos, con sugerencia.
    let o = run(&["escaner"]);
    assert_eq!(o.status.code(), Some(2));
    assert!(stderr(&o).contains("comando desconocido"), "{}", stderr(&o));
    assert!(stderr(&o).contains("escanear"));
    // Errores del sistema operativo traducidos.
    let o = run(&["verificar", "/no/existe.json"]);
    assert!(
        stderr(&o).contains("el archivo no existe"),
        "{}",
        stderr(&o)
    );
    let o = run(&["--idioma", "pt", "verificar", "/no/existe.json"]);
    assert!(
        stderr(&o).contains("o arquivo não existe"),
        "{}",
        stderr(&o)
    );
    // También al guardar: la carpeta de salida es en realidad un archivo.
    let dir = temp_dir("salida");
    let file = dir.join("archivo");
    std::fs::write(&file, "x").unwrap();
    let o = run(&["escanear", "--salida", file.to_str().unwrap()]);
    assert_eq!(o.status.code(), Some(1));
    let e = stderr(&o);
    assert!(e.contains("no se pudo crear la carpeta"), "{e}");
    assert!(!e.contains("os error"), "{e}");
    std::fs::remove_dir_all(&dir).unwrap();
    // Ayuda sin textos de clap en inglés.
    let help = stdout(&run(&["--help"]));
    assert!(help.contains("Uso:") && help.contains("Opciones:") && !help.contains("Print help"));
}

/// Ejecuta `iniciar.sh` con un `sudo` y un programa de mentira. Devuelve la
/// salida y las veces que se ejecutó el programa.
#[cfg(target_os = "linux")]
fn launcher(name: &str, sudo_works: bool, program_exit: i32) -> (Output, usize) {
    use std::os::unix::fs::PermissionsExt;
    let dir = temp_dir(name);
    let script = |path: PathBuf, body: String| {
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(&path, format!("#!/bin/bash\n{body}\n")).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o755)).unwrap();
    };
    for arch in ["amd64", "arm64"] {
        script(
            dir.join(format!("dist/hardware-guard-linux-{arch}")),
            format!("echo EJECUTADO \"$@\"; exit {program_exit}"),
        );
    }
    script(
        dir.join("bin/sudo"),
        if sudo_works {
            "[ \"$1\" = -v ] && exit 0\nshift; exec \"$@\"".into()
        } else {
            "exit 1".into()
        },
    );
    let source = Path::new(env!("CARGO_MANIFEST_DIR")).join("iniciar.sh");
    std::fs::copy(source, dir.join("iniciar.sh")).unwrap();
    let path = format!(
        "{}:{}",
        dir.join("bin").display(),
        std::env::var("PATH").unwrap()
    );
    let o = Command::new("bash")
        .arg(dir.join("iniciar.sh"))
        .args(["comparar", "antes.json"])
        .env("PATH", path)
        .output()
        .unwrap();
    std::fs::remove_dir_all(&dir).unwrap();
    let runs = stdout(&o).matches("EJECUTADO comparar antes.json").count();
    (o, runs)
}

#[cfg(target_os = "linux")]
#[test]
fn launcher_keeps_the_critical_exit_code() {
    // Código 3 = cambios críticos: no es un fallo de permisos.
    let (o, runs) = launcher("lanzador", true, 3);
    assert_eq!((o.status.code(), runs), (Some(3), 1), "{}", stdout(&o));
    assert!(!stdout(&o).contains("datos limitados"));
    // Sin permisos: se ejecuta una vez, con datos limitados.
    let (o, runs) = launcher("lanzador-sin-sudo", false, 0);
    assert_eq!((o.status.code(), runs), (Some(0), 1), "{}", stdout(&o));
    assert!(stdout(&o).contains("datos limitados"));
}
