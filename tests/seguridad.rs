//! Pruebas de seguridad: cada prueba simula un ataque concreto de alguien que
//! quiere engañar al programa o modificar un registro o un reporte, y
//! comprueba que se detecta.

use hardware_guard::compare::{self, Severity};
use hardware_guard::i18n::Lang;
use hardware_guard::model::{Component, Kind, Snapshot, TOOL_VERSION};
use hardware_guard::report::evidence::{self, ComparisonData, Payload, ScanData};
use hardware_guard::report::html;
use hardware_guard::snapshot;

fn sample() -> Snapshot {
    let mut s = Snapshot::new("laptop".into());
    s.elevated = true;
    s.add(
        Component::new(Kind::Placa, "")
            .vendor("HP")
            .model("8707")
            .serial("PCB123"),
    );
    s.add(
        Component::new(Kind::Disco, "nvme0n1")
            .vendor("SK hynix")
            .model("BC511")
            .serial("NY12N079")
            .detail("tamaño", "512 GB")
            .counter("horas_encendido", Some(1200)),
    );
    s.add(
        Component::new(Kind::Ram, "DIMM 0")
            .vendor("Samsung")
            .serial("AAA111")
            .detail("tamaño", "8 GB"),
    );
    s
}

/// Generador pseudoaleatorio simple y reproducible (sin dependencias).
struct Rng(u64);
impl Rng {
    fn next(&mut self) -> u64 {
        self.0 ^= self.0 << 13;
        self.0 ^= self.0 >> 7;
        self.0 ^= self.0 << 17;
        self.0
    }
    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// ATAQUE: cambiar cualquier byte del escaneo. Miles de mutaciones al azar:
/// o el archivo deja de ser válido, o el código cambia, o el contenido es
/// idéntico (por ejemplo, solo se cambió un espacio). Nunca un contenido
/// distinto con el mismo código.
#[test]
fn random_mutations_never_keep_the_code() {
    let (data, code) = snapshot::seal(&sample()).unwrap();
    let original = snapshot::parse(&data).unwrap().snapshot;
    let start = data.find("\"escaneo\"").unwrap();
    let end = data.find("\"sha256\"").unwrap();
    let mut rng = Rng(0x9E37_79B9_7F4A_7C15);
    let mut detected = 0;
    for _ in 0..5000 {
        let mut bytes = data.clone().into_bytes();
        let pos = start + rng.below(end - start);
        bytes[pos] = b" !\"#0123456789:ABCXYZabcxyz{}[],"[rng.below(31)];
        let Ok(text) = String::from_utf8(bytes) else {
            continue;
        };
        match snapshot::parse(&text) {
            Err(_) => detected += 1,
            Ok(l) if l.code != code => detected += 1,
            Ok(l) => assert_eq!(
                l.snapshot, original,
                "mismo código con otro contenido en {pos}"
            ),
        }
    }
    assert!(detected > 4000, "solo {detected} mutaciones detectadas");
}

/// ATAQUE: regenerar el archivo completo (con su huella interna recalculada)
/// cambiando un número de serie. La huella interna cuadra, pero el código del
/// usuario lo delata.
#[test]
fn forged_record_fails_with_user_code() {
    let (_, code) = snapshot::seal(&sample()).unwrap();
    let mut forged = sample();
    forged.components[1].serial = "OTRO-DISCO".into();
    let (data, _) = snapshot::seal(&forged).unwrap();
    let l = snapshot::parse(&data).unwrap();
    assert!(l.intact);
    let c = snapshot::check(&l, Some(&code));
    assert!(!c.verified);
    assert_eq!(c.severity, Severity::Critical);
}

/// ATAQUE: "después" falso, copia del "antes" con otra fecha, para que la
/// comparación diga "sin cambios" aunque cambiaron el disco.
#[test]
fn copied_after_record_is_not_trusted() {
    let (antes, code) = snapshot::seal(&sample()).unwrap();
    let mut copy = sample();
    copy.created += chrono::TimeDelta::days(3);
    let (despues, _) = snapshot::seal(&copy).unwrap();
    let d = ComparisonData {
        version: TOOL_VERSION.into(),
        idioma: Lang::Es,
        zona: 0,
        generado: chrono::Utc::now(),
        antes,
        despues,
        codigo_antes: Some(code),
        codigo_despues: None,
        despues_en_vivo: false,
    };
    let ev = hardware_guard::report::evaluate(&d).unwrap();
    assert!(
        ev.report.severity >= Severity::Warning,
        "no debe decir 'sin cambios'"
    );
    assert!(!ev.after_check.unwrap().verified);
}

/// ATAQUE: fabricar un reporte de comparación entre dos archivos con un
/// "después" falso e incluir su código para que diga "Verificado". Solo cuenta
/// el código que escribe el usuario al verificar.
#[test]
fn code_inside_a_report_does_not_verify_its_after_record() {
    let (antes, code) = snapshot::seal(&sample()).unwrap();
    let mut other = sample();
    other.created += chrono::TimeDelta::days(3);
    let (despues, forged_code) = snapshot::seal(&other).unwrap();
    let p = Payload::Comparison(ComparisonData {
        version: TOOL_VERSION.into(),
        idioma: Lang::Es,
        zona: 0,
        generado: chrono::Utc::now(),
        antes,
        despues,
        codigo_antes: Some(code.clone()),
        codigo_despues: Some(forged_code.clone()),
        despues_en_vivo: false,
    });
    let page = html::render_comparison(&p.to_bytes()).unwrap().0;
    let after = |user: Option<&str>| {
        let v = html::verify(&page, Some(&code), user).unwrap();
        assert_eq!(v.untouched, Some(true));
        let html::Content::Comparison { eval, .. } = v.content else {
            panic!()
        };
        eval.after_check.unwrap()
    };
    assert!(!after(None).verified);
    assert_eq!(after(Some(&code)).severity, Severity::Critical);
    assert!(after(Some(&forged_code)).verified);
}

fn scan_html(s: &Snapshot) -> String {
    let (registro, _) = snapshot::seal(s).unwrap();
    let p = Payload::Scan(ScanData {
        version: TOOL_VERSION.into(),
        idioma: Lang::Es,
        zona: 0,
        archivo: "escaneo.json".into(),
        registro,
    });
    html::render_scan(&p.to_bytes()).unwrap()
}

/// ATAQUE: editar el reporte HTML para cambiar lo que se ve (un número de
/// serie, el veredicto...). Cualquier cambio se detecta al regenerarlo.
#[test]
fn any_visible_edit_of_a_report_is_detected() {
    let page = scan_html(&sample());
    assert_eq!(
        html::verify(&page, None, None).unwrap().untouched,
        Some(true)
    );
    for (from, to) in [
        ("NY12N079", "NY12N080"),
        ("512 GB", "1 TB"),
        ("Samsung", "Kingston"),
        ("<h1>", "<h1 style=\"display:none\">"),
    ] {
        let edited = page.replacen(from, to, 1);
        assert_ne!(edited, page);
        assert_eq!(
            html::verify(&edited, None, None).unwrap().untouched,
            Some(false),
            "no se detectó {from} → {to}"
        );
    }
}

/// ATAQUE: reemplazar los datos incluidos en el reporte por los de otro
/// equipo: el reporte "cuadra", pero el código del usuario ya no.
#[test]
fn swapped_report_data_fails_user_code() {
    let (_, code) = snapshot::seal(&sample()).unwrap();
    let mut other = sample();
    other.components[0].serial = "OTRA-PLACA".into();
    let page = scan_html(&other);
    let v = html::verify(&page, Some(&code), None).unwrap();
    let html::Content::Scan(l) = v.content else {
        panic!()
    };
    assert!(!snapshot::check(&l, Some(&code)).verified);
}

/// ATAQUE: un segundo bloque de datos para que el programa lea unos datos y
/// el navegador muestre otros.
#[test]
fn second_data_block_is_rejected() {
    let page = scan_html(&sample());
    let extra = evidence::block(b"{}");
    let doubled = page.replacen("</main>", &format!("</main>{extra}"), 1);
    assert!(html::verify(&doubled, None, None).is_err());
}

/// ATAQUE: inyectar HTML o JavaScript desde el nombre de un dispositivo.
#[test]
fn hardware_names_cannot_inject_script() {
    let mut s = sample();
    s.add(
        Component::new(Kind::Red, "usb0")
            .model("<script>fetch('//x')</script><img src=x onerror=alert(1)>"),
    );
    let page = scan_html(&s);
    assert_eq!(
        page.matches("<script>").count(),
        1,
        "solo el script de imprimir"
    );
    assert!(!page.contains("<img"));
    assert!(page.contains("script-src 'sha256-"));
}

/// ATAQUE: nombre de dispositivo con secuencias de escape de terminal que
/// borran la línea y escriben un falso "[OK] SIN CAMBIOS".
#[test]
fn terminal_escapes_are_removed_from_records() {
    let mut s = sample();
    s.components[2].model = "X\u{1b}[2K\r\u{1b}[32m[OK] SIN CAMBIOS".into();
    let (data, _) = snapshot::seal(&s).unwrap();
    let l = snapshot::parse(&data).unwrap();
    assert!(l
        .snapshot
        .components
        .iter()
        .all(|c| !c.model.contains('\u{1b}') && !c.model.contains('\r')));
}

/// ATAQUE: archivos diseñados para colgar el programa o agotar la memoria.
#[test]
fn hostile_files_are_rejected_quickly() {
    // JSON anidado miles de niveles (bomba de recursión).
    let deep = format!(
        "{{\"escaneo\":{}1{}}}",
        "[".repeat(100_000),
        "]".repeat(100_000)
    );
    assert!(snapshot::parse(&deep).is_err());
    // Archivo gigante.
    assert!(snapshot::parse(&"a".repeat(5 * 1024 * 1024)).is_err());
    // Miles de piezas: la comparación sería lentísima.
    let mut s = sample();
    s.components = vec![Component::new(Kind::Ram, "x"); 2000];
    let (data, _) = snapshot::seal(&s).unwrap();
    assert!(snapshot::parse(&data).is_err());
    // Campos duplicados: serde los rechaza, no hay "el último gana".
    let (data, _) = snapshot::seal(&sample()).unwrap();
    let dup = data.replacen(
        "\"equipo\": \"laptop\"",
        "\"equipo\": \"laptop\", \"equipo\": \"otra\"",
        1,
    );
    assert!(snapshot::parse(&dup).is_err());
}

/// ATAQUE: número de serie con una letra cirílica que se ve igual a la latina.
#[test]
fn lookalike_serial_is_critical_and_visible() {
    let b = sample();
    let mut a = b.clone();
    a.components[0].serial = "PCB12\u{0417}".into();
    let r = compare::compare(&b, &a);
    assert_eq!(r.severity, Severity::Critical);
    let ch = &r
        .results
        .iter()
        .find(|x| x.kind == Kind::Placa)
        .unwrap()
        .changes[0];
    assert!(ch.after.contains("\\u{0417}"));
}

/// ATAQUE: correr el escaneo "después" sin permisos para que no se vea la RAM
/// cambiada. El resultado nunca es "sin cambios".
#[test]
fn hiding_parts_by_dropping_privileges_is_not_a_clean_result() {
    let b = sample();
    let mut a = b.clone();
    a.elevated = false;
    a.components.retain(|c| c.kind != Kind::Ram);
    a.unread.push(Kind::Ram);
    let r = compare::compare(&b, &a);
    assert!(r.severity >= Severity::Warning);
    assert_ne!(r.verdict(), compare::compare(&b, &b).verdict());
}

/// ATAQUE: escanear dentro de una máquina virtual que imita el hardware.
#[test]
fn virtual_machine_after_scan_is_critical() {
    let b = sample();
    let mut a = b.clone();
    a.virtual_machine = "QEMU".into();
    assert_eq!(compare::compare(&b, &a).severity, Severity::Critical);
}

/// ATAQUE: disco distinto al que le copiaron el número de serie (las horas
/// de uso lo delatan).
#[test]
fn cloned_serial_disk_is_detected_by_counters() {
    let b = sample();
    let mut a = b.clone();
    a.created += chrono::TimeDelta::hours(24);
    a.components[1]
        .counters
        .insert("horas_encendido".into(), 300);
    assert_eq!(compare::compare(&b, &a).severity, Severity::Critical);
}
