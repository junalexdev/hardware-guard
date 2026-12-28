//! Reporte en la terminal, con colores si la terminal los admite.
//!
//! Todo texto que viene del hardware o de un archivo ya llega limpio de
//! caracteres de control (ver `util::clean_text`), así que no puede mover el
//! cursor ni borrar líneas para "dibujar" un resultado falso.

use crate::compare::{Report, Severity, Status};
use crate::i18n::display_value;
use crate::model::Snapshot;
use crate::{t, tf};
use std::io::IsTerminal;
use std::sync::OnceLock;

/// Colores solo si la salida es una terminal y el usuario no pidió lo contrario
/// (variable `NO_COLOR`). En Windows, solo en terminales que entienden ANSI.
fn color_enabled() -> bool {
    static ON: OnceLock<bool> = OnceLock::new();
    *ON.get_or_init(|| {
        std::env::var_os("NO_COLOR").is_none()
            && std::io::stdout().is_terminal()
            && (!cfg!(windows)
                || std::env::var_os("WT_SESSION").is_some()
                || std::env::var_os("TERM").is_some())
    })
}

fn paint(code: &str, s: &str) -> String {
    if color_enabled() {
        format!("\x1b[{code}m{s}\x1b[0m")
    } else {
        s.to_string()
    }
}

pub fn bold(s: &str) -> String {
    paint("1", s)
}
pub fn dim(s: &str) -> String {
    paint("2", s)
}
pub fn green(s: &str) -> String {
    paint("32", s)
}
pub fn yellow(s: &str) -> String {
    paint("33", s)
}
pub fn red(s: &str) -> String {
    paint("31", s)
}
pub fn blue(s: &str) -> String {
    paint("34", s)
}

/// Colorea un texto según la gravedad.
pub fn by_severity(sev: Severity, s: &str) -> String {
    match sev {
        Severity::Ok => green(s),
        Severity::Info => blue(s),
        Severity::Warning => yellow(s),
        Severity::Critical => red(&bold(s)),
    }
}

/// Marca de gravedad: [OK], [i], [!] o [X].
pub fn mark(sev: Severity) -> String {
    let m = match sev {
        Severity::Ok => "[OK]",
        Severity::Info => "[i] ",
        Severity::Warning => "[!] ",
        Severity::Critical => "[X] ",
    };
    by_severity(sev, m)
}

/// Fecha y hora locales en el formato del idioma activo.
pub fn local(t: &chrono::DateTime<chrono::Utc>) -> String {
    super::format_time(t, *t.with_timezone(&chrono::Local).offset())
}

fn or_dash(s: &str) -> &str {
    if s.is_empty() {
        "—"
    } else {
        s
    }
}

/// Corta un texto largo con "…".
fn shorten(s: &str, n: usize) -> String {
    if s.chars().count() <= n {
        s.to_string()
    } else {
        s.chars().take(n - 1).chain(std::iter::once('…')).collect()
    }
}

/// Muestra un escaneo.
pub fn print_scan(s: &Snapshot) {
    println!(
        "\n{} {}   {} {}   {} {}",
        dim(t!("Equipo:", "Computer:", "Computador:")),
        s.host,
        dim(t!("Sistema:", "System:", "Sistema:")),
        s.os,
        dim(t!("Fecha:", "Date:", "Data:")),
        local(&s.created)
    );
    let mut last = None;
    for c in &s.components {
        if last != Some(c.kind) {
            println!("\n{}", bold(&c.kind.label().to_uppercase()));
            last = Some(c.kind);
        }
        let slot = if c.slot.is_empty() {
            String::new()
        } else {
            dim(&format!("[{}] ", shorten(&c.slot, 28)))
        };
        println!("  {slot}{}", c.name());
        let mut extra = vec![format!("{} {}", dim("S/N:"), or_dash(&c.serial))];
        if let Some(size) = c.details.get("tamaño") {
            extra.push(size.clone());
        }
        if let Some(conn) = c.details.get("conexion") {
            extra.push(display_value("conexion", conn));
        }
        println!("      {}", extra.join(&dim("  ·  ")));
    }
    if !s.virtual_machine.is_empty() || !s.warnings.is_empty() {
        println!("\n{}", yellow(&bold(t!("AVISOS", "WARNINGS", "AVISOS"))));
    }
    if !s.virtual_machine.is_empty() {
        let vm = &s.virtual_machine;
        println!(
            "  {} {}",
            red("!"),
            tf!(
                "Este escaneo se hizo dentro de una máquina virtual ({vm}): los datos no son de hardware físico.",
                "This scan ran inside a virtual machine ({vm}): the data is not from physical hardware.",
                "Esta varredura foi feita dentro de uma máquina virtual ({vm}): os dados não são de hardware físico."
            )
        );
    }
    for w in &s.warnings {
        println!("  {} {w}", yellow("!"));
    }
    let parts = s.parts_to_photograph();
    if !parts.is_empty() {
        let title = t!(
            "PIEZAS PARA FOTOGRAFIAR",
            "PARTS TO PHOTOGRAPH",
            "PEÇAS PARA FOTOGRAFAR"
        );
        println!("\n{}\n  {}", bold(title), super::photo_advice());
        for c in parts {
            println!("  - {} — {}", c.title(), c.name());
        }
    }
}

/// Muestra el código de verificación destacado.
pub fn print_code(code: &str) {
    let line = "=".repeat(56);
    println!("\n{line}");
    println!(
        "  {}   {}",
        t!(
            "CÓDIGO DE VERIFICACIÓN:",
            "VERIFICATION CODE:",
            "CÓDIGO DE VERIFICAÇÃO:"
        ),
        bold(&green(code))
    );
    println!("{line}");
    println!(
        "{}",
        t!(
            "  Tómale una FOTO o anótalo en papel ANTES de entregar\n  el equipo. Lo necesitarás para comprobar que nadie\n  modificó este escaneo.",
            "  Take a PHOTO of it or write it down BEFORE handing over\n  the computer. You will need it to confirm that nobody\n  modified this scan.",
            "  Tire uma FOTO ou anote no papel ANTES de entregar\n  o computador. Você vai precisar dele para confirmar que\n  ninguém modificou esta varredura."
        )
    );
}

/// Muestra la comparación.
pub fn print_comparison(r: &Report) {
    let (b, a) = (local(&r.before.created), local(&r.after.created));
    println!(
        "\n{}",
        tf!(
            "Comparando el escaneo del {b} con el del {a}",
            "Comparing the scan from {b} with the one from {a}",
            "Comparando a varredura de {b} com a de {a}"
        )
    );
    for n in &r.notes {
        println!("  {} {n}", yellow("!"));
    }
    println!();
    for res in &r.results {
        let status = match res.status {
            Status::Same => res.status.label().to_lowercase(),
            other => other.label().to_uppercase(),
        };
        println!(
            "{} {:<42} {}",
            mark(res.severity),
            shorten(&res.title, 42),
            by_severity(res.severity, &status)
        );
        if res.status == Status::Same && res.severity <= Severity::Info && res.notes.is_empty() {
            continue;
        }
        let c = res.component();
        if matches!(res.status, Status::Missing | Status::New | Status::NotRead) {
            println!(
                "       {}   S/N: {}",
                c.name(),
                or_dash(&crate::util::reveal(&c.serial))
            );
        }
        for ch in &res.changes {
            println!("       {}: {:?} -> {:?}", ch.field, ch.before, ch.after);
            if !ch.note.is_empty() {
                println!("         {}", dim(&ch.note));
            }
        }
        for n in &res.notes {
            println!("       · {}", dim(n));
        }
    }
    let (same, changed, missing, new, notread) = (
        r.count(Status::Same),
        r.count(Status::Changed),
        r.count(Status::Missing),
        r.count(Status::New),
        r.count(Status::NotRead),
    );
    println!(
        "\n{}",
        tf!(
            "Resumen: {same} sin cambios, {changed} cambiadas, {missing} faltan, {new} nuevas, {notread} sin comparar",
            "Summary: {same} unchanged, {changed} changed, {missing} missing, {new} new, {notread} not compared",
            "Resumo: {same} sem alterações, {changed} alteradas, {missing} faltando, {new} novas, {notread} não comparadas"
        )
    );
    println!(
        "{} {} {}",
        t!("RESULTADO:", "RESULT:", "RESULTADO:"),
        mark(r.severity),
        by_severity(r.severity, &r.verdict().to_uppercase())
    );
}
