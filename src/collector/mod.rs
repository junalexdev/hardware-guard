//! Lectura del hardware del equipo. Cada sistema operativo tiene su propio módulo
//! con cuatro funciones: `hostname`, `is_elevated`, `collect` y `removable_drives`.
//!
//! Reglas comunes a todos los colectores:
//! - Los programas del sistema se ejecutan por su ruta absoluta (nunca por el
//!   PATH) y sin entrada estándar (ver [`command`]).
//! - Si un tipo de pieza no se puede leer, se marca con `Snapshot::unread` en
//!   lugar de omitirlo en silencio, para que la comparación no lo confunda con
//!   una pieza que ya no está.
//! - Se registra si el escaneo corre dentro de una máquina virtual.

pub mod edid;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(target_os = "linux")]
use linux as platform;

#[cfg(target_os = "windows")]
mod windows;
#[cfg(target_os = "windows")]
use windows as platform;

#[cfg(target_os = "macos")]
mod macos;
#[cfg(target_os = "macos")]
use macos as platform;

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
mod platform {
    pub fn hostname() -> String {
        String::new()
    }
    pub fn is_elevated() -> bool {
        false
    }
    pub fn removable_drives() -> Vec<crate::backup::Drive> {
        Vec::new()
    }
    pub fn collect(_: &mut crate::model::Snapshot) -> anyhow::Result<()> {
        anyhow::bail!(crate::t!(
            "este sistema operativo todavía no está soportado (por ahora: Windows, Linux y macOS)",
            "this operating system is not supported yet (for now: Windows, Linux and macOS)",
            "este sistema operacional ainda não é suportado (por enquanto: Windows, Linux e macOS)"
        ))
    }
}

use crate::model::Snapshot;
use serde_json::Value;
use std::process::Command;

pub use platform::{is_elevated, removable_drives};

/// Escanea el equipo actual.
pub fn collect() -> anyhow::Result<Snapshot> {
    let mut s = Snapshot::new(platform::hostname());
    s.program = crate::util::self_sha256();
    platform::collect(&mut s)?;
    s.sort();
    Ok(s)
}

/// Reconoce un hipervisor por el fabricante o modelo que informa el "equipo".
/// Devuelve su nombre, o None si parece hardware físico.
// En macOS no se usa (system_profiler ya informa si es una máquina virtual).
#[cfg_attr(target_os = "macos", allow(dead_code))]
pub(crate) fn hypervisor_from_names(vendor: &str, product: &str) -> Option<&'static str> {
    let v = vendor.to_lowercase();
    let p = product.to_lowercase();
    let any = |needle: &str| v.contains(needle) || p.contains(needle);
    if any("qemu") {
        Some("QEMU")
    } else if any("kvm") {
        Some("KVM")
    } else if any("vmware") {
        Some("VMware")
    } else if any("virtualbox") || v.contains("innotek") {
        Some("VirtualBox")
    } else if any("parallels") {
        Some("Parallels")
    } else if v.starts_with("xen") || p.starts_with("hvm domu") {
        Some("Xen")
    } else if any("bochs") {
        Some("Bochs")
    } else if any("bhyve") {
        Some("bhyve")
    } else if v.contains("microsoft") && p.contains("virtual machine") {
        Some("Hyper-V")
    } else if v.contains("amazon ec2") || p.contains("amazon ec2") {
        Some("Amazon EC2")
    } else if any("google compute engine") {
        Some("Google Compute Engine")
    } else {
        None
    }
}

/// Ejecuta un programa del sistema y devuelve su salida estándar si terminó bien.
pub(crate) fn run(prog: &str, args: &[&str]) -> Option<String> {
    let out = command(prog)?.args(args).output().ok()?;
    out.status
        .success()
        .then(|| String::from_utf8_lossy(&out.stdout).into_owned())
}

/// Ejecuta un programa y devuelve su salida aunque el código de salida no sea 0
/// (smartctl, por ejemplo, usa bits del código de salida para avisos).
#[allow(dead_code)]
pub(crate) fn run_any(prog: &str, args: &[&str]) -> Option<String> {
    let out = command(prog)?.args(args).output().ok()?;
    let s = String::from_utf8_lossy(&out.stdout).into_owned();
    (!s.trim().is_empty()).then_some(s)
}

/// Prepara un programa del sistema por su ruta absoluta (nunca por el PATH),
/// sin entrada estándar y, en Windows, sin abrir una ventana.
pub fn command(prog: &str) -> Option<Command> {
    let path = crate::util::system_program(prog)?;
    #[allow(unused_mut)]
    let mut cmd = Command::new(path);
    cmd.stdin(std::process::Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(CREATE_NO_WINDOW);
    }
    Some(cmd)
}

/// El programa está instalado en una carpeta del sistema.
#[allow(dead_code)]
pub(crate) fn has_program(prog: &str) -> bool {
    crate::util::system_program(prog).is_some()
}

/// Convierte cualquier valor JSON simple en texto ("" si es nulo).
pub(crate) fn text(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.trim().to_string(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

/// Campo de texto de un objeto JSON.
pub(crate) fn field(v: &Value, key: &str) -> String {
    v.get(key).map(text).unwrap_or_default()
}

/// Campo numérico (acepta números o texto numérico).
pub(crate) fn number(v: &Value, key: &str) -> Option<i64> {
    let f = v.get(key)?;
    f.as_i64().or_else(|| text(f).parse().ok())
}

/// Lista de objetos: PowerShell y system_profiler a veces devuelven un objeto
/// suelto en lugar de un arreglo de un elemento.
pub(crate) fn items(v: Option<&Value>) -> Vec<&Value> {
    match v {
        Some(Value::Array(a)) => a.iter().collect(),
        Some(o @ Value::Object(_)) => vec![o],
        _ => Vec::new(),
    }
}

/// Tamaños de disco (base 1000, como los fabricantes: "512 GB").
pub(crate) fn human_bytes(s: &str) -> String {
    format_size(s, 1000.0, &["B", "KB", "MB", "GB", "TB", "PB"])
}

/// Tamaños de memoria RAM (base 1024, con las unidades que usan dmidecode y
/// los fabricantes de RAM: "8 GB").
#[allow(dead_code)]
pub(crate) fn human_bytes_ram(s: &str) -> String {
    format_size(s, 1024.0, &["B", "KB", "MB", "GB", "TB"])
}

fn format_size(s: &str, base: f64, units: &[&str]) -> String {
    let Ok(mut n) = s.trim().parse::<f64>() else {
        return s.to_string();
    };
    if n <= 0.0 {
        return s.to_string();
    }
    let mut i = 0;
    while n >= base && i < units.len() - 1 {
        n /= base;
        i += 1;
    }
    format!("{n:.0} {}", units[i])
}

/// "v unidad", o "" si el valor está vacío o es 0.
#[allow(dead_code)]
pub(crate) fn with_unit(v: &str, unit: &str) -> String {
    let v = v.trim();
    if v.is_empty() || v == "0" {
        String::new()
    } else {
        format!("{v} {unit}")
    }
}

/// mWh → "57.0 Wh" ("" si no hay dato), igual que muestra Linux.
#[allow(dead_code)]
pub(crate) fn milli_wh(v: &str) -> String {
    match v.trim().parse::<f64>() {
        Ok(n) if n > 0.0 => format!("{:.1} Wh", n / 1000.0),
        _ => String::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sizes() {
        assert_eq!(human_bytes("512110190592"), "512 GB");
        assert_eq!(human_bytes_ram("8589934592"), "8 GB");
        assert_eq!(human_bytes("abc"), "abc");
        assert_eq!(with_unit("0", "mWh"), "");
        assert_eq!(milli_wh("41040"), "41.0 Wh");
        assert_eq!(milli_wh(""), "");
    }

    #[test]
    fn json_helpers() {
        let v: Value = serde_json::json!({"a": 5, "b": " x ", "c": null, "d": "12"});
        assert_eq!(field(&v, "a"), "5");
        assert_eq!(field(&v, "b"), "x");
        assert_eq!(field(&v, "c"), "");
        assert_eq!(number(&v, "d"), Some(12));
        assert_eq!(items(Some(&v)).len(), 1);
    }

    #[test]
    fn hypervisors() {
        assert_eq!(
            hypervisor_from_names("QEMU", "Standard PC (Q35 + ICH9, 2009)"),
            Some("QEMU")
        );
        assert_eq!(
            hypervisor_from_names("innotek GmbH", "VirtualBox"),
            Some("VirtualBox")
        );
        assert_eq!(
            hypervisor_from_names("VMware, Inc.", "VMware7,1"),
            Some("VMware")
        );
        assert_eq!(
            hypervisor_from_names("Microsoft Corporation", "Virtual Machine"),
            Some("Hyper-V")
        );
        // Una Surface es de Microsoft pero es física.
        assert_eq!(
            hypervisor_from_names("Microsoft Corporation", "Surface Laptop 5"),
            None
        );
        assert_eq!(hypervisor_from_names("HP", "HP Laptop 15-ef1xxx"), None);
        assert_eq!(hypervisor_from_names("LENOVO", "20XW"), None);
    }
}
