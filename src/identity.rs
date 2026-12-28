//! Identidad de una pieza más allá de cómo la nombra cada sistema operativo.
//!
//! Windows, Linux y macOS describen la misma pieza con textos distintos (la
//! ranura de la GPU, el nombre de la batería, el número de serie de un NVMe).
//! Aquí se extrae lo que sí es comparable, para no confundir "se llama
//! distinto" con "es otra pieza".

use crate::model::{Component, Kind, Snapshot};

/// Familia del sistema operativo de un escaneo: "linux/x86_64" → "linux".
/// La versión 0.1 (Go) llamaba "darwin" a macOS.
pub fn os_family(s: &Snapshot) -> &str {
    match s.os.split('/').next().unwrap_or("") {
        "darwin" => "macos",
        f => f,
    }
}

/// Los dos escaneos se hicieron desde sistemas operativos distintos.
pub fn different_os(b: &Snapshot, a: &Snapshot) -> bool {
    let (b, a) = (os_family(b), os_family(a));
    !b.is_empty() && !a.is_empty() && b != a
}

/// IDs PCI de una pieza: "fabricante:dispositivo" y, si se conoce, el
/// subsistema (el fabricante de la tarjeta). Los graba el fabricante del chip:
/// no dependen del sistema operativo ni de su base de datos de nombres.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PciId {
    pub device: String,
    pub subsystem: Option<String>,
}

impl PciId {
    pub fn of(c: &Component) -> Option<PciId> {
        match c.details.get("ids_pci") {
            Some(ids) => PciId::from_linux(ids),
            None => PciId::from_windows(&c.slot),
        }
    }

    /// "1002:1636 sub 103c:8707"
    fn from_linux(ids: &str) -> Option<PciId> {
        let (device, sub) = ids.split_once(" sub ").unwrap_or((ids, ""));
        Some(PciId {
            device: hex_pair(device)?,
            subsystem: hex_pair(sub).filter(|s| s != "0000:0000"),
        })
    }

    /// "PCI\VEN_1002&DEV_1636&SUBSYS_8707103C&REV_C3\..."
    fn from_windows(slot: &str) -> Option<PciId> {
        let up = slot.to_ascii_uppercase();
        let after = |tag: &str, len: usize| {
            let start = up.find(tag)? + tag.len();
            up.get(start..start + len).map(str::to_string)
        };
        // Windows escribe el subsistema al revés: primero el dispositivo.
        let sub = after("&SUBSYS_", 8)
            .filter(|s| s.is_ascii())
            .and_then(|s| hex_pair(&format!("{}:{}", &s[4..], &s[..4])));
        Some(PciId {
            device: hex_pair(&format!("{}:{}", after("VEN_", 4)?, after("DEV_", 4)?))?,
            subsystem: sub.filter(|s| s != "0000:0000"),
        })
    }

    /// Es el mismo modelo de pieza. El subsistema solo cuenta si se conoce en
    /// los dos lados.
    pub fn same(&self, other: &PciId) -> bool {
        self.device == other.device
            && match (&self.subsystem, &other.subsystem) {
                (Some(a), Some(b)) => a == b,
                _ => true,
            }
    }

    pub fn text(&self) -> String {
        match &self.subsystem {
            Some(s) => format!("{} sub {s}", self.device),
            None => self.device.clone(),
        }
    }
}

/// "1002:1636" en minúsculas, o None si no son dos números de 4 cifras hexadecimales.
fn hex_pair(s: &str) -> Option<String> {
    let (a, b) = s.trim().split_once(':')?;
    let ok = |x: &str| x.len() == 4 && x.bytes().all(|c| c.is_ascii_hexdigit());
    (ok(a) && ok(b)).then(|| s.trim().to_ascii_lowercase())
}

/// Solo letras y números, en mayúsculas.
fn compact(s: &str) -> String {
    s.chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|c| c.to_ascii_uppercase())
        .collect()
}

/// Mismo número de serie leído desde dos sistemas operativos. Windows suele
/// dar el identificador EUI-64 de un NVMe ("0025_3844_11B0_1234.") en lugar de
/// su número de serie: Linux lo informa como WWN ("eui.0025384411b01234").
pub fn same_serial_across_os(b: &Component, a: &Component) -> bool {
    if b.serial.is_empty() || a.serial.is_empty() {
        return false;
    }
    if b.serial.eq_ignore_ascii_case(&a.serial) {
        return true;
    }
    if b.kind != Kind::Disco {
        return false;
    }
    let wwn = |c: &Component| {
        let w = compact(c.details.get("wwn").map(String::as_str).unwrap_or(""));
        w.strip_prefix("EUI").map(str::to_string).unwrap_or(w)
    };
    let eui = |s: &Component, w: &Component| {
        let s = compact(&s.serial);
        s.len() >= 16 && s == wwn(w)
    };
    eui(b, a) || eui(a, b)
}

/// El número de serie de esta pieza se lee igual en todos los sistemas (viene
/// de la tabla SMBIOS o del propio disco): si difiere, es otra pieza.
pub fn serial_is_portable(c: &Component) -> bool {
    !c.serial.is_empty()
        && match c.kind {
            Kind::Sistema | Kind::Placa | Kind::Ram => true,
            Kind::Disco => !c.serial.contains('_'), // EUI-64 de Windows
            _ => false,
        }
}

/// El fabricante y el modelo vienen de la tabla SMBIOS: son iguales en todos
/// los sistemas.
pub fn name_is_portable(k: Kind) -> bool {
    matches!(k, Kind::Sistema | Kind::Placa | Kind::Ram | Kind::Bios)
}

/// Un detalle con el mismo significado y formato en todos los sistemas.
pub fn detail_is_portable(key: &str) -> bool {
    matches!(key, "uuid" | "tamaño" | "capacidad_diseño" | "hilos")
}

/// Dos valores de un detalle dicen lo mismo aunque se escriban distinto
/// ("8192 MB" y "8 GB", un UUID en mayúsculas o en minúsculas).
pub fn same_detail_across_os(key: &str, b: &str, a: &str) -> bool {
    let unit = |s: &str| s.trim().split_once(' ').map(|(_, u)| u.to_string());
    match key {
        "tamaño" => match (megabytes(b), megabytes(a)) {
            (Some(b), Some(a)) => (a - b).abs() <= b * 0.02,
            _ => false,
        },
        // Wh y Ah no se pueden comparar entre sí.
        "capacidad_diseño" => unit(b) != unit(a),
        _ => b.eq_ignore_ascii_case(a),
    }
}

fn megabytes(s: &str) -> Option<f64> {
    let (n, unit) = s.trim().split_once(' ')?;
    let factor = match unit {
        "MB" => 1.0,
        "GB" => 1024.0,
        "TB" => 1024.0 * 1024.0,
        _ => return None,
    };
    Some(n.parse::<f64>().ok()? * factor)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pci_ids_from_both_systems() {
        let l =
            Component::new(Kind::Gpu, "0000:03:00.0").detail("ids_pci", "1002:1636 sub 103c:8707");
        let w = Component::new(
            Kind::Gpu,
            "PCI\\VEN_1002&DEV_1636&SUBSYS_8707103C&REV_C3\\4&1",
        );
        let (l, w) = (PciId::of(&l).unwrap(), PciId::of(&w).unwrap());
        assert_eq!(l, w);
        // Mismo chip, tarjeta de otro fabricante.
        let other = PciId::from_linux("1002:1636 sub 1043:8707").unwrap();
        assert!(!l.same(&other));
        assert!(l.same(&PciId::from_linux("1002:1636 sub :").unwrap()));
        // Datos que no son IDs PCI.
        for slot in [
            "USB\\VID_0BDA&PID_8153\\1",
            "PCI\\VEN_10",
            "PCI\\VEN_ñññ&DEV_1",
        ] {
            assert_eq!(PciId::from_windows(slot), None, "{slot}");
        }
        assert_eq!(PciId::from_linux(": sub :"), None);
    }

    #[test]
    fn nvme_serial_matches_its_eui() {
        let w = Component::new(Kind::Disco, "Disco 0").serial("0025_3844_11B0_1234.");
        let l = Component::new(Kind::Disco, "nvme0n1")
            .serial("S64DNX0R")
            .detail("wwn", "eui.0025384411b01234");
        assert!(same_serial_across_os(&w, &l) && same_serial_across_os(&l, &w));
        assert!(!serial_is_portable(&w) && serial_is_portable(&l));
        let other = Component::new(Kind::Disco, "nvme0n1")
            .serial("OTRO")
            .detail("wwn", "eui.0025384411b09999");
        assert!(!same_serial_across_os(&w, &other));
    }

    #[test]
    fn equivalent_details() {
        assert!(same_detail_across_os("tamaño", "8192 MB", "8 GB"));
        assert!(!same_detail_across_os("tamaño", "8 GB", "16 GB"));
        assert!(same_detail_across_os("uuid", "ABCD-1", "abcd-1"));
    }
}
