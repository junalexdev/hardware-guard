//! Estructuras de datos compartidas: componentes y escaneos.
//!
//! Los nombres de los campos en JSON están en español y NO deben cambiar:
//! forman parte del código de verificación de los registros ya guardados.
//! Los campos nuevos siempre son opcionales (`skip_serializing_if`), para que
//! los registros antiguos se sigan leyendo y verificando igual.

use crate::t;
use chrono::{DateTime, SubsecRound, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const TOOL_NAME: &str = "Hardware Guard";
pub const TOOL_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Versión del formato de los registros. Solo sube si un cambio impide que
/// una versión anterior del programa los entienda.
pub const FORMAT_VERSION: u32 = 1;

/// Contadores que solo deberían crecer con el tiempo.
pub const COUNTER_POWER_ON_HOURS: &str = "horas_encendido";
pub const COUNTER_POWER_CYCLES: &str = "ciclos_encendido";
pub const COUNTER_BATTERY_CYCLES: &str = "ciclos_carga";

/// Límites de un registro. Un equipo real tiene unas decenas de piezas: un
/// archivo que los supera fue fabricado para colgar el programa o confundir
/// la comparación, y se rechaza.
pub const MAX_COMPONENTS: usize = 512;
pub const MAX_DETAILS: usize = 64;
pub const MAX_TEXT_CHARS: usize = 512;
pub const MAX_WARNINGS: usize = 64;

/// Tipo de componente. El orden de las variantes es el orden en los reportes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Kind {
    Sistema,
    Placa,
    Bios,
    Cpu,
    Ram,
    Disco,
    Gpu,
    Red,
    Bateria,
    Monitor,
    /// Tipos que agregue una versión futura: se aceptan sin fallar.
    #[serde(other)]
    Otro,
}

impl Kind {
    /// Nombre del tipo en el idioma activo.
    pub fn label(self) -> &'static str {
        match self {
            Kind::Sistema => t!("Equipo", "Computer", "Computador"),
            Kind::Placa => t!("Placa madre", "Motherboard", "Placa-mãe"),
            Kind::Bios => "BIOS/UEFI",
            Kind::Cpu => t!("Procesador", "Processor", "Processador"),
            Kind::Ram => t!("Memoria RAM", "RAM module", "Memória RAM"),
            Kind::Disco => t!("Almacenamiento", "Storage", "Armazenamento"),
            Kind::Gpu => t!("Tarjeta gráfica", "Graphics card", "Placa de vídeo"),
            Kind::Red => t!("Adaptador de red", "Network adapter", "Adaptador de rede"),
            Kind::Bateria => t!("Batería", "Battery", "Bateria"),
            Kind::Monitor => t!("Pantalla", "Display", "Tela"),
            Kind::Otro => t!("Otro", "Other", "Outro"),
        }
    }
}

/// Una pieza de hardware identificada.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Component {
    #[serde(rename = "tipo")]
    pub kind: Kind,
    /// Posición de la pieza: "DIMM A1", "nvme0n1", "eDP-1"...
    #[serde(rename = "ranura", default)]
    pub slot: String,
    #[serde(
        rename = "fabricante",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub vendor: String,
    #[serde(rename = "modelo", default, skip_serializing_if = "String::is_empty")]
    pub model: String,
    #[serde(rename = "serie", default, skip_serializing_if = "String::is_empty")]
    pub serial: String,
    /// Datos adicionales (capacidad, firmware, IDs PCI...). Las claves son
    /// fijas en español; [`crate::compare::label_for`] las traduce.
    #[serde(
        rename = "detalles",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub details: BTreeMap<String, String>,
    /// Contadores que solo crecen (horas de uso, ciclos de carga...).
    #[serde(
        rename = "contadores",
        default,
        skip_serializing_if = "BTreeMap::is_empty"
    )]
    pub counters: BTreeMap<String, i64>,
}

impl Component {
    pub fn new(kind: Kind, slot: impl Into<String>) -> Self {
        Component {
            kind,
            slot: slot.into(),
            vendor: String::new(),
            model: String::new(),
            serial: String::new(),
            details: BTreeMap::new(),
            counters: BTreeMap::new(),
        }
    }

    pub fn vendor(mut self, v: impl Into<String>) -> Self {
        self.vendor = v.into();
        self
    }

    pub fn model(mut self, v: impl Into<String>) -> Self {
        self.model = v.into();
        self
    }

    pub fn serial(mut self, v: impl Into<String>) -> Self {
        self.serial = v.into();
        self
    }

    /// Agrega un detalle (los vacíos se descartan al normalizar).
    pub fn detail(mut self, k: &str, v: impl Into<String>) -> Self {
        self.details.insert(k.to_string(), v.into());
        self
    }

    /// Agrega un contador solo si se pudo leer y es positivo.
    pub fn counter(mut self, k: &str, v: Option<i64>) -> Self {
        if let Some(v) = v.filter(|v| *v > 0) {
            self.counters.insert(k.to_string(), v);
        }
        self
    }

    /// Etiqueta corta para mostrar: "Memoria RAM (DIMM A)".
    pub fn title(&self) -> String {
        if self.slot.is_empty() {
            self.kind.label().to_string()
        } else {
            format!("{} ({})", self.kind.label(), self.slot)
        }
    }

    /// Fabricante + modelo, tal como se muestran. No repite el fabricante si
    /// el modelo ya lo incluye ("HP" + "HP Laptop 15" → "HP Laptop 15") y usa
    /// el nombre comercial de los fabricantes de CPU ("GenuineIntel" →
    /// "Intel"). Solo afecta a lo que se ve: los datos guardados no cambian.
    pub fn display_name(&self) -> String {
        let vendor = match self.vendor.as_str() {
            "GenuineIntel" => "Intel",
            "AuthenticAMD" => "AMD",
            v => v,
        };
        let model = self.model.trim();
        let repeated = !vendor.is_empty()
            && model
                .get(..vendor.len())
                .is_some_and(|p| p.eq_ignore_ascii_case(vendor))
            && (model.len() == vendor.len()
                || model[vendor.len()..].starts_with([' ', '-', '_', '(']));
        if repeated || vendor.is_empty() {
            model.to_string()
        } else {
            format!("{vendor} {model}").trim().to_string()
        }
    }

    /// Fabricante + modelo, o "(sin nombre)".
    pub fn name(&self) -> String {
        let n = self.display_name();
        if n.is_empty() {
            t!("(sin nombre)", "(no name)", "(sem nome)").into()
        } else {
            n
        }
    }

    /// Descripción con número de serie, para notas de "posible reemplazo".
    pub fn describe(&self) -> String {
        let mut parts = vec![self.display_name()];
        parts.retain(|p| !p.is_empty());
        if !self.serial.is_empty() {
            // Revelado: aquí también se compara a la vista con otro número.
            parts.push(format!("S/N {}", crate::util::reveal(&self.serial)));
        }
        if parts.is_empty() {
            self.title()
        } else {
            parts.join(" ")
        }
    }

    /// La pieza se conecta por USB (adaptador de red USB...).
    pub fn is_usb(&self) -> bool {
        if let Some(conn) = self.details.get("conexion") {
            return conn.eq_ignore_ascii_case("usb");
        }
        if self.kind == Kind::Red {
            // Linux: sin IDs PCI. Windows: el identificador no empieza con "PCI\".
            let up = self.slot.to_uppercase();
            let windows_id = up.contains('\\');
            return (windows_id && !up.starts_with("PCI\\"))
                || (!windows_id && !self.details.contains_key("ids_pci"));
        }
        false
    }

    /// Pieza externa que se puede desconectar sin abrir el equipo (monitor
    /// externo, adaptador USB). Si falta, es un aviso y no un cambio crítico.
    /// La pantalla integrada de una laptop NO es externa: el colector la marca
    /// con `conexion = interna`.
    pub fn is_external(&self) -> bool {
        match self.kind {
            // Los registros antiguos no marcaban la pantalla interna: también
            // la delata su conector.
            Kind::Monitor => {
                self.details.get("conexion").map(String::as_str) != Some("interna")
                    && !["eDP", "LVDS", "DSI"]
                        .iter()
                        .any(|p| self.slot.starts_with(p))
            }
            _ => self.is_usb(),
        }
    }

    /// Dispositivo que con certeza se enchufa por fuera: un monitor externo o
    /// un adaptador USB. A diferencia de [`Component::is_external`], ante la
    /// duda (una placa ARM cuya red no es PCI) responde que no.
    pub fn is_pluggable(&self) -> bool {
        match self.kind {
            Kind::Monitor => self.is_external(),
            _ => {
                self.details
                    .get("conexion")
                    .is_some_and(|c| c.eq_ignore_ascii_case("usb"))
                    || self.slot.to_uppercase().starts_with("USB\\")
            }
        }
    }

    /// Limpia todos los textos: sin caracteres de control ni invisibles, sin
    /// números de serie de relleno y con un largo máximo.
    fn normalize(&mut self) {
        use crate::util::clean_text;
        let clean = |s: &str| truncate(&clean_text(s), MAX_TEXT_CHARS);
        self.slot = clean(&self.slot);
        self.vendor = clean(&self.vendor);
        self.model = clean(&self.model);
        self.serial = clean_serial(&clean(&self.serial));
        self.details = std::mem::take(&mut self.details)
            .into_iter()
            .map(|(k, v)| (clean(&k), clean(&v)))
            .filter(|(k, v)| !k.is_empty() && !v.is_empty())
            .collect();
        self.counters.retain(|_, v| *v > 0);
    }
}

/// Corta un texto a `max` caracteres (sin partir caracteres UTF-8).
fn truncate(s: &str, max: usize) -> String {
    s.chars().take(max).collect()
}

/// Resultado completo de un escaneo.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Snapshot {
    #[serde(rename = "formato")]
    pub format: u32,
    #[serde(rename = "herramienta")]
    pub tool: String,
    #[serde(rename = "fecha")]
    pub created: DateTime<Utc>,
    #[serde(rename = "equipo")]
    pub host: String,
    #[serde(rename = "sistema")]
    pub os: String,
    #[serde(rename = "privilegios_admin")]
    pub elevated: bool,
    /// SHA-256 del programa que hizo el escaneo. Si al comparar el programa es
    /// otro, se avisa: alguien podría haber puesto una copia manipulada.
    #[serde(rename = "programa", default, skip_serializing_if = "String::is_empty")]
    pub program: String,
    /// Hipervisor detectado ("KVM", "VMware"...). Vacío en un equipo físico.
    /// Un escaneo hecho dentro de una máquina virtual no describe hardware real.
    #[serde(
        rename = "maquina_virtual",
        default,
        skip_serializing_if = "String::is_empty"
    )]
    pub virtual_machine: String,
    /// Tipos de pieza que no se pudieron leer (por permisos o porque falta una
    /// herramienta). Sirve para no confundir "no se pudo leer" con "ya no está".
    #[serde(rename = "no_leidos", default, skip_serializing_if = "Vec::is_empty")]
    pub unread: Vec<Kind>,
    #[serde(rename = "avisos", default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(rename = "componentes", default)]
    pub components: Vec<Component>,
}

impl Snapshot {
    pub fn new(host: String) -> Self {
        Snapshot {
            format: FORMAT_VERSION,
            tool: format!("{TOOL_NAME} {TOOL_VERSION}"),
            created: Utc::now().trunc_subsecs(0),
            host: crate::util::clean_text(&host),
            os: format!("{}/{}", std::env::consts::OS, std::env::consts::ARCH),
            elevated: false,
            program: String::new(),
            virtual_machine: String::new(),
            unread: Vec::new(),
            warnings: Vec::new(),
            components: Vec::new(),
        }
    }

    /// Normaliza y agrega un componente.
    pub fn add(&mut self, mut c: Component) {
        c.normalize();
        self.components.push(c);
    }

    /// Agrega un aviso (sin repetir).
    pub fn warn(&mut self, msg: impl Into<String>) {
        let msg = msg.into();
        if !self.warnings.contains(&msg) {
            self.warnings.push(msg);
        }
    }

    /// Marca un tipo de pieza como "no se pudo leer" y agrega el aviso.
    pub fn unread(&mut self, kind: Kind, msg: impl Into<String>) {
        if !self.unread.contains(&kind) {
            self.unread.push(kind);
        }
        self.warn(msg);
    }

    /// Piezas del equipo que un cambio por otra igual podría pasar inadvertido:
    /// no informan número de serie, o lo comparten con otra. Conviene hacerles
    /// fotos. No incluye las que nunca lo tienen o no tienen etiqueta a la
    /// vista (BIOS, procesador, gráfica) ni las externas. Sin permisos de
    /// administrador no se sabe cuáles son: la lista queda vacía.
    pub fn parts_to_photograph(&self) -> Vec<&Component> {
        if !self.elevated {
            return Vec::new();
        }
        let repeated = |c: &Component| {
            let same = |x: &&Component| x.kind == c.kind && x.serial == c.serial;
            self.components.iter().filter(same).count() > 1
        };
        self.components
            .iter()
            .filter(|c| !matches!(c.kind, Kind::Bios | Kind::Cpu | Kind::Gpu | Kind::Otro))
            .filter(|c| !c.is_external())
            .filter(|c| c.serial.is_empty() || repeated(c))
            .collect()
    }

    /// Comprueba los límites de tamaño (para registros leídos de un archivo).
    pub fn check_limits(&self) -> Result<(), String> {
        if self.components.len() > MAX_COMPONENTS {
            return Err(format!("{} > {MAX_COMPONENTS}", self.components.len()));
        }
        if self.warnings.len() > MAX_WARNINGS {
            return Err(format!("{} > {MAX_WARNINGS}", self.warnings.len()));
        }
        if let Some(c) = self
            .components
            .iter()
            .find(|c| c.details.len() + c.counters.len() > MAX_DETAILS)
        {
            return Err(format!("{}: {} > {MAX_DETAILS}", c.slot, c.details.len()));
        }
        Ok(())
    }

    /// Limpia todos los textos (para registros leídos de un archivo).
    pub fn sanitize(&mut self) {
        use crate::util::clean_text;
        let clean = |s: &str| truncate(&clean_text(s), MAX_TEXT_CHARS);
        self.host = clean(&self.host);
        self.tool = clean(&self.tool);
        self.os = clean(&self.os);
        self.program = clean(&self.program);
        self.virtual_machine = clean(&self.virtual_machine);
        self.warnings = self.warnings.iter().map(|w| clean(w)).collect();
        for c in &mut self.components {
            c.normalize();
        }
    }

    /// Ordena las piezas por tipo y posición (orden estable en los reportes).
    pub fn sort(&mut self) {
        self.components
            .sort_by(|a, b| (a.kind, &a.slot).cmp(&(b.kind, &b.slot)));
    }
}

/// Valores que algunos fabricantes dejan en lugar de un número de serie real.
const PLACEHOLDER_SERIALS: &[&str] = &[
    "to be filled by o.e.m.",
    "to be filled by oem",
    "default string",
    "system serial number",
    "base board serial number",
    "chassis serial number",
    "not specified",
    "not available",
    "not applicable",
    "none",
    "n/a",
    "na",
    "unknown",
    "oem",
    "o.e.m.",
    "serial",
    "123456789",
    "0123456789",
    "1234567890",
    "12345678",
    "sernum0",
    "sernum1",
    "sernum2",
    "sernum3",
    "03000200-0400-0500-0006-000700080009",
];

/// Descarta los valores de relleno que algunos fabricantes dejan en lugar de
/// un número de serie real ("To Be Filled By O.E.M.", "00000000", "FFFF-FFFF"...).
/// Así dos piezas distintas con el mismo relleno no se confunden con "la misma".
pub fn clean_serial(s: &str) -> String {
    let t = s.trim();
    if PLACEHOLDER_SERIALS.contains(&t.to_lowercase().as_str()) {
        return String::new();
    }
    let mut chars = t.chars().filter(|c| c.is_alphanumeric());
    match chars.next() {
        None => String::new(),
        Some(first) if chars.all(|c| c == first) => String::new(),
        Some(_) => t.to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn display_name_does_not_repeat_vendor() {
        let c = |v: &str, m: &str| {
            Component::new(Kind::Sistema, "")
                .vendor(v)
                .model(m)
                .display_name()
        };
        assert_eq!(c("HP", "HP Laptop 15-ef1xxx"), "HP Laptop 15-ef1xxx");
        assert_eq!(c("AuthenticAMD", "AMD Ryzen 3 4300U"), "AMD Ryzen 3 4300U");
        assert_eq!(
            c("GenuineIntel", "Intel(R) Core(TM) i5"),
            "Intel(R) Core(TM) i5"
        );
        assert_eq!(c("Samsung", "SSD 980"), "Samsung SSD 980");
        assert_eq!(c("HPE", "HPEX 1"), "HPE HPEX 1");
        assert_eq!(c("HP", "HP"), "HP");
        assert_eq!(c("", "X"), "X");
        assert_eq!(c("Dell", ""), "Dell");
    }

    #[test]
    fn description_is_short_and_reveals_lookalikes() {
        let c = |serial: &str| {
            Component::new(Kind::Disco, "sda")
                .vendor("Samsung")
                .model("Samsung SSD 980")
                .serial(serial)
                .describe()
        };
        assert_eq!(c("S1"), "Samsung SSD 980 S/N S1");
        assert_eq!(c("\u{0405}1"), "Samsung SSD 980 S/N \\u{0405}1");
        assert_eq!(
            Component::new(Kind::Disco, "sda").describe(),
            "Almacenamiento (sda)"
        );
    }

    #[test]
    fn clean_serial_discards_placeholders() {
        for s in [
            "To Be Filled By O.E.M.",
            "00000000",
            "FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
            " ",
            "Default string",
        ] {
            assert_eq!(clean_serial(s), "", "{s:?} debería descartarse");
        }
        assert_eq!(clean_serial(" NY12N079611002R05 "), "NY12N079611002R05");
    }

    #[test]
    fn parts_without_unique_serial_are_listed() {
        let mut s = Snapshot::new("pc".into());
        s.elevated = true;
        s.add(Component::new(Kind::Cpu, "CPU0").model("Ryzen"));
        s.add(Component::new(Kind::Ram, "A").serial("R1"));
        s.add(Component::new(Kind::Ram, "B").serial("R2"));
        s.add(Component::new(Kind::Disco, "sda").serial("00000000"));
        s.add(Component::new(Kind::Bateria, "BAT0"));
        s.add(Component::new(Kind::Monitor, "HDMI-1"));
        s.add(Component::new(Kind::Monitor, "eDP-1"));
        let slots = |s: &Snapshot| -> Vec<String> {
            let v = s.parts_to_photograph();
            v.iter().map(|c| c.slot.clone()).collect()
        };
        assert_eq!(slots(&s), ["sda", "BAT0", "eDP-1"]);
        // Dos módulos con el mismo número no se distinguen entre sí.
        s.components.iter_mut().for_each(|c| {
            if c.slot == "B" {
                c.serial = "R1".into();
            }
        });
        assert_eq!(slots(&s), ["A", "B", "sda", "BAT0", "eDP-1"]);
        s.elevated = false;
        assert!(slots(&s).is_empty());
    }

    #[test]
    fn unknown_kind_is_tolerated() {
        let c: Component = serde_json::from_str(r#"{"tipo":"tpm","ranura":""}"#).unwrap();
        assert_eq!(c.kind, Kind::Otro);
    }

    #[test]
    fn long_texts_are_truncated() {
        let mut s = Snapshot::new("pc".into());
        s.add(Component::new(Kind::Disco, "sda").model("x".repeat(10_000)));
        assert_eq!(s.components[0].model.chars().count(), MAX_TEXT_CHARS);
    }

    #[test]
    fn limits_reject_absurd_records() {
        let mut s = Snapshot::new("pc".into());
        s.components = vec![Component::new(Kind::Ram, "x"); MAX_COMPONENTS + 1];
        assert!(s.check_limits().is_err());
        let mut c = Component::new(Kind::Ram, "x");
        for i in 0..=MAX_DETAILS {
            c.details.insert(format!("k{i}"), "v".into());
        }
        s.components = vec![c];
        assert!(s.check_limits().is_err());
    }
}
