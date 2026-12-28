//! Linux: /sys, /proc, dmidecode, lsblk, smartctl, lspci, ip.
//!
//! Sin sudo, el kernel oculta los números de serie de la placa y del equipo,
//! dmidecode no puede leer la RAM y smartctl no puede leer las horas de uso:
//! el escaneo lo indica en sus avisos y en `no_leidos`.

use super::{edid, field, has_program, human_bytes, items, number, run, run_any};
use crate::backup::Drive;
use crate::model::{
    Component, Kind, Snapshot, COUNTER_BATTERY_CYCLES, COUNTER_POWER_CYCLES, COUNTER_POWER_ON_HOURS,
};
use crate::{t, tf};
use serde_json::Value;
use std::collections::BTreeMap;
use std::fs;
use std::path::Path;

const DMI: &str = "/sys/class/dmi/id";

pub fn hostname() -> String {
    read("/proc/sys/kernel/hostname")
}

/// UID efectivo 0 (ejecutado con sudo o como root).
pub fn is_elevated() -> bool {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2).map(|u| u == "0"))
        })
        .unwrap_or(false)
}

pub fn collect(s: &mut Snapshot) -> anyhow::Result<()> {
    s.elevated = is_elevated();
    if !s.elevated {
        s.warn(t!(
            "Se ejecutó sin sudo: los números de serie de placa, equipo y RAM y las horas de uso de los discos pueden faltar. Usa: sudo hardware-guard escanear",
            "Ran without sudo: board, computer and RAM serial numbers and disk usage hours may be missing. Use: sudo hardware-guard scan",
            "Executado sem sudo: os números de série da placa, do computador e da RAM e as horas de uso dos discos podem faltar. Use: sudo hardware-guard escanear"
        ));
    }
    s.virtual_machine = detect_hypervisor();
    dmi(s);
    cpu(s);
    ram(s);
    disks(s);
    gpus(s);
    nics(s);
    batteries(s);
    monitors(s);
    Ok(())
}

/// Detecta si el sistema corre como invitado de un hipervisor: la bandera
/// `hypervisor` de la CPU (la pone el hipervisor, no aparece en un equipo
/// físico aunque tenga KVM instalado), `/sys/hypervisor` (Xen) o el
/// fabricante/modelo DMI de una máquina virtual conocida.
fn detect_hypervisor() -> String {
    let dmi = |n: &str| read(Path::new(DMI).join(n));
    if let Some(name) = super::hypervisor_from_names(&dmi("sys_vendor"), &dmi("product_name")) {
        return name.into();
    }
    let xen = read("/sys/hypervisor/type");
    if !xen.is_empty() {
        return xen;
    }
    let cpu_flags = read("/proc/cpuinfo");
    let flagged = cpu_flags
        .lines()
        .filter(|l| l.starts_with("flags"))
        .any(|l| l.split_whitespace().any(|f| f == "hypervisor"));
    if flagged {
        return t!(
            "hipervisor desconocido",
            "unknown hypervisor",
            "hipervisor desconhecido"
        )
        .into();
    }
    String::new()
}

/// Lee un archivo de /sys o /proc; "" si no existe o no hay permiso.
fn read(path: impl AsRef<Path>) -> String {
    fs::read_to_string(path)
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

fn dmi(s: &mut Snapshot) {
    let d = |name: &str| read(Path::new(DMI).join(name));
    s.add(
        Component::new(Kind::Sistema, "")
            .vendor(d("sys_vendor"))
            .model(d("product_name"))
            .serial(d("product_serial"))
            .detail("version", d("product_version"))
            .detail("sku", d("product_sku"))
            .detail("familia", d("product_family"))
            .detail("uuid", crate::model::clean_serial(&d("product_uuid"))),
    );
    s.add(
        Component::new(Kind::Placa, "")
            .vendor(d("board_vendor"))
            .model(d("board_name"))
            .serial(d("board_serial"))
            .detail("version", d("board_version")),
    );
    s.add(
        Component::new(Kind::Bios, "")
            .vendor(d("bios_vendor"))
            .model(d("bios_version"))
            .detail("fecha", d("bios_date")),
    );
}

fn cpu(s: &mut Snapshot) {
    let info = read("/proc/cpuinfo");
    // Un bloque por procesador lógico; se agrupan por zócalo físico.
    let mut sockets: Vec<(String, BTreeMap<String, String>, usize)> = Vec::new();
    for block in info.split("\n\n").filter(|b| !b.trim().is_empty()) {
        let fields: BTreeMap<String, String> = block
            .lines()
            .filter_map(|l| l.split_once(':'))
            .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
            .collect();
        if !fields.contains_key("processor") {
            continue; // bloque de resumen en ARM
        }
        let id = fields.get("physical id").cloned().unwrap_or_default();
        match sockets.iter_mut().find(|(i, _, _)| *i == id) {
            Some(sock) => sock.2 += 1,
            None => sockets.push((id, fields, 1)),
        }
    }
    let arm_model = read("/proc/device-tree/model")
        .trim_end_matches('\0')
        .to_string();
    for (i, (_, f, threads)) in sockets.iter().enumerate() {
        let get = |k: &str| f.get(k).cloned().unwrap_or_default();
        let mut model = get("model name");
        if model.is_empty() {
            model = if arm_model.is_empty() {
                get("Hardware")
            } else {
                arm_model.clone()
            };
        }
        let mut vendor = get("vendor_id");
        if vendor.is_empty() {
            vendor = get("CPU implementer");
        }
        s.add(
            Component::new(Kind::Cpu, format!("CPU{i}"))
                .vendor(vendor)
                .model(model)
                .detail("familia", get("cpu family"))
                .detail("modelo", {
                    let m = get("model");
                    if m.is_empty() {
                        get("CPU part")
                    } else {
                        m
                    }
                })
                .detail("stepping", {
                    let st = get("stepping");
                    if st.is_empty() {
                        get("CPU revision")
                    } else {
                        st
                    }
                })
                .detail("hilos", threads.to_string()),
        );
    }
}

/// Separa la salida de dmidecode en bloques clave/valor.
fn parse_dmidecode(out: &str) -> Vec<BTreeMap<String, String>> {
    let mut blocks = Vec::new();
    let mut cur: Option<BTreeMap<String, String>> = None;
    for line in out.lines() {
        if line.starts_with("Handle ") {
            if let Some(b) = cur.take() {
                blocks.push(b);
            }
            cur = Some(BTreeMap::new());
        } else if let Some(b) = cur.as_mut() {
            if line.starts_with('\t') && !line.starts_with("\t\t") {
                if let Some((k, v)) = line.trim().split_once(':') {
                    b.insert(k.trim().to_string(), v.trim().to_string());
                }
            }
        }
    }
    blocks.extend(cur);
    blocks
}

fn ram(s: &mut Snapshot) {
    if !has_program("dmidecode") {
        s.unread(Kind::Ram, t!(
            "No se encontró dmidecode: no se pueden leer los módulos de RAM (sudo apt install dmidecode).",
            "dmidecode was not found: RAM modules cannot be read (sudo apt install dmidecode).",
            "dmidecode não foi encontrado: os módulos de RAM não podem ser lidos (sudo apt install dmidecode)."
        ));
        return;
    }
    let Some(out) = run("dmidecode", &["-t", "17"]) else {
        s.unread(
            Kind::Ram,
            t!(
                "No se pudieron leer los módulos de RAM (dmidecode requiere sudo).",
                "RAM modules could not be read (dmidecode requires sudo).",
                "Não foi possível ler os módulos de RAM (dmidecode requer sudo)."
            ),
        );
        return;
    };
    let before = s.components.len();
    for b in parse_dmidecode(&out) {
        let get = |k: &str| b.get(k).cloned().unwrap_or_default();
        let size = get("Size");
        if size.is_empty() || size.starts_with("No Module") || size == "0" {
            continue;
        }
        let mut slot = get("Locator");
        let bank = get("Bank Locator");
        if !bank.is_empty() && !slot.contains(&bank) {
            slot = format!("{bank} / {slot}");
        }
        s.add(
            Component::new(Kind::Ram, slot)
                .vendor(get("Manufacturer"))
                .model(get("Part Number"))
                .serial(get("Serial Number"))
                .detail("tamaño", size)
                .detail("tipo", get("Type"))
                .detail("velocidad", get("Speed")),
        );
    }
    // Todo equipo tiene RAM: si no aparece ningún módulo, la tabla DMI no la
    // describe y no se puede comparar (no es que "falte").
    if s.components.len() == before {
        s.unread(
            Kind::Ram,
            t!(
                "La BIOS no informa los módulos de RAM: no se pueden comparar.",
                "The BIOS does not report the RAM modules: they cannot be compared.",
                "A BIOS não informa os módulos de RAM: não podem ser comparados."
            ),
        );
    }
}

fn disks(s: &mut Snapshot) {
    let Some(out) = run(
        "lsblk",
        &[
            "-J",
            "-d",
            "-b",
            "-o",
            "NAME,TYPE,MODEL,SERIAL,SIZE,TRAN,VENDOR,REV,WWN,RM",
        ],
    ) else {
        s.unread(
            Kind::Disco,
            t!(
                "No se pudo ejecutar lsblk para leer los discos.",
                "lsblk could not be run to read the disks.",
                "Não foi possível executar o lsblk para ler os discos."
            ),
        );
        return;
    };
    let Ok(v) = serde_json::from_str::<Value>(&out) else {
        s.unread(
            Kind::Disco,
            t!(
                "La respuesta de lsblk no se pudo interpretar.",
                "The lsblk output could not be interpreted.",
                "A resposta do lsblk não pôde ser interpretada."
            ),
        );
        return;
    };
    let smart = has_program("smartctl");
    if !smart {
        s.warn(t!(
            "Instala smartmontools (sudo apt install smartmontools) para registrar las horas de uso de los discos.",
            "Install smartmontools (sudo apt install smartmontools) to record disk usage hours.",
            "Instale o smartmontools (sudo apt install smartmontools) para registrar as horas de uso dos discos."
        ));
    }
    for d in items(v.get("blockdevices")) {
        let name = field(d, "name");
        let tran = field(d, "tran");
        let removable = matches!(field(d, "rm").as_str(), "true" | "1");
        if field(d, "type") != "disk"
            || name.starts_with("zram")
            || name.starts_with("loop")
            || name.starts_with("ram")
            || tran == "usb"
            || removable
            || name.is_empty()
            || name.contains('/')
            || name.contains("..")
            || is_sd_card(Path::new("/sys/block"), &name)
        {
            continue; // discos virtuales, memorias USB y tarjetas SD no son parte del equipo
        }
        let mut c = Component::new(Kind::Disco, name.clone())
            .vendor(field(d, "vendor"))
            .model(field(d, "model"))
            .serial(field(d, "serial"))
            .detail("tamaño", human_bytes(&field(d, "size")))
            .detail("conexion", tran)
            .detail("firmware", field(d, "rev"))
            .detail("wwn", field(d, "wwn"));
        if c.serial.is_empty() {
            c.serial = read(format!("/sys/block/{name}/device/serial"));
        }
        if smart {
            read_smart(s, &format!("/dev/{name}"), &mut c);
        }
        s.add(c);
    }
}

/// Memorias USB y tarjetas SD montadas.
pub fn removable_drives() -> Vec<Drive> {
    let columns = "NAME,TRAN,RM,HOTPLUG,LABEL,MOUNTPOINT";
    run("lsblk", &["-J", "-o", columns])
        .and_then(|out| serde_json::from_str::<Value>(&out).ok())
        .map(|v| mounted_removable(&v))
        .unwrap_or_default()
}

/// Particiones montadas de los discos extraíbles según lsblk. Solo cuentan las
/// carpetas donde el escritorio monta unidades: así no se ofrece el sistema de
/// una USB "live" desde la que se arrancó.
fn mounted_removable(lsblk: &Value) -> Vec<Drive> {
    let yes = |d: &Value, k: &str| matches!(field(d, k).as_str(), "true" | "1");
    let mut found = Vec::new();
    for disk in items(lsblk.get("blockdevices")) {
        if field(disk, "tran") != "usb" && !yes(disk, "rm") && !yes(disk, "hotplug") {
            continue;
        }
        // Puede estar montado el disco mismo (sin particiones), una partición o,
        // si está cifrada con LUKS, lo que hay dentro de ella.
        let mut pending = vec![disk];
        while let Some(part) = pending.pop() {
            pending.extend(items(part.get("children")).into_iter().rev());
            let path = field(part, "mountpoint");
            if ["/media/", "/run/media/", "/mnt/"]
                .iter()
                .any(|p| path.starts_with(p))
            {
                found.push(Drive {
                    path: path.into(),
                    label: crate::util::clean_text(&field(part, "label")),
                });
            }
        }
    }
    found
}

/// Tarjeta SD en un lector integrado. lsblk no siempre la marca como
/// extraíble: para el kernel, lo que se quita es el dispositivo entero y no el
/// medio. El tipo distingue una SD ("SD", "SDcombo") de una memoria eMMC
/// soldada ("MMC"), que sí es parte del equipo.
fn is_sd_card(sys_block: &Path, name: &str) -> bool {
    name.starts_with("mmcblk") && read(sys_block.join(name).join("device/type")).starts_with("SD")
}

fn read_smart(s: &mut Snapshot, dev: &str, c: &mut Component) {
    let r = run_any("smartctl", &["-j", "-i", "-A", dev])
        .and_then(|out| serde_json::from_str::<Value>(&out).ok())
        .unwrap_or_default();
    let hours = r.get("power_on_time").and_then(|p| number(p, "hours"));
    let cycles = number(&r, "power_cycle_count");
    let serial = field(&r, "serial_number");
    if hours.is_none() && cycles.is_none() {
        if !s.elevated {
            s.warn(t!(
                "Las horas de uso de los discos (SMART) requieren sudo.",
                "Disk usage hours (SMART) require sudo.",
                "As horas de uso dos discos (SMART) exigem sudo."
            ));
        } else if expects_smart(dev, &s.virtual_machine) {
            // Con permisos y aun así sin datos: sin esos contadores, un disco
            // con el número de serie copiado pasaría inadvertido.
            s.warn(tf!(
                "No se pudieron leer las horas de uso del disco {dev} aunque hay permisos de administrador: sin ellas es más difícil notar un disco falsificado. Para ver la causa: sudo smartctl -a {dev}",
                "The usage hours of disk {dev} could not be read despite having administrator rights: without them a forged disk is harder to notice. To see why: sudo smartctl -a {dev}",
                "Não foi possível ler as horas de uso do disco {dev} mesmo com permissões de administrador: sem elas é mais difícil notar um disco falsificado. Para ver a causa: sudo smartctl -a {dev}"
            ));
        }
    }
    *c = std::mem::replace(c, Component::new(Kind::Disco, ""))
        .counter(COUNTER_POWER_ON_HOURS, hours)
        .counter(COUNTER_POWER_CYCLES, cycles);
    if c.serial.is_empty() {
        c.serial = serial;
    }
    if c.model.is_empty() {
        c.model = field(&r, "model_name");
    }
}

/// El disco debería informar SMART: las memorias eMMC no lo tienen y los
/// discos de una máquina virtual tampoco, así que ahí no falta nada.
fn expects_smart(dev: &str, virtual_machine: &str) -> bool {
    virtual_machine.is_empty() && !dev.starts_with("/dev/mmcblk")
}

/// Textos entre comillas de una línea de `lspci -mm`.
fn quoted(s: &str) -> Vec<String> {
    s.split('"')
        .skip(1)
        .step_by(2)
        .map(str::to_string)
        .collect()
}

/// Fabricante, dispositivo y subsistema según lspci.
fn pci_names(addr: &str) -> (String, String, String) {
    let Some(out) = run("lspci", &["-mm", "-s", addr]) else {
        return Default::default();
    };
    // campos: clase, fabricante, dispositivo, fabricante del subsistema, subsistema
    let q = quoted(&out);
    let get = |i: usize| q.get(i).cloned().unwrap_or_default();
    let subsys = format!("{} {}", get(3), get(4)).trim().to_string();
    (get(1), get(2), subsys)
}

fn pci_ids(dir: &Path) -> String {
    let r = |n: &str| read(dir.join(n)).trim_start_matches("0x").to_string();
    format!(
        "{}:{} sub {}:{}",
        r("vendor"),
        r("device"),
        r("subsystem_vendor"),
        r("subsystem_device")
    )
}

fn sorted_dir(path: &str) -> Vec<std::path::PathBuf> {
    let mut v: Vec<_> = fs::read_dir(path)
        .map(|rd| rd.flatten().map(|e| e.path()).collect())
        .unwrap_or_default();
    v.sort();
    v
}

fn gpus(s: &mut Snapshot) {
    for dir in sorted_dir("/sys/bus/pci/devices") {
        if !read(dir.join("class")).starts_with("0x03") {
            continue; // 0x03 = controlador de video
        }
        let addr = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let (vendor, device, subsys) = pci_names(&addr);
        s.add(
            Component::new(Kind::Gpu, addr)
                .vendor(vendor)
                .model(device)
                .detail("ids_pci", pci_ids(&dir))
                .detail("subsistema", subsys),
        );
    }
}

/// La dirección es inventada por el sistema (privacidad del Wi-Fi) y no la de
/// fábrica. `assign_type` es lo que dice el kernel: 0 = de fábrica, 1 = al
/// azar, 3 = puesta por un programa. Fuera de los dos primeros casos decide el
/// bit "administrada localmente", que las direcciones al azar llevan siempre.
fn is_random_mac(mac: &str, assign_type: &str) -> bool {
    match assign_type {
        "0" => false,
        "1" => true,
        _ => mac
            .split(':')
            .next()
            .and_then(|b| u8::from_str_radix(b, 16).ok())
            .is_some_and(|b| b & 0b10 != 0),
    }
}

fn nics(s: &mut Snapshot) {
    // La MAC permanente no cambia aunque el sistema use direcciones aleatorias.
    let mut perm = BTreeMap::new();
    if let Some(v) =
        run("ip", &["-j", "link", "show"]).and_then(|o| serde_json::from_str::<Value>(&o).ok())
    {
        for l in items(Some(&v)) {
            perm.insert(field(l, "ifname"), field(l, "permaddr"));
        }
    }
    for dir in sorted_dir("/sys/class/net") {
        let dev = dir.join("device");
        if !dev.exists() {
            continue; // interfaz virtual (lo, docker, vpn...)
        }
        let name = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        let mut mac = perm.get(&name).cloned().unwrap_or_default();
        if mac.is_empty() {
            // `ip` solo informa la permanente cuando es distinta de la actual
            // (las versiones antiguas, nunca).
            mac = read(dir.join("address"));
            if is_random_mac(&mac, &read(dir.join("addr_assign_type"))) {
                // Guardarla daría un "cambio" falso en el siguiente escaneo.
                mac.clear();
                s.warn(tf!(
                    "El adaptador {name} usa una dirección MAC aleatoria y no se pudo leer la de fábrica: no se registra. Desactiva la MAC aleatoria de esa red y repite el escaneo para identificar el adaptador.",
                    "Adapter {name} uses a random MAC address and its factory one could not be read, so it is not recorded. Turn off the random MAC for that network and scan again to identify the adapter.",
                    "O adaptador {name} usa um endereço MAC aleatório e não foi possível ler o de fábrica: ele não é registrado. Desative o MAC aleatório dessa rede e repita a varredura para identificar o adaptador."
                ));
            }
        }
        let mut c = Component::new(Kind::Red, name).serial(mac.to_uppercase());
        if let Ok(target) = fs::read_link(dev.join("driver")) {
            c.details.insert(
                "controlador".into(),
                target
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .into(),
            );
        }
        if let Ok(real) = fs::canonicalize(&dev) {
            let real_s = real.to_string_lossy();
            if real_s.contains("/pci")
                && !real_s.contains("/usb")
                && !read(real.join("vendor")).is_empty()
            {
                let addr = real
                    .file_name()
                    .unwrap_or_default()
                    .to_string_lossy()
                    .to_string();
                let (v, m, _) = pci_names(&addr);
                c.vendor = v;
                c.model = m;
                c.details.insert("ids_pci".into(), pci_ids(&real));
            } else if real_s.contains("/usb") {
                c.details.insert("conexion".into(), "usb".into());
                c.vendor = read(real.join("../manufacturer"));
                c.model = read(real.join("../product"));
            }
        }
        if dir.join("wireless").exists() || dir.join("phy80211").exists() {
            c.details.insert("tipo".into(), "Wi-Fi".into());
        }
        s.add(c);
    }
}

/// µWh / µAh → "57.0 Wh" / "4.0 Ah".
fn micro(v: &str, unit: &str) -> String {
    match v.parse::<f64>() {
        Ok(n) if n > 0.0 => format!("{:.1} {unit}", n / 1_000_000.0),
        _ => String::new(),
    }
}

fn batteries(s: &mut Snapshot) {
    for dir in sorted_dir("/sys/class/power_supply") {
        let r = |n: &str| read(dir.join(n));
        if r("type") != "Battery" || r("scope") == "Device" {
            continue; // baterías de mouse, teclados, etc.
        }
        let mut design = micro(&r("energy_full_design"), "Wh");
        if design.is_empty() {
            design = micro(&r("charge_full_design"), "Ah");
        }
        let name = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        s.add(
            Component::new(Kind::Bateria, name)
                .vendor(r("manufacturer"))
                .model(r("model_name"))
                .serial(r("serial_number"))
                .detail("tecnologia", r("technology"))
                .detail("capacidad_diseño", design)
                .counter(COUNTER_BATTERY_CYCLES, r("cycle_count").parse().ok()),
        );
    }
}

/// Conectores de pantallas integradas (la pantalla de una laptop).
fn internal_connector(conn: &str) -> &'static str {
    if ["eDP", "LVDS", "DSI"].iter().any(|p| conn.starts_with(p)) {
        "interna"
    } else {
        ""
    }
}

fn monitors(s: &mut Snapshot) {
    for dir in sorted_dir("/sys/class/drm") {
        let Ok(data) = fs::read(dir.join("edid")) else {
            continue;
        };
        let Some(e) = edid::parse(&data) else {
            continue;
        };
        let conn = dir
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        // "card1-eDP-1" -> "eDP-1"
        let conn = conn
            .split_once('-')
            .map(|(_, c)| c.to_string())
            .unwrap_or(conn);
        s.add(
            Component::new(Kind::Monitor, conn.clone())
                .vendor(e.vendor)
                .model(e.name)
                .serial(e.serial)
                .detail("codigo_producto", e.product)
                .detail("fabricado", e.made)
                .detail("conexion", internal_connector(&conn)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dmidecode_blocks() {
        let out = "# dmidecode 3.5\nHandle 0x0040, DMI type 17, 92 bytes\nMemory Device\n\tSize: 8 GB\n\tLocator: DIMM A\n\tSerial Number: 1234ABCD\n\tFeatures:\n\t\tNone\n\nHandle 0x0041, DMI type 17\nMemory Device\n\tSize: No Module Installed\n";
        let b = parse_dmidecode(out);
        assert_eq!(b.len(), 2);
        assert_eq!(b[0]["Serial Number"], "1234ABCD");
        assert_eq!(b[1]["Size"], "No Module Installed");
    }

    #[test]
    fn lspci_quoted() {
        let q = quoted(
            r#"00:02.0 "VGA compatible controller" "Intel Corporation" "Alder Lake" -r0c "Lenovo" "Device 3f1a""#,
        );
        assert_eq!(
            q,
            [
                "VGA compatible controller",
                "Intel Corporation",
                "Alder Lake",
                "Lenovo",
                "Device 3f1a"
            ]
        );
    }

    #[test]
    fn sd_cards_are_not_internal_disks() {
        let sys = std::env::temp_dir().join(format!("hg-sys-{}", std::process::id()));
        for (name, kind) in [("mmcblk0", "MMC\n"), ("mmcblk1", "SD\n"), ("sda", "0\n")] {
            let d = sys.join(name).join("device");
            fs::create_dir_all(&d).unwrap();
            fs::write(d.join("type"), kind).unwrap();
        }
        let found = ["mmcblk0", "mmcblk1", "mmcblk2", "sda"].map(|n| is_sd_card(&sys, n));
        fs::remove_dir_all(&sys).unwrap();
        assert_eq!(found, [false, true, false, false]);
    }

    #[test]
    fn only_mounted_removable_drives_are_offered() {
        let v = serde_json::json!({"blockdevices": [
            {"name": "nvme0n1", "tran": "nvme", "rm": false, "hotplug": false, "children": [
                {"name": "nvme0n1p2", "label": null, "mountpoint": "/"},
                {"name": "nvme0n1p3", "label": "datos", "mountpoint": "/mnt/datos"}]},
            {"name": "sda", "tran": "usb", "rm": true, "hotplug": true, "children": [
                {"name": "sda1", "label": "MI USB", "mountpoint": "/media/ana/MI USB"},
                {"name": "sda2", "label": null, "mountpoint": null}]},
            {"name": "sdb", "tran": "usb", "rm": "1", "hotplug": "1", "label": "LIVE",
             "mountpoint": "/cdrom"},
            {"name": "sdc", "tran": "usb", "rm": "1", "hotplug": "1", "label": "",
             "mountpoint": "/run/media/ana/ABCD"},
            {"name": "sdd", "tran": "usb", "rm": true, "hotplug": true, "children": [
                {"name": "sdd1", "label": null, "mountpoint": null, "children": [
                    {"name": "luks-1", "label": "CIFRADA",
                     "mountpoint": "/media/ana/CIFRADA"}]}]}
        ]});
        let found = mounted_removable(&v);
        let paths: Vec<_> = found.iter().map(|d| d.path.to_str().unwrap()).collect();
        assert_eq!(
            paths,
            [
                "/media/ana/MI USB",
                "/run/media/ana/ABCD",
                "/media/ana/CIFRADA"
            ]
        );
        assert_eq!(found[0].label, "MI USB");
    }

    #[test]
    fn random_macs_are_recognized() {
        // De fábrica, con o sin dato del kernel.
        assert!(!is_random_mac("74:12:b3:01:02:03", "0"));
        assert!(!is_random_mac("74:12:b3:01:02:03", ""));
        // NetworkManager vuelve a poner la de fábrica: tipo 3, pero es la real.
        assert!(!is_random_mac("74:12:b3:01:02:03", "3"));
        assert!(is_random_mac("da:a1:19:00:11:22", "3"));
        assert!(is_random_mac("da:a1:19:00:11:22", ""));
        assert!(is_random_mac("74:12:b3:01:02:03", "1"));
        // Algunos adaptadores traen de fábrica una con ese bit.
        assert!(!is_random_mac("02:00:00:12:34:56", "0"));
        assert!(!is_random_mac("", ""));
    }

    #[test]
    fn smart_is_not_expected_everywhere() {
        assert!(expects_smart("/dev/nvme0n1", ""));
        assert!(expects_smart("/dev/sda", ""));
        assert!(!expects_smart("/dev/mmcblk0", ""));
        assert!(!expects_smart("/dev/sda", "QEMU"));
    }

    #[test]
    fn micro_units() {
        assert_eq!(micro("57000000", "Wh"), "57.0 Wh");
        assert_eq!(micro("", "Wh"), "");
    }
}
