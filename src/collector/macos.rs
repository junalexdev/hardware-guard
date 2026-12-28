//! macOS (experimental): system_profiler, networksetup y, si está instalado, smartctl.

use super::{field, has_program, human_bytes, items, number, run, run_any};
use crate::model::{
    Component, Kind, Snapshot, COUNTER_BATTERY_CYCLES, COUNTER_POWER_CYCLES, COUNTER_POWER_ON_HOURS,
};
use crate::t;
use serde_json::Value;

pub fn hostname() -> String {
    run("scutil", &["--get", "ComputerName"])
        .or_else(|| run("hostname", &[]))
        .map(|s| s.trim().to_string())
        .unwrap_or_default()
}

pub fn is_elevated() -> bool {
    run("id", &["-u"]).is_some_and(|u| u.trim() == "0")
}

/// Unidades externas montadas en /Volumes. Ahí también aparecen volúmenes del
/// disco interno e imágenes .dmg: `diskutil` los distingue.
pub fn removable_drives() -> Vec<crate::backup::Drive> {
    let Ok(volumes) = std::fs::read_dir("/Volumes") else {
        return Vec::new();
    };
    let mut v: Vec<_> = volumes
        .flatten()
        .filter(|e| e.file_type().is_ok_and(|t| t.is_dir()))
        .filter(|e| {
            let path = e.path();
            path.to_str()
                .and_then(|p| run("diskutil", &["info", p]))
                .is_some_and(|info| is_external_volume(&info))
        })
        .map(|e| crate::backup::Drive {
            path: e.path(),
            label: crate::util::clean_text(&e.file_name().to_string_lossy()),
        })
        .collect();
    v.sort_by(|a, b| a.path.cmp(&b.path));
    v
}

/// Según `diskutil info`: conectado por fuera o extraíble, y no una imagen de
/// disco. Si falta el dato, no se ofrece.
fn is_external_volume(info: &str) -> bool {
    let is = |key: &str, value: &str| {
        info.lines()
            .filter_map(|l| l.split_once(':'))
            .any(|(k, v)| k.trim() == key && v.trim() == value)
    };
    !is("Protocol", "Disk Image")
        && (is("Device Location", "External") || is("Removable Media", "Removable"))
}

pub fn collect(s: &mut Snapshot) -> anyhow::Result<()> {
    // system_profiler entrega los mismos datos con o sin sudo.
    s.elevated = true;
    // kern.hv_vmm_present = 1 dentro de una máquina virtual.
    if run("sysctl", &["-n", "kern.hv_vmm_present"]).is_some_and(|v| v.trim() == "1") {
        s.virtual_machine = t!(
            "hipervisor desconocido",
            "unknown hypervisor",
            "hipervisor desconhecido"
        )
        .into();
    }
    let out = run(
        "system_profiler",
        &[
            "-json",
            "SPHardwareDataType",
            "SPMemoryDataType",
            "SPNVMeDataType",
            "SPSerialATADataType",
            "SPDisplaysDataType",
            "SPPowerDataType",
        ],
    )
    .ok_or_else(|| {
        anyhow::anyhow!(t!(
            "no se pudo ejecutar system_profiler",
            "system_profiler could not be run",
            "não foi possível executar o system_profiler"
        ))
    })?;
    let d: Value = serde_json::from_str(&out)?;
    let section = |k: &str| items(d.get(k));

    for h in section("SPHardwareDataType") {
        let chip = {
            let c = field(h, "chip_type");
            if c.is_empty() {
                field(h, "cpu_type")
            } else {
                c
            }
        };
        s.add(
            Component::new(Kind::Sistema, "")
                .vendor("Apple")
                .model(field(h, "machine_name"))
                .serial(field(h, "serial_number"))
                .detail("version", field(h, "machine_model"))
                .detail("sku", field(h, "model_number"))
                .detail("uuid", field(h, "platform_UUID")),
        );
        s.add(
            Component::new(Kind::Bios, "")
                .vendor("Apple")
                .model(field(h, "boot_rom_version")),
        );
        s.add(
            Component::new(Kind::Cpu, "CPU0")
                .vendor("Apple")
                .model(chip)
                .detail("nucleos", field(h, "number_processors")),
        );
    }

    for m in section("SPMemoryDataType") {
        let modules = items(m.get("_items"));
        if modules.is_empty() {
            // Apple Silicon: memoria unificada soldada al chip.
            s.add(
                Component::new(Kind::Ram, "Integrada")
                    .vendor(field(m, "dimm_manufacturer"))
                    .detail("tamaño", field(m, "SPMemoryDataType"))
                    .detail("tipo", field(m, "dimm_type")),
            );
        }
        for x in modules {
            if field(x, "dimm_status").eq_ignore_ascii_case("empty") {
                continue;
            }
            s.add(
                Component::new(Kind::Ram, field(x, "_name"))
                    .vendor(field(x, "dimm_manufacturer"))
                    .model(field(x, "dimm_part_number"))
                    .serial(field(x, "dimm_serial_number"))
                    .detail("tamaño", field(x, "dimm_size"))
                    .detail("tipo", field(x, "dimm_type"))
                    .detail("velocidad", field(x, "dimm_speed")),
            );
        }
    }

    let smart = has_program("smartctl");
    for (sec, conn) in [("SPNVMeDataType", "NVMe"), ("SPSerialATADataType", "SATA")] {
        for ctrl in section(sec) {
            for x in items(ctrl.get("_items")) {
                let dev = field(x, "bsd_name");
                let mut c = Component::new(
                    Kind::Disco,
                    if dev.is_empty() {
                        field(x, "_name")
                    } else {
                        dev.clone()
                    },
                )
                .model(field(x, "device_model"))
                .serial(field(x, "device_serial"))
                .detail("tamaño", human_bytes(&field(x, "size_in_bytes")))
                .detail("conexion", conn)
                .detail("firmware", field(x, "device_revision"));
                if smart && !dev.is_empty() {
                    if let Some(r) = run_any("smartctl", &["-j", "-A", &format!("/dev/{dev}")])
                        .and_then(|o| serde_json::from_str::<Value>(&o).ok())
                    {
                        c = c
                            .counter(
                                COUNTER_POWER_ON_HOURS,
                                r.get("power_on_time").and_then(|p| number(p, "hours")),
                            )
                            .counter(COUNTER_POWER_CYCLES, number(&r, "power_cycle_count"));
                    }
                }
                s.add(c);
            }
        }
    }
    if !smart {
        s.warn(t!(
            "Instala smartmontools (brew install smartmontools) para registrar las horas de uso de los discos.",
            "Install smartmontools (brew install smartmontools) to record disk usage hours.",
            "Instale o smartmontools (brew install smartmontools) para registrar as horas de uso dos discos."
        ));
    }

    for g in section("SPDisplaysDataType") {
        let gpu = field(g, "sppci_model");
        s.add(
            Component::new(Kind::Gpu, gpu.clone())
                .vendor(field(g, "spdisplays_vendor").replace("sppci_vendor_", ""))
                .model(gpu)
                .detail("ids_pci", field(g, "spdisplays_device-id")),
        );
        for m in items(g.get("spdisplays_ndrvs")) {
            s.add(
                Component::new(Kind::Monitor, field(m, "_name"))
                    .vendor(field(m, "_spdisplays_display-vendor-id"))
                    .model(field(m, "_name"))
                    .serial(field(m, "_spdisplays_display-serial-number"))
                    .detail(
                        "codigo_producto",
                        field(m, "_spdisplays_display-product-id"),
                    )
                    .detail("fabricado", field(m, "_spdisplays_display-year"))
                    .detail(
                        "conexion",
                        if field(m, "spdisplays_connection_type") == "spdisplays_internal" {
                            "interna"
                        } else {
                            ""
                        },
                    ),
            );
        }
    }

    for p in section("SPPowerDataType") {
        let Some(info) = p.get("sppower_battery_model_info") else {
            continue;
        };
        let health = p
            .get("sppower_battery_health_info")
            .cloned()
            .unwrap_or(Value::Null);
        s.add(
            Component::new(Kind::Bateria, "Batería interna")
                .vendor(field(info, "sppower_battery_manufacturer"))
                .model(field(info, "sppower_battery_device_name"))
                .serial(field(info, "sppower_battery_serial_number"))
                .counter(
                    COUNTER_BATTERY_CYCLES,
                    number(&health, "sppower_battery_cycle_count"),
                ),
        );
    }

    // Adaptadores de red: "Hardware Port / Device / Ethernet Address".
    if let Some(out) = run("networksetup", &["-listallhardwareports"]) {
        for block in out.split("\n\n") {
            let get = |k: &str| {
                block
                    .lines()
                    .find_map(|l| l.strip_prefix(k))
                    .map(|v| v.trim().to_string())
                    .unwrap_or_default()
            };
            let (port, dev, mac) = (
                get("Hardware Port:"),
                get("Device:"),
                get("Ethernet Address:"),
            );
            let virtual_port = port.contains("Bridge")
                || port.contains("Thunderbolt Bridge")
                || port.contains("VPN");
            if dev.is_empty() || mac.is_empty() || mac == "N/A" || virtual_port {
                continue;
            }
            let usb = port.to_lowercase().contains("usb");
            let mut c = Component::new(Kind::Red, dev)
                .model(port)
                .serial(mac.to_uppercase());
            c.details.insert(
                "conexion".into(),
                if usb { "usb" } else { "integrada" }.into(),
            );
            s.add(c);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_external_volumes_are_offered() {
        let info = |protocol: &str, media: &str, location: &str| {
            format!(
                "   Volume Name:               X\n   Protocol:                  {protocol}\n   Removable Media:           {media}\n   Device Location:           {location}\n"
            )
        };
        assert!(is_external_volume(&info("USB", "Removable", "External")));
        assert!(is_external_volume(&info("USB", "Fixed", "External")));
        assert!(is_external_volume(&info(
            "Secure Digital",
            "Removable",
            "Internal"
        )));
        assert!(!is_external_volume(&info(
            "Apple Fabric",
            "Fixed",
            "Internal"
        )));
        assert!(!is_external_volume(&info(
            "Disk Image",
            "Removable",
            "External"
        )));
        assert!(!is_external_volume(""));
    }
}
