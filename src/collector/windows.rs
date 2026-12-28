//! Windows: WMI/CIM consultado con PowerShell (incluido en Windows 10/11).
//!
//! Se usa siempre el PowerShell de System32, sin perfil del usuario y solo con
//! los módulos del sistema: si no, un módulo plantado en la carpeta
//! Documentos del usuario podría reemplazar `Get-PhysicalDisk` y devolver
//! números de serie falsos al escaneo hecho como administrador.

use super::{field, human_bytes, human_bytes_ram, items, milli_wh, number};
use crate::backup::Drive;
use crate::model::{
    clean_serial, Component, Kind, Snapshot, COUNTER_BATTERY_CYCLES, COUNTER_POWER_CYCLES,
    COUNTER_POWER_ON_HOURS,
};
use crate::t;
use anyhow::{bail, Context};
use serde_json::Value;
use std::collections::BTreeMap;

/// Consulta todo el hardware y devuelve un único JSON. Los valores se
/// convierten a texto en PowerShell para simplificar la lectura.
const PS_SCRIPT: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
function S($v) { if ($null -eq $v) { '' } else { "$v".Trim() } }
function W($a) { if ($null -eq $a) { '' } else { (-join ($a | Where-Object { $_ -ne 0 } | ForEach-Object { [char]$_ })).Trim() } }
$r = [ordered]@{}
$r.admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
$r.cs = @(Get-CimInstance Win32_ComputerSystem | ForEach-Object { @{ vendor = S $_.Manufacturer; model = S $_.Model } })
$r.system = @(Get-CimInstance Win32_ComputerSystemProduct | ForEach-Object { @{ vendor = S $_.Vendor; name = S $_.Name; serial = S $_.IdentifyingNumber; uuid = S $_.UUID; version = S $_.Version } })
$r.board = @(Get-CimInstance Win32_BaseBoard | ForEach-Object { @{ vendor = S $_.Manufacturer; product = S $_.Product; serial = S $_.SerialNumber; version = S $_.Version } })
$r.bios = @(Get-CimInstance Win32_BIOS | ForEach-Object { @{ vendor = S $_.Manufacturer; version = S $_.SMBIOSBIOSVersion; serial = S $_.SerialNumber; date = $(if ($_.ReleaseDate) { $_.ReleaseDate.ToString('yyyy-MM-dd') } else { '' }) } })
$r.cpu = @(Get-CimInstance Win32_Processor | ForEach-Object { @{ id = S $_.DeviceID; socket = S $_.SocketDesignation; vendor = S $_.Manufacturer; name = S $_.Name; processorid = S $_.ProcessorId; cores = S $_.NumberOfCores; threads = S $_.NumberOfLogicalProcessors } })
$r.ram = @(Get-CimInstance Win32_PhysicalMemory | ForEach-Object { @{ locator = S $_.DeviceLocator; bank = S $_.BankLabel; vendor = S $_.Manufacturer; serial = S $_.SerialNumber; part = S $_.PartNumber; capacity = S $_.Capacity; speed = S $_.Speed } })
$r.disk = @(Get-CimInstance Win32_DiskDrive | ForEach-Object { @{ index = S $_.Index; model = S $_.Model; serial = S $_.SerialNumber; size = S $_.Size; iface = S $_.InterfaceType; media = S $_.MediaType; firmware = S $_.FirmwareRevision } })
$r.smart = @(Get-PhysicalDisk | ForEach-Object { $c = $_ | Get-StorageReliabilityCounter; @{ deviceid = S $_.DeviceId; serial = S $_.SerialNumber; bus = S $_.BusType; media = S $_.MediaType; hours = S $c.PowerOnHours; cycles = S $c.StartStopCycleCount } })
$r.gpu = @(Get-CimInstance Win32_VideoController | Where-Object { $_.PNPDeviceID -notlike 'ROOT\*' -and $_.PNPDeviceID -notlike 'SWD\*' } | ForEach-Object { @{ name = S $_.Name; vendor = S $_.AdapterCompatibility; pnp = S $_.PNPDeviceID; driver = S $_.DriverVersion; ram = S $_.AdapterRAM } })
$r.nic = @(Get-CimInstance Win32_NetworkAdapter -Filter 'PhysicalAdapter=True' | Where-Object { $_.PNPDeviceID -notlike 'ROOT\*' -and $_.PNPDeviceID -notlike 'SWD\*' -and $_.PNPDeviceID -notlike 'BTH*' } | ForEach-Object { @{ name = S $_.Name; vendor = S $_.Manufacturer; mac = S $_.MACAddress; pnp = S $_.PNPDeviceID } })
$r.battery = @(Get-CimInstance -Namespace root\wmi BatteryStaticData | ForEach-Object { @{ tag = S $_.InstanceName; vendor = S $_.ManufactureName; name = S $_.DeviceName; serial = S $_.SerialNumber; design = S $_.DesignedCapacity } })
$r.cycles = @(Get-CimInstance -Namespace root\wmi BatteryCycleCount | ForEach-Object { @{ tag = S $_.InstanceName; cycles = S $_.CycleCount } })
$r.monitor = @(Get-CimInstance -Namespace root\wmi WmiMonitorID | ForEach-Object { @{ tag = S $_.InstanceName; vendor = W $_.ManufacturerName; name = W $_.UserFriendlyName; product = W $_.ProductCodeID; serial = W $_.SerialNumberID; year = S $_.YearOfManufacture } })
$r.monconn = @(Get-CimInstance -Namespace root\wmi WmiMonitorConnectionParams | ForEach-Object { @{ tag = S $_.InstanceName; tech = S $_.VideoOutputTechnology } })
$r | ConvertTo-Json -Depth 4 -Compress
"#;

pub fn hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// Se ejecuta como administrador. `fltmc` (administrador de filtros, presente
/// en todo Windows) solo funciona con permisos elevados; `net session` queda
/// como respaldo, aunque falla si el servicio "Servidor" está desactivado.
pub fn is_elevated() -> bool {
    super::run("fltmc", &[]).is_some() || super::run("net", &["session"]).is_some()
}

/// PowerShell -EncodedCommand espera el script en UTF-16LE y base64.
fn encode_ps(script: &str) -> String {
    let bytes: Vec<u8> = script.encode_utf16().flat_map(u16::to_le_bytes).collect();
    crate::util::base64(&bytes)
}

fn run_ps(script: &str) -> Option<String> {
    let encoded = encode_ps(script);
    super::run(
        "powershell",
        &[
            "-NoProfile",
            "-NonInteractive",
            "-ExecutionPolicy",
            "Bypass",
            "-EncodedCommand",
            &encoded,
        ],
    )
}

/// Memorias USB y tarjetas SD conectadas (DriveType 2 = extraíble).
const PS_DRIVES: &str = r#"
$ErrorActionPreference = 'SilentlyContinue'
$env:PSModulePath = Join-Path ([Environment]::SystemDirectory) 'WindowsPowerShell\v1.0\Modules'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$r = @{ drives = @(Get-CimInstance Win32_LogicalDisk -Filter 'DriveType=2' | ForEach-Object { @{ id = "$($_.DeviceID)"; label = "$($_.VolumeName)" } }) }
$r | ConvertTo-Json -Depth 3 -Compress
"#;

pub fn removable_drives() -> Vec<Drive> {
    let Some(v) = run_ps(PS_DRIVES).and_then(|out| {
        serde_json::from_str::<Value>(out.trim().trim_start_matches('\u{feff}')).ok()
    }) else {
        return Vec::new();
    };
    items(v.get("drives"))
        .into_iter()
        .filter_map(|d| {
            let id = field(d, "id");
            let b = id.as_bytes();
            // Solo "E:": cualquier otra cosa no es una letra de unidad.
            (b.len() == 2 && b[0].is_ascii_alphabetic() && b[1] == b':').then(|| Drive {
                path: format!("{id}\\").into(),
                label: crate::util::clean_text(&field(d, "label")),
            })
        })
        .collect()
}

pub fn collect(s: &mut Snapshot) -> anyhow::Result<()> {
    let Some(out) = run_ps(PS_SCRIPT) else {
        bail!(t!(
            "no se pudo consultar WMI con PowerShell",
            "WMI could not be queried with PowerShell",
            "não foi possível consultar o WMI com o PowerShell"
        ));
    };
    let d: Value =
        serde_json::from_str(out.trim().trim_start_matches('\u{feff}')).with_context(|| {
            t!(
                "respuesta de PowerShell no válida",
                "invalid PowerShell output",
                "resposta do PowerShell inválida"
            )
        })?;
    let list = |k: &str| items(d.get(k));

    s.elevated = d.get("admin").and_then(Value::as_bool).unwrap_or(false);
    if !s.elevated {
        s.warn(t!(
            "Se ejecutó sin permisos de administrador: algunos datos (horas de uso del disco, batería) pueden faltar. Clic derecho > Ejecutar como administrador.",
            "Ran without administrator rights: some data (disk usage hours, battery) may be missing. Right-click > Run as administrator.",
            "Executado sem permissões de administrador: alguns dados (horas de uso do disco, bateria) podem faltar. Clique direito > Executar como administrador."
        ));
    }
    for x in list("cs") {
        if let Some(vm) = super::hypervisor_from_names(&field(x, "vendor"), &field(x, "model")) {
            s.virtual_machine = vm.into();
        }
    }
    if list("ram").is_empty() {
        s.unread(
            Kind::Ram,
            t!(
                "Windows no informó los módulos de RAM: no se pueden comparar.",
                "Windows did not report the RAM modules: they cannot be compared.",
                "O Windows não informou os módulos de RAM: não podem ser comparados."
            ),
        );
    }
    if list("disk").is_empty() {
        s.unread(
            Kind::Disco,
            t!(
                "Windows no informó los discos: no se pueden comparar.",
                "Windows did not report the disks: they cannot be compared.",
                "O Windows não informou os discos: não podem ser comparados."
            ),
        );
    }

    for x in list("system") {
        s.add(
            Component::new(Kind::Sistema, "")
                .vendor(field(x, "vendor"))
                .model(field(x, "name"))
                .serial(field(x, "serial"))
                .detail("version", field(x, "version"))
                .detail("uuid", clean_serial(&field(x, "uuid"))),
        );
    }
    for x in list("board") {
        s.add(
            Component::new(Kind::Placa, "")
                .vendor(field(x, "vendor"))
                .model(field(x, "product"))
                .serial(field(x, "serial"))
                .detail("version", field(x, "version")),
        );
    }
    for x in list("bios") {
        s.add(
            Component::new(Kind::Bios, "")
                .vendor(field(x, "vendor"))
                .model(field(x, "version"))
                .detail("fecha", field(x, "date"))
                .detail("serie_bios", clean_serial(&field(x, "serial"))),
        );
    }
    for x in list("cpu") {
        s.add(
            Component::new(Kind::Cpu, field(x, "id"))
                .vendor(field(x, "vendor"))
                .model(field(x, "name"))
                .detail("socket", field(x, "socket"))
                .detail("processor_id", field(x, "processorid"))
                .detail("nucleos", field(x, "cores"))
                .detail("hilos", field(x, "threads")),
        );
    }
    for x in list("ram") {
        let mut slot = field(x, "locator");
        let bank = field(x, "bank");
        if !bank.is_empty() && !slot.contains(&bank) {
            slot = format!("{bank} / {slot}");
        }
        s.add(
            Component::new(Kind::Ram, slot)
                .vendor(field(x, "vendor"))
                .model(field(x, "part"))
                .serial(field(x, "serial"))
                .detail("tamaño", human_bytes_ram(&field(x, "capacity")))
                .detail("velocidad", field(x, "speed")),
        );
    }

    let smart: BTreeMap<String, &Value> = list("smart")
        .into_iter()
        .map(|x| (field(x, "deviceid"), x))
        .collect();
    for x in list("disk") {
        let index = field(x, "index");
        let sm = smart.get(&index);
        let bus = sm.map(|v| field(v, "bus")).unwrap_or_default();
        let iface = field(x, "iface");
        let removable = field(x, "media").to_lowercase().contains("removable");
        if iface.eq_ignore_ascii_case("usb") || bus.eq_ignore_ascii_case("usb") || removable {
            continue; // memorias USB y discos externos no son parte del equipo
        }
        let mut c = Component::new(Kind::Disco, format!("Disco {index}"))
            .model(field(x, "model"))
            .serial(field(x, "serial"))
            .detail("tamaño", human_bytes(&field(x, "size")))
            .detail("conexion", if bus.is_empty() { iface } else { bus })
            .detail("firmware", field(x, "firmware"));
        if let Some(sm) = sm {
            c = c
                .detail("medio", field(sm, "media"))
                .counter(COUNTER_POWER_ON_HOURS, number(sm, "hours"))
                .counter(COUNTER_POWER_CYCLES, number(sm, "cycles"));
            if c.serial.trim().is_empty() {
                c.serial = field(sm, "serial");
            }
        }
        s.add(c);
    }
    for x in list("gpu") {
        s.add(
            Component::new(Kind::Gpu, field(x, "pnp"))
                .vendor(field(x, "vendor"))
                .model(field(x, "name")),
        );
    }
    for x in list("nic") {
        s.add(
            Component::new(Kind::Red, field(x, "pnp"))
                .vendor(field(x, "vendor"))
                .model(field(x, "name"))
                .serial(field(x, "mac")),
        );
    }
    let cycles: BTreeMap<String, Option<i64>> = list("cycles")
        .into_iter()
        .map(|x| (field(x, "tag"), number(x, "cycles")))
        .collect();
    for x in list("battery") {
        let tag = field(x, "tag");
        s.add(
            Component::new(Kind::Bateria, tag.clone())
                .vendor(field(x, "vendor"))
                .model(field(x, "name"))
                .serial(field(x, "serial"))
                .detail("capacidad_diseño", milli_wh(&field(x, "design")))
                .counter(COUNTER_BATTERY_CYCLES, cycles.get(&tag).copied().flatten()),
        );
    }
    // VideoOutputTechnology: 6 = LVDS, 11 = DisplayPort integrado, 13 = UDI
    // integrado, 0x80000000 = interna. Así se distingue la pantalla de la laptop.
    let internal: BTreeMap<String, bool> = list("monconn")
        .into_iter()
        .map(|x| {
            let t = field(x, "tech");
            (
                field(x, "tag"),
                matches!(t.as_str(), "6" | "11" | "13" | "2147483648" | "-2147483648"),
            )
        })
        .collect();
    for x in list("monitor") {
        let tag = field(x, "tag");
        let conn = if internal.get(&tag).copied().unwrap_or(false) {
            "interna"
        } else {
            ""
        };
        s.add(
            Component::new(Kind::Monitor, tag)
                .detail("conexion", conn)
                .vendor(field(x, "vendor"))
                .model(field(x, "name"))
                .serial(field(x, "serial"))
                .detail("codigo_producto", field(x, "product"))
                .detail("fabricado", field(x, "year")),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    #[test]
    fn base64_utf16() {
        // "ab" en UTF-16LE = 61 00 62 00
        assert_eq!(super::encode_ps("ab"), "YQBiAA==");
    }
}
