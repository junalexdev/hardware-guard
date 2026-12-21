//! Arranque automático de la vigilancia: systemd (Linux), Programador de
//! tareas (Windows) y launchd (macOS). Siempre ejecuta la copia del programa
//! instalada en una carpeta que solo el administrador puede modificar.

use super::config::Paths;
#[allow(unused_imports)]
use crate::{t, tf};
use anyhow::{bail, Context, Result};
#[cfg(unix)]
use std::path::Path;

/// Ejecuta un programa del sistema y falla si no termina bien.
fn sys(prog: &str, args: &[&str]) -> Result<()> {
    let mut cmd = crate::collector::command(prog).with_context(|| {
        tf!(
            "no se encontró el programa del sistema {prog}",
            "the system program {prog} was not found",
            "o programa do sistema {prog} não foi encontrado"
        )
    })?;
    let out = cmd.args(args).output()?;
    if !out.status.success() {
        let err = crate::util::clean_text(&String::from_utf8_lossy(&out.stderr));
        bail!(tf!(
            "{prog} falló: {err}",
            "{prog} failed: {err}",
            "{prog} falhou: {err}"
        ));
    }
    Ok(())
}

/// Copia el ejecutable actual a la carpeta protegida (si no se está
/// ejecutando ya desde ahí). La copia se hace a un temporal y luego se
/// renombra, para no dejar un ejecutable a medias.
pub fn install_binary(p: &Paths) -> Result<()> {
    let current = std::env::current_exe()?.canonicalize()?;
    if p.exe.canonicalize().ok().as_deref() == Some(current.as_path()) {
        return Ok(());
    }
    let dir = p.exe.parent().context("invalid install path")?;
    std::fs::create_dir_all(dir)?;
    let tmp = p.exe.with_extension("nuevo");
    let _ = std::fs::remove_file(&tmp);
    std::fs::copy(&current, &tmp).with_context(|| {
        let d = crate::util::show_path(dir);
        tf!(
            "no se pudo copiar el programa a {d}",
            "could not copy the program to {d}",
            "não foi possível copiar o programa para {d}"
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o755))?;
    }
    std::fs::rename(&tmp, &p.exe)?;
    Ok(())
}

/// Crea la carpeta de datos accesible solo para el administrador.
pub fn create_private_dir(p: &Paths) -> Result<()> {
    std::fs::create_dir_all(&p.dir)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(&p.dir, std::fs::Permissions::from_mode(0o700))?;
    }
    #[cfg(windows)]
    {
        // Quita la herencia y deja acceso solo a SYSTEM y Administradores.
        let dir = p.dir.to_string_lossy().to_string();
        sys(
            "icacls",
            &[
                &dir,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "/grant:r",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        )?;
    }
    Ok(())
}

#[cfg(unix)]
fn write_system_file(path: &Path, data: &str) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    let tmp = path.with_extension("nuevo");
    let _ = std::fs::remove_file(&tmp);
    std::fs::write(&tmp, data)?;
    std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o644))?;
    std::fs::rename(&tmp, path)?;
    Ok(())
}

// ---------- Linux (systemd) ----------

#[cfg(target_os = "linux")]
const UNIT: &str = "hardware-guard-vigilancia";

#[cfg(target_os = "linux")]
pub fn install(p: &Paths) -> Result<()> {
    if !Path::new("/run/systemd/system").exists() {
        bail!(t!(
            "el modo vigilancia necesita systemd (incluido en Ubuntu, Debian, Fedora, Mint...)",
            "watch mode needs systemd (included in Ubuntu, Debian, Fedora, Mint...)",
            "o modo vigilância precisa do systemd (incluído no Ubuntu, Debian, Fedora, Mint...)"
        ));
    }
    let exe = p.exe.display();
    let dir = p.dir.display();
    // Se ejecuta al arrancar y al volver de suspensión; el temporizador repite cada 6 h.
    write_system_file(
        Path::new(&format!("/etc/systemd/system/{UNIT}.service")),
        &format!(
            "[Unit]
Description=Hardware Guard: avisa si cambia el hardware
Wants=network-online.target
After=network-online.target suspend.target hibernate.target hybrid-sleep.target

[Service]
Type=oneshot
ExecStart={exe} vigilar ejecutar
NoNewPrivileges=yes
PrivateTmp=yes
ProtectHome=yes
ProtectSystem=strict
ReadWritePaths={dir}
ProtectKernelModules=yes
ProtectControlGroups=yes
RestrictSUIDSGID=yes
LockPersonality=yes
RestrictRealtime=yes
SystemCallArchitectures=native
UMask=0077

[Install]
WantedBy=multi-user.target suspend.target hibernate.target hybrid-sleep.target
"
        ),
    )?;
    write_system_file(
        Path::new(&format!("/etc/systemd/system/{UNIT}.timer")),
        &format!(
            "[Unit]
Description=Hardware Guard: revisión periódica del hardware

[Timer]
OnBootSec=6h
OnUnitActiveSec=6h
Unit={UNIT}.service

[Install]
WantedBy=timers.target
"
        ),
    )?;
    sys("systemctl", &["daemon-reload"])?;
    sys(
        "systemctl",
        &[
            "enable",
            &format!("{UNIT}.service"),
            &format!("{UNIT}.timer"),
        ],
    )?;
    sys("systemctl", &["start", &format!("{UNIT}.timer")])?;
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn uninstall(_: &Paths) -> Result<()> {
    let _ = sys(
        "systemctl",
        &[
            "disable",
            "--now",
            &format!("{UNIT}.timer"),
            &format!("{UNIT}.service"),
        ],
    );
    for ext in ["service", "timer"] {
        let _ = std::fs::remove_file(format!("/etc/systemd/system/{UNIT}.{ext}"));
    }
    let _ = sys("systemctl", &["daemon-reload"]);
    Ok(())
}

#[cfg(target_os = "linux")]
pub fn is_installed() -> bool {
    Path::new(&format!("/etc/systemd/system/{UNIT}.service")).exists()
}

// ---------- Windows (Programador de tareas) ----------

#[cfg(windows)]
const TASK: &str = "\\HardwareGuard\\Vigilancia";

#[cfg(windows)]
pub fn install(p: &Paths) -> Result<()> {
    let exe = crate::report::html::esc(&p.exe.to_string_lossy());
    // Se usa XML porque schtasks, con opciones simples, no deja ejecutar la
    // tarea con batería (por defecto solo corre enchufado a la corriente).
    // Disparadores: al arrancar, al iniciar sesión (cubre el "inicio rápido" de
    // Windows), al volver de suspensión y cada 6 horas.
    let resume = "&lt;QueryList&gt;&lt;Query Id=\"0\" Path=\"System\"&gt;&lt;Select Path=\"System\"&gt;*[System[Provider[@Name='Microsoft-Windows-Power-Troubleshooter'] and EventID=1]]&lt;/Select&gt;&lt;/Query&gt;&lt;/QueryList&gt;";
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo><Description>Hardware Guard: avisa si cambia el hardware</Description></RegistrationInfo>
  <Triggers>
    <BootTrigger><Enabled>true</Enabled><Delay>PT30S</Delay></BootTrigger>
    <LogonTrigger><Enabled>true</Enabled></LogonTrigger>
    <EventTrigger><Enabled>true</Enabled><Subscription>{resume}</Subscription><Delay>PT30S</Delay></EventTrigger>
    <TimeTrigger><StartBoundary>2026-01-01T00:00:00</StartBoundary><Enabled>true</Enabled><Repetition><Interval>PT6H</Interval></Repetition></TimeTrigger>
  </Triggers>
  <Principals><Principal id="Author"><UserId>S-1-5-18</UserId><RunLevel>HighestAvailable</RunLevel></Principal></Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <StartWhenAvailable>true</StartWhenAvailable>
    <ExecutionTimeLimit>PT30M</ExecutionTimeLimit>
    <Enabled>true</Enabled>
  </Settings>
  <Actions Context="Author"><Exec><Command>{exe}</Command><Arguments>vigilar ejecutar</Arguments></Exec></Actions>
</Task>
"#
    );
    let file = p.dir.join("tarea.xml");
    let utf16: Vec<u8> = std::iter::once(0xFEFFu16)
        .chain(xml.encode_utf16())
        .flat_map(u16::to_le_bytes)
        .collect();
    crate::util::write_private(&file, &utf16)?;
    let f = file.to_string_lossy().to_string();
    let result = sys("schtasks", &["/Create", "/F", "/TN", TASK, "/XML", &f]);
    let _ = std::fs::remove_file(&file);
    result
}

#[cfg(windows)]
pub fn uninstall(_: &Paths) -> Result<()> {
    let _ = sys("schtasks", &["/Delete", "/F", "/TN", TASK]);
    Ok(())
}

#[cfg(windows)]
pub fn is_installed() -> bool {
    sys("schtasks", &["/Query", "/TN", TASK]).is_ok()
}

// ---------- macOS (launchd, experimental) ----------

#[cfg(target_os = "macos")]
const PLIST: &str = "/Library/LaunchDaemons/com.hardwareguard.vigilancia.plist";

#[cfg(target_os = "macos")]
pub fn install(p: &Paths) -> Result<()> {
    let exe = crate::report::html::esc(&p.exe.to_string_lossy());
    write_system_file(
        Path::new(PLIST),
        &format!(
            r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.hardwareguard.vigilancia</string>
  <key>ProgramArguments</key><array><string>{exe}</string><string>vigilar</string><string>ejecutar</string></array>
  <key>RunAtLoad</key><true/>
  <key>StartInterval</key><integer>21600</integer>
</dict></plist>
"#
        ),
    )?;
    let _ = sys(
        "launchctl",
        &["bootout", "system/com.hardwareguard.vigilancia"],
    );
    sys("launchctl", &["bootstrap", "system", PLIST])
}

#[cfg(target_os = "macos")]
pub fn uninstall(_: &Paths) -> Result<()> {
    let _ = sys(
        "launchctl",
        &["bootout", "system/com.hardwareguard.vigilancia"],
    );
    let _ = std::fs::remove_file(PLIST);
    Ok(())
}

#[cfg(target_os = "macos")]
pub fn is_installed() -> bool {
    Path::new(PLIST).exists()
}

// ---------- otros sistemas ----------

#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn install(_: &Paths) -> Result<()> {
    bail!(t!(
        "el modo vigilancia no está disponible en este sistema",
        "watch mode is not available on this system",
        "o modo vigilância não está disponível neste sistema"
    ))
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn uninstall(_: &Paths) -> Result<()> {
    Ok(())
}
#[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
pub fn is_installed() -> bool {
    false
}
