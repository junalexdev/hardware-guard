//! Modo vigilancia: en cada encendido, al volver de suspensión y cada 6 horas
//! compara el hardware con un registro base y avisa al celular o al correo si
//! algo cambió.
//!
//! Cómo se protege:
//! - El registro base y la configuración están en una carpeta solo para el
//!   administrador, y el registro base se verifica en cada revisión con el
//!   código guardado en la configuración (si alguien lo cambia, llega un aviso).
//! - Cada aviso incluye el código del registro base: si cambia sin que tú
//!   hayas aceptado cambios, alguien manipuló la vigilancia.
//! - Aceptar cambios y desinstalar también envían un aviso.
//! - El aviso diario opcional ("latido") delata que alguien apagó la
//!   vigilancia: si deja de llegar, algo pasa.
//!
//! Límites (documentados en el README): quien tenga permisos de administrador
//! puede desactivar la vigilancia; y si cambian el disco, el programa no está
//! en el disco nuevo. Por eso el modo manual con foto del código sigue siendo
//! la prueba fuerte.

pub mod config;
pub mod notify;
pub mod service;

use crate::compare::{self, ComponentResult, Report, Severity, Status};
use crate::i18n;
use crate::model::Snapshot;
use crate::report::terminal::local;
use crate::{collector, snapshot, t, tf};
use anyhow::{bail, Context, Result};
use config::{Config, Ntfy, Paths, State, Telegram};
use notify::Message;
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Cuánto se reintenta enviar un aviso al arrancar, esperando la red.
const BOOT_RETRY: Duration = Duration::from_secs(10 * 60);
/// Avisos sin enviar que se guardan para la próxima revisión.
const MAX_PENDING: usize = 20;
/// Cada cuánto se envía el aviso diario de "todo bien" (un poco menos de 24 h,
/// para que no se salte un día por unos minutos de diferencia).
const HEARTBEAT_EVERY: chrono::TimeDelta = chrono::TimeDelta::hours(20);

/// Canales y opciones elegidos al instalar.
pub struct Channels {
    pub ntfy: Option<Ntfy>,
    pub telegram: Option<Telegram>,
    pub avisar_siempre: bool,
    pub latido_diario: bool,
}

/// Falla con un mensaje claro si no se ejecuta como administrador.
pub fn require_admin() -> Result<()> {
    if !collector::is_elevated() {
        if cfg!(windows) {
            bail!(t!(
                "el modo vigilancia necesita permisos de administrador: clic derecho > Ejecutar como administrador",
                "watch mode needs administrator rights: right-click > Run as administrator",
                "o modo vigilância precisa de permissões de administrador: clique direito > Executar como administrador"
            ));
        }
        bail!(t!(
            "el modo vigilancia necesita permisos de administrador: ejecuta con sudo",
            "watch mode needs administrator rights: run with sudo",
            "o modo vigilância precisa de permissões de administrador: execute com sudo"
        ));
    }
    Ok(())
}

/// La vigilancia está instalada (configuración o tarea del sistema presentes).
pub fn is_installed() -> bool {
    Paths::system().config().exists() || service::is_installed()
}

fn short_host(s: &Snapshot) -> String {
    if s.host.is_empty() {
        t!("tu equipo", "your computer", "seu computador").into()
    } else {
        s.host.clone()
    }
}

/// Describe un hallazgo sin números de serie ni valores: solo qué cambió.
/// (Quien conozca el canal no obtiene datos que sirvan para falsificar piezas.)
fn describe(r: &ComponentResult) -> String {
    let mut fields: Vec<&str> = r.changes.iter().map(|c| c.field.as_str()).collect();
    fields.dedup();
    let what = match r.status {
        Status::Missing => t!("ya no está", "missing", "não está mais").to_string(),
        Status::New => t!("pieza nueva", "new part", "peça nova").to_string(),
        Status::NotRead => t!(
            "no se pudo leer",
            "could not be read",
            "não foi possível ler"
        )
        .to_string(),
        _ if fields.is_empty() => t!("cambió", "changed", "mudou").to_string(),
        _ => {
            let f = fields.join(", ");
            tf!("cambió: {f}", "changed: {f}", "mudou: {f}")
        }
    };
    let mut line = format!("• {}: {what}", r.title);
    if r.replacement {
        line.push_str(t!(
            " (posible reemplazo)",
            " (possible replacement)",
            " (possível substituição)"
        ));
    }
    line
}

/// Huella de los hallazgos (incluye los valores, que no se envían): sirve para
/// no repetir el mismo aviso en cada revisión.
fn fingerprint(alerts: &[&ComponentResult], extra: &[String]) -> String {
    let mut h = Sha256::new();
    for r in alerts {
        h.update(format!("{:?}|{}|{:?}|", r.kind, r.slot, r.status));
        for c in &r.changes {
            h.update(format!("{}={}>{};", c.field, c.before, c.after));
        }
    }
    for e in extra {
        h.update(e);
    }
    crate::util::hex(&h.finalize()[..16])
}

/// Pie de cada aviso: código del registro base y hora de la revisión.
fn footer(cfg: &Config, base: Option<&Snapshot>) -> String {
    let base_date = base.map(|b| local(&b.created)).unwrap_or_default();
    let code = &cfg.codigo_base;
    let now = local(&chrono::Utc::now());
    tf!(
        "\nRegistro base: {code} {base_date}\nRevisión: {now}",
        "\nBase record: {code} {base_date}\nCheck: {now}",
        "\nRegistro base: {code} {base_date}\nRevisão: {now}"
    )
}

/// Arma el aviso de una revisión. Devuelve (mensaje, huella, hay_problemas).
pub fn build_message(
    cfg: &Config,
    base: Option<&Snapshot>,
    rep: Option<&Report>,
    integrity_problems: &[String],
) -> (Message, String, bool) {
    let host = rep
        .map(|r| short_host(&r.after))
        .unwrap_or_else(|| cfg.equipo.clone());
    let alerts: Vec<&ComponentResult> = rep.map(|r| r.alerts()).unwrap_or_default();
    // Notas generales graves (máquina virtual, programa distinto...).
    let general: Vec<String> = rep
        .filter(|r| r.severity >= Severity::Warning)
        .map(|r| r.notes.clone())
        .unwrap_or_default();
    let critical = !integrity_problems.is_empty()
        || alerts.iter().any(|a| a.severity >= Severity::Critical)
        || rep.is_some_and(|r| r.severity >= Severity::Critical && !general.is_empty());
    let mut extra = integrity_problems.to_vec();
    extra.extend(general.iter().cloned());
    let print = fingerprint(&alerts, &extra);
    let mut text = String::new();
    for p in integrity_problems.iter().chain(&general) {
        text.push_str(&format!("• {p}\n"));
    }
    for a in &alerts {
        text.push_str(&describe(a));
        text.push('\n');
    }
    let problems = !text.is_empty();
    let msg = if problems {
        text.push_str(t!(
            "\nSi no autorizaste estos cambios, revisa el equipo. Si fueron una reparación tuya, acéptalos con: hardware-guard vigilar aceptar",
            "\nIf you did not authorize these changes, check the computer. If they were your own repair, accept them with: hardware-guard watch accept",
            "\nSe você não autorizou estas mudanças, verifique o computador. Se foram um reparo seu, aceite-as com: hardware-guard vigilar aceitar"
        ));
        text.push_str(&footer(cfg, base));
        Message {
            titulo: if critical {
                tf!(
                    "Cambios de hardware en {host}",
                    "Hardware changes on {host}",
                    "Mudanças de hardware em {host}"
                )
            } else {
                tf!(
                    "Diferencias de hardware en {host}",
                    "Hardware differences on {host}",
                    "Diferenças de hardware em {host}"
                )
            },
            texto: text,
            prioridad: if critical { 5 } else { 4 },
            etiquetas: vec![if critical {
                "rotating_light"
            } else {
                "warning"
            }
            .into()],
        }
    } else {
        Message {
            titulo: tf!(
                "{host}: sin cambios de hardware",
                "{host}: no hardware changes",
                "{host}: sem alterações de hardware"
            ),
            texto: format!(
                "{}{}",
                t!(
                    "Todas las piezas coinciden con el registro base.",
                    "All parts match the base record.",
                    "Todas as peças coincidem com o registro base."
                ),
                footer(cfg, base)
            ),
            prioridad: 2,
            etiquetas: vec!["white_check_mark".into()],
        }
    };
    (msg, print, problems)
}

/// Revisión programada (la ejecuta el sistema al arrancar y cada 6 horas).
/// Devuelve true si se detectaron problemas.
pub fn run() -> Result<bool> {
    require_admin()?;
    let p = Paths::system();
    let cfg = config::load_config(&p)?;
    i18n::with(cfg.idioma, || run_with(&p, &cfg))
}

fn run_with(p: &Paths, cfg: &Config) -> Result<bool> {
    let mut st = config::load_state(p);

    let mut integrity_problems = Vec::new();
    let base = match config::check_secure(&p.base()).and_then(|_| snapshot::load(&p.base())) {
        Ok(l) => {
            let i = snapshot::check(&l, Some(&cfg.codigo_base));
            if !i.verified {
                let text = &i.text;
                integrity_problems.push(tf!(
                    "El registro base fue MODIFICADO o reemplazado: {text}",
                    "The base record was MODIFIED or replaced: {text}",
                    "O registro base foi MODIFICADO ou substituído: {text}"
                ));
            }
            Some(l.snapshot)
        }
        Err(e) => {
            let e = crate::util::clean_text(&format!("{e:#}"));
            integrity_problems.push(tf!(
                "No se pudo leer el registro base: {e}",
                "The base record could not be read: {e}",
                "Não foi possível ler o registro base: {e}"
            ));
            None
        }
    };

    let now = collector::collect()?;
    let rep = base.as_ref().map(|b| compare::compare(b, &now));
    let (msg, print, problems) =
        build_message(cfg, base.as_ref(), rep.as_ref(), &integrity_problems);

    let now_t = chrono::Utc::now();
    st.revisiones += 1;
    st.ultima_revision = Some(now_t);
    st.ultimo_resultado = msg.titulo.clone();

    // Avisa si hay algo nuevo, si todo volvió a la normalidad, si se pidió
    // avisar siempre o si toca el aviso diario. El mismo problema no se repite
    // en cada revisión.
    let changed = print != st.huella_aviso;
    let back_to_normal = !problems && !st.huella_aviso.is_empty() && changed;
    let heartbeat_due = cfg.latido_diario
        && st
            .ultimo_latido
            .map_or(true, |t| now_t.signed_duration_since(t) >= HEARTBEAT_EVERY);
    let mut to_send = std::mem::take(&mut st.pendientes);
    if (problems && changed) || back_to_normal || cfg.avisar_siempre || heartbeat_due {
        to_send.push(msg.clone());
        if !problems {
            st.ultimo_latido = Some(now_t);
        }
    }
    st.huella_aviso = if problems { print } else { String::new() };

    for m in to_send {
        match notify::send_with_retry(cfg, &m, BOOT_RETRY) {
            Ok(warnings) => {
                for w in warnings {
                    eprintln!(
                        "{}",
                        tf!(
                            "Aviso enviado, pero un canal falló: {w}",
                            "Alert sent, but one channel failed: {w}",
                            "Aviso enviado, mas um canal falhou: {w}"
                        )
                    );
                }
                let title = &m.titulo;
                println!(
                    "{}",
                    tf!(
                        "Aviso enviado: {title}",
                        "Alert sent: {title}",
                        "Aviso enviado: {title}"
                    )
                );
            }
            Err(e) => {
                eprintln!(
                    "{}",
                    tf!(
                        "No se pudo enviar el aviso, se reintentará en la próxima revisión: {e:#}",
                        "The alert could not be sent; it will be retried at the next check: {e:#}",
                        "Não foi possível enviar o aviso; será tentado de novo na próxima revisão: {e:#}"
                    )
                );
                if st.pendientes.len() < MAX_PENDING {
                    st.pendientes.push(m);
                }
            }
        }
    }
    config::save_state(p, &st)?;
    println!("{}", msg.titulo);
    Ok(problems)
}

/// Instala la vigilancia: copia el programa, crea el registro base, programa
/// la revisión automática y envía un aviso de prueba. Devuelve el código base.
pub fn install(ch: Channels) -> Result<String> {
    require_admin()?;
    let p = Paths::system();
    let exe = crate::util::show_path(&p.exe);
    println!(
        "{}",
        tf!(
            "Copiando el programa a {exe} ...",
            "Copying the program to {exe} ...",
            "Copiando o programa para {exe} ..."
        )
    );
    service::install_binary(&p)?;
    service::create_private_dir(&p)?;

    println!(
        "{}",
        t!(
            "Escaneando el hardware para el registro base...",
            "Scanning the hardware for the base record...",
            "Fazendo a varredura do hardware para o registro base..."
        )
    );
    let snap = collector::collect()?;
    let (data, code) = snapshot::seal(&snap)?;
    crate::util::write_private(&p.base(), data.as_bytes()).with_context(|| {
        t!(
            "no se pudo guardar el registro base",
            "the base record could not be saved",
            "não foi possível salvar o registro base"
        )
    })?;

    let cfg = Config {
        version: config::CONFIG_VERSION,
        equipo: short_host(&snap),
        codigo_base: code.clone(),
        instalado: chrono::Utc::now(),
        avisar_siempre: ch.avisar_siempre,
        latido_diario: ch.latido_diario,
        idioma: i18n::get(),
        ntfy: ch.ntfy,
        telegram: ch.telegram,
    };
    config::save_config(&p, &cfg)?;
    config::save_state(&p, &State::default())?;

    println!(
        "{}",
        t!(
            "Programando la revisión automática...",
            "Scheduling the automatic check...",
            "Agendando a revisão automática..."
        )
    );
    service::install(&p)?;

    let n = snap.components.len();
    let equipo = &cfg.equipo;
    let msg = Message {
        titulo: tf!(
            "Vigilancia activada en {equipo}",
            "Watch mode enabled on {equipo}",
            "Vigilância ativada em {equipo}"
        ),
        texto: format!(
            "{}{}",
            tf!(
                "Hardware Guard revisará el hardware de este equipo en cada encendido y cada 6 horas, y te avisará aquí si alguna pieza cambia.\n\n{n} piezas registradas.",
                "Hardware Guard will check this computer's hardware at every startup and every 6 hours, and will alert you here if any part changes.\n\n{n} parts recorded.",
                "O Hardware Guard vai revisar o hardware deste computador a cada inicialização e a cada 6 horas, e avisará aqui se alguma peça mudar.\n\n{n} peças registradas."
            ),
            footer(&cfg, Some(&snap))
        ),
        prioridad: 3,
        etiquetas: vec!["shield".into()],
    };
    match notify::send(&cfg, &msg) {
        Ok(_) => println!(
            "{}",
            t!(
                "Aviso de prueba enviado.",
                "Test alert sent.",
                "Aviso de teste enviado."
            )
        ),
        Err(e) => {
            eprintln!(
                "{}",
                tf!(
                    "No se pudo enviar el aviso de prueba: {e:#}\nLa vigilancia quedó instalada; revisa el canal y prueba con: hardware-guard vigilar probar",
                    "The test alert could not be sent: {e:#}\nWatch mode is installed; check the channel and try: hardware-guard watch test",
                    "Não foi possível enviar o aviso de teste: {e:#}\nA vigilância foi instalada; confira o canal e teste com: hardware-guard vigilar probar"
                )
            );
        }
    }
    Ok(code)
}

/// Acepta el hardware actual como nuevo registro base (después de una
/// reparación autorizada). Avisa por el canal: si lo hace otra persona, te enteras.
pub fn accept() -> Result<String> {
    require_admin()?;
    let p = Paths::system();
    let mut cfg = config::load_config(&p)?;
    i18n::with(cfg.idioma, || {
        let old = snapshot::load(&p.base()).ok().map(|l| l.snapshot);
        let snap = collector::collect()?;
        let summary: Vec<String> = old
            .as_ref()
            .map(|o| {
                compare::compare(o, &snap)
                    .alerts()
                    .into_iter()
                    .map(describe)
                    .collect()
            })
            .unwrap_or_default();
        let (data, code) = snapshot::seal(&snap)?;
        crate::util::write_private(&p.base(), data.as_bytes())?;
        let old_code = std::mem::replace(&mut cfg.codigo_base, code.clone());
        config::save_config(&p, &cfg)?;
        config::save_state(&p, &State::default())?;
        let changes = if summary.is_empty() {
            t!(
                "No había diferencias con el registro anterior.",
                "There were no differences with the previous record.",
                "Não havia diferenças com o registro anterior."
            )
            .to_string()
        } else {
            let list = summary.join("\n");
            tf!(
                "Cambios aceptados:\n{list}",
                "Accepted changes:\n{list}",
                "Mudanças aceitas:\n{list}"
            )
        };
        let equipo = &cfg.equipo;
        let msg = Message {
            titulo: tf!(
                "Nuevo registro base en {equipo}",
                "New base record on {equipo}",
                "Novo registro base em {equipo}"
            ),
            texto: format!(
                "{}{}",
                tf!(
                    "Se aceptó el hardware actual como nuevo registro base (antes: {old_code}).\n{changes}\n\nSi no fuiste tú, alguien con permisos de administrador modificó la vigilancia.",
                    "The current hardware was accepted as the new base record (before: {old_code}).\n{changes}\n\nIf it was not you, someone with administrator rights modified watch mode.",
                    "O hardware atual foi aceito como novo registro base (antes: {old_code}).\n{changes}\n\nSe não foi você, alguém com permissões de administrador modificou a vigilância."
                ),
                footer(&cfg, Some(&snap))
            ),
            prioridad: 4,
            etiquetas: vec!["arrows_counterclockwise".into()],
        };
        if let Err(e) = notify::send(&cfg, &msg) {
            eprintln!(
                "{}",
                tf!(
                    "No se pudo enviar el aviso: {e:#}",
                    "The alert could not be sent: {e:#}",
                    "Não foi possível enviar o aviso: {e:#}"
                )
            );
        }
        Ok(code)
    })
}

/// Envía un aviso de prueba.
pub fn test() -> Result<()> {
    require_admin()?;
    let p = Paths::system();
    let cfg = config::load_config(&p)?;
    i18n::with(cfg.idioma, || {
        let equipo = &cfg.equipo;
        let msg = Message {
            titulo: tf!(
                "Prueba de Hardware Guard en {equipo}",
                "Hardware Guard test on {equipo}",
                "Teste do Hardware Guard em {equipo}"
            ),
            texto: format!(
                "{}{}",
                t!(
                    "Si ves este mensaje, los avisos funcionan.",
                    "If you see this message, alerts are working.",
                    "Se você está vendo esta mensagem, os avisos funcionam."
                ),
                footer(&cfg, None)
            ),
            prioridad: 3,
            etiquetas: vec!["test_tube".into()],
        };
        for w in notify::send(&cfg, &msg)? {
            eprintln!(
                "{}",
                tf!(
                    "Un canal falló: {w}",
                    "A channel failed: {w}",
                    "Um canal falhou: {w}"
                )
            );
        }
        Ok(())
    })
}

/// Desinstala la vigilancia avisando antes por el canal configurado.
pub fn uninstall() -> Result<()> {
    require_admin()?;
    let p = Paths::system();
    if let Ok(cfg) = config::load_config(&p) {
        i18n::with(cfg.idioma, || {
            let equipo = &cfg.equipo;
            let msg = Message {
                titulo: tf!(
                    "Vigilancia DESACTIVADA en {equipo}",
                    "Watch mode DISABLED on {equipo}",
                    "Vigilância DESATIVADA em {equipo}"
                ),
                texto: format!(
                    "{}{}",
                    t!(
                        "Se desinstaló el modo vigilancia: este equipo ya no avisará de cambios de hardware.\nSi no fuiste tú, alguien con permisos de administrador lo desactivó.",
                        "Watch mode was uninstalled: this computer will no longer alert you about hardware changes.\nIf it was not you, someone with administrator rights disabled it.",
                        "O modo vigilância foi desinstalado: este computador não avisará mais sobre mudanças de hardware.\nSe não foi você, alguém com permissões de administrador o desativou."
                    ),
                    footer(&cfg, None)
                ),
                prioridad: 5,
                etiquetas: vec!["no_entry".into()],
            };
            if let Err(e) = notify::send(&cfg, &msg) {
                eprintln!(
                    "{}",
                    tf!(
                        "No se pudo enviar el aviso de desinstalación: {e:#}",
                        "The uninstall alert could not be sent: {e:#}",
                        "Não foi possível enviar o aviso de desinstalação: {e:#}"
                    )
                );
            }
        });
    }
    service::uninstall(&p)?;
    if p.dir.exists() {
        std::fs::remove_dir_all(&p.dir).with_context(|| {
            let d = crate::util::show_path(&p.dir);
            tf!(
                "no se pudo borrar {d}",
                "could not delete {d}",
                "não foi possível apagar {d}"
            )
        })?;
    }
    let running_installed = std::env::current_exe()
        .ok()
        .and_then(|e| e.canonicalize().ok())
        == p.exe.canonicalize().ok();
    if p.exe.exists() {
        if running_installed && cfg!(windows) {
            let exe = crate::util::show_path(&p.exe);
            println!(
                "{}",
                tf!(
                    "Borra manualmente {exe} (no se puede borrar mientras se ejecuta).",
                    "Delete {exe} manually (it cannot be deleted while running).",
                    "Apague {exe} manualmente (não pode ser apagado enquanto está em execução)."
                )
            );
        } else {
            std::fs::remove_file(&p.exe)?;
            if let Some(dir) = p.exe.parent().filter(|_| cfg!(windows)) {
                let _ = std::fs::remove_dir(dir);
            }
        }
    }
    Ok(())
}

/// Oculta un secreto dejando solo el principio y el final.
fn mask(s: &str) -> String {
    let n = s.chars().count();
    if n <= 8 {
        "***".into()
    } else {
        format!(
            "{}…{}",
            s.chars().take(4).collect::<String>(),
            s.chars().skip(n - 4).collect::<String>()
        )
    }
}

/// Texto con el estado de la vigilancia.
pub fn status() -> Result<String> {
    require_admin()?;
    let p = Paths::system();
    if !p.config().exists() {
        return Ok(t!(
            "La vigilancia no está instalada.",
            "Watch mode is not installed.",
            "A vigilância não está instalada."
        )
        .into());
    }
    let cfg = config::load_config(&p)?;
    let st = config::load_state(&p);
    let yes_no = |b: bool| {
        if b {
            t!("sí", "yes", "sim")
        } else {
            t!("no", "no", "não")
        }
    };
    let mut rows: Vec<(&str, String)> = vec![
        (
            t!("Instalada el", "Installed on", "Instalada em"),
            local(&cfg.instalado),
        ),
        (
            t!("Registro base", "Base record", "Registro base"),
            cfg.codigo_base.clone(),
        ),
        (
            t!(
                "Arranque automático",
                "Automatic start",
                "Início automático"
            ),
            if service::is_installed() {
                t!("activo", "active", "ativo").into()
            } else {
                t!("NO ACTIVO", "NOT ACTIVE", "NÃO ATIVO").into()
            },
        ),
        (
            t!(
                "Idioma de los avisos",
                "Alert language",
                "Idioma dos avisos"
            ),
            cfg.idioma.native_name().into(),
        ),
    ];
    if let Some(n) = &cfg.ntfy {
        rows.push(("ntfy", format!("{}/{}", n.servidor, n.tema)));
        if let Some(c) = &n.correo {
            rows.push((
                t!("Correo (vía ntfy)", "Email (via ntfy)", "E-mail (via ntfy)"),
                c.clone(),
            ));
        }
    }
    if let Some(tg) = &cfg.telegram {
        rows.push((
            "Telegram",
            format!("bot {} → chat {}", mask(&tg.token), tg.chat),
        ));
    }
    rows.push((
        t!("Avisar", "Alert", "Avisar"),
        if cfg.avisar_siempre {
            t!("en cada revisión", "at every check", "a cada revisão").into()
        } else {
            t!(
                "solo si hay cambios",
                "only on changes",
                "só quando houver mudanças"
            )
            .into()
        },
    ));
    rows.push((
        t!("Aviso diario", "Daily check-in", "Aviso diário"),
        yes_no(cfg.latido_diario).into(),
    ));
    rows.push((
        t!("Última revisión", "Last check", "Última revisão"),
        match st.ultima_revision {
            Some(t) => {
                let (when, what, n) = (local(&t), &st.ultimo_resultado, st.revisiones);
                tf!(
                    "{when} — {what} ({n} en total)",
                    "{when} — {what} ({n} in total)",
                    "{when} — {what} ({n} no total)"
                )
            }
            None => t!("todavía ninguna", "none yet", "nenhuma ainda").into(),
        },
    ));
    if !st.pendientes.is_empty() {
        let n = st.pendientes.len();
        rows.push((
            t!("Avisos pendientes", "Pending alerts", "Avisos pendentes"),
            tf!("{n} (sin conexión)", "{n} (offline)", "{n} (sem conexão)"),
        ));
    }
    let width = rows
        .iter()
        .map(|(k, _)| k.chars().count())
        .max()
        .unwrap_or(0)
        + 2;
    Ok(rows
        .into_iter()
        .map(|(k, v)| {
            let pad = width - k.chars().count();
            format!("{k}:{}{v}\n", " ".repeat(pad))
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::{Component, Kind};
    use chrono::TimeZone;

    pub(crate) fn cfg() -> Config {
        Config {
            version: config::CONFIG_VERSION,
            equipo: "pc".into(),
            codigo_base: "AAAA-BBBB-CCCC-DDDD".into(),
            instalado: chrono::Utc::now(),
            avisar_siempre: false,
            latido_diario: false,
            idioma: i18n::Lang::Es,
            ntfy: Some(Ntfy {
                servidor: config::DEFAULT_NTFY.into(),
                tema: "hg-abcdefghijkmnpqrstuvwx".into(),
                correo: None,
                token: None,
            }),
            telegram: None,
        }
    }

    fn snap() -> Snapshot {
        let mut s = Snapshot::new("pc".into());
        s.created = chrono::Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        s.elevated = true;
        s.add(
            Component::new(Kind::Ram, "DIMM A")
                .vendor("Samsung")
                .serial("SECRETO-123"),
        );
        s.add(
            Component::new(Kind::Monitor, "HDMI-1")
                .vendor("DEL")
                .serial("MON1"),
        );
        s.add(
            Component::new(Kind::Monitor, "eDP-1")
                .vendor("CMN")
                .serial("LCD1")
                .detail("conexion", "interna"),
        );
        s
    }

    #[test]
    fn config_is_valid() {
        cfg().validate().unwrap();
    }

    #[test]
    fn old_config_without_new_fields_still_loads() {
        let old = r#"{"version":1,"equipo":"pc","codigo_base":"AAAA-BBBB-CCCC-DDDD","instalado":"2026-12-19T00:00:00Z","ntfy":{"servidor":"https://ntfy.sh","tema":"hg-abcdefghijkmnpqrstuvwx"}}"#;
        let c: Config = serde_json::from_str(old).unwrap();
        assert!(!c.latido_diario);
        assert_eq!(c.idioma, i18n::Lang::Es);
    }

    #[test]
    fn no_alert_when_unchanged_or_external_unplugged() {
        let b = snap();
        let mut a = b.clone();
        a.components.retain(|c| c.slot != "HDMI-1"); // monitor externo desconectado
        let rep = compare::compare(&b, &a);
        let (_, _, problems) = build_message(&cfg(), Some(&b), Some(&rep), &[]);
        assert!(!problems);
    }

    #[test]
    fn alert_hides_serials() {
        let b = snap();
        let mut a = b.clone();
        a.components[0].serial = "OTRO-999".into();
        let rep = compare::compare(&b, &a);
        let (m, print, problems) = build_message(&cfg(), Some(&b), Some(&rep), &[]);
        assert!(problems);
        assert_eq!(m.prioridad, 5);
        assert!(m.texto.contains("Memoria RAM (DIMM A)"));
        assert!(!m.texto.contains("SECRETO-123") && !m.texto.contains("OTRO-999"));
        // Mismo problema → misma huella (no se repite el aviso).
        let (_, print2, _) = build_message(&cfg(), Some(&b), Some(&rep), &[]);
        assert_eq!(print, print2);
    }

    #[test]
    fn alert_in_configured_language() {
        let b = snap();
        let mut a = b.clone();
        a.components[0].serial = "OTRO-999".into();
        let rep = i18n::with(i18n::Lang::En, || compare::compare(&b, &a));
        let (m, _, _) = i18n::with(i18n::Lang::En, || {
            build_message(&cfg(), Some(&b), Some(&rep), &[])
        });
        assert!(m.titulo.starts_with("Hardware changes on"), "{}", m.titulo);
        assert!(m.texto.contains("RAM module (DIMM A)"));
    }

    #[test]
    fn internal_screen_removed_is_critical() {
        let b = snap();
        let mut a = b.clone();
        a.components.retain(|c| c.slot != "eDP-1");
        let rep = compare::compare(&b, &a);
        let (m, _, problems) = build_message(&cfg(), Some(&b), Some(&rep), &[]);
        assert!(problems);
        assert_eq!(m.prioridad, 5);
    }

    #[test]
    fn tampered_base_is_critical() {
        let (m, _, problems) = build_message(
            &cfg(),
            None,
            None,
            &["El registro base fue MODIFICADO".into()],
        );
        assert!(problems);
        assert_eq!(m.prioridad, 5);
    }

    #[test]
    fn virtual_machine_is_alerted() {
        let b = snap();
        let mut a = b.clone();
        a.virtual_machine = "QEMU".into();
        let rep = compare::compare(&b, &a);
        let (m, _, problems) = build_message(&cfg(), Some(&b), Some(&rep), &[]);
        assert!(problems);
        assert_eq!(m.prioridad, 5);
        assert!(m.texto.contains("QEMU"));
    }
}
