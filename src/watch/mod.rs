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
//! - Aceptar cambios, reinstalar y desinstalar también envían un aviso. Los dos
//!   primeros quedan guardados si no hay internet y salen en la siguiente
//!   revisión; al reinstalar, el aviso va al canal que había antes.
//! - Todo aviso se guarda en el disco antes de enviarlo: apagar el equipo
//!   mientras se reintenta no lo pierde.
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
use config::{Config, Lock, Ntfy, OldChannelAlert, Paths, State, Telegram};
use notify::Message;
use sha2::{Digest, Sha256};
use std::time::{Duration, Instant};

/// Cuánto se reintenta en total al arrancar, esperando la red (para todos los
/// avisos juntos: Windows corta la tarea a los 30 minutos).
const BOOT_RETRY: Duration = Duration::from_secs(10 * 60);
/// Avisos sin enviar que se guardan para la próxima revisión.
const MAX_PENDING: usize = 20;
/// Días que se intenta avisar al canal anterior a una reinstalación.
const OLD_CHANNEL_DAYS: i64 = 30;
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

/// Falla con un mensaje claro si la vigilancia no está instalada.
fn require_installed(p: &Paths) -> Result<()> {
    if !p.config().exists() {
        bail!(t!(
            "la vigilancia no está instalada en este equipo; para activarla: hardware-guard vigilar instalar --ntfy",
            "watch mode is not installed on this computer; to enable it: hardware-guard watch install --ntfy",
            "a vigilância não está instalada neste computador; para ativá-la: hardware-guard vigilar instalar --ntfy"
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
/// no repetir el mismo aviso en cada revisión. Las horas de uso y los ciclos
/// siguen subiendo aunque el problema sea el mismo: su valor nuevo no cuenta.
fn fingerprint(alerts: &[&ComponentResult], extra: &[String]) -> String {
    let mut h = Sha256::new();
    for r in alerts {
        h.update(format!("{:?}|{}|{:?}|", r.kind, r.slot, r.status));
        for c in &r.changes {
            let after = if c.volatile { "*" } else { &c.after };
            h.update(format!("{}={}>{after};", c.field, c.before));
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
    require_installed(&p)?;
    // El candado va antes de leer la configuración: así el código base y el
    // registro base son de la misma operación.
    let lock = config::lock(&p)?;
    let cfg = config::load_config(&p)?;
    i18n::with(cfg.idioma, || run_with(&p, lock, &cfg, BOOT_RETRY))
}

/// Agrega un aviso a la lista de pendientes. Si está llena, descarta el más
/// antiguo entre los menos importantes: uno urgente no se pierde por uno de
/// "todo bien".
fn queue(st: &mut State, m: Message) {
    st.pendientes.push(m);
    while st.pendientes.len() > MAX_PENDING {
        let least = (0..st.pendientes.len())
            .min_by_key(|&i| st.pendientes[i].prioridad)
            .unwrap_or(0);
        st.pendientes.remove(least);
    }
}

/// Envía los avisos pendientes, primero los del canal anterior, y quita cada
/// uno del estado en cuanto se entrega. `max_wait` es la espera total. El
/// estado se vuelve a leer en cada paso porque `aceptar` puede ejecutarse
/// mientras una revisión espera la red. Devuelve si no quedó ninguno.
///
/// Quien la llama ya debe haber soltado el candado: aquí solo se toma para
/// quitar cada aviso, nunca durante la espera. Si dos envíos coinciden, un
/// aviso puede llegar dos veces: es preferible a que no llegue.
fn deliver(p: &Paths, cfg: &Config, max_wait: Duration) -> Result<bool> {
    let start = Instant::now();
    let st = config::load_state(p);
    let too_old = |a: &OldChannelAlert| {
        chrono::Utc::now().signed_duration_since(a.desde).num_days() >= OLD_CHANNEL_DAYS
    };
    let old = st.canal_anterior.into_iter().map(|a| {
        let channel = Config {
            ntfy: a.ntfy.clone(),
            telegram: a.telegram.clone(),
            ..cfg.clone()
        };
        // Un canal muerto no debe retrasar los avisos del actual: un intento.
        (channel, a.mensaje.clone(), Some(a))
    });
    let current = st.pendientes.into_iter().map(|m| (cfg.clone(), m, None));
    let mut failures = 0;
    for (channel, m, old) in old.chain(current) {
        let wait = if old.is_some() {
            Duration::ZERO
        } else {
            max_wait.saturating_sub(start.elapsed())
        };
        let sent = channel
            .validate()
            .and_then(|_| notify::send_with_retry(&channel, &m, wait));
        let done = match sent {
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
                true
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
                old.as_ref().is_some_and(too_old)
            }
        };
        if done {
            let _lock = config::lock(p)?;
            let mut st = config::load_state(p);
            match &old {
                Some(a) => remove_first(&mut st.canal_anterior, a),
                None => remove_first(&mut st.pendientes, &m),
            }
            config::save_state(p, &st)?;
        } else if old.is_none() {
            failures += 1;
            // Un fallo suelto puede ser de ese aviso; dos seguidos, que no hay
            // red: el resto queda para la próxima revisión.
            if failures == 2 {
                break;
            }
        }
    }
    let st = config::load_state(p);
    Ok(st.pendientes.is_empty() && st.canal_anterior.is_empty())
}

fn remove_first<T: PartialEq>(v: &mut Vec<T>, x: &T) {
    if let Some(i) = v.iter().position(|y| y == x) {
        v.remove(i);
    }
}

fn run_with(p: &Paths, lock: Lock, cfg: &Config, max_wait: Duration) -> Result<bool> {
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
            let e = crate::util::describe_error(&e);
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
            .is_none_or(|t| now_t.signed_duration_since(t) >= HEARTBEAT_EVERY);
    if (problems && changed) || back_to_normal || cfg.avisar_siempre || heartbeat_due {
        queue(&mut st, msg.clone());
        // Cualquier aviso demuestra que la vigilancia sigue activa: con un
        // problema sin resolver, el aviso diario lo recuerda una vez al día.
        st.ultimo_latido = Some(now_t);
    }
    st.huella_aviso = if problems { print } else { String::new() };

    // Primero al disco y después a la red: si apagan el equipo mientras se
    // reintenta, el aviso sale en la próxima revisión.
    if let Err(e) = config::save_state(p, &st) {
        // Sin disco no hay reintentos posibles, pero el aviso debe salir.
        for m in &st.pendientes {
            let _ = notify::send(cfg, m);
        }
        return Err(e);
    }
    drop(lock);
    deliver(p, cfg, max_wait)?;
    println!("{}", msg.titulo);
    Ok(problems)
}

/// Configuración y estado de una vigilancia ya instalada, si los hay.
fn previous_install(p: &Paths) -> Option<(Config, State)> {
    if !p.config().exists() {
        return None;
    }
    match config::load_config(p) {
        Ok(c) => Some((c, config::load_state(p))),
        Err(e) => {
            let e = crate::util::describe_error(&e);
            eprintln!(
                "{}",
                tf!(
                    "No se pudo leer la configuración anterior, así que no se avisará a su canal: {e}",
                    "The previous configuration could not be read, so its channel will not be told: {e}",
                    "Não foi possível ler a configuração anterior, então o canal dela não será avisado: {e}"
                )
            );
            None
        }
    }
}

/// Estado inicial al reinstalar. Reinstalar cambia el registro base y el
/// canal: igual que al aceptar o desinstalar, se avisa a quien recibía los
/// avisos, junto con los que aún no le habían llegado.
fn reinstall_state(old: &Config, st: State, new: &Config, snap: &Snapshot) -> State {
    let msg = i18n::with(old.idioma, || {
        let (equipo, old_code) = (&old.equipo, &old.codigo_base);
        Message {
            titulo: tf!(
                "Vigilancia REINSTALADA en {equipo}",
                "Watch mode REINSTALLED on {equipo}",
                "Vigilância REINSTALADA em {equipo}"
            ),
            texto: format!(
                "{}{}",
                tf!(
                    "Se volvió a instalar el modo vigilancia: hay un registro base nuevo (antes: {old_code}) y los avisos pueden llegar ahora a otro canal.\nSi no fuiste tú, alguien con permisos de administrador modificó la vigilancia.",
                    "Watch mode was installed again: there is a new base record (before: {old_code}) and alerts may now go to another channel.\nIf it was not you, someone with administrator rights modified watch mode.",
                    "O modo vigilância foi instalado de novo: há um novo registro base (antes: {old_code}) e os avisos podem ir agora para outro canal.\nSe não foi você, alguém com permissões de administrador modificou a vigilância."
                ),
                footer(new, Some(snap))
            ),
            prioridad: 5,
            etiquetas: vec!["arrows_counterclockwise".into()],
        }
    });
    let desde = chrono::Utc::now();
    let mut canal_anterior = st.canal_anterior;
    canal_anterior.extend(
        st.pendientes
            .into_iter()
            .chain([msg])
            .map(|mensaje| OldChannelAlert {
                ntfy: old.ntfy.clone(),
                telegram: old.telegram.clone(),
                desde,
                mensaje,
            }),
    );
    // Se conservan los más recientes, entre ellos el de esta reinstalación.
    let extra = canal_anterior.len().saturating_sub(MAX_PENDING);
    canal_anterior.drain(..extra);
    State {
        canal_anterior,
        ..State::default()
    }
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
    // La configuración anterior se lee antes de proteger la carpeta, para no
    // dar por buena una que no lo estaba. En la primera instalación todavía no
    // hay carpeta donde poner el candado.
    let early = config::lock_existing(&p)?;
    let previous = previous_install(&p);
    service::install_binary(&p)?;
    service::create_private_dir(&p)?;
    let lock = match early {
        Some(l) => l,
        None => config::lock(&p)?,
    };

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
    // El aviso de la reinstalación queda guardado antes de cambiar el canal.
    if let Some((old_cfg, old_state)) = previous {
        config::save_state(&p, &reinstall_state(&old_cfg, old_state, &cfg, &snap))?;
    } else {
        config::save_state(&p, &State::default())?;
    }
    config::save_config(&p, &cfg)?;
    drop(lock);
    if !deliver(&p, &cfg, Duration::ZERO)? {
        eprintln!(
            "{}",
            t!(
                "El canal de avisos anterior no respondió: se le avisará de esta reinstalación en las próximas revisiones.",
                "The previous alert channel did not respond: it will be told about this reinstallation at the next checks.",
                "O canal de avisos anterior não respondeu: ele será avisado desta reinstalação nas próximas revisões."
            )
        );
    }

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
    require_installed(&p)?;
    let lock = config::lock(&p)?;
    let cfg = config::load_config(&p)?;
    i18n::with(cfg.idioma, || accept_with(&p, lock, cfg.clone()))
}

fn accept_with(p: &Paths, lock: Lock, mut cfg: Config) -> Result<String> {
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
    config::save_config(p, &cfg)?;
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
    // Se conservan los avisos que aún no salieron: sin internet, aceptar
    // los cambios no debe borrar la noticia de que los hubo.
    let old_state = config::load_state(p);
    let mut st = State {
        pendientes: old_state.pendientes,
        canal_anterior: old_state.canal_anterior,
        ..State::default()
    };
    queue(&mut st, msg);
    config::save_state(p, &st)?;
    drop(lock);
    deliver(p, &cfg, Duration::ZERO)?;
    Ok(code)
}

/// Envía un aviso de prueba.
pub fn test() -> Result<()> {
    require_admin()?;
    let p = Paths::system();
    require_installed(&p)?;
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
    // Ya no empiezan revisiones nuevas: se espera a que acabe la que hubiera,
    // para que no escriba en la carpeta mientras se borra.
    drop(config::lock(&p).ok());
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
    let n = st.pendientes.len() + st.canal_anterior.len();
    if n > 0 {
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
    fn missing_install_is_explained() {
        let (d, _) = installed("sin-instalar", OFFLINE);
        require_installed(&d.0).unwrap();
        std::fs::remove_file(d.0.config()).unwrap();
        let e = require_installed(&d.0).unwrap_err();
        assert!(e.to_string().contains("no está instalada"), "{e}");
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

    /// Servidor ntfy de mentira: guarda los títulos recibidos.
    fn ntfy_server() -> (String, std::sync::mpsc::Receiver<String>) {
        use std::io::{Read, Write};
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (tx, rx) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            for s in l.incoming() {
                let mut s = s.unwrap();
                s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
                let (mut buf, mut chunk) = (Vec::new(), [0u8; 4096]);
                // El cuerpo es un JSON completo: se lee hasta poder interpretarlo.
                let body: serde_json::Value = loop {
                    let n = s.read(&mut chunk).unwrap();
                    assert!(n > 0, "petición incompleta");
                    buf.extend_from_slice(&chunk[..n]);
                    let text = String::from_utf8_lossy(&buf);
                    let body = text.split_once("\r\n\r\n").map(|(_, b)| b.to_string());
                    if let Some(v) = body.and_then(|b| serde_json::from_str(&b).ok()) {
                        break v;
                    }
                };
                let title = body["title"].as_str().unwrap().to_string();
                if tx.send(title).is_err() {
                    return;
                }
                let _ = write!(
                    s,
                    "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
                );
            }
        });
        (url, rx)
    }

    /// Dirección local donde nadie escucha: equivale a no tener internet.
    const OFFLINE: &str = "http://127.0.0.1:9";

    fn channel(url: &str) -> Option<Ntfy> {
        Some(Ntfy {
            servidor: url.into(),
            ..cfg().ntfy.unwrap()
        })
    }

    fn message(title: &str, priority: u8) -> Message {
        Message {
            titulo: title.into(),
            texto: "x".into(),
            prioridad: priority,
            etiquetas: vec![],
        }
    }

    /// Carpeta de vigilancia temporal; se borra al terminar.
    struct Dir(Paths);
    impl Drop for Dir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0.dir);
        }
    }

    /// Vigilancia instalada cuyo registro base tiene un disco que este equipo
    /// no tiene: cada revisión encuentra el mismo problema.
    fn installed(name: &str, url: &str) -> (Dir, Config) {
        let dir = std::env::temp_dir().join(format!("hg-watch-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        }
        let p = Paths {
            exe: dir.join("hardware-guard"),
            dir,
        };
        let mut base = Snapshot::new("pc".into());
        base.elevated = true;
        base.add(
            Component::new(Kind::Disco, "disco-robado")
                .model("SSD")
                .serial("ROBADO1"),
        );
        let (data, code) = snapshot::seal(&base).unwrap();
        crate::util::write_private(&p.base(), data.as_bytes()).unwrap();
        let mut c = cfg();
        c.codigo_base = code;
        c.ntfy = channel(url);
        config::save_config(&p, &c).unwrap();
        (Dir(p), c)
    }

    /// Una revisión sin reintentos.
    fn check(p: &Paths, c: &Config) -> Result<bool> {
        run_with(p, config::lock(p).unwrap(), c, Duration::ZERO)
    }

    #[test]
    fn alerts_are_sent_without_holding_the_lock() {
        // El "servidor" toma el candado mientras recibe el aviso: si la revisión
        // lo tuviera, `aceptar` quedaría bloqueado durante los reintentos.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (d, c) = installed("sin-candado", &url);
        let p = Paths {
            dir: d.0.dir.clone(),
            exe: d.0.exe.clone(),
        };
        let h = std::thread::spawn(move || {
            let _conn = l.accept().unwrap();
            let start = Instant::now();
            drop(config::lock(&p).unwrap());
            start.elapsed()
        });
        check(&d.0, &c).unwrap();
        assert!(h.join().unwrap() < Duration::from_secs(2));
    }

    #[test]
    fn growing_counters_do_not_repeat_the_alert() {
        use crate::model::COUNTER_POWER_ON_HOURS;
        let disk = |serial: &str, hours: i64, elapsed: i64| {
            let mut s = Snapshot::new("pc".into());
            s.created = snap().created + chrono::Duration::hours(elapsed);
            s.elevated = true;
            s.add(
                Component::new(Kind::Disco, "sda")
                    .serial(serial)
                    .counter(COUNTER_POWER_ON_HOURS, Some(hours)),
            );
            s
        };
        let b = disk("AAA1", 5000, 0);
        let print = |serial, hours, elapsed| {
            let rep = compare::compare(&b, &disk(serial, hours, elapsed));
            build_message(&cfg(), Some(&b), Some(&rep), &[]).1
        };
        assert_eq!(print("BBB2", 100, 24), print("BBB2", 106, 30));
        // Otro disco distinto sí es un problema nuevo.
        assert_ne!(print("BBB2", 100, 24), print("CCC3", 100, 24));
    }

    #[test]
    fn daily_alert_does_not_repeat_the_problem_at_every_check() {
        let (url, rx) = ntfy_server();
        let (d, mut c) = installed("latido", &url);
        c.latido_diario = true;
        for _ in 0..3 {
            assert!(check(&d.0, &c).unwrap());
        }
        assert_eq!(rx.try_iter().count(), 1);
        // Al día siguiente lo recuerda una vez.
        let mut st = config::load_state(&d.0);
        st.ultimo_latido = Some(chrono::Utc::now() - chrono::TimeDelta::hours(21));
        config::save_state(&d.0, &st).unwrap();
        for _ in 0..2 {
            check(&d.0, &c).unwrap();
        }
        assert_eq!(rx.try_iter().count(), 1);
    }

    #[test]
    fn alert_is_on_disk_while_it_is_being_sent() {
        // El "servidor" mira el estado guardado en el momento de recibir el
        // aviso: si apagaran el equipo justo ahí, no se perdería.
        let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let (d, c) = installed("disco", &url);
        let state = d.0.state();
        let h = std::thread::spawn(move || {
            let _conn = l.accept().unwrap(); // corta sin responder
            std::fs::read_to_string(state).unwrap()
        });
        check(&d.0, &c).unwrap();
        let during: State = serde_json::from_str(&h.join().unwrap()).unwrap();
        assert_eq!(during.pendientes.len(), 1);
        assert!(!during.huella_aviso.is_empty());
        assert_eq!(config::load_state(&d.0).pendientes.len(), 1);
    }

    #[test]
    fn offline_wait_is_shared_by_all_pending_alerts() {
        let (d, c) = installed("espera", OFFLINE);
        let mut st = State::default();
        for i in 0..10 {
            queue(&mut st, message(&format!("p{i}"), 3));
        }
        config::save_state(&d.0, &st).unwrap();
        let start = Instant::now();
        assert!(!deliver(&d.0, &c, Duration::from_secs(6)).unwrap());
        // Un reintento a los 5 s para el primero y ninguno para el resto.
        assert!(start.elapsed() < Duration::from_secs(10));
        assert_eq!(config::load_state(&d.0).pendientes.len(), 10);
    }

    #[test]
    fn full_queue_keeps_urgent_alerts() {
        let mut st = State::default();
        queue(&mut st, message("urgente", 5));
        for i in 0..MAX_PENDING {
            queue(&mut st, message(&format!("ok{i}"), 2));
        }
        assert_eq!(st.pendientes.len(), MAX_PENDING);
        assert_eq!(st.pendientes[0].titulo, "urgente");
        assert_eq!(st.pendientes[1].titulo, "ok1", "se descarta el más antiguo");
    }

    #[test]
    fn accepting_offline_still_alerts_later() {
        let (d, mut c) = installed("aceptar", OFFLINE);
        check(&d.0, &c).unwrap(); // detecta el cambio, sin red
        let code = accept_with(&d.0, config::lock(&d.0).unwrap(), c.clone()).unwrap();
        let titles: Vec<String> = config::load_state(&d.0)
            .pendientes
            .into_iter()
            .map(|m| m.titulo)
            .collect();
        assert_eq!(titles.len(), 2);
        assert!(titles[0].starts_with("Cambios de hardware en"));
        assert_eq!(titles[1], "Nuevo registro base en pc");
        // Vuelve internet: llegan los dos, aunque ya no haya diferencias.
        let (url, rx) = ntfy_server();
        c.ntfy = channel(&url);
        c.codigo_base = code;
        check(&d.0, &c).unwrap();
        assert_eq!(rx.try_iter().take(2).collect::<Vec<_>>(), titles);
        assert!(config::load_state(&d.0).pendientes.is_empty());
    }

    #[test]
    fn reinstalling_alerts_the_previous_channel() {
        let (d, old) = installed("reinstalar", OFFLINE);
        let (new_url, new_rx) = ntfy_server();
        let mut new = old.clone();
        new.ntfy = channel(&new_url);
        let mut before = State::default();
        queue(&mut before, message("pendiente", 5));
        let st = reinstall_state(&old, before, &new, &snap());
        config::save_state(&d.0, &st).unwrap();
        // Sin respuesta del canal anterior: queda guardado y no va al nuevo.
        assert!(!deliver(&d.0, &new, Duration::ZERO).unwrap());
        assert_eq!(new_rx.try_iter().count(), 0);
        assert_eq!(config::load_state(&d.0).canal_anterior.len(), 2);
        // El canal anterior vuelve a responder.
        let (old_url, old_rx) = ntfy_server();
        let mut st = config::load_state(&d.0);
        for a in &mut st.canal_anterior {
            a.ntfy = channel(&old_url);
        }
        config::save_state(&d.0, &st).unwrap();
        assert!(deliver(&d.0, &new, Duration::ZERO).unwrap());
        assert_eq!(
            old_rx.try_iter().collect::<Vec<_>>(),
            ["pendiente", "Vigilancia REINSTALADA en pc"]
        );
    }

    #[test]
    fn dead_previous_channel_is_eventually_dropped() {
        let (d, c) = installed("muerto", OFFLINE);
        let mut st = reinstall_state(&c, State::default(), &c, &snap());
        st.canal_anterior[0].desde -= chrono::TimeDelta::days(OLD_CHANNEL_DAYS + 1);
        config::save_state(&d.0, &st).unwrap();
        assert!(deliver(&d.0, &c, Duration::ZERO).unwrap());
    }
}
