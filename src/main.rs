//! Interfaz de Hardware Guard: línea de comandos (clap) y menú interactivo.
//!
//! Toda la lógica vive en la biblioteca (`hardware_guard::*`); aquí solo se
//! leen argumentos, se hacen preguntas y se muestran resultados.

#![forbid(unsafe_code)]

use anyhow::{bail, Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use hardware_guard::compare::{Report, Severity};
use hardware_guard::i18n::{self, Lang};
use hardware_guard::model::{Snapshot, TOOL_NAME, TOOL_VERSION};
use hardware_guard::report::evidence::{self, ComparisonData, Payload, ScanData};
use hardware_guard::report::{html, terminal as term};
use hardware_guard::watch::{self, config as wcfg};
use hardware_guard::{backup, collector, snapshot, t, tf, util};
use std::io::{self, BufRead, IsTerminal, Read, Write};
use std::path::{Path, PathBuf};
use std::process::ExitCode;

/// Código de salida cuando se detectan cambios críticos o un registro no es
/// auténtico (útil para scripts y talleres).
const EXIT_CRITICAL: u8 = 3;

#[derive(Parser)]
#[command(name = "hardware-guard", version)]
struct Cli {
    /// Idioma: es, en, pt
    #[arg(long, global = true, visible_alias = "lang", value_name = "es|en|pt")]
    idioma: Option<String>,
    #[command(subcommand)]
    cmd: Option<Cmd>,
}

#[derive(Subcommand)]
enum Cmd {
    #[command(visible_alias = "scan")]
    Escanear {
        #[arg(short, long, value_name = "DIR")]
        salida: Option<PathBuf>,
        #[arg(short, long, visible_alias = "backup", value_name = "DIR")]
        respaldo: Option<PathBuf>,
        #[arg(long)]
        abrir: bool,
    },
    #[command(visible_alias = "compare", alias = "diff")]
    Comparar {
        antes: PathBuf,
        despues: Option<PathBuf>,
        #[arg(
            short,
            long,
            visible_alias = "code",
            value_name = "XXXX-XXXX-XXXX-XXXX"
        )]
        codigo: Option<String>,
        #[arg(
            long,
            visible_alias = "after-code",
            value_name = "XXXX-XXXX-XXXX-XXXX",
            requires = "despues"
        )]
        codigo_despues: Option<String>,
        #[arg(short, long, value_name = "DIR")]
        salida: Option<PathBuf>,
        #[arg(long)]
        abrir: bool,
    },
    #[command(visible_alias = "verify")]
    Verificar {
        archivo: PathBuf,
        #[arg(
            short,
            long,
            visible_alias = "code",
            value_name = "XXXX-XXXX-XXXX-XXXX"
        )]
        codigo: Option<String>,
        #[arg(long, visible_alias = "after-code", value_name = "XXXX-XXXX-XXXX-XXXX")]
        codigo_despues: Option<String>,
    },
    #[command(visible_alias = "about")]
    Info,
    #[command(visible_alias = "watch", subcommand)]
    Vigilar(VigilarCmd),
}

#[derive(Subcommand)]
enum VigilarCmd {
    #[command(visible_alias = "install")]
    Instalar(InstallArgs),
    #[command(visible_alias = "run")]
    Ejecutar,
    #[command(visible_alias = "status")]
    Estado,
    #[command(visible_alias = "test")]
    Probar,
    #[command(visible_alias = "accept")]
    Aceptar,
    #[command(visible_alias = "uninstall")]
    Desinstalar,
}

/// Valor de un token que significa "pídemelo": así no queda en el historial de
/// la terminal, en la lista de procesos ni en el registro de sudo.
const ASK: &str = "-";

#[derive(Args)]
struct InstallArgs {
    #[arg(long, value_name = "TEMA|URL", num_args = 0..=1, default_missing_value = "auto")]
    ntfy: Option<String>,
    #[arg(long, value_name = "EMAIL", requires = "ntfy")]
    correo: Option<String>,
    #[arg(long, value_name = "TOKEN", requires = "ntfy", num_args = 0..=1, default_missing_value = ASK)]
    ntfy_token: Option<String>,
    #[arg(long, value_name = "TOKEN", requires = "telegram_chat", num_args = 0..=1, default_missing_value = ASK)]
    telegram_token: Option<String>,
    #[arg(long, value_name = "CHAT", requires = "telegram_token")]
    telegram_chat: Option<String>,
    #[arg(long)]
    siempre: bool,
    #[arg(long)]
    latido: bool,
}

/// Textos de ayuda de la línea de comandos en el idioma activo.
fn localized_command() -> clap::Command {
    let after = t!(
        "Sin argumentos abre un menú interactivo (también al abrirlo con doble clic).\n\nEn Linux ejecuta con sudo; en Windows, \"Ejecutar como administrador\", para leer\ntodos los datos (números de serie de placa y RAM, horas de uso de los discos).\n\nCódigo de salida 3: se detectaron cambios críticos o el registro no es auténtico.",
        "Without arguments it opens an interactive menu (also when double-clicked).\n\nOn Linux run it with sudo; on Windows, \"Run as administrator\", to read all\nthe data (board and RAM serial numbers, disk usage hours).\n\nExit code 3: critical changes were detected or the record is not authentic.",
        "Sem argumentos abre um menu interativo (também ao abrir com clique duplo).\n\nNo Linux execute com sudo; no Windows, \"Executar como administrador\", para ler\ntodos os dados (números de série da placa e da RAM, horas de uso dos discos).\n\nCódigo de saída 3: foram detectadas mudanças críticas ou o registro não é autêntico."
    );
    let code_help = t!(
        "Código de verificación que anotaste al escanear",
        "Verification code you wrote down when scanning",
        "Código de verificação que você anotou na varredura"
    );
    let out_help = t!(
        "Carpeta donde guardar (por defecto, junto al ejecutable)",
        "Folder to save into (default: next to the executable)",
        "Pasta onde salvar (padrão: junto ao executável)"
    );
    let open_help = t!(
        "Abre el reporte HTML al terminar",
        "Open the HTML report when done",
        "Abre o relatório HTML ao terminar"
    );
    let cmd = Cli::command()
        .disable_help_subcommand(true)
        .disable_version_flag(true)
        .arg(
            clap::Arg::new("version")
                .short('V')
                .long("version")
                .action(clap::ArgAction::Version)
                .help(t!("Muestra la versión", "Print version", "Mostra a versão")),
        )
        .about(t!(
            "Detecta si cambiaron piezas de tu computadora mientras estuvo en el servicio técnico",
            "Detects whether parts of your computer were changed while it was at the repair shop",
            "Detecta se peças do seu computador foram trocadas enquanto ele estava na assistência técnica"
        ))
        .after_help(after)
        .mut_arg("idioma", |a| a.help(t!("Idioma: es, en, pt", "Language: es, en, pt", "Idioma: es, en, pt")))
        .mut_subcommand("escanear", |s| {
            s.about(t!(
                "Escanea el equipo y guarda el registro «antes»",
                "Scan the computer and save the «before» record",
                "Faz a varredura do computador e salva o registro «antes»"
            ))
            .mut_arg("salida", |a| a.help(out_help))
            .mut_arg("respaldo", |a| {
                a.help(t!(
                    "Copia también el reporte .html a esta carpeta (por ejemplo, una memoria USB)",
                    "Also copy the .html report to this folder (for example, a USB stick)",
                    "Copia também o relatório .html para esta pasta (por exemplo, um pendrive)"
                ))
            })
            .mut_arg("abrir", |a| a.help(open_help))
        })
        .mut_subcommand("comparar", |s| {
            s.about(t!(
                "Compara un registro con el equipo actual (o con otro registro)",
                "Compare a record with the current computer (or with another record)",
                "Compara um registro com o computador atual (ou com outro registro)"
            ))
            .mut_arg("antes", |a| {
                a.help(t!(
                    "Registro «antes» (.json o reporte .html del escaneo)",
                    "«Before» record (.json or the scan's .html report)",
                    "Registro «antes» (.json ou relatório .html da varredura)"
                ))
            })
            .mut_arg("despues", |a| {
                a.help(t!(
                    "Registro «después»; si se omite, se escanea el equipo ahora",
                    "«After» record; if omitted, the computer is scanned now",
                    "Registro «depois»; se omitido, o computador é varrido agora"
                ))
            })
            .mut_arg("codigo", |a| a.help(code_help))
            .mut_arg("codigo_despues", |a| {
                a.help(t!(
                    "Código del registro «después» (solo al comparar dos archivos)",
                    "Code of the «after» record (only when comparing two files)",
                    "Código do registro «depois» (só ao comparar dois arquivos)"
                ))
            })
            .mut_arg("salida", |a| a.help(out_help))
            .mut_arg("abrir", |a| a.help(open_help))
        })
        .mut_subcommand("verificar", |s| {
            s.about(t!(
                "Comprueba que un registro o un reporte HTML no fue modificado",
                "Check that a record or an HTML report was not modified",
                "Confere que um registro ou relatório HTML não foi modificado"
            ))
            .mut_arg("archivo", |a| {
                a.help(t!(
                    "Registro .json o reporte .html",
                    ".json record or .html report",
                    "Registro .json ou relatório .html"
                ))
            })
            .mut_arg("codigo", |a| a.help(code_help))
            .mut_arg("codigo_despues", |a| {
                a.help(t!(
                    "Código del registro «después»: el que mostró la comparación al hacerla (solo para reportes de comparación)",
                    "Code of the «after» record: the one shown when the comparison was made (only for comparison reports)",
                    "Código do registro «depois»: o que a comparação mostrou ao ser feita (só para relatórios de comparação)"
                ))
            })
        })
        .mut_subcommand("info", |s| {
            s.about(t!(
                "Muestra la versión y la huella SHA-256 de este programa",
                "Show the version and SHA-256 fingerprint of this program",
                "Mostra a versão e a impressão digital SHA-256 deste programa"
            ))
        })
        .mut_subcommand("vigilar", |s| {
            s.about(t!(
                "Modo vigilancia: avisa al celular o al correo si cambia el hardware",
                "Watch mode: alerts your phone or email if the hardware changes",
                "Modo vigilância: avisa no celular ou no e-mail se o hardware mudar"
            ))
            .mut_subcommand("instalar", |s| {
                s.about(t!(
                    "Activa la vigilancia en este equipo (requiere administrador)",
                    "Enable watch mode on this computer (requires administrator)",
                    "Ativa a vigilância neste computador (requer administrador)"
                ))
                .mut_arg("ntfy", |a| {
                    a.help(t!(
                        "Avisos por ntfy: sin valor genera un tema seguro en ntfy.sh; también acepta un tema o la URL de un servidor propio",
                        "Alerts via ntfy: without a value it generates a secure topic on ntfy.sh; also accepts a topic or your own server's URL",
                        "Avisos via ntfy: sem valor gera um tópico seguro no ntfy.sh; também aceita um tópico ou a URL de um servidor próprio"
                    ))
                })
                .mut_arg("correo", |a| {
                    a.help(t!(
                        "Correo al que ntfy reenviará cada aviso",
                        "Email address ntfy will forward each alert to",
                        "E-mail para o qual o ntfy encaminhará cada aviso"
                    ))
                })
                .mut_arg("ntfy_token", |a| {
                    a.help(t!(
                        "Token de acceso para un servidor ntfy privado; sin valor lo pide sin mostrarlo (o lo lee de la entrada estándar)",
                        "Access token for a private ntfy server; without a value it asks for it without showing it (or reads it from standard input)",
                        "Token de acesso para um servidor ntfy privado; sem valor, pede sem mostrá-lo (ou lê da entrada padrão)"
                    ))
                })
                .mut_arg("telegram_token", |a| {
                    a.help(t!(
                        "Token del bot de Telegram (de @BotFather); sin valor lo pide sin mostrarlo (o lo lee de la entrada estándar)",
                        "Telegram bot token (from @BotFather); without a value it asks for it without showing it (or reads it from standard input)",
                        "Token do bot do Telegram (do @BotFather); sem valor, pede sem mostrá-lo (ou lê da entrada padrão)"
                    ))
                })
                .mut_arg("telegram_chat", |a| {
                    a.help(t!(
                        "Chat de Telegram que recibe los avisos",
                        "Telegram chat that receives the alerts",
                        "Chat do Telegram que recebe os avisos"
                    ))
                })
                .mut_arg("siempre", |a| {
                    a.help(t!(
                        "Avisar en cada revisión, no solo cuando hay cambios",
                        "Alert at every check, not only on changes",
                        "Avisar a cada revisão, não só quando houver mudanças"
                    ))
                })
                .mut_arg("latido", |a| {
                    a.help(t!(
                        "Enviar un aviso diario de «todo bien» (si deja de llegar, alguien apagó la vigilancia)",
                        "Send a daily «all good» alert (if it stops arriving, someone disabled watch mode)",
                        "Enviar um aviso diário de «tudo bem» (se parar de chegar, alguém desligou a vigilância)"
                    ))
                })
            })
            .mut_subcommand("ejecutar", |s| {
                s.about(t!(
                    "Revisa el hardware ahora y avisa si cambió (lo ejecuta el sistema)",
                    "Check the hardware now and alert if it changed (run by the system)",
                    "Revisa o hardware agora e avisa se mudou (executado pelo sistema)"
                ))
            })
            .mut_subcommand("estado", |s| {
                s.about(t!(
                    "Muestra la configuración y la última revisión",
                    "Show the configuration and the last check",
                    "Mostra a configuração e a última revisão"
                ))
            })
            .mut_subcommand("probar", |s| {
                s.about(t!("Envía un aviso de prueba", "Send a test alert", "Envia um aviso de teste"))
            })
            .mut_subcommand("aceptar", |s| {
                s.about(t!(
                    "Acepta el hardware actual como nuevo registro base (tras una reparación autorizada)",
                    "Accept the current hardware as the new base record (after an authorized repair)",
                    "Aceita o hardware atual como novo registro base (após um reparo autorizado)"
                ))
            })
            .mut_subcommand("desinstalar", |s| {
                s.about(t!(
                    "Desactiva la vigilancia (avisa antes por el canal configurado)",
                    "Disable watch mode (alerts through the configured channel first)",
                    "Desativa a vigilância (avisa antes pelo canal configurado)"
                ))
            })
        });
    localize_tree(cmd)
}

/// Traduce los textos fijos de clap ("Usage", "Options", "Print help"...) en
/// el comando y en todos sus subcomandos.
fn localize_tree(mut cmd: clap::Command) -> clap::Command {
    let usage = t!("Uso:", "Usage:", "Uso:");
    cmd = cmd
        .help_template(format!(
            "{{before-help}}{{about-with-newline}}\n{usage} {{usage}}\n\n{{all-args}}{{after-help}}"
        ))
        .subcommand_help_heading(t!("Comandos", "Commands", "Comandos"))
        .disable_help_flag(true)
        .arg(
            clap::Arg::new("help")
                .short('h')
                .long("help")
                .action(clap::ArgAction::Help)
                .help(t!("Muestra esta ayuda", "Print help", "Mostra esta ajuda")),
        )
        .mut_args(|a| {
            let heading = if a.is_positional() {
                t!("Argumentos", "Arguments", "Argumentos")
            } else {
                t!("Opciones", "Options", "Opções")
            };
            a.help_heading(heading)
        });
    for sc in cmd.get_subcommands_mut() {
        *sc = localize_tree(std::mem::take(sc));
    }
    cmd
}

/// Muestra un error de uso de clap en el idioma del usuario y termina (con
/// el código 2 de clap). La ayuda y la versión salen tal cual.
fn usage_error(e: clap::Error) -> ! {
    use clap::error::{ContextKind, ErrorKind};
    if matches!(
        e.kind(),
        ErrorKind::DisplayHelp
            | ErrorKind::DisplayVersion
            | ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
    ) || i18n::get() == Lang::En
    {
        e.exit()
    }
    let ctx = |k: ContextKind| e.get(k).map(|v| util::clean_text(&v.to_string()));
    let x = ctx(ContextKind::InvalidArg)
        .or_else(|| ctx(ContextKind::InvalidSubcommand))
        .unwrap_or_default();
    let msg = match e.kind() {
        ErrorKind::InvalidSubcommand => tf!(
            "comando desconocido «{x}»",
            "unknown command «{x}»",
            "comando desconhecido «{x}»"
        ),
        ErrorKind::UnknownArgument if !x.starts_with('-') => tf!(
            "sobra el argumento «{x}» (si una ruta tiene espacios, ponla entre comillas)",
            "unexpected extra argument «{x}» (put paths with spaces in quotes)",
            "argumento a mais «{x}» (se um caminho tiver espaços, coloque-o entre aspas)"
        ),
        ErrorKind::UnknownArgument => tf!(
            "opción desconocida «{x}»",
            "unknown option «{x}»",
            "opção desconhecida «{x}»"
        ),
        ErrorKind::MissingRequiredArgument => tf!(
            "falta un dato obligatorio: {x}",
            "a required value is missing: {x}",
            "falta um dado obrigatório: {x}"
        ),
        ErrorKind::InvalidValue | ErrorKind::ValueValidation => tf!(
            "valor no válido para {x}",
            "invalid value for {x}",
            "valor inválido para {x}"
        ),
        ErrorKind::MissingSubcommand => t!(
            "falta el comando",
            "a command is missing",
            "falta o comando"
        )
        .into(),
        ErrorKind::ArgumentConflict => tf!(
            "{x} no se puede usar junto con otra opción indicada",
            "{x} cannot be used with another given option",
            "{x} não pode ser usado junto com outra opção indicada"
        ),
        _ => e.exit(),
    };
    eprintln!("{} {msg}", term::red("Error:"));
    let suggestion =
        ctx(ContextKind::SuggestedSubcommand).or_else(|| ctx(ContextKind::SuggestedArg));
    if let Some(sug) = suggestion.map(|s| s.replace(", ", "» / «")) {
        eprintln!(
            "{}",
            tf!(
                "¿Quisiste decir «{sug}»?",
                "Did you mean «{sug}»?",
                "Você quis dizer «{sug}»?"
            )
        );
    }
    eprintln!(
        "{}",
        t!(
            "Usa «hardware-guard --help» para ver los comandos y opciones.",
            "Use «hardware-guard --help» to see the commands and options.",
            "Use «hardware-guard --help» para ver os comandos e opções."
        )
    );
    std::process::exit(2)
}

/// Busca `--idioma`/`--lang` antes de que clap lea los argumentos, para que
/// la propia ayuda salga en ese idioma.
fn language_from_args() -> Option<Lang> {
    let args: Vec<String> = std::env::args().collect();
    for (i, a) in args.iter().enumerate() {
        for flag in ["--idioma", "--lang"] {
            if let Some(v) = a.strip_prefix(&format!("{flag}=")) {
                return Lang::parse(v);
            }
            if a == flag {
                return args.get(i + 1).and_then(|v| Lang::parse(v));
            }
        }
    }
    None
}

fn main() -> ExitCode {
    i18n::set(language_from_args().unwrap_or_else(i18n::detect));
    let matches = match localized_command().try_get_matches() {
        Ok(m) => m,
        Err(e) => usage_error(e),
    };
    let cli = match Cli::from_arg_matches(&matches) {
        Ok(c) => c,
        Err(e) => e.exit(),
    };
    if let Some(l) = cli.idioma.as_deref() {
        match Lang::parse(l) {
            Some(l) => i18n::set(l),
            None => {
                eprintln!(
                    "{} {}",
                    term::red("Error:"),
                    tf!(
                        "idioma «{l}» no disponible; usa es, en o pt",
                        "language «{l}» is not available; use es, en or pt",
                        "idioma «{l}» indisponível; use es, en ou pt"
                    )
                );
                return ExitCode::FAILURE;
            }
        }
    }
    let result = match cli.cmd {
        None => {
            interactive();
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Escanear {
            salida,
            respaldo,
            abrir,
        }) => cmd_scan(salida, respaldo.as_deref(), abrir),
        Some(Cmd::Comparar {
            antes,
            despues,
            codigo,
            codigo_despues,
            salida,
            abrir,
        }) => cmd_compare(
            &antes,
            despues.as_deref(),
            codigo.as_deref(),
            codigo_despues.as_deref(),
            salida,
            abrir,
        ),
        Some(Cmd::Verificar {
            archivo,
            codigo,
            codigo_despues,
        }) => cmd_verify(&archivo, codigo.as_deref(), codigo_despues.as_deref()),
        Some(Cmd::Info) => {
            cmd_info();
            Ok(ExitCode::SUCCESS)
        }
        Some(Cmd::Vigilar(v)) => cmd_watch(v),
    };
    match result {
        Ok(code) => code,
        Err(e) => {
            print_error(&e);
            ExitCode::FAILURE
        }
    }
}

fn print_error(e: &anyhow::Error) {
    eprintln!(
        "{} {}",
        term::red(t!("Error:", "Error:", "Erro:")),
        util::describe_error(e)
    );
}

// ---------- carpetas y archivos ----------

/// Guarda junto al ejecutable (ideal si se ejecuta desde una USB). Si esa
/// carpeta no se puede escribir o es la de compilación, usa la carpeta actual.
fn default_out_dir() -> PathBuf {
    if let Some(dir) = std::env::current_exe()
        .ok()
        .and_then(|e| e.parent().map(Path::to_path_buf))
    {
        let is_build_dir = dir.ends_with("target/debug") || dir.ends_with("target/release");
        let is_system_dir = dir == wcfg::Paths::system().exe.parent().unwrap_or(Path::new(""));
        if !is_build_dir && !is_system_dir && util::writable(&dir) {
            return dir;
        }
    }
    let cwd = std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."));
    if util::writable(&cwd) {
        return cwd;
    }
    std::env::var_os(if cfg!(windows) { "USERPROFILE" } else { "HOME" })
        .map(PathBuf::from)
        .unwrap_or(cwd)
}

/// Crea la carpeta de salida si no existe.
fn make_out_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| {
        let d = util::show_path(dir);
        tf!(
            "no se pudo crear la carpeta {d}",
            "could not create the folder {d}",
            "não foi possível criar a pasta {d}"
        )
    })
}

/// Abre un archivo con el programa predeterminado (el navegador, para HTML).
fn open_file(path: &Path) {
    use std::process::Stdio;
    let cmd = if cfg!(windows) {
        collector::command("rundll32").map(|mut c| {
            c.arg("url.dll,FileProtocolHandler");
            c
        })
    } else if cfg!(target_os = "macos") {
        collector::command("open")
    } else if collector::is_elevated() {
        // Abrir el navegador como root suele fallar; se abre como el usuario real.
        match std::env::var("SUDO_USER") {
            Ok(user) if !user.is_empty() && user != "root" => {
                collector::command("sudo").map(|mut c| {
                    c.args([
                        "-u",
                        &user,
                        "--preserve-env=DISPLAY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR,DBUS_SESSION_BUS_ADDRESS",
                        "--",
                    ]);
                    c.arg(util::system_program("xdg-open").unwrap_or_else(|| "xdg-open".into()));
                    c
                })
            }
            _ => None,
        }
    } else {
        collector::command("xdg-open")
    };
    if let Some(mut c) = cmd {
        let _ = c
            .arg(path)
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn();
    }
}

fn timestamp() -> String {
    chrono::Local::now().format("%Y%m%d-%H%M%S").to_string()
}

fn file_name(p: &Path) -> String {
    util::clean_text(&p.file_name().unwrap_or_default().to_string_lossy())
}

// ---------- escanear ----------

struct Scan {
    snap: Snapshot,
    record: String,
    json: PathBuf,
    html: PathBuf,
    code: String,
}

/// Escanea y guarda el registro (.json) y su reporte (.html, que también
/// contiene el registro). `prefix` es "escaneo" para el registro "antes" y
/// "despues" para el escaneo hecho al comparar.
fn scan_and_save(out_dir: &Path, prefix: &str) -> Result<Scan> {
    println!(
        "{}",
        term::dim(t!(
            "Escaneando hardware...",
            "Scanning hardware...",
            "Fazendo a varredura do hardware..."
        ))
    );
    let snap = collector::collect()?;
    make_out_dir(out_dir)?;
    let (record, code) = snapshot::seal(&snap)?;
    let json = snapshot::save_sealed(out_dir, &snapshot::file_stem(&snap, prefix), &record)?;
    let payload = Payload::Scan(ScanData {
        version: TOOL_VERSION.into(),
        idioma: i18n::get(),
        zona: evidence::local_offset(),
        archivo: file_name(&json),
        registro: record.clone(),
    })
    .to_bytes();
    let stem = json
        .file_stem()
        .unwrap_or_default()
        .to_string_lossy()
        .to_string();
    let html_path = html::save(out_dir, &stem, &html::render_scan(&payload)?)?;
    Ok(Scan {
        snap,
        record,
        json,
        html: html_path,
        code,
    })
}

fn print_scan_result(r: &Scan) {
    term::print_scan(&r.snap);
    term::print_code(&r.code);
    println!(
        "\n{} {}",
        t!(
            "Registro guardado en:",
            "Record saved to:",
            "Registro salvo em:"
        ),
        util::show_path(&r.json)
    );
    println!(
        "{} {}",
        t!("Reporte:", "Report:", "Relatório:"),
        util::show_path(&r.html)
    );
    println!(
        "{}",
        term::dim(t!(
            "Consejo: copia el registro a una USB o envíatelo por correo; no lo dejes solo en esta computadora.",
            "Tip: copy the record to a USB stick or email it to yourself; do not leave it only on this computer.",
            "Dica: copie o registro para um pendrive ou envie por e-mail para você; não o deixe só neste computador."
        ))
    );
}

fn cmd_scan(out: Option<PathBuf>, backup_dir: Option<&Path>, open: bool) -> Result<ExitCode> {
    let r = scan_and_save(&out.unwrap_or_else(default_out_dir), "escaneo")?;
    print_scan_result(&r);
    if open {
        open_file(&r.html);
    }
    if let Some(dir) = backup_dir {
        save_backup(&r.html, dir)?;
    }
    Ok(ExitCode::SUCCESS)
}

/// Copia el reporte y dice dónde quedó.
fn save_backup(report: &Path, dir: &Path) -> Result<()> {
    let copy = util::show_path(&backup::copy(report, dir)?);
    println!(
        "{} {}",
        term::green("[OK]"),
        tf!(
            "Respaldo guardado: {copy}",
            "Backup saved: {copy}",
            "Backup salvo: {copy}"
        )
    );
    println!("{}", backup::advice());
    Ok(())
}

/// Ofrece guardar el reporte fuera del equipo justo después de escanear, que es
/// cuando el usuario lo tiene presente.
fn backup_menu(report: &Path) {
    println!(
        "\n{}\n{}",
        term::bold(t!(
            "RESPALDA EL REPORTE FUERA DE ESTE EQUIPO",
            "BACK UP THE REPORT OUTSIDE THIS COMPUTER",
            "FAÇA BACKUP DO RELATÓRIO FORA DESTE COMPUTADOR"
        )),
        t!(
            "Con ese archivo .html y la foto del código podrás comparar al recogerlo.",
            "With that .html file and the photo of the code you can compare when you pick it up.",
            "Com esse arquivo .html e a foto do código você poderá comparar ao buscá-lo."
        )
    );
    loop {
        let drives = backup::drives();
        if let Some(d) = drives.iter().find(|d| backup::is_on(report, d)) {
            let d = util::show_path(&d.path);
            println!(
                "{} {}\n{}",
                term::green("[OK]"),
                tf!(
                    "Ya está guardado en la unidad {d}.",
                    "It is already saved on the drive {d}.",
                    "Já está salvo na unidade {d}."
                ),
                backup::advice()
            );
            return;
        }
        for (i, d) in drives.iter().enumerate() {
            let (n, path) = (i + 1, util::show_path(&d.path));
            let name = if d.label.is_empty() { &path } else { &d.label };
            println!(
                "  {}",
                tf!(
                    "{n}) Copiar a la unidad «{name}» ({path})",
                    "{n}) Copy to the drive «{name}» ({path})",
                    "{n}) Copiar para a unidade «{name}» ({path})"
                )
            );
        }
        if drives.is_empty() {
            println!(
                "  {}",
                t!(
                    "1) Buscar de nuevo (conecta antes una memoria USB)",
                    "1) Search again (plug in a USB stick first)",
                    "1) Procurar de novo (conecte antes um pendrive)"
                )
            );
        }
        let mail = drives.len().max(1) + 1;
        println!(
            "  {}\n  {}",
            tf!(
                "{mail}) Abrir la carpeta, para adjuntarlo a un correo",
                "{mail}) Open the folder, to attach it to an email",
                "{mail}) Abrir a pasta, para anexá-lo a um e-mail"
            ),
            t!("0) Ahora no", "0) Not now", "0) Agora não")
        );
        let choice = ask(t!(
            "\nElige una opción: ",
            "\nChoose an option: ",
            "\nEscolha uma opção: "
        ));
        match choice.as_deref().map(str::parse::<usize>) {
            Some(Ok(n)) if (1..=drives.len()).contains(&n) => {
                match save_backup(report, &drives[n - 1].path) {
                    Ok(()) => return,
                    Err(e) => print_error(&e), // se puede elegir otra unidad
                }
            }
            Some(Ok(1)) => {}
            Some(Ok(n)) if n == mail => {
                open_file(report.parent().unwrap_or(Path::new(".")));
                let name = file_name(report);
                println!(
                    "{}",
                    tf!(
                        "Adjunta este archivo a un correo para ti: {name}",
                        "Attach this file to an email to yourself: {name}",
                        "Anexe este arquivo a um e-mail para você: {name}"
                    )
                );
                return;
            }
            _ => return,
        }
    }
}

// ---------- comparar y verificar ----------

fn validate_code_arg(c: Option<&str>) -> Result<Option<String>> {
    match c.map(str::trim).filter(|c| !c.is_empty()) {
        None => Ok(None),
        Some(c) if snapshot::is_valid_code(c) => Ok(Some(snapshot::normalize_code(c))),
        Some(c) => {
            let c = util::clean_text(c);
            bail!(tf!(
                "el código {c:?} no tiene el formato XXXX-XXXX-XXXX-XXXX",
                "the code {c:?} does not have the format XXXX-XXXX-XXXX-XXXX",
                "o código {c:?} não tem o formato XXXX-XXXX-XXXX-XXXX"
            ))
        }
    }
}

/// Texto del registro de un archivo (.json o reporte .html de escaneo).
fn read_record(path: &Path) -> Result<String> {
    let shown = util::show_path(path);
    let data = util::read_limited(path).map_err(|e| {
        let e = util::describe_io(&e);
        anyhow::anyhow!(tf!(
            "no se pudo leer {shown}: {e}",
            "could not read {shown}: {e}",
            "não foi possível ler {shown}: {e}"
        ))
    })?;
    let text = snapshot::record_text(&data)?;
    snapshot::parse(&text)?; // falla aquí, con un mensaje claro, si está dañado
    Ok(text)
}

fn run_comparison(
    before_path: &Path,
    after_path: Option<&Path>,
    user_code: Option<String>,
    after_code: Option<String>,
    out_dir: &Path,
) -> Result<(Report, PathBuf)> {
    let antes = read_record(before_path)?;
    let (despues, live) = match after_path {
        Some(p) => (read_record(p)?, false),
        None => {
            let r = scan_and_save(out_dir, "despues")?;
            println!(
                "{} {}",
                t!(
                    "Escaneo actual guardado en:",
                    "Current scan saved to:",
                    "Varredura atual salva em:"
                ),
                util::show_path(&r.json)
            );
            (r.record, true)
        }
    };
    use chrono::SubsecRound;
    let payload = Payload::Comparison(ComparisonData {
        version: TOOL_VERSION.into(),
        idioma: i18n::get(),
        zona: evidence::local_offset(),
        generado: chrono::Utc::now().trunc_subsecs(0),
        antes,
        despues,
        codigo_antes: user_code,
        codigo_despues: after_code,
        despues_en_vivo: live,
    })
    .to_bytes();
    let (page, ev) = html::render_comparison(&payload)?;
    make_out_dir(out_dir)?;
    let html_path = html::save(out_dir, &format!("comparacion-{}", timestamp()), &page)?;
    term::print_comparison(&ev.report);
    println!();
    for (k, v) in &ev.rows {
        println!("{k}: {v}");
    }
    println!(
        "\n{} {}",
        t!(
            "Reporte detallado:",
            "Detailed report:",
            "Relatório detalhado:"
        ),
        util::show_path(&html_path)
    );
    Ok((ev.report, html_path))
}

fn cmd_compare(
    before: &Path,
    after: Option<&Path>,
    code: Option<&str>,
    after_code: Option<&str>,
    out: Option<PathBuf>,
    open: bool,
) -> Result<ExitCode> {
    let code = validate_code_arg(code)?;
    let after_code = validate_code_arg(after_code)?;
    let (rep, html_path) = run_comparison(
        before,
        after,
        code,
        after_code,
        &out.unwrap_or_else(default_out_dir),
    )?;
    if open {
        open_file(&html_path);
    }
    Ok(if rep.severity >= Severity::Critical {
        ExitCode::from(EXIT_CRITICAL)
    } else {
        ExitCode::SUCCESS
    })
}

/// Verifica un registro .json o un reporte .html. Devuelve "auténtico" solo
/// si todo cuadra: el reporte no fue editado y cada registro que contiene
/// coincide con un código del usuario, también el "después" en vivo.
fn cmd_verify(path: &Path, code: Option<&str>, after_code: Option<&str>) -> Result<ExitCode> {
    let code = validate_code_arg(code)?;
    let after_code = validate_code_arg(after_code)?;
    let data = util::read_limited(path).map_err(|e| {
        let shown = util::show_path(path);
        let e = util::describe_io(&e);
        anyhow::anyhow!(tf!(
            "no se pudo leer {shown}: {e}",
            "could not read {shown}: {e}",
            "não foi possível ler {shown}: {e}"
        ))
    })?;
    let ok = |s: &str| println!("{} {s}", term::green("[OK]"));
    let bad = |s: &str| println!("{} {s}", term::red("[X] "));
    let warn = |s: &str| println!("{} {s}", term::yellow("[!] "));
    let mut authentic = true;

    // Un registro sin verificar o alterado nunca da un resultado "auténtico".
    let show_check = |c: &snapshot::Integrity, label: &str, authentic: &mut bool| {
        let text = format!("{label}{}", c.text);
        if c.verified {
            ok(&text);
        } else {
            *authentic = false;
            if c.severity == Severity::Critical {
                bad(&text)
            } else {
                warn(&text)
            }
        }
    };
    let only_comparisons = || {
        anyhow::anyhow!(t!(
            "--codigo-despues solo sirve para reportes de comparación; para este archivo usa --codigo",
            "--after-code only works with comparison reports; use --code for this file",
            "--codigo-despues só serve para relatórios de comparação; para este arquivo use --codigo"
        ))
    };

    if !snapshot::is_html(&data) {
        if after_code.is_some() {
            return Err(only_comparisons());
        }
        let l = snapshot::parse(&data)?;
        show_check(&snapshot::check(&l, code.as_deref()), "", &mut authentic);
    } else {
        let v = html::verify(&data, code.as_deref(), after_code.as_deref())?;
        if after_code.is_some() && matches!(v.content, html::Content::Scan(_)) {
            return Err(only_comparisons());
        }
        match v.untouched {
            Some(true) => ok(t!(
                "El reporte no fue editado: es exactamente el que genera Hardware Guard con los datos que contiene.",
                "The report was not edited: it is exactly what Hardware Guard generates from the data it contains.",
                "O relatório não foi editado: é exatamente o que o Hardware Guard gera com os dados que contém."
            )),
            Some(false) => {
                authentic = false;
                bad(t!(
                    "El reporte fue EDITADO: lo que muestra no coincide con los datos que contiene. No confíes en lo que dice.",
                    "The report was EDITED: what it shows does not match the data it contains. Do not trust what it says.",
                    "O relatório foi EDITADO: o que ele mostra não coincide com os dados que contém. Não confie no que ele diz."
                ))
            }
            None => {
                authentic = false;
                let (theirs, ours) = (&v.version, TOOL_VERSION);
                warn(&tf!(
                    "El reporte se generó con la versión {theirs} y esta es la {ours}: no se puede comprobar si fue editado. Usa la misma versión para verificarlo.",
                    "The report was generated with version {theirs} and this is {ours}: it cannot be checked for edits. Use the same version to verify it.",
                    "O relatório foi gerado com a versão {theirs} e esta é a {ours}: não dá para conferir se foi editado. Use a mesma versão para verificá-lo."
                ))
            }
        }
        match v.content {
            html::Content::Scan(l) => {
                show_check(&snapshot::check(&l, code.as_deref()), "", &mut authentic)
            }
            html::Content::Comparison { eval, generated } => {
                let label = t!("Registro «antes»", "«Before» record", "Registro «antes»");
                show_check(&eval.before_check, &format!("{label}: "), &mut authentic);
                let label = t!("Registro «después»", "«After» record", "Registro «depois»");
                let label = format!("{label}: ");
                let (code_after, when) = (&eval.after.code, term::local(&generated));
                if let Some(c) = &eval.after_check {
                    show_check(c, &label, &mut authentic);
                } else if after_code.is_some() {
                    // Escaneo en vivo del que el usuario sí anotó el código.
                    let c = snapshot::check(&eval.after, after_code.as_deref());
                    show_check(&c, &label, &mut authentic);
                } else {
                    // "En vivo" lo dice el propio reporte, y quien lo fabrica
                    // también puede escribirlo: sin código no se confirma nada.
                    authentic = false;
                    warn(&tf!(
                        "Registro «después»: SIN CONFIRMAR. El reporte dice que fue un escaneo en vivo del {when} (código {code_after}), pero eso solo lo sabes tú. Si hiciste la comparación, usa --codigo-despues con el código que anotaste entonces.",
                        "«After» record: NOT CONFIRMED. The report says it was a live scan from {when} (code {code_after}), but only you know that. If you made the comparison, use --after-code with the code you wrote down then.",
                        "Registro «depois»: SEM CONFIRMAÇÃO. O relatório diz que foi uma varredura ao vivo de {when} (código {code_after}), mas só você sabe disso. Se você fez a comparação, use --codigo-despues com o código que anotou na hora."
                    ));
                }
                let r = &eval.report;
                println!(
                    "{} {} {}",
                    t!(
                        "Resultado del reporte:",
                        "Report result:",
                        "Resultado do relatório:"
                    ),
                    term::mark(r.severity),
                    term::by_severity(r.severity, &r.verdict())
                );
            }
        }
    }
    Ok(if authentic {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(EXIT_CRITICAL)
    })
}

/// Versión, ruta y huella del programa, para compararla con SHA256SUMS.
fn cmd_info() {
    let exe = std::env::current_exe()
        .map(|p| util::show_path(&p))
        .unwrap_or_default();
    let yes_no = |b: bool| {
        if b {
            t!("sí", "yes", "sim")
        } else {
            t!("no", "no", "não")
        }
    };
    println!("{TOOL_NAME} {TOOL_VERSION}");
    println!("{} {exe}", t!("Programa:", "Program:", "Programa:"));
    println!("SHA-256:  {}", util::self_sha256());
    println!(
        "{} {}/{}",
        t!("Sistema:", "System:", "Sistema:"),
        std::env::consts::OS,
        std::env::consts::ARCH
    );
    println!(
        "{} {}",
        t!("Administrador:", "Administrator:", "Administrador:"),
        yes_no(collector::is_elevated())
    );
    println!(
        "{} {}",
        t!("Idioma:", "Language:", "Idioma:"),
        i18n::get().native_name()
    );
    println!(
        "\n{}",
        term::dim(t!(
            "Compara la huella SHA-256 con el archivo SHA256SUMS de la versión publicada en GitHub: si no coincide, este no es el programa oficial.",
            "Compare the SHA-256 fingerprint with the SHA256SUMS file of the release published on GitHub: if it does not match, this is not the official program.",
            "Compare a impressão digital SHA-256 com o arquivo SHA256SUMS da versão publicada no GitHub: se não coincidir, este não é o programa oficial."
        ))
    );
}

// ---------- vigilancia ----------

/// Token indicado en una opción. Si el valor es `-` (o se omitió), lo pide sin
/// mostrarlo o, con la entrada redirigida, lee una línea. Escrito en el propio
/// comando también se acepta, pero se avisa de dónde queda a la vista.
fn token_from_arg(arg: Option<String>, flag: &str, question: &str) -> Result<Option<String>> {
    match arg {
        None => Ok(None),
        Some(v) if v == ASK => {
            // Primero los permisos: no tiene caso pedir un secreto para nada.
            watch::require_admin()?;
            Ok(Some(ask_secret(question).unwrap_or_default()))
        }
        Some(v) => {
            eprintln!(
                "{}",
                term::yellow(&tf!(
                    "Aviso: un token escrito en el comando queda en el historial de la terminal y en el registro de sudo. Mejor usa {flag} sin valor: el programa lo pide sin mostrarlo.",
                    "Warning: a token typed in the command stays in the terminal history and in sudo's log. Better use {flag} without a value: the program asks for it without showing it.",
                    "Aviso: um token escrito no comando fica no histórico do terminal e no registro do sudo. Melhor usar {flag} sem valor: o programa pede sem mostrá-lo."
                ))
            );
            Ok(Some(v))
        }
    }
}

/// Pide un secreto sin mostrarlo en pantalla. Si la entrada no es una terminal
/// (`... < token.txt`), lee una línea, para poder usarlo en scripts.
fn ask_secret(q: &str) -> Option<String> {
    if !io::stdin().is_terminal() {
        return read_secret_line(&mut io::stdin().lock());
    }
    let s = rpassword::prompt_password(q).ok()?;
    Some(s.trim().to_string())
}

fn read_secret_line(r: &mut impl BufRead) -> Option<String> {
    let mut s = String::new();
    // Ningún token es tan largo: evita leer sin fin un archivo equivocado.
    match r.take(4096).read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_string()),
    }
}

fn ntfy_token_question() -> &'static str {
    t!(
        "Token de ntfy (no se muestra al escribirlo): ",
        "ntfy token (not shown as you type): ",
        "Token do ntfy (não aparece ao digitar): "
    )
}

fn telegram_token_question() -> &'static str {
    t!(
        "Token del bot (no se muestra al escribirlo): ",
        "Bot token (not shown as you type): ",
        "Token do bot (não aparece ao digitar): "
    )
}

fn channels_from_args(a: InstallArgs) -> Result<watch::Channels> {
    let ntfy_token = token_from_arg(a.ntfy_token, "--ntfy-token", ntfy_token_question())?;
    let telegram_token = token_from_arg(
        a.telegram_token,
        "--telegram-token",
        telegram_token_question(),
    )?;
    let ntfy = match a.ntfy.as_deref() {
        Some(arg) => {
            let (servidor, tema) = wcfg::parse_ntfy(arg)?;
            Some(wcfg::Ntfy {
                servidor,
                tema,
                correo: a.correo.as_deref().map(wcfg::validate_email).transpose()?,
                token: ntfy_token
                    .as_deref()
                    .map(wcfg::validate_ntfy_token)
                    .transpose()?,
            })
        }
        None => None,
    };
    let telegram = match (telegram_token, a.telegram_chat) {
        (Some(tk), Some(c)) => Some(wcfg::Telegram {
            token: wcfg::validate_telegram_token(&tk)?,
            chat: wcfg::validate_telegram_chat(&c)?,
        }),
        _ => None,
    };
    if ntfy.is_none() && telegram.is_none() {
        bail!(t!(
            "elige al menos un canal de aviso: --ntfy (recomendado) o --telegram-token y --telegram-chat",
            "choose at least one alert channel: --ntfy (recommended) or --telegram-token and --telegram-chat",
            "escolha pelo menos um canal de aviso: --ntfy (recomendado) ou --telegram-token e --telegram-chat"
        ));
    }
    Ok(watch::Channels {
        ntfy,
        telegram,
        avisar_siempre: a.siempre,
        latido_diario: a.latido,
    })
}

fn print_install_done(code: &str, ch_ntfy: Option<(&str, &str)>) {
    println!(
        "\n{}",
        term::green(&term::bold(t!(
            "Vigilancia activada.",
            "Watch mode enabled.",
            "Vigilância ativada."
        )))
    );
    if let Some((server, topic)) = ch_ntfy {
        let topic_b = term::bold(topic);
        println!(
            "\n{}",
            tf!(
                "Para recibir los avisos en el celular:\n  1. Instala la app ntfy (Android o iPhone, gratis).\n  2. Toca \"+\" y suscríbete al tema:  {topic_b}",
                "To receive alerts on your phone:\n  1. Install the ntfy app (Android or iPhone, free).\n  2. Tap \"+\" and subscribe to the topic:  {topic_b}",
                "Para receber os avisos no celular:\n  1. Instale o app ntfy (Android ou iPhone, grátis).\n  2. Toque em \"+\" e assine o tópico:  {topic_b}"
            )
        );
        if server != wcfg::DEFAULT_NTFY {
            println!(
                "     {}",
                tf!(
                    "en el servidor {server}",
                    "on the server {server}",
                    "no servidor {server}"
                )
            );
        }
        println!(
            "     {}",
            tf!(
                "o abre {server}/{topic} en el navegador.",
                "or open {server}/{topic} in the browser.",
                "ou abra {server}/{topic} no navegador."
            )
        );
        println!(
            "{}",
            term::dim(t!(
                "  El tema funciona como una contraseña: no lo compartas.",
                "  The topic works like a password: do not share it.",
                "  O tópico funciona como uma senha: não o compartilhe."
            ))
        );
    }
    term::print_code(code);
    println!(
        "{}",
        t!(
            "Este es el código del registro base. Cada aviso lo incluye: si alguna vez\nllega un código distinto sin que tú hayas aceptado cambios, alguien lo alteró.",
            "This is the base record's code. Every alert includes it: if a different code\never arrives without you having accepted changes, someone altered it.",
            "Este é o código do registro base. Cada aviso o inclui: se algum dia chegar\num código diferente sem que você tenha aceitado mudanças, alguém o alterou."
        )
    );
}

fn cmd_watch(v: VigilarCmd) -> Result<ExitCode> {
    match v {
        VigilarCmd::Instalar(a) => {
            let ch = channels_from_args(a)?;
            let topic = ch
                .ntfy
                .as_ref()
                .map(|n| (n.servidor.clone(), n.tema.clone()));
            let code = watch::install(ch)?;
            print_install_done(&code, topic.as_ref().map(|(s, t)| (s.as_str(), t.as_str())));
        }
        VigilarCmd::Ejecutar => {
            if watch::run()? {
                return Ok(ExitCode::from(EXIT_CRITICAL));
            }
        }
        VigilarCmd::Estado => print!("{}", watch::status()?),
        VigilarCmd::Probar => {
            watch::test()?;
            println!(
                "{}",
                t!(
                    "Aviso de prueba enviado.",
                    "Test alert sent.",
                    "Aviso de teste enviado."
                )
            );
        }
        VigilarCmd::Aceptar => {
            let code = watch::accept()?;
            println!(
                "{}",
                t!(
                    "Nuevo registro base guardado.",
                    "New base record saved.",
                    "Novo registro base salvo."
                )
            );
            term::print_code(&code);
        }
        VigilarCmd::Desinstalar => {
            watch::uninstall()?;
            println!(
                "{}",
                t!(
                    "Vigilancia desactivada.",
                    "Watch mode disabled.",
                    "Vigilância desativada."
                )
            );
        }
    }
    Ok(ExitCode::SUCCESS)
}

// ---------- menú interactivo ----------

/// Hace una pregunta. None = fin de la entrada (Ctrl+D o ventana cerrada).
fn ask(q: &str) -> Option<String> {
    print!("{q}");
    let _ = io::stdout().flush();
    let mut s = String::new();
    match io::stdin().lock().read_line(&mut s) {
        Ok(0) | Err(_) => None,
        Ok(_) => Some(s.trim().to_string()),
    }
}

/// Pregunta de sí o no ("s"/"y" = sí; Enter = valor por defecto).
fn yes(q: &str, default: bool) -> bool {
    match ask(q).map(|s| s.to_lowercase()) {
        Some(s) if s.is_empty() => default,
        Some(s) => s.starts_with('s') || s.starts_with('y'),
        None => false,
    }
}

fn yn_default_no() -> &'static str {
    t!("[s/N]", "[y/N]", "[s/N]")
}

fn yn_default_yes() -> &'static str {
    t!("[S/n]", "[Y/n]", "[S/n]")
}

/// Archivos de la carpeta cuyo nombre empieza con alguno de los prefijos y
/// termina con alguna de las extensiones, el más reciente primero.
fn list_files(dir: &Path, prefixes: &[&str], exts: &[&str]) -> Vec<PathBuf> {
    let mut files: Vec<(std::time::SystemTime, PathBuf)> = std::fs::read_dir(dir)
        .map(|rd| {
            rd.flatten()
                .filter(|e| {
                    let n = e.file_name().to_string_lossy().to_string();
                    prefixes.iter().any(|p| n.starts_with(p)) && exts.iter().any(|x| n.ends_with(x))
                })
                .filter(|e| e.file_type().map(|t| t.is_file()).unwrap_or(false))
                .filter_map(|e| Some((e.metadata().ok()?.modified().ok()?, e.path())))
                .collect()
        })
        .unwrap_or_default();
    files.sort_by_key(|a| std::cmp::Reverse(a.0));
    files.into_iter().take(9).map(|(_, p)| p).collect()
}

fn ask_code(required: bool) -> Option<String> {
    let prompt = if required {
        t!(
            "Escribe el código de verificación que fotografiaste: ",
            "Type the verification code you photographed: ",
            "Digite o código de verificação que você fotografou: "
        )
    } else {
        t!(
            "Escribe el código de verificación que fotografiaste (Enter para omitir): ",
            "Type the verification code you photographed (Enter to skip): ",
            "Digite o código de verificação que você fotografou (Enter para pular): "
        )
    };
    for _ in 0..3 {
        let c = ask(prompt)?;
        if (c.is_empty() && !required) || snapshot::is_valid_code(&c) {
            return Some(c);
        }
        println!(
            "{}",
            term::yellow(t!(
                "Ese código no tiene el formato correcto: son 16 letras y números, como S176-4BHF-NYWF-BNWN.",
                "That code does not have the right format: 16 letters and digits, like S176-4BHF-NYWF-BNWN.",
                "Esse código não tem o formato correto: são 16 letras e números, como S176-4BHF-NYWF-BNWN."
            ))
        );
    }
    Some(String::new())
}

/// Lista archivos y deja elegir uno por número o escribir una ruta.
fn choose_file(dir: &Path, prefixes: &[&str], exts: &[&str], prompt: &str) -> Option<PathBuf> {
    let files = list_files(dir, prefixes, exts);
    let shown = util::show_path(dir);
    if files.is_empty() {
        println!(
            "\n{}",
            tf!(
                "No encontré archivos en {shown}",
                "No files found in {shown}",
                "Nenhum arquivo encontrado em {shown}"
            )
        );
    } else {
        println!(
            "\n{}",
            t!(
                "Archivos encontrados (el más reciente primero):",
                "Files found (most recent first):",
                "Arquivos encontrados (o mais recente primeiro):"
            )
        );
        for (i, f) in files.iter().enumerate() {
            println!("  {}) {}", i + 1, file_name(f));
        }
    }
    let choice = ask(prompt)?;
    let path = match choice.parse::<usize>() {
        _ if choice.is_empty() => files.first().cloned(),
        Ok(n) if (1..=files.len()).contains(&n) => Some(files[n - 1].clone()),
        _ => Some(PathBuf::from(
            choice.trim_matches(|c| c == '"' || c == '\'' || c == ' '),
        )),
    };
    match path {
        Some(p) if p.is_file() => Some(p),
        Some(p) if !p.as_os_str().is_empty() => {
            let shown = util::show_path(&p);
            println!(
                "{}",
                term::red(&tf!(
                    "No existe el archivo {shown}",
                    "The file {shown} does not exist",
                    "O arquivo {shown} não existe"
                ))
            );
            None
        }
        _ => {
            println!(
                "{}",
                t!(
                    "No se eligió ningún archivo.",
                    "No file was chosen.",
                    "Nenhum arquivo foi escolhido."
                )
            );
            None
        }
    }
}

/// Escapa un texto para meterlo entre comillas simples en PowerShell (allí
/// también las comillas tipográficas ‘ ’ ‚ ‛ cierran una cadena).
#[cfg_attr(not(windows), allow(dead_code))]
fn ps_quote(s: &str) -> String {
    let mut out = String::from("'");
    for c in s.chars() {
        if matches!(c, '\'' | '\u{2018}' | '\u{2019}' | '\u{201A}' | '\u{201B}') {
            out.push(c);
        }
        out.push(c);
    }
    out.push('\'');
    out
}

/// Vuelve a abrir el programa con permisos de administrador, en el mismo idioma.
fn relaunch_elevated() -> bool {
    let Ok(exe) = std::env::current_exe() else {
        return false;
    };
    let lang = i18n::get().code();
    if cfg!(windows) {
        // Start-Process -Verb RunAs muestra el aviso de Control de cuentas de Windows.
        let script = format!(
            "Start-Process -FilePath {} -ArgumentList '--idioma','{lang}' -Verb RunAs",
            ps_quote(&exe.to_string_lossy())
        );
        collector::command("powershell")
            .map(|mut c| {
                c.args(["-NoProfile", "-Command", &script])
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .unwrap_or(false)
    } else {
        collector::command("sudo")
            .map(|mut c| {
                c.arg("--preserve-env=DISPLAY,WAYLAND_DISPLAY,XDG_RUNTIME_DIR,DBUS_SESSION_BUS_ADDRESS,LANG,LC_ALL,LC_MESSAGES")
                    .arg("--")
                    .arg(&exe)
                    .args(["--idioma", lang])
                    .status()
                    .is_ok_and(|s| s.success())
            })
            .unwrap_or(false)
    }
}

fn watch_menu() -> Result<()> {
    if !collector::is_elevated() {
        println!(
            "{}",
            term::yellow(t!(
                "El modo vigilancia necesita permisos de administrador.",
                "Watch mode needs administrator rights.",
                "O modo vigilância precisa de permissões de administrador."
            ))
        );
        return Ok(());
    }
    if watch::is_installed() {
        println!("\n{}", watch::status()?);
        println!(
            "{}",
            t!(
                "  1) Enviar un aviso de prueba\n  2) Aceptar el hardware actual como nuevo registro base\n  3) Desactivar la vigilancia\n  0) Volver",
                "  1) Send a test alert\n  2) Accept the current hardware as the new base record\n  3) Disable watch mode\n  0) Back",
                "  1) Enviar um aviso de teste\n  2) Aceitar o hardware atual como novo registro base\n  3) Desativar a vigilância\n  0) Voltar"
            )
        );
        let choice = ask(t!(
            "\nElige una opción: ",
            "\nChoose an option: ",
            "\nEscolha uma opção: "
        ));
        match choice.as_deref() {
            Some("1") => {
                watch::test()?;
                println!("{}", t!("Aviso de prueba enviado.", "Test alert sent.", "Aviso de teste enviado."));
            }
            Some("2")
                if yes(
                    &format!(
                        "{} {}: ",
                        t!(
                            "¿Seguro? Solo hazlo si los cambios fueron una reparación que autorizaste",
                            "Sure? Only do this if the changes were a repair you authorized",
                            "Tem certeza? Só faça isso se as mudanças foram um reparo que você autorizou"
                        ),
                        yn_default_no()
                    ),
                    false,
                ) =>
            {
                let code = watch::accept()?;
                term::print_code(&code);
            }
            Some("3")
                if yes(
                    &format!(
                        "{} {}: ",
                        t!("¿Desactivar la vigilancia?", "Disable watch mode?", "Desativar a vigilância?"),
                        yn_default_no()
                    ),
                    false,
                ) =>
            {
                watch::uninstall()?;
                println!("{}", t!("Vigilancia desactivada.", "Watch mode disabled.", "Vigilância desativada."));
            }
            _ => {}
        }
        return Ok(());
    }

    println!(
        "\n{}",
        t!(
            "El modo vigilancia revisa el hardware en cada encendido y cada 6 horas,\ny te avisa al celular (y opcionalmente al correo) si alguna pieza cambia.\n\n¿Por dónde quieres recibir los avisos?\n  1) App ntfy en el celular (recomendado, gratis, sin cuenta)\n  2) Telegram\n  0) Volver",
            "Watch mode checks the hardware at every startup and every 6 hours,\nand alerts your phone (and optionally your email) if any part changes.\n\nWhere do you want to receive the alerts?\n  1) ntfy app on your phone (recommended, free, no account)\n  2) Telegram\n  0) Back",
            "O modo vigilância revisa o hardware a cada inicialização e a cada 6 horas,\ne avisa no celular (e opcionalmente no e-mail) se alguma peça mudar.\n\nPor onde você quer receber os avisos?\n  1) App ntfy no celular (recomendado, grátis, sem conta)\n  2) Telegram\n  0) Voltar"
        )
    );
    let (ntfy, telegram) = match ask(t!(
        "\nElige una opción: ",
        "\nChoose an option: ",
        "\nEscolha uma opção: "
    ))
    .as_deref()
    {
        Some("1") => {
            let correo = loop {
                let c = ask(t!(
                    "Correo para recibir también los avisos (Enter para omitir): ",
                    "Email to also receive the alerts (Enter to skip): ",
                    "E-mail para receber também os avisos (Enter para pular): "
                ))
                .unwrap_or_default();
                if c.is_empty() {
                    break None;
                }
                match wcfg::validate_email(&c) {
                    Ok(c) => break Some(c),
                    Err(e) => println!("{}", term::yellow(&e.to_string())),
                }
            };
            (
                Some(wcfg::Ntfy {
                    servidor: wcfg::DEFAULT_NTFY.into(),
                    tema: wcfg::random_topic()?,
                    correo,
                    token: None,
                }),
                None,
            )
        }
        Some("2") => {
            println!(
                "{}",
                t!(
                    "Crea un bot con @BotFather en Telegram y escribe aquí su token.",
                    "Create a bot with @BotFather on Telegram and type its token here.",
                    "Crie um bot com o @BotFather no Telegram e digite o token aqui."
                )
            );
            let token = wcfg::validate_telegram_token(
                &ask_secret(telegram_token_question()).unwrap_or_default(),
            )?;
            println!(
                "{}",
                t!(
                    "Envía cualquier mensaje a tu bot y busca tu número de chat (por ejemplo con @userinfobot).",
                    "Send any message to your bot and look up your chat number (for example with @userinfobot).",
                    "Envie qualquer mensagem ao seu bot e procure o número do seu chat (por exemplo com o @userinfobot)."
                )
            );
            let chat = wcfg::validate_telegram_chat(
                &ask(t!("Número de chat: ", "Chat number: ", "Número do chat: "))
                    .unwrap_or_default(),
            )?;
            (None, Some(wcfg::Telegram { token, chat }))
        }
        _ => return Ok(()),
    };
    let latido = yes(
        &format!(
            "{} {}: ",
            t!(
                "¿Enviar un aviso diario de «todo bien»? Si deja de llegar, sabrás que alguien apagó la vigilancia",
                "Send a daily «all good» alert? If it stops arriving, you will know someone disabled watch mode",
                "Enviar um aviso diário de «tudo bem»? Se parar de chegar, você saberá que alguém desligou a vigilância"
            ),
            yn_default_yes()
        ),
        true,
    );
    let topic = ntfy.as_ref().map(|n| (n.servidor.clone(), n.tema.clone()));
    let code = watch::install(watch::Channels {
        ntfy,
        telegram,
        avisar_siempre: false,
        latido_diario: latido,
    })?;
    print_install_done(&code, topic.as_ref().map(|(s, t)| (s.as_str(), t.as_str())));
    Ok(())
}

/// Lista los registros guardados con su fecha y su código.
fn show_records(out_dir: &Path) {
    let files = list_files(out_dir, &["escaneo-"], &[".json"]);
    if files.is_empty() {
        let d = util::show_path(out_dir);
        println!(
            "\n{}",
            tf!(
                "No hay registros en {d}",
                "There are no records in {d}",
                "Não há registros em {d}"
            )
        );
        return;
    }
    println!();
    for f in files {
        match snapshot::load(&f) {
            Ok(l) => {
                let s = &l.snapshot;
                let (when, n, code) = (term::local(&s.created), s.components.len(), &l.code);
                println!("  {}", term::bold(&file_name(&f)));
                println!(
                    "     {}",
                    tf!(
                        "{when} · {n} piezas · código del archivo {code}",
                        "{when} · {n} parts · file code {code}",
                        "{when} · {n} peças · código do arquivo {code}"
                    )
                );
                if !l.intact {
                    println!(
                        "     {}",
                        term::red(t!(
                            "¡El contenido no coincide con su huella interna: fue editado!",
                            "The content does not match its internal checksum: it was edited!",
                            "O conteúdo não coincide com sua impressão digital interna: foi editado!"
                        ))
                    );
                }
            }
            Err(e) => println!(
                "  {}  {}",
                file_name(&f),
                term::red(&util::describe_error(&e))
            ),
        }
    }
    println!(
        "\n{}",
        term::dim(t!(
            "Compara el código de cada archivo con el de tu foto: si no coincide, el registro no es el tuyo.",
            "Compare each file's code with the one in your photo: if it does not match, the record is not yours.",
            "Compare o código de cada arquivo com o da sua foto: se não coincidir, o registro não é o seu."
        ))
    );
}

fn show_help() {
    println!(
        "\n{}",
        t!(
            "CÓMO FUNCIONA
  1. ANTES de llevar la computadora al técnico: elige «Escanear». Se guarda
     un registro con todas las piezas y sus números de serie, y aparece un
     CÓDIGO DE VERIFICACIÓN. Tómale una foto con tu celular.
  2. Copia el registro (.json o el reporte .html) a una USB o a tu correo.
  3. AL RECOGERLA: elige «Comparar», escoge el registro y escribe el código
     de tu foto. El programa vuelve a escanear y te dice qué cambió.

CÓMO LEER EL RESULTADO
  [OK] sin cambios   [i] información   [!] revisar   [X] cambio importante
  «No se pudo comparar» significa que faltaron permisos o una herramienta:
  no es un «sin cambios». Ejecuta como administrador y vuelve a comparar.

QUÉ NO PUEDE HACER (sé honesto contigo mismo)
  · Si el técnico controla el sistema operativo, podría falsear lo que ve el
    programa. Para máxima seguridad, arranca desde una USB de Linux «live»
    con una copia de Hardware Guard descargada de GitHub, y haz desde ella
    los DOS escaneos: entre Windows y Linux la comparación es parcial.
  · Comprueba la huella del programa (opción «info») con el archivo
    SHA256SUMS publicado: así sabes que nadie reemplazó el programa.",
            "HOW IT WORKS
  1. BEFORE taking the computer to the technician: choose «Scan». A record is
     saved with every part and its serial number, and a VERIFICATION CODE
     appears. Take a photo of it with your phone.
  2. Copy the record (.json or the .html report) to a USB stick or your email.
  3. WHEN PICKING IT UP: choose «Compare», pick the record and type the code
     from your photo. The program scans again and tells you what changed.

HOW TO READ THE RESULT
  [OK] unchanged   [i] information   [!] review   [X] important change
  «Could not compare» means permissions or a tool were missing: it is not an
  «unchanged». Run as administrator and compare again.

WHAT IT CANNOT DO (be honest with yourself)
  · If the technician controls the operating system, they could fake what the
    program sees. For maximum security, boot a «live» Linux USB with a copy
    of Hardware Guard downloaded from GitHub, and run BOTH scans from it:
    between Windows and Linux the comparison is only partial.
  · Check the program's fingerprint (option «info») against the published
    SHA256SUMS file: that way you know nobody replaced the program.",
            "COMO FUNCIONA
  1. ANTES de levar o computador ao técnico: escolha «Varredura». Um registro
     é salvo com todas as peças e seus números de série, e aparece um CÓDIGO
     DE VERIFICAÇÃO. Tire uma foto dele com o celular.
  2. Copie o registro (.json ou o relatório .html) para um pendrive ou e-mail.
  3. AO BUSCÁ-LO: escolha «Comparar», escolha o registro e digite o código da
     sua foto. O programa faz a varredura de novo e diz o que mudou.

COMO LER O RESULTADO
  [OK] sem alterações   [i] informação   [!] revisar   [X] mudança importante
  «Não foi possível comparar» significa que faltaram permissões ou uma
  ferramenta: não é um «sem alterações». Execute como administrador e compare.

O QUE ELE NÃO PODE FAZER (seja honesto consigo mesmo)
  · Se o técnico controla o sistema operacional, ele poderia falsear o que o
    programa vê. Para segurança máxima, inicie um pendrive Linux «live» com
    uma cópia do Hardware Guard baixada do GitHub e faça nele as DUAS
    varreduras: entre Windows e Linux a comparação é só parcial.
  · Confira a impressão digital do programa (opção «info») com o arquivo
    SHA256SUMS publicado: assim você sabe que ninguém trocou o programa."
        )
    );
}

fn choose_language() {
    println!();
    for (i, l) in i18n::ALL.iter().enumerate() {
        println!("  {}) {}", i + 1, l.native_name());
    }
    if let Some(n) = ask("\n> ").and_then(|c| c.parse::<usize>().ok()) {
        if let Some(l) = i18n::ALL.get(n.wrapping_sub(1)) {
            i18n::set(*l);
        }
    }
}

/// Una acción del menú. Devuelve false si se cerró la entrada.
fn menu_action(choice: &str, out_dir: &Path, elevated: bool) -> Result<()> {
    match choice {
        "1" => {
            if !elevated
                && !yes(
                    &format!(
                        "{} {}: ",
                        t!(
                            "Sin permisos de administrador el registro será incompleto y más fácil de engañar. ¿Continuar igual?",
                            "Without administrator rights the record will be incomplete and easier to fool. Continue anyway?",
                            "Sem permissões de administrador o registro ficará incompleto e mais fácil de enganar. Continuar mesmo assim?"
                        ),
                        yn_default_no()
                    ),
                    false,
                )
            {
                return Ok(());
            }
            let r = scan_and_save(out_dir, "escaneo")?;
            print_scan_result(&r);
            open_file(&r.html);
            backup_menu(&r.html);
        }
        "2" => {
            let Some(path) = choose_file(
                out_dir,
                &["escaneo-"],
                &[".json", ".html"],
                t!(
                    "\nNúmero del registro «antes» (Enter = 1) o ruta de un archivo: ",
                    "\nNumber of the «before» record (Enter = 1) or a file path: ",
                    "\nNúmero do registro «antes» (Enter = 1) ou caminho de um arquivo: "
                ),
            ) else {
                return Ok(());
            };
            let code = ask_code(false).unwrap_or_default();
            if code.is_empty() {
                println!(
                    "{}",
                    term::yellow(t!(
                        "Sin el código no se puede comprobar que el registro sea el tuyo: el resultado será solo orientativo.",
                        "Without the code it cannot be confirmed that the record is yours: the result will only be indicative.",
                        "Sem o código não dá para confirmar que o registro é seu: o resultado será apenas indicativo."
                    ))
                );
            }
            let code = validate_code_arg(Some(&code))?;
            let (_, html_path) = run_comparison(&path, None, code, None, out_dir)?;
            open_file(&html_path);
        }
        "3" => {
            let Some(path) = choose_file(
                out_dir,
                &["escaneo-", "comparacion-"],
                &[".json", ".html"],
                t!(
                    "\nNúmero del archivo a verificar (Enter = 1) o ruta: ",
                    "\nNumber of the file to verify (Enter = 1) or a path: ",
                    "\nNúmero do arquivo a verificar (Enter = 1) ou caminho: "
                ),
            ) else {
                return Ok(());
            };
            let code = ask_code(true).unwrap_or_default();
            let _ = cmd_verify(
                &path,
                Some(&code).filter(|c| !c.is_empty()).map(String::as_str),
                None,
            )?;
        }
        "4" => watch_menu()?,
        "5" => show_records(out_dir),
        "6" => cmd_info(),
        "7" => show_help(),
        "8" => choose_language(),
        _ => {}
    }
    Ok(())
}

fn interactive() {
    let out_dir = default_out_dir();
    let elevated = collector::is_elevated();
    println!(
        "\n  {}\n  {}",
        term::bold(&format!("{TOOL_NAME} {TOOL_VERSION}")),
        t!(
            "Protege tu computadora cuando la lleves al servicio técnico",
            "Protect your computer when you take it to the repair shop",
            "Proteja seu computador quando levá-lo à assistência técnica"
        )
    );
    if !elevated {
        let hint = if cfg!(windows) {
            t!(
                "clic derecho > Ejecutar como administrador",
                "right-click > Run as administrator",
                "clique direito > Executar como administrador"
            )
        } else {
            "sudo"
        };
        println!(
            "  {}",
            term::yellow(&tf!(
                "Sin permisos de administrador: faltarán números de serie y horas de uso ({hint}).",
                "No administrator rights: serial numbers and usage hours will be missing ({hint}).",
                "Sem permissões de administrador: faltarão números de série e horas de uso ({hint})."
            ))
        );
        if yes(
            &format!(
                "  {} {}: ",
                t!(
                    "¿Abrir de nuevo con permisos de administrador?",
                    "Reopen with administrator rights?",
                    "Abrir de novo com permissões de administrador?"
                ),
                yn_default_yes()
            ),
            true,
        ) && relaunch_elevated()
        {
            return;
        }
    }
    loop {
        let admin = if elevated {
            term::green(t!("sí", "yes", "sim"))
        } else {
            term::yellow(t!("no", "no", "não"))
        };
        let d = util::show_path(&out_dir);
        println!(
            "\n  {} {admin}   {} {}\n  {} {d}",
            term::dim(t!("Administrador:", "Administrator:", "Administrador:")),
            term::dim(t!("Idioma:", "Language:", "Idioma:")),
            i18n::get().native_name(),
            term::dim(t!("Registros:", "Records:", "Registros:")),
        );
        println!(
            "\n{}",
            t!(
                "  1) Escanear ANTES de entregar la computadora\n  2) Comparar AL RECOGER la computadora\n  3) Verificar un registro o un reporte\n  4) Modo vigilancia: avisos al celular si cambia el hardware\n  5) Ver los registros guardados\n  6) Información del programa (huella SHA-256)\n  7) Ayuda: ¿cómo funciona?\n  8) Idioma / Language / Idioma\n  0) Salir",
                "  1) Scan BEFORE handing over the computer\n  2) Compare WHEN PICKING UP the computer\n  3) Verify a record or a report\n  4) Watch mode: phone alerts if the hardware changes\n  5) View saved records\n  6) Program information (SHA-256 fingerprint)\n  7) Help: how does it work?\n  8) Idioma / Language / Idioma\n  0) Exit",
                "  1) Varredura ANTES de entregar o computador\n  2) Comparar AO BUSCAR o computador\n  3) Verificar um registro ou relatório\n  4) Modo vigilância: avisos no celular se o hardware mudar\n  5) Ver os registros salvos\n  6) Informações do programa (impressão digital SHA-256)\n  7) Ajuda: como funciona?\n  8) Idioma / Language / Idioma\n  0) Sair"
            )
        );
        let Some(choice) = ask(t!(
            "\nElige una opción: ",
            "\nChoose an option: ",
            "\nEscolha uma opção: "
        )) else {
            return;
        };
        let choice = choice.to_lowercase();
        if matches!(choice.as_str(), "0" | "q" | "salir" | "exit" | "sair") {
            return;
        }
        if choice.is_empty() {
            continue;
        }
        if !matches!(
            choice.as_str(),
            "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8"
        ) {
            let choice = util::clean_text(&choice);
            println!(
                "{}",
                term::yellow(&tf!(
                    "«{choice}» no es una opción: escribe un número del 0 al 8.",
                    "«{choice}» is not an option: type a number from 0 to 8.",
                    "«{choice}» não é uma opção: digite um número de 0 a 8."
                ))
            );
            continue;
        }
        if let Err(e) = menu_action(&choice, &out_dir, elevated) {
            print_error(&e);
        }
        let pause = t!(
            "\nPresiona Enter para volver al menú...",
            "\nPress Enter to return to the menu...",
            "\nPressione Enter para voltar ao menu..."
        );
        if choice != "8" && ask(pause).is_none() {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cli_is_valid_in_every_language() {
        for l in i18n::ALL {
            i18n::with(l, || localized_command().debug_assert());
        }
    }

    #[test]
    fn secret_is_read_from_one_line() {
        let read = |s: &str| read_secret_line(&mut s.as_bytes());
        assert_eq!(read("tk_abc123\r\notra\n").as_deref(), Some("tk_abc123"));
        assert_eq!(read("tk_abc123").as_deref(), Some("tk_abc123"));
        assert_eq!(read(""), None);
        assert_eq!(read(&"a".repeat(1_000_000)).unwrap().len(), 4096);
    }

    #[test]
    fn token_option_can_omit_its_value() {
        let parse = |args: &[&str]| {
            let all = ["hardware-guard", "vigilar", "instalar"].iter().chain(args);
            match Cli::try_parse_from(all).unwrap().cmd {
                Some(Cmd::Vigilar(VigilarCmd::Instalar(a))) => a,
                _ => panic!(),
            }
        };
        for form in [
            &["--telegram-token", "--telegram-chat", "123"][..],
            &["--telegram-token", "-", "--telegram-chat", "123"],
        ] {
            let a = parse(form);
            assert_eq!(a.telegram_token.as_deref(), Some(ASK));
            assert_eq!(a.telegram_chat.as_deref(), Some("123"));
        }
        let a = parse(&["--ntfy", "--ntfy-token"]);
        assert_eq!(a.ntfy_token.as_deref(), Some(ASK));
    }

    #[test]
    fn powershell_quoting() {
        assert_eq!(ps_quote("C:\\a b\\x.exe"), "'C:\\a b\\x.exe'");
        assert_eq!(ps_quote("it's"), "'it''s'");
        assert_eq!(ps_quote("a\u{2019}b"), "'a\u{2019}\u{2019}b'");
    }
}
