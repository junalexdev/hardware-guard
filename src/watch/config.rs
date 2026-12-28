//! Configuración y estado del modo vigilancia, con validación estricta.
//!
//! La configuración vive en una carpeta que solo el administrador puede leer
//! y modificar (contiene el tema de ntfy o el token de Telegram, que funcionan
//! como contraseñas). Se valida al guardarla y también al leerla: si alguien
//! la editara a mano, un valor raro no llegaría a usarse.

use crate::i18n::Lang;
use crate::{t, tf};
use anyhow::{bail, Context, Result};
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

pub const CONFIG_VERSION: u32 = 1;
pub const DEFAULT_NTFY: &str = "https://ntfy.sh";

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Ntfy {
    /// URL del servidor, sin barra final (https://ntfy.sh o uno propio).
    pub servidor: String,
    /// Tema: funciona como contraseña, quien lo conoce puede leer los avisos.
    pub tema: String,
    /// Correo al que ntfy reenvía cada aviso (opcional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub correo: Option<String>,
    /// Token de acceso para servidores ntfy privados (opcional).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
}

/// Canal de Telegram (bot propio del usuario).
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Telegram {
    /// Token del bot (de @BotFather): funciona como contraseña.
    pub token: String,
    /// Chat que recibe los avisos (número o @canal).
    pub chat: String,
}

/// Configuración del modo vigilancia.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub version: u32,
    /// Nombre del equipo, para los títulos de los avisos.
    pub equipo: String,
    /// Código del registro base: si el archivo base cambia, ya no coincide.
    pub codigo_base: String,
    pub instalado: DateTime<Utc>,
    /// Avisar en cada revisión, no solo cuando hay cambios.
    #[serde(default)]
    pub avisar_siempre: bool,
    /// Enviar un aviso de "todo bien" una vez al día. Si deja de llegar,
    /// alguien apagó la vigilancia o el equipo (algo que el programa no
    /// puede avisar por sí mismo).
    #[serde(default)]
    pub latido_diario: bool,
    /// Idioma de los avisos (el servicio del sistema no conoce el idioma del usuario).
    #[serde(default)]
    pub idioma: Lang,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy: Option<Ntfy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<Telegram>,
}

/// Aviso que debe llegar al canal que había antes de reinstalar la vigilancia.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct OldChannelAlert {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ntfy: Option<Ntfy>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telegram: Option<Telegram>,
    /// Desde cuándo se intenta: un canal que ya no existe no se reintenta siempre.
    pub desde: DateTime<Utc>,
    pub mensaje: super::notify::Message,
}

/// Estado entre revisiones.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct State {
    #[serde(default)]
    pub ultima_revision: Option<DateTime<Utc>>,
    #[serde(default)]
    pub ultimo_resultado: String,
    /// Huella de los cambios del último aviso enviado (para no repetirlo).
    #[serde(default)]
    pub huella_aviso: String,
    /// Avisos que no se pudieron enviar (sin internet): se reintentan.
    #[serde(default)]
    pub pendientes: Vec<super::notify::Message>,
    /// Avisos pendientes para el canal anterior (al reinstalar).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canal_anterior: Vec<OldChannelAlert>,
    #[serde(default)]
    pub revisiones: u64,
    /// Último aviso que sirvió de aviso diario.
    #[serde(default)]
    pub ultimo_latido: Option<DateTime<Utc>>,
}

/// Rutas del modo vigilancia. Solo el administrador puede escribir en ellas.
pub struct Paths {
    /// Carpeta de datos (configuración, registro base, estado).
    pub dir: PathBuf,
    /// Copia protegida del programa que ejecuta el sistema.
    pub exe: PathBuf,
}

impl Paths {
    pub fn system() -> Paths {
        // En Windows los datos van dentro de "Program Files" y no en
        // "ProgramData": en ProgramData cualquier usuario puede crear carpetas,
        // así que alguien sin permisos podría crear "HardwareGuard" antes de la
        // instalación, quedar como dueño y luego editar el registro base.
        #[cfg(windows)]
        {
            let pf = std::env::var("ProgramFiles")
                .ok()
                .filter(|p| p.len() >= 3 && p.as_bytes()[1..3] == *b":\\")
                .unwrap_or_else(|| "C:\\Program Files".into());
            let app = PathBuf::from(pf).join("HardwareGuard");
            Paths {
                dir: app.join("datos"),
                exe: app.join("hardware-guard.exe"),
            }
        }
        #[cfg(not(windows))]
        {
            Paths {
                dir: PathBuf::from("/var/lib/hardware-guard"),
                exe: PathBuf::from("/usr/local/sbin/hardware-guard"),
            }
        }
    }
    pub fn config(&self) -> PathBuf {
        self.dir.join("config.json")
    }
    pub fn base(&self) -> PathBuf {
        self.dir.join("base.json")
    }
    pub fn state(&self) -> PathBuf {
        self.dir.join("estado.json")
    }
    fn lock_file(&self) -> PathBuf {
        self.dir.join("bloqueo")
    }
}

// ---------- validación ----------

fn charset(s: &str, extra: &str) -> bool {
    s.chars()
        .all(|c| c.is_ascii_alphanumeric() || extra.contains(c))
}

/// http:// a la propia máquina (solo para probar con un servidor local).
pub fn is_loopback(url: &str) -> bool {
    let Some(rest) = url.strip_prefix("http://") else {
        return false;
    };
    let host = if rest.starts_with('[') {
        rest.split_inclusive(']').next().unwrap_or("")
    } else {
        rest.split([':', '/']).next().unwrap_or("")
    };
    matches!(host, "127.0.0.1" | "localhost" | "[::1]")
}

/// Servidor ntfy: solo https (o http a la propia máquina, para pruebas).
pub fn validate_server(url: &str) -> Result<String> {
    let url = url.trim().trim_end_matches('/');
    let rest = url
        .strip_prefix("https://")
        .or_else(|| is_loopback(url).then(|| url.trim_start_matches("http://")))
        .with_context(|| {
            t!(
                "el servidor debe empezar con https:// (los avisos no deben viajar sin cifrar)",
                "the server must start with https:// (alerts must not travel unencrypted)",
                "o servidor deve começar com https:// (os avisos não devem viajar sem criptografia)"
            )
        })?;
    let host = rest.split('/').next().unwrap_or("");
    if host.is_empty() || host.contains('@') || !charset(rest, ".-_/:[]") || rest.len() > 200 {
        let url = crate::util::clean_text(url);
        bail!(tf!(
            "dirección de servidor no válida: {url}",
            "invalid server address: {url}",
            "endereço de servidor inválido: {url}"
        ));
    }
    Ok(url.to_string())
}

/// Tema de ntfy: en un servidor público es lo único que protege los avisos,
/// así que debe ser largo y difícil de adivinar.
pub fn validate_topic(t: &str) -> Result<String> {
    let t = t.trim();
    if t.len() < 16 || t.len() > 64 || !charset(t, "-_") {
        bail!(t!(
            "el tema de ntfy debe tener entre 16 y 64 letras, números, '-' o '_' (usa --ntfy sin valor para generar uno seguro)",
            "the ntfy topic must have 16 to 64 letters, digits, '-' or '_' (use --ntfy without a value to generate a secure one)",
            "o tópico do ntfy deve ter de 16 a 64 letras, números, '-' ou '_' (use --ntfy sem valor para gerar um seguro)"
        ));
    }
    Ok(t.to_string())
}

pub fn validate_email(e: &str) -> Result<String> {
    let e = e.trim();
    let ok = e.len() <= 254
        && e.matches('@').count() == 1
        && !e.starts_with('@')
        && e.rsplit('@')
            .next()
            .is_some_and(|d| d.contains('.') && !d.ends_with('.'))
        && e.chars().all(|c| c.is_ascii_graphic());
    if !ok {
        let e = crate::util::clean_text(e);
        bail!(tf!(
            "correo no válido: {e:?}",
            "invalid email: {e:?}",
            "e-mail inválido: {e:?}"
        ));
    }
    Ok(e.to_string())
}

pub fn validate_ntfy_token(t: &str) -> Result<String> {
    let t = t.trim();
    if t.len() < 8 || t.len() > 128 || !charset(t, "-_") {
        bail!(t!(
            "token de ntfy no válido",
            "invalid ntfy token",
            "token do ntfy inválido"
        ));
    }
    Ok(t.to_string())
}

pub fn validate_telegram_token(t: &str) -> Result<String> {
    let t = t.trim();
    let ok = t.split_once(':').is_some_and(|(id, key)| {
        !id.is_empty()
            && id.len() <= 20
            && id.chars().all(|c| c.is_ascii_digit())
            && key.len() >= 30
            && key.len() <= 64
            && charset(key, "-_")
    });
    if !ok {
        bail!(t!(
            "token de bot de Telegram no válido (tiene la forma 123456789:AA...)",
            "invalid Telegram bot token (it looks like 123456789:AA...)",
            "token de bot do Telegram inválido (tem a forma 123456789:AA...)"
        ));
    }
    Ok(t.to_string())
}

pub fn validate_telegram_chat(c: &str) -> Result<String> {
    let c = c.trim();
    let numeric = {
        let d = c.strip_prefix('-').unwrap_or(c);
        !d.is_empty() && d.len() <= 20 && d.chars().all(|x| x.is_ascii_digit())
    };
    let channel = c
        .strip_prefix('@')
        .is_some_and(|n| (5..=32).contains(&n.len()) && charset(n, "_"));
    if !numeric && !channel {
        bail!(t!(
            "chat de Telegram no válido (un número como 123456789 o un canal como @mi_canal)",
            "invalid Telegram chat (a number like 123456789 or a channel like @my_channel)",
            "chat do Telegram inválido (um número como 123456789 ou um canal como @meu_canal)"
        ));
    }
    Ok(c.to_string())
}

/// Interpreta `--ntfy`: "auto" (tema aleatorio en ntfy.sh), un tema, o la URL
/// completa del tema en otro servidor (https://ntfy.ejemplo.com/mi-tema).
pub fn parse_ntfy(arg: &str) -> Result<(String, String)> {
    let arg = arg.trim();
    if arg.is_empty() || arg.eq_ignore_ascii_case("auto") {
        return Ok((DEFAULT_NTFY.into(), random_topic()?));
    }
    if arg.contains("://") {
        let (server, topic) = arg
            .trim_end_matches('/')
            .rsplit_once('/')
            .with_context(missing_topic)?;
        if server.ends_with(':') || server.ends_with('/') {
            bail!(missing_topic());
        }
        return Ok((validate_server(server)?, validate_topic(topic)?));
    }
    Ok((DEFAULT_NTFY.into(), validate_topic(arg)?))
}

fn missing_topic() -> &'static str {
    t!(
        "falta el tema al final de la URL de ntfy",
        "the topic is missing at the end of the ntfy URL",
        "falta o tópico no final da URL do ntfy"
    )
}

/// Tema aleatorio de 24 caracteres (unos 124 bits): imposible de adivinar.
pub fn random_topic() -> Result<String> {
    const ALPHA: &[u8] = b"abcdefghijkmnpqrstuvwxyz23456789";
    let bytes = crate::util::random_bytes::<24>()?;
    let tail: String = bytes
        .iter()
        .map(|b| ALPHA[(*b & 31) as usize] as char)
        .collect();
    Ok(format!("hg-{tail}"))
}

impl Config {
    /// Comprueba todos los campos (también al leer el archivo, por si lo editaron).
    pub fn validate(&self) -> Result<()> {
        if self.version != CONFIG_VERSION {
            let v = self.version;
            bail!(tf!(
                "versión de configuración desconocida: {v}",
                "unknown configuration version: {v}",
                "versão de configuração desconhecida: {v}"
            ));
        }
        if !crate::snapshot::is_valid_code(&self.codigo_base) {
            bail!(t!(
                "el código base de la configuración no es válido",
                "the configuration's base code is not valid",
                "o código base da configuração não é válido"
            ));
        }
        if let Some(n) = &self.ntfy {
            validate_server(&n.servidor)?;
            validate_topic(&n.tema)?;
            if let Some(c) = &n.correo {
                validate_email(c)?;
            }
            if let Some(t) = &n.token {
                validate_ntfy_token(t)?;
            }
        }
        if let Some(t) = &self.telegram {
            validate_telegram_token(&t.token)?;
            validate_telegram_chat(&t.chat)?;
        }
        if self.ntfy.is_none() && self.telegram.is_none() {
            bail!(no_channel());
        }
        Ok(())
    }
}

/// Mensaje de error cuando no hay canales configurados.
pub fn no_channel() -> &'static str {
    t!(
        "no hay ningún canal de aviso configurado",
        "no alert channel is configured",
        "nenhum canal de aviso está configurado"
    )
}

// ---------- archivos protegidos ----------

/// En Unix, la carpeta y sus archivos deben ser de root y no accesibles por
/// otros usuarios: si no, alguien podría haber plantado un registro base falso.
pub fn check_secure(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let shown = crate::util::show_path(path);
        let m = std::fs::symlink_metadata(path).with_context(|| {
            tf!(
                "no existe {shown}",
                "{shown} does not exist",
                "{shown} não existe"
            )
        })?;
        if m.file_type().is_symlink() {
            bail!(tf!(
                "{shown} es un enlace simbólico: no es seguro",
                "{shown} is a symbolic link: it is not safe",
                "{shown} é um link simbólico: não é seguro"
            ));
        }
        // Las pruebas unitarias no se ejecutan como root.
        let owner_ok = m.uid() == 0 || cfg!(test);
        if !owner_ok || m.mode() & 0o077 != 0 {
            bail!(tf!(
                "{shown} no está protegido (debe ser de root y sin permisos para otros usuarios)",
                "{shown} is not protected (it must belong to root with no permissions for other users)",
                "{shown} não está protegido (deve pertencer ao root e sem permissões para outros usuários)"
            ));
        }
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

pub fn load_config(p: &Paths) -> Result<Config> {
    check_secure(&p.dir)?;
    check_secure(&p.config())?;
    let data = crate::util::read_limited(&p.config()).with_context(|| {
        t!(
            "no se pudo leer la configuración",
            "the configuration could not be read",
            "não foi possível ler a configuração"
        )
    })?;
    let cfg: Config = serde_json::from_str(&data).with_context(|| {
        t!(
            "la configuración está dañada",
            "the configuration is damaged",
            "a configuração está danificada"
        )
    })?;
    cfg.validate()?;
    Ok(cfg)
}

pub fn save_config(p: &Paths, cfg: &Config) -> Result<()> {
    cfg.validate()?;
    crate::util::write_private(&p.config(), serde_json::to_string_pretty(cfg)?.as_bytes())
        .with_context(|| {
            t!(
                "no se pudo guardar la configuración",
                "the configuration could not be saved",
                "não foi possível salvar a configuração"
            )
        })
}

/// Estado guardado. Si no se puede leer, la vigilancia sigue con uno vacío
/// (dejar de vigilar sería peor), pero lo dice en el registro del sistema: con
/// él se pierden los avisos pendientes, y puede ser una señal de manipulación.
pub fn load_state(p: &Paths) -> State {
    read_state(p).unwrap_or_else(|e| {
        let e = crate::util::describe_error(&e);
        eprintln!(
            "{}",
            tf!(
                "No se pudo leer el estado de la vigilancia y se empieza de cero; los avisos que estuvieran pendientes se pierden: {e}",
                "The watch mode state could not be read, so it starts from scratch; any pending alerts are lost: {e}",
                "Não foi possível ler o estado da vigilância e ele começa do zero; os avisos pendentes se perdem: {e}"
            )
        );
        State::default()
    })
}

/// El estado, o uno vacío si todavía no existe.
fn read_state(p: &Paths) -> Result<State> {
    let path = p.state();
    if matches!(std::fs::symlink_metadata(&path), Err(e) if e.kind() == std::io::ErrorKind::NotFound)
    {
        return Ok(State::default());
    }
    check_secure(&path)?;
    Ok(serde_json::from_str(&crate::util::read_limited(&path)?)?)
}

pub fn save_state(p: &Paths, s: &State) -> Result<()> {
    crate::util::write_private(&p.state(), serde_json::to_string_pretty(s)?.as_bytes())
        .with_context(|| {
            t!(
                "no se pudo guardar el estado",
                "the state could not be saved",
                "não foi possível salvar o estado"
            )
        })
}

/// Cuánto se espera a que otra operación de la vigilancia termine (un escaneo
/// tarda segundos; los avisos se envían sin el candado).
const LOCK_WAIT: Duration = Duration::from_secs(120);

/// Candado de la carpeta de la vigilancia: se libera al soltarlo, y también si
/// el programa se cierra de golpe (lo gestiona el sistema operativo).
#[must_use = "el candado se libera al soltarlo"]
pub struct Lock(#[allow(dead_code)] std::fs::File);

/// Reserva la carpeta de la vigilancia. Una revisión automática puede coincidir
/// con `aceptar` o con una reinstalación: sin candado, una pisaría el estado de
/// la otra, o la revisión leería el registro base nuevo con el código anterior
/// y avisaría de una manipulación que no hubo.
///
/// No se debe pedir dos veces a la vez, ni tenerlo mientras se envían avisos:
/// los reintentos pueden durar varios minutos.
pub fn lock(p: &Paths) -> Result<Lock> {
    lock_within(p, LOCK_WAIT)
}

fn lock_within(p: &Paths, max_wait: Duration) -> Result<Lock> {
    let failed = || {
        t!(
            "no se pudo reservar la carpeta de la vigilancia",
            "the watch mode folder could not be reserved",
            "não foi possível reservar a pasta da vigilância"
        )
    };
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create(true).truncate(false);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    // En una carpeta mal protegida, otro usuario podría haber puesto un enlace
    // con el nombre del candado. Con la carpeta ya comprobada, nadie más que el
    // administrador puede cambiarlo entre esta revisión y la apertura.
    let path = p.lock_file();
    check_secure(&p.dir)?;
    if std::fs::symlink_metadata(&path).is_ok() {
        check_secure(&path)?;
    }
    let f = opts.open(&path).with_context(failed)?;
    let start = Instant::now();
    loop {
        match f.try_lock() {
            Ok(()) => return Ok(Lock(f)),
            Err(std::fs::TryLockError::WouldBlock) if start.elapsed() < max_wait => {
                std::thread::sleep(Duration::from_millis(100));
            }
            Err(std::fs::TryLockError::WouldBlock) => bail!(t!(
                "hay otra revisión u operación de la vigilancia en curso: espera a que termine y vuelve a intentarlo",
                "another watch mode check or operation is in progress: wait for it to finish and try again",
                "há outra revisão ou operação da vigilância em andamento: espere que termine e tente de novo"
            )),
            Err(std::fs::TryLockError::Error(e)) => return Err(e).with_context(failed),
        }
    }
}

/// Candado al reinstalar, antes de leer la configuración anterior. `None` si no
/// hay vigilancia o su carpeta perdió la protección: en ese caso reinstalar es
/// justo lo que la repara, y no debe fallar por ello.
pub fn lock_existing(p: &Paths) -> Result<Option<Lock>> {
    if !p.config().exists() || check_secure(&p.dir).is_err() {
        return Ok(None);
    }
    lock(p).map(Some)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn set_mode(path: &Path, mode: u32) {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }
        #[cfg(not(unix))]
        let _ = (path, mode);
    }

    /// Carpeta temporal protegida, como la de la vigilancia.
    fn temp_paths(name: &str) -> Paths {
        let dir = std::env::temp_dir().join(format!("hg-conf-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        set_mode(&dir, 0o700);
        Paths {
            exe: dir.join("hardware-guard"),
            dir,
        }
    }

    #[test]
    fn only_one_operation_at_a_time() {
        let p = temp_paths("candado");
        let first = lock(&p).unwrap();
        let e = lock_within(&p, Duration::ZERO).err().unwrap();
        assert!(e.to_string().contains("en curso"), "{e}");
        // Quien espera entra en cuanto se libera.
        let h = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(300));
            drop(first);
        });
        drop(lock_within(&p, Duration::from_secs(20)).unwrap());
        h.join().unwrap();
        std::fs::remove_dir_all(&p.dir).unwrap();
    }

    /// ATAQUE: un enlace con el nombre del candado, para que el programa abra o
    /// cree como administrador un archivo elegido por otro.
    #[cfg(unix)]
    #[test]
    fn lock_does_not_follow_links() {
        let p = temp_paths("enlace");
        let target = p.dir.join("victima");
        std::os::unix::fs::symlink(&target, p.lock_file()).unwrap();
        assert!(lock(&p).is_err());
        assert!(!target.exists(), "no se crea nada a través del enlace");
        std::fs::remove_file(p.lock_file()).unwrap();
        std::fs::write(p.config(), "{}").unwrap();
        assert!(lock_existing(&p).unwrap().is_some());
        // Carpeta sin protección: no se usa, pero se puede reinstalar.
        set_mode(&p.dir, 0o777);
        assert!(lock(&p).is_err());
        assert!(lock_existing(&p).unwrap().is_none());
        std::fs::remove_dir_all(&p.dir).unwrap();
    }

    #[test]
    fn damaged_state_is_reported_not_silently_ignored() {
        let p = temp_paths("estado");
        // Que todavía no exista es lo normal.
        assert_eq!(read_state(&p).unwrap(), State::default());
        let st = State {
            revisiones: 7,
            ..State::default()
        };
        save_state(&p, &st).unwrap();
        assert_eq!(read_state(&p).unwrap(), st);
        crate::util::write_private(&p.state(), b"{\"revisiones\": 7").unwrap();
        assert!(read_state(&p).is_err());
        assert_eq!(load_state(&p), State::default());
        // Legible por otros usuarios: no se confía en él, y se dice.
        save_state(&p, &st).unwrap();
        set_mode(&p.state(), 0o644);
        assert_eq!(read_state(&p).is_err(), cfg!(unix));
        std::fs::remove_dir_all(&p.dir).unwrap();
    }

    #[test]
    fn ntfy_parsing() {
        let (s, t) = parse_ntfy("auto").unwrap();
        assert_eq!(s, DEFAULT_NTFY);
        assert!(t.starts_with("hg-") && t.len() == 27);
        assert_ne!(t, parse_ntfy("auto").unwrap().1);
        let (s, t) = parse_ntfy("https://ntfy.ejemplo.com/mi-tema-secreto-123").unwrap();
        assert_eq!(
            (s.as_str(), t.as_str()),
            ("https://ntfy.ejemplo.com", "mi-tema-secreto-123")
        );
        assert!(parse_ntfy("corto").is_err(), "tema adivinable");
        assert!(
            parse_ntfy("http://ntfy.ejemplo.com/mi-tema-secreto-123").is_err(),
            "sin cifrar"
        );
        assert!(parse_ntfy("https://user@evil.com/mi-tema-secreto-123").is_err());
        assert!(parse_ntfy("https://ntfy.sh/").is_err());
        assert!(
            parse_ntfy("http://127.0.0.1:8080/mi-tema-secreto-123").is_ok(),
            "pruebas locales"
        );
    }

    #[test]
    fn email_and_telegram() {
        assert!(validate_email("ana@ejemplo.com").is_ok());
        for bad in [
            "ana",
            "@x.com",
            "a@b",
            "a b@c.com",
            "a@b.com\nBcc: x@y.com",
            "a@@b.com",
        ] {
            assert!(validate_email(bad).is_err(), "{bad:?}");
        }
        assert!(validate_telegram_token("123456789:AAEhBP0av28hwZ2zTZ0XEX6VL2BXj1kGpWE").is_ok());
        assert!(validate_telegram_token("123:corto").is_err());
        assert!(validate_telegram_token("abc:AAEhBP0av28hwZ2zTZ0XEX6VL2BXj1kGpWE").is_err());
        assert!(validate_telegram_chat("-1001234567890").is_ok());
        assert!(validate_telegram_chat("@mi_canal").is_ok());
        assert!(validate_telegram_chat("hola; rm").is_err());
    }

    #[test]
    fn config_rejects_unknown_fields() {
        let bad = r#"{"version":1,"equipo":"pc","codigo_base":"AAAA-BBBB-CCCC-DDDD","instalado":"2026-12-19T00:00:00Z","ntfy":{"servidor":"https://ntfy.sh","tema":"hg-abcdefghijkmnpqrstuvwxyz","extra":1}}"#;
        assert!(serde_json::from_str::<Config>(bad).is_err());
    }
}
