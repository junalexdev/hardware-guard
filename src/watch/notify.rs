//! Envío de avisos por ntfy (app gratuita, también reenvía a correo) y Telegram.
//!
//! Seguridad de la conexión:
//! - Solo HTTPS (TLS 1.2/1.3 con certificados verificados contra las raíces
//!   de Mozilla incluidas en el programa). HTTP solo a la propia máquina, para pruebas.
//! - Sin redirecciones: un servidor no puede reenviar el token a otro sitio.
//! - Los mensajes se arman como JSON (sin concatenar texto en la URL).
//! - El token de Telegram nunca aparece en los mensajes de error.

use super::config::{Config, Ntfy, Telegram};
use crate::{t, tf};
use anyhow::{anyhow, bail, Result};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::sync::Once;
use std::time::Duration;

/// Un aviso listo para enviar. Nunca incluye números de serie: si alguien
/// conoce el canal, no obtiene datos que sirvan para falsificar piezas.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Message {
    pub titulo: String,
    pub texto: String,
    /// 1 (mínima) a 5 (urgente), como en ntfy.
    pub prioridad: u8,
    pub etiquetas: Vec<String>,
}

/// Cliente HTTP con las protecciones de arriba. `allow_http` solo se activa
/// para servidores en la propia máquina (127.0.0.1, localhost, [::1]).
fn agent(allow_http: bool) -> ureq::Agent {
    static CRYPTO: Once = Once::new();
    CRYPTO.call_once(|| {
        // ring: TLS 1.2/1.3 estándar sin dependencias de compilación pesadas.
        // (rustls lo marca como obsoleto solo porque no ofrece cifrado post-cuántico.)
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(20)))
        .https_only(!allow_http)
        // Sin redirecciones: un servidor no puede reenviar el token a otro sitio.
        .max_redirects(0)
        .user_agent(concat!("hardware-guard/", env!("CARGO_PKG_VERSION")))
        .build()
        .into()
}

/// Servicio al que se envía un aviso: el mismo código HTTP no significa lo
/// mismo en los dos.
#[derive(Clone, Copy, PartialEq)]
enum Service {
    Ntfy,
    Telegram,
}

/// Comprueba la respuesta del servicio y explica el error en el idioma activo.
/// Solo una respuesta 2xx significa que el aviso se entregó: las redirecciones
/// no se siguen y ureq no las trata como error.
fn check_response<B>(
    service: Service,
    result: Result<ureq::http::Response<B>, ureq::Error>,
) -> Result<(), String> {
    match result {
        Ok(r) if r.status().is_success() => Ok(()),
        Ok(r) => Err(describe_status(service, r.status().as_u16())),
        Err(ureq::Error::StatusCode(code)) => Err(describe_status(service, code)),
        Err(e) => Err(describe_network(&e)),
    }
}

/// Explica un código HTTP de error. Siempre incluye el número.
fn describe_status(service: Service, code: u16) -> String {
    let why = match (service, code) {
        (Service::Telegram, 401 | 404) => t!(
            "el token del bot no es válido",
            "the bot token is not valid",
            "o token do bot não é válido"
        ),
        (Service::Telegram, 400) => t!(
            "Telegram rechazó el aviso: revisa el número de chat",
            "Telegram rejected the alert: check the chat number",
            "o Telegram recusou o aviso: confira o número do chat"
        ),
        (Service::Telegram, 403) => t!(
            "el bot no puede escribir en ese chat: envíale antes un mensaje o desbloquéalo",
            "the bot cannot write to that chat: send it a message first or unblock it",
            "o bot não pode escrever nesse chat: envie antes uma mensagem a ele ou desbloqueie-o"
        ),
        (Service::Ntfy, 401 | 403) => t!(
            "el servidor no permite publicar en ese tema: revisa el token",
            "the server does not allow publishing to that topic: check the token",
            "o servidor não permite publicar nesse tópico: confira o token"
        ),
        (_, 300..=399) => t!(
            "el servidor redirige a otra dirección: revisa la URL",
            "the server redirects to another address: check the URL",
            "o servidor redireciona para outro endereço: confira a URL"
        ),
        (_, 429) => t!(
            "demasiados avisos en poco tiempo",
            "too many alerts in a short time",
            "avisos demais em pouco tempo"
        ),
        (_, 500..=599) => t!(
            "el servidor tiene un problema",
            "the server has a problem",
            "o servidor está com um problema"
        ),
        _ => t!(
            "el servidor rechazó el aviso",
            "the server rejected the alert",
            "o servidor recusou o aviso"
        ),
    };
    format!("{why} (HTTP {code})")
}

fn timed_out() -> &'static str {
    t!(
        "el servidor no respondió a tiempo",
        "the server did not respond in time",
        "o servidor não respondeu a tempo"
    )
}

fn host_not_found() -> &'static str {
    t!(
        "no se encontró el servidor: puede que no haya internet",
        "the server was not found: there may be no internet connection",
        "o servidor não foi encontrado: talvez não haja internet"
    )
}

/// Explica un error de conexión. Lo que no se reconoce se muestra con su
/// detalle técnico: ocultarlo dejaría sin pistas.
fn describe_network(e: &ureq::Error) -> String {
    use ureq::Error as E;
    match e {
        E::Io(e) => describe_connection(e),
        E::Rustls(e) => describe_tls(e),
        E::Timeout(_) => timed_out().into(),
        E::HostNotFound => host_not_found().into(),
        E::ConnectionFailed => connection_failed().into(),
        E::RequireHttpsOnly(_) => t!(
            "la dirección no usa https",
            "the address does not use https",
            "o endereço não usa https"
        )
        .into(),
        other => unknown(other),
    }
}

fn connection_failed() -> &'static str {
    t!(
        "no se pudo conectar con el servidor",
        "could not connect to the server",
        "não foi possível conectar ao servidor"
    )
}

fn unknown(e: &dyn std::fmt::Display) -> String {
    let e = crate::util::clean_text(&e.to_string());
    tf!(
        "error de red ({e})",
        "network error ({e})",
        "erro de rede ({e})"
    )
}

fn describe_connection(e: &std::io::Error) -> String {
    use std::io::ErrorKind as K;
    // Un certificado rechazado llega envuelto en un error de lectura.
    if let Some(tls) = e
        .get_ref()
        .and_then(|inner| inner.downcast_ref::<rustls::Error>())
    {
        return describe_tls(tls);
    }
    // "Red o equipo inalcanzable" no tiene ErrorKind en la versión mínima de
    // Rust (1.80): se reconoce por su código en cada sistema.
    let unreachable: &[i32] = if cfg!(windows) {
        &[10051, 10065]
    } else if cfg!(target_os = "macos") {
        &[51, 65]
    } else {
        &[101, 113]
    };
    if e.raw_os_error().is_some_and(|c| unreachable.contains(&c)) {
        return t!(
            "no hay conexión de red",
            "there is no network connection",
            "não há conexão de rede"
        )
        .into();
    }
    match e.kind() {
        K::ConnectionRefused => t!(
            "el servidor rechazó la conexión",
            "the server refused the connection",
            "o servidor recusou a conexão"
        )
        .into(),
        K::ConnectionReset | K::ConnectionAborted | K::BrokenPipe | K::UnexpectedEof => t!(
            "la conexión se cortó",
            "the connection was interrupted",
            "a conexão foi interrompida"
        )
        .into(),
        K::TimedOut | K::WouldBlock => timed_out().into(),
        // Rust no da un tipo propio al fallo de DNS: en Unix usa este texto
        // fijo y en Windows, los códigos de Winsock.
        _ if e.to_string().starts_with("failed to lookup address")
            || (cfg!(windows)
                && e.raw_os_error()
                    .is_some_and(|c| (11001..=11004).contains(&c))) =>
        {
            host_not_found().into()
        }
        _ => unknown(e),
    }
}

/// Explica un fallo de la conexión segura.
fn describe_tls(e: &rustls::Error) -> String {
    use rustls::CertificateError as C;
    match e {
        rustls::Error::InvalidCertificate(
            C::Expired | C::ExpiredContext { .. } | C::NotValidYet | C::NotValidYetContext { .. },
        ) => t!(
            "el certificado del servidor no vale en esta fecha: revisa la fecha y la hora del equipo",
            "the server's certificate is not valid on this date: check the computer's date and time",
            "o certificado do servidor não vale nesta data: confira a data e a hora do computador"
        )
        .into(),
        rustls::Error::InvalidCertificate(_) => t!(
            "el certificado del servidor no es de confianza: algo podría estar interceptando la conexión",
            "the server's certificate is not trusted: something may be intercepting the connection",
            "o certificado do servidor não é confiável: algo pode estar interceptando a conexão"
        )
        .into(),
        other => {
            let other = crate::util::clean_text(&other.to_string());
            tf!(
                "falló la conexión segura ({other})",
                "the secure connection failed ({other})",
                "a conexão segura falhou ({other})"
            )
        }
    }
}

/// Envía un aviso por ntfy: JSON a la raíz del servidor (el tema va en el cuerpo).
fn send_ntfy(n: &Ntfy, m: &Message) -> Result<()> {
    let mut body = json!({
        "topic": n.tema,
        "title": m.titulo,
        "message": m.texto,
        "priority": m.prioridad.clamp(1, 5),
        "tags": m.etiquetas,
    });
    if let Some(c) = n.correo.as_deref().filter(|c| !c.is_empty()) {
        body["email"] = json!(c);
    }
    let mut req = agent(super::config::is_loopback(&n.servidor))
        .post(&n.servidor)
        .header("Content-Type", "application/json");
    if let Some(t) = n.token.as_deref().filter(|t| !t.is_empty()) {
        req = req.header("Authorization", &format!("Bearer {t}"));
    }
    check_response(Service::Ntfy, req.send(body.to_string()))
        .map_err(|e| anyhow!("ntfy ({}): {e}", n.servidor))
}

/// Envía un aviso por Telegram con el bot del usuario.
fn send_telegram(t: &Telegram, m: &Message) -> Result<()> {
    let url = format!("https://api.telegram.org/bot{}/sendMessage", t.token);
    let body = json!({
        "chat_id": t.chat,
        "text": format!("{}\n\n{}", m.titulo, m.texto),
        "disable_web_page_preview": true,
    });
    let sent = agent(false)
        .post(&url)
        .header("Content-Type", "application/json")
        .send(body.to_string());
    check_response(Service::Telegram, sent)
        // El detalle técnico de un error podría incluir la URL con el token: se oculta.
        .map_err(|e| anyhow!("Telegram: {}", e.replace(&t.token, "***")))
}

/// Envía el aviso por todos los canales configurados. Basta con que llegue
/// por uno; los errores de los demás se informan.
pub fn send(cfg: &Config, m: &Message) -> Result<Vec<String>> {
    let mut ok = false;
    let mut errors = Vec::new();
    if let Some(n) = &cfg.ntfy {
        match send_ntfy(n, m) {
            Ok(()) => ok = true,
            Err(e) => errors.push(e.to_string()),
        }
    }
    if let Some(t) = &cfg.telegram {
        match send_telegram(t, m) {
            Ok(()) => ok = true,
            Err(e) => errors.push(e.to_string()),
        }
    }
    if ok {
        Ok(errors)
    } else if errors.is_empty() {
        bail!(super::config::no_channel())
    } else {
        bail!("{}", errors.join("; "))
    }
}

/// Envía con reintentos (al encender, la red puede tardar en conectarse).
pub fn send_with_retry(cfg: &Config, m: &Message, max_wait: Duration) -> Result<Vec<String>> {
    let start = std::time::Instant::now();
    let mut delay = Duration::from_secs(5);
    loop {
        match send(cfg, m) {
            Ok(w) => return Ok(w),
            Err(e) if start.elapsed() + delay > max_wait => return Err(e),
            Err(e) => {
                let secs = delay.as_secs();
                eprintln!(
                    "{}",
                    tf!(
                        "No se pudo enviar el aviso ({e}); reintento en {secs}s",
                        "The alert could not be sent ({e}); retrying in {secs}s",
                        "Não foi possível enviar o aviso ({e}); nova tentativa em {secs}s"
                    )
                );
                std::thread::sleep(delay);
                delay = (delay * 2).min(Duration::from_secs(60));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::watch::config::{Config, Ntfy, CONFIG_VERSION};
    use std::io::{Read, Write};
    use std::net::TcpListener;

    /// Servidor HTTP local que guarda la petición recibida y responde `status`.
    fn server(status: u16) -> (String, std::thread::JoinHandle<String>) {
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        let h = std::thread::spawn(move || {
            let (mut s, _) = l.accept().unwrap();
            s.set_read_timeout(Some(Duration::from_secs(5))).unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                let n = s.read(&mut chunk).unwrap_or(0);
                buf.extend_from_slice(&chunk[..n]);
                let text = String::from_utf8_lossy(&buf);
                if let Some((head, body)) = text.split_once("\r\n\r\n") {
                    let len = head
                        .lines()
                        .find_map(|l| {
                            l.to_lowercase()
                                .strip_prefix("content-length:")
                                .map(|v| v.trim().parse::<usize>().unwrap())
                        })
                        .unwrap_or(0);
                    if body.len() >= len {
                        break;
                    }
                }
                if n == 0 {
                    break;
                }
            }
            let _ = write!(
                s,
                "HTTP/1.1 {status} X\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
            );
            String::from_utf8_lossy(&buf).into_owned()
        });
        (url, h)
    }

    fn cfg(url: &str) -> Config {
        Config {
            version: CONFIG_VERSION,
            equipo: "pc".into(),
            codigo_base: "AAAA-BBBB-CCCC-DDDD".into(),
            instalado: chrono::Utc::now(),
            avisar_siempre: false,
            latido_diario: false,
            idioma: crate::i18n::Lang::Es,
            ntfy: Some(Ntfy {
                servidor: url.into(),
                tema: "hg-tema-de-prueba-123456".into(),
                correo: Some("ana@ejemplo.com".into()),
                token: Some("tk_secreto123".into()),
            }),
            telegram: None,
        }
    }

    fn msg() -> Message {
        Message {
            titulo: "Cambios de hardware en pc".into(),
            texto: "• Memoria RAM: cambió".into(),
            prioridad: 9,
            etiquetas: vec!["warning".into()],
        }
    }

    #[test]
    fn sends_ntfy_json() {
        let (url, h) = server(200);
        send(&cfg(&url), &msg()).unwrap();
        let req = h.join().unwrap();
        assert!(req.starts_with("POST / HTTP/1.1"));
        assert!(
            req.contains("authorization: Bearer tk_secreto123")
                || req.contains("Authorization: Bearer tk_secreto123")
        );
        let body: serde_json::Value =
            serde_json::from_str(req.split("\r\n\r\n").nth(1).unwrap()).unwrap();
        assert_eq!(body["topic"], "hg-tema-de-prueba-123456");
        assert_eq!(body["email"], "ana@ejemplo.com");
        assert_eq!(body["priority"], 5, "la prioridad se limita a 1-5");
        assert_eq!(body["message"], "• Memoria RAM: cambió");
    }

    #[test]
    fn server_error_is_reported() {
        let (url, h) = server(500);
        assert!(send(&cfg(&url), &msg()).is_err());
        h.join().unwrap();
    }

    #[test]
    fn redirect_is_not_a_delivery() {
        let (url, h) = server(302);
        let e = send(&cfg(&url), &msg()).unwrap_err().to_string();
        assert!(e.contains("302"), "{e}");
        h.join().unwrap();
    }

    #[test]
    fn refused_connection_is_explained_in_every_language() {
        use crate::i18n::{with, Lang};
        // Se reserva un puerto y se suelta: nadie escucha en él.
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let url = format!("http://127.0.0.1:{}", l.local_addr().unwrap().port());
        drop(l);
        for (lang, text) in [
            (Lang::Es, "el servidor rechazó la conexión"),
            (Lang::En, "the server refused the connection"),
            (Lang::Pt, "o servidor recusou a conexão"),
        ] {
            let e = with(lang, || send(&cfg(&url), &msg()).unwrap_err().to_string());
            assert_eq!(e, format!("ntfy ({url}): {text}"));
        }
    }

    #[test]
    fn http_codes_are_explained_per_service() {
        let (url, h) = server(403);
        let e = send(&cfg(&url), &msg()).unwrap_err().to_string();
        assert!(e.contains("revisa el token (HTTP 403)"), "{e}");
        h.join().unwrap();
        assert!(describe_status(Service::Telegram, 403).contains("desbloquéalo"));
        assert!(describe_status(Service::Telegram, 404).contains("token del bot"));
        assert!(describe_status(Service::Ntfy, 404).contains("(HTTP 404)"));
        assert!(describe_status(Service::Ntfy, 503).contains("tiene un problema"));
    }

    #[test]
    fn connection_problems_are_explained() {
        use rustls::CertificateError as C;
        use std::io::{Error as Io, ErrorKind as K};
        let cert = |c| Io::new(K::InvalidData, rustls::Error::InvalidCertificate(c));
        let dns = "failed to lookup address information: Temporary failure in name resolution";
        for (e, text) in [
            (cert(C::Expired), "revisa la fecha"),
            (cert(C::UnknownIssuer), "no es de confianza"),
            (Io::from(K::UnexpectedEof), "se cortó"),
            (Io::from(K::TimedOut), "a tiempo"),
            (Io::other(dns), "no haya internet"),
            // Lo desconocido conserva el detalle técnico.
            (Io::other("algo raro"), "error de red (algo raro)"),
        ] {
            let got = describe_network(&ureq::Error::Io(e));
            assert!(got.contains(text), "{got}");
        }
        assert!(describe_network(&ureq::Error::HostNotFound).contains("no haya internet"));
    }

    #[test]
    fn plain_http_to_internet_is_refused() {
        let mut c = cfg("http://127.0.0.1:9");
        c.ntfy.as_mut().unwrap().servidor = "http://ntfy.sh".into();
        let err = send(&c, &msg()).unwrap_err().to_string();
        assert!(err.contains("https"), "{err}");
    }
}
