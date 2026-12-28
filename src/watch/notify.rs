//! Envío de avisos por ntfy (app gratuita, también reenvía a correo) y Telegram.
//!
//! Seguridad de la conexión:
//! - Solo HTTPS (TLS 1.2/1.3 con certificados verificados contra las raíces
//!   de Mozilla incluidas en el programa). HTTP solo a la propia máquina, para pruebas.
//! - Sin redirecciones: un servidor no puede reenviar el token a otro sitio.
//! - Los mensajes se arman como JSON (sin concatenar texto en la URL).
//! - El token de Telegram nunca aparece en los mensajes de error.

use super::config::{Config, Ntfy, Telegram};
use crate::tf;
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

/// Solo una respuesta 2xx significa que el aviso se entregó. Las redirecciones
/// no se siguen y ureq no las trata como error: hay que comprobarlas aquí.
fn delivered<B>(resp: ureq::http::Response<B>) -> Result<()> {
    let status = resp.status();
    if !status.is_success() {
        bail!("HTTP {}", status.as_u16());
    }
    Ok(())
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
    req.send(body.to_string())
        .map_err(anyhow::Error::from)
        .and_then(delivered)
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
    agent(false)
        .post(&url)
        .header("Content-Type", "application/json")
        .send(body.to_string())
        .map_err(anyhow::Error::from)
        .and_then(delivered)
        // El error podría incluir la URL con el token: se oculta.
        .map_err(|e| anyhow!("Telegram: {}", e.to_string().replace(&t.token, "***")))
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
    fn plain_http_to_internet_is_refused() {
        let mut c = cfg("http://127.0.0.1:9");
        c.ntfy.as_mut().unwrap().servidor = "http://ntfy.sh".into();
        let err = send(&c, &msg()).unwrap_err().to_string();
        assert!(!err.is_empty());
    }
}
