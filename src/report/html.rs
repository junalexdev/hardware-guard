//! Reportes HTML autocontenidos (se abren en cualquier navegador, sin internet).
//!
//! Los reportes son **deterministas**: se generan solo a partir de los datos
//! que llevan dentro (ver [`super::evidence`]), sin leer la hora actual ni la
//! configuración del equipo. Por eso se pueden volver a generar para
//! comprobar, byte por byte, que nadie los editó.
//!
//! Seguridad: todo texto que viene del hardware o de un archivo pasa por
//! [`esc`], y una política CSP impide ejecutar cualquier script que no sea el
//! del botón de imprimir, aunque algún texto lograra colarse en el HTML.

use super::evidence::{self, ComparisonData, Payload, ScanData};
use super::{evaluate, format_time, Evaluated};
use crate::compare::{label_for, Status};
use crate::i18n::{self, display_value};
use crate::model::{Component, Snapshot, TOOL_NAME, TOOL_VERSION};
use crate::snapshot::{self, Loaded};
use crate::{t, tf};
use anyhow::{bail, Context, Result};
use chrono::FixedOffset;
use std::fmt::Write as _;
use std::path::Path;

/// Escapa texto para insertarlo en HTML (contenido o atributos).
pub fn esc(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            c => out.push(c),
        }
    }
    out
}

/// Texto escapado, o una raya si está vacío.
fn or_dash(s: &str) -> String {
    if s.is_empty() {
        "—".into()
    } else {
        esc(s)
    }
}

const CSS: &str = r#"
:root{--bg:#f6f7f9;--card:#fff;--ink:#1d2330;--mute:#667085;--line:#e4e7ec;--ok:#12805c;--info:#2f6fd6;--warn:#b26b00;--crit:#c4320a}
@media (prefers-color-scheme:dark){:root{--bg:#0f1218;--card:#171b23;--ink:#e6e8ec;--mute:#98a2b3;--line:#2a303b;--ok:#3ccf91;--info:#6ea2ff;--warn:#f0a940;--crit:#ff6b4a}}
*{box-sizing:border-box}body{margin:0;font:15px/1.5 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;background:var(--bg);color:var(--ink)}
main{max-width:960px;margin:0 auto;padding:32px 20px 64px}
h1{font-size:24px;margin:0 0 4px}h2{font-size:17px;margin:28px 0 10px}
.meta{color:var(--mute);font-size:14px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:16px 18px;margin:10px 0}
.code{text-align:center;padding:28px 18px;border:2px dashed var(--ink)}
.code .value{font:700 clamp(28px,6vw,46px)/1.2 ui-monospace,Consolas,monospace;letter-spacing:.06em;margin:8px 0;user-select:all}
.code p{margin:4px 0;color:var(--mute)}
table{width:100%;border-collapse:collapse}td,th{text-align:left;padding:6px 8px;border-top:1px solid var(--line);vertical-align:top}
th{color:var(--mute);font-weight:600;font-size:13px}
.k{color:var(--mute);width:38%}.mono{font-family:ui-monospace,Consolas,monospace;font-size:13px;word-break:break-all}
.row{display:flex;gap:12px;align-items:baseline;flex-wrap:wrap}.row .t{font-weight:600;flex:1;min-width:200px}
.badge{display:inline-block;padding:2px 10px;border-radius:999px;font-size:12px;font-weight:700;color:#fff;background:var(--mute)}
.ok .badge{background:var(--ok)}.info .badge{background:var(--info)}.warn .badge{background:var(--warn)}.crit .badge{background:var(--crit)}
.card.info{border-left:5px solid var(--info)}.card.warn{border-left:5px solid var(--warn)}.card.crit{border-left:5px solid var(--crit)}
.verdict{font-size:20px;font-weight:700;padding:20px}
.verdict.ok,.verdict.info{color:var(--ok)}.verdict.warn{color:var(--warn)}.verdict.crit{color:var(--crit)}
.note{color:var(--mute);font-size:14px;margin:6px 0 0}
.warns li{margin:4px 0}ol li{margin:6px 0}
.toolbar{float:right}.toolbar button{font:inherit;padding:6px 14px;border-radius:8px;border:1px solid var(--line);background:var(--card);color:var(--ink);cursor:pointer}
footer{margin-top:40px;color:var(--mute);font-size:12px}
@media print{:root{--bg:#fff;--card:#fff;--ink:#000}.toolbar{display:none}.card{break-inside:avoid}}
"#;

/// Único script del reporte: el botón de imprimir.
const SCRIPT: &str =
    "document.getElementById('imprimir').addEventListener('click',function(){window.print()});";

/// Política de seguridad: el reporte no puede cargar nada de internet ni
/// ejecutar otro script que no sea el de imprimir (identificado por su hash).
fn csp() -> String {
    use sha2::{Digest, Sha256};
    let hash = crate::util::base64(&Sha256::digest(SCRIPT.as_bytes()));
    format!(
        "default-src 'none'; style-src 'unsafe-inline'; img-src data:; script-src 'sha256-{hash}'; base-uri 'none'; form-action 'none'"
    )
}

/// Página completa con el bloque de datos incluido.
fn page(title: &str, body: &str, payload: &[u8], verify_hint: &str) -> String {
    format!(
        "<!DOCTYPE html>\n<html lang=\"{lang}\"><head><meta charset=\"utf-8\">\
<meta http-equiv=\"Content-Security-Policy\" content=\"{csp}\">\
<meta name=\"referrer\" content=\"no-referrer\">\
<meta name=\"viewport\" content=\"width=device-width,initial-scale=1\">\
<title>{title}</title><style>{CSS}</style></head><body><main>\
<div class=\"toolbar\"><button id=\"imprimir\" type=\"button\">{print}</button></div>\
{body}<footer>{generated} {TOOL_NAME} {TOOL_VERSION}<br>{hint}</footer></main>\n\
{data}\n<script>{SCRIPT}</script></body></html>\n",
        lang = i18n::get().code(),
        csp = csp(),
        title = esc(title),
        print = t!("Imprimir / PDF", "Print / PDF", "Imprimir / PDF"),
        generated = t!("Generado por", "Generated by", "Gerado por"),
        hint = esc(verify_hint),
        data = evidence::block(payload),
    )
}

/// Detalles y contadores de un componente, con nombres legibles.
fn detail_rows(c: &Component) -> Vec<(String, String)> {
    let mut out: Vec<(String, String)> = c
        .details
        .iter()
        .map(|(k, v)| (label_for(k).to_string(), display_value(k, v)))
        .chain(
            c.counters
                .iter()
                .map(|(k, v)| (label_for(k).to_string(), v.to_string())),
        )
        .collect();
    out.sort();
    out
}

/// Tarjeta de avisos del escaneo (si hay).
fn warnings_card(b: &mut String, s: &Snapshot) {
    if s.warnings.is_empty() && s.virtual_machine.is_empty() {
        return;
    }
    let _ = write!(
        b,
        r#"<div class="card warn"><strong>{}</strong><ul class="warns">"#,
        t!("Avisos", "Warnings", "Avisos")
    );
    if !s.virtual_machine.is_empty() {
        let vm = esc(&s.virtual_machine);
        let _ = write!(
            b,
            "<li>{}</li>",
            tf!(
                "Este escaneo se hizo dentro de una máquina virtual ({vm}): los datos no son de hardware físico.",
                "This scan ran inside a virtual machine ({vm}): the data is not from physical hardware.",
                "Esta varredura foi feita dentro de uma máquina virtual ({vm}): os dados não são de hardware físico."
            )
        );
    }
    for w in &s.warnings {
        let _ = write!(b, "<li>{}</li>", esc(w));
    }
    b.push_str("</ul></div>\n");
}

/// Piezas que conviene fotografiar porque no se pueden identificar.
fn photo_card(b: &mut String, s: &Snapshot) {
    let parts = s.parts_to_photograph();
    if parts.is_empty() {
        return;
    }
    let _ = write!(
        b,
        r#"<div class="card"><strong>{}</strong><p>{}</p><ul>"#,
        t!(
            "Piezas para fotografiar",
            "Parts to photograph",
            "Peças para fotografar"
        ),
        super::photo_advice()
    );
    for c in parts {
        let _ = write!(b, "<li>{} — {}</li>", esc(&c.title()), esc(&c.name()));
    }
    b.push_str("</ul></div>\n");
}

/// Genera el reporte de un escaneo a partir de los bytes de sus datos.
pub fn render_scan(payload: &[u8]) -> Result<String> {
    let Payload::Scan(d) = Payload::from_bytes(payload)? else {
        bail!("not a scan payload");
    };
    let l = snapshot::parse(&d.registro)?;
    Ok(i18n::with(d.idioma, || {
        scan_body(&d, &l, evidence::offset(d.zona), payload)
    }))
}

fn scan_body(d: &ScanData, l: &Loaded, off: FixedOffset, payload: &[u8]) -> String {
    let s = &l.snapshot;
    let mut b = String::new();
    let _ = write!(
        b,
        r#"<h1>{title}</h1>
<div class="meta">{host} · {os} · {date}</div>
<div class="card code">
  <p>{code_label}</p>
  <div class="value">{code}</div>
  <p><strong>{photo}</strong></p>
  <p>{why}</p>
</div>
<div class="card"><strong>{next}</strong><ol>
  <li>{step1}</li>
  <li>{step2}</li>
  <li>{step3}</li>
</ol></div>
"#,
        title = t!("Escaneo de hardware", "Hardware scan", "Varredura de hardware"),
        host = esc(&s.host),
        os = esc(&s.os),
        date = format_time(&s.created, off),
        code_label = t!("Código de verificación", "Verification code", "Código de verificação"),
        code = esc(&l.code),
        photo = t!(
            "Tómale una foto con tu celular o anótalo antes de entregar el equipo.",
            "Take a photo of it with your phone or write it down before handing over the computer.",
            "Tire uma foto com o celular ou anote antes de entregar o computador."
        ),
        why = t!(
            "Al recogerlo, Hardware Guard te pedirá este código para comprobar que el escaneo no fue alterado.",
            "When you pick it up, Hardware Guard will ask for this code to confirm the scan was not altered.",
            "Ao buscá-lo, o Hardware Guard pedirá este código para confirmar que a varredura não foi alterada."
        ),
        next = t!("Qué hacer ahora", "What to do now", "O que fazer agora"),
        step1 = t!(
            "Fotografía el código de arriba (o esta pantalla completa).",
            "Photograph the code above (or this whole screen).",
            "Fotografe o código acima (ou esta tela inteira)."
        ),
        step2 = {
            let f = format!("<span class=\"mono\">{}</span>", esc(&d.archivo));
            tf!(
                "Copia el archivo {f} (o este reporte, que también lo contiene) a una memoria USB o envíatelo por correo.",
                "Copy the file {f} (or this report, which also contains it) to a USB stick or email it to yourself.",
                "Copie o arquivo {f} (ou este relatório, que também o contém) para um pendrive ou envie por e-mail para você."
            )
        },
        step3 = t!(
            "Cuando recojas la computadora, abre Hardware Guard y elige <em>Comparar</em>.",
            "When you pick up the computer, open Hardware Guard and choose <em>Compare</em>.",
            "Quando buscar o computador, abra o Hardware Guard e escolha <em>Comparar</em>."
        ),
    );
    warnings_card(&mut b, s);
    photo_card(&mut b, s);
    let _ = writeln!(
        b,
        "<h2>{} ({})</h2>",
        t!(
            "Componentes detectados",
            "Detected components",
            "Componentes detectados"
        ),
        s.components.len()
    );
    for c in &s.components {
        let slot = if c.slot.is_empty() {
            String::new()
        } else {
            format!(r#" <span class="meta">· {}</span>"#, esc(&c.slot))
        };
        let _ = write!(
            b,
            r#"<div class="card"><div class="row"><span class="t">{}{slot}</span></div><table>
<tr><td class="k">{}</td><td>{}</td></tr>
<tr><td class="k">{}</td><td>{}</td></tr>
<tr><td class="k">{}</td><td class="mono">{}</td></tr>"#,
            c.kind.label(),
            t!("Fabricante", "Manufacturer", "Fabricante"),
            or_dash(&c.vendor),
            t!("Modelo", "Model", "Modelo"),
            or_dash(&c.model),
            t!("Número de serie", "Serial number", "Número de série"),
            or_dash(&c.serial)
        );
        for (k, v) in detail_rows(c) {
            let _ = write!(
                b,
                r#"<tr><td class="k">{}</td><td class="mono">{}</td></tr>"#,
                esc(&k),
                esc(&v)
            );
        }
        b.push_str("</table></div>\n");
    }
    program_card(&mut b, s);
    let hint = tf!(
        "Para comprobar que este reporte no fue editado: hardware-guard verificar {} --codigo TU-CODIGO",
        "To check this report was not edited: hardware-guard verify {} --code YOUR-CODE",
        "Para conferir que este relatório não foi editado: hardware-guard verificar {} --codigo SEU-CODIGO",
        d.archivo.replace(".json", ".html")
    );
    let title = tf!(
        "Escaneo de hardware · {}",
        "Hardware scan · {}",
        "Varredura de hardware · {}",
        s.host
    );
    page(&title, &b, payload, &hint)
}

/// Programa que hizo el escaneo (para comprobarlo contra SHA256SUMS).
fn program_card(b: &mut String, s: &Snapshot) {
    if s.program.is_empty() {
        return;
    }
    let _ = writeln!(
        b,
        r#"<div class="card"><table><tr><td class="k">{}</td><td>{}</td></tr><tr><td class="k">SHA-256</td><td class="mono">{}</td></tr></table></div>"#,
        t!("Programa", "Program", "Programa"),
        esc(&s.tool),
        esc(&s.program)
    );
}

/// Genera el reporte de una comparación a partir de los bytes de sus datos.
pub fn render_comparison(payload: &[u8]) -> Result<(String, Evaluated)> {
    let Payload::Comparison(d) = Payload::from_bytes(payload)? else {
        bail!("not a comparison payload");
    };
    i18n::with(d.idioma, || {
        let ev = evaluate(&d)?;
        let html = comparison_body(&d, &ev, evidence::offset(d.zona), payload);
        Ok((html, ev))
    })
}

fn comparison_body(d: &ComparisonData, ev: &Evaluated, off: FixedOffset, payload: &[u8]) -> String {
    let r = &ev.report;
    let mut b = String::new();
    let integrity: String = ev
        .rows
        .iter()
        .map(|(k, v)| {
            format!(
                r#"<tr><td class="k">{}</td><td>{}</td></tr>"#,
                esc(k),
                esc(v)
            )
        })
        .collect();
    let _ = write!(
        b,
        r#"<h1>{title}</h1>
<div class="meta">{host} · {before_l}: {before} · {after_l}: {after} · {gen_l}: {generated}</div>
<div class="card verdict {css}">{verdict}</div>
<div class="card"><table>
{integrity}
<tr><td class="k">{same_l}</td><td>{same}</td></tr>
<tr><td class="k">{changed_l}</td><td>{changed}</td></tr>
<tr><td class="k">{missing_l}</td><td>{missing}</td></tr>
<tr><td class="k">{new_l}</td><td>{new}</td></tr>
<tr><td class="k">{notread_l}</td><td>{notread}</td></tr>
</table></div>
"#,
        title = t!(
            "Comparación de hardware",
            "Hardware comparison",
            "Comparação de hardware"
        ),
        host = esc(&r.after.host),
        before_l = t!("antes", "before", "antes"),
        before = format_time(&r.before.created, off),
        after_l = t!("después", "after", "depois"),
        after = format_time(&r.after.created, off),
        gen_l = t!("reporte", "report", "relatório"),
        generated = format_time(&d.generado, off),
        css = r.severity.css(),
        verdict = esc(&r.verdict()),
        same_l = t!("Sin cambios", "Unchanged", "Sem alterações"),
        same = r.count(Status::Same),
        changed_l = t!("Cambiadas", "Changed", "Alteradas"),
        changed = r.count(Status::Changed),
        missing_l = t!("Ya no están", "Missing", "Não estão mais"),
        missing = r.count(Status::Missing),
        new_l = t!("Piezas nuevas", "New parts", "Peças novas"),
        new = r.count(Status::New),
        notread_l = t!(
            "No se pudieron comparar",
            "Could not compare",
            "Não comparadas"
        ),
        notread = r.count(Status::NotRead),
    );
    for n in &r.notes {
        let _ = writeln!(b, r#"<div class="card warn">{}</div>"#, esc(n));
    }
    let _ = writeln!(
        b,
        "<h2>{}</h2>",
        t!(
            "Detalle por componente",
            "Details by component",
            "Detalhes por componente"
        )
    );
    for res in &r.results {
        let c = res.component();
        let serial = if c.serial.is_empty() {
            String::new()
        } else {
            format!(
                r#" · S/N <span class="mono">{}</span>"#,
                esc(&crate::util::reveal(&c.serial))
            )
        };
        let _ = write!(
            b,
            r#"<div class="card {}"><div class="row"><span class="t">{}</span><span class="badge">{}</span></div>
<div class="meta">{}{serial}</div>"#,
            res.severity.css(),
            esc(&res.title),
            res.status.label(),
            esc(&c.display_name())
        );
        if !res.changes.is_empty() {
            let _ = write!(
                b,
                "<table><tr><th>{}</th><th>{}</th><th>{}</th></tr>",
                t!("Dato", "Field", "Dado"),
                t!("Antes", "Before", "Antes"),
                t!("Después", "After", "Depois")
            );
            for ch in &res.changes {
                let _ = write!(
                    b,
                    r#"<tr><td>{}</td><td class="mono">{}</td><td class="mono">{}</td></tr>"#,
                    esc(&ch.field),
                    or_dash(&ch.before),
                    or_dash(&ch.after)
                );
                if !ch.note.is_empty() {
                    let _ = write!(
                        b,
                        r#"<tr><td></td><td colspan="2" class="note">{}</td></tr>"#,
                        esc(&ch.note)
                    );
                }
            }
            b.push_str("</table>");
        }
        for n in &res.notes {
            let _ = write!(b, r#"<p class="note">· {}</p>"#, esc(n));
        }
        b.push_str("</div>\n");
    }
    program_card(&mut b, &r.after);
    let hint = t!(
        "Para comprobar que este reporte no fue editado: hardware-guard verificar ESTE-ARCHIVO.html --codigo TU-CODIGO",
        "To check this report was not edited: hardware-guard verify THIS-FILE.html --code YOUR-CODE",
        "Para conferir que este relatório não foi editado: hardware-guard verificar ESTE-ARQUIVO.html --codigo SEU-CODIGO"
    );
    let title = tf!(
        "Comparación de hardware · {}",
        "Hardware comparison · {}",
        "Comparação de hardware · {}",
        r.after.host
    );
    page(&title, &b, payload, hint)
}

/// Qué contiene un reporte verificado.
#[derive(Debug)]
pub enum Content {
    Scan(Box<Loaded>),
    Comparison {
        eval: Box<Evaluated>,
        generated: chrono::DateTime<chrono::Utc>,
    },
}

/// Resultado de verificar un reporte HTML.
#[derive(Debug)]
pub struct Verification {
    /// `Some(true)`: el archivo es exactamente el que genera el programa con
    /// sus datos. `Some(false)`: alguien lo editó. `None`: lo generó otra
    /// versión del programa y no se puede regenerar igual.
    pub untouched: Option<bool>,
    /// Versión que generó el reporte.
    pub version: String,
    pub content: Content,
}

/// Verifica un reporte HTML: lo vuelve a generar desde sus datos y lo compara
/// byte por byte con el archivo. Los códigos de los registros se comprueban
/// después, con los códigos del usuario (ver `snapshot::check`). `after_code`
/// es el del registro "después" de una comparación entre dos archivos.
pub fn verify(
    html: &str,
    user_code: Option<&str>,
    after_code: Option<&str>,
) -> Result<Verification> {
    let bytes = evidence::extract(html)?;
    match Payload::from_bytes(&bytes)? {
        Payload::Scan(d) => {
            let same = d.version == TOOL_VERSION;
            let untouched = if same {
                Some(render_scan(&bytes)? == html)
            } else {
                None
            };
            Ok(Verification {
                untouched,
                version: d.version,
                content: Content::Scan(Box::new(snapshot::parse(&d.registro)?)),
            })
        }
        Payload::Comparison(d) => {
            let same = d.version == TOOL_VERSION;
            let untouched = if same {
                Some(render_comparison(&bytes)?.0 == html)
            } else {
                None
            };
            // Se vuelve a evaluar con los códigos que escribe el usuario AHORA,
            // no con los que dice el reporte: quien lo fabrica también pone los
            // suyos, y siempre coinciden.
            let mut now = d.clone();
            now.codigo_antes = user_code.map(str::to_string);
            now.codigo_despues = after_code.map(str::to_string);
            let eval = evaluate(&now)?;
            Ok(Verification {
                untouched,
                version: d.version,
                content: Content::Comparison {
                    eval: Box::new(eval),
                    generated: d.generado,
                },
            })
        }
    }
}

/// Guarda el reporte, sin sobrescribir ni seguir enlaces.
pub fn save(dir: &Path, stem: &str, html: &str) -> Result<std::path::PathBuf> {
    crate::util::create_unique(dir, stem, "html", html.as_bytes()).with_context(|| {
        let d = crate::util::show_path(dir);
        tf!(
            "no se pudo guardar el reporte en {d}",
            "could not save the report to {d}",
            "não foi possível salvar o relatório em {d}"
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::i18n::Lang;
    use crate::model::Kind;

    fn scan_payload(s: &Snapshot, lang: Lang) -> Vec<u8> {
        let (registro, _) = snapshot::seal(s).unwrap();
        Payload::Scan(ScanData {
            version: TOOL_VERSION.into(),
            idioma: lang,
            zona: -18000,
            archivo: "escaneo-pc.json".into(),
            registro,
        })
        .to_bytes()
    }

    fn sample() -> Snapshot {
        let mut s = Snapshot::new("<script>".into());
        s.add(Component::new(Kind::Disco, "sda").model("<img src=x onerror=alert(1)>"));
        s
    }

    #[test]
    fn escapes_untrusted_text() {
        let html = render_scan(&scan_payload(&sample(), Lang::Es)).unwrap();
        assert!(!html.contains("<img"));
        assert!(html.contains("&lt;script&gt;"));
        assert!(html.contains("&lt;img"));
        // Solo hay un <script> ejecutable: el del botón de imprimir, autorizado por hash.
        assert_eq!(html.matches("<script>").count(), 1);
        assert!(html.contains("script-src 'sha256-"));
    }

    #[test]
    fn scan_report_lists_parts_to_photograph() {
        let mut s = sample();
        let title = "Piezas para fotografiar";
        let render = |s: &Snapshot| render_scan(&scan_payload(s, Lang::Es)).unwrap();
        assert!(!render(&s).contains(title), "sin permisos no se sabe");
        s.elevated = true;
        let html = render(&s);
        assert!(html.contains(title));
        assert!(html.contains("<li>Almacenamiento (sda) — &lt;img"));
        s.components[0].serial = "S1".into();
        assert!(!render(&s).contains(title));
    }

    #[test]
    fn render_is_deterministic_and_verifiable() {
        let p = scan_payload(&sample(), Lang::En);
        let a = render_scan(&p).unwrap();
        assert_eq!(a, render_scan(&p).unwrap());
        assert!(a.contains("<html lang=\"en\">"));
        let v = verify(&a, None, None).unwrap();
        assert_eq!(v.untouched, Some(true));
    }

    #[test]
    fn edited_report_is_detected() {
        let html = render_scan(&scan_payload(&sample(), Lang::Es)).unwrap();
        let edited = html.replacen("sda", "sdb", 1);
        assert_eq!(verify(&edited, None, None).unwrap().untouched, Some(false));
    }

    #[test]
    fn report_doubles_as_record() {
        let s = sample();
        let (_, code) = snapshot::seal(&s).unwrap();
        let html = render_scan(&scan_payload(&s, Lang::Pt)).unwrap();
        let l = snapshot::parse_any(&html).unwrap();
        assert_eq!(l.code, code);
        assert!(html.contains(&code));
    }
}
