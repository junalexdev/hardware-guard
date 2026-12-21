//! Encuentra las diferencias entre dos escaneos y decide su gravedad.
//!
//! Principios para que el resultado sea veraz:
//! - Una pieza se reconoce primero por su número de serie (aunque cambie de
//!   posición) y luego por su posición.
//! - "No se pudo leer" (falta de permisos o de una herramienta) nunca se
//!   presenta como "la pieza ya no está": se informa como comparación
//!   incompleta, que tampoco es un "sin cambios".
//! - Los cambios de software (actualizar la BIOS, el firmware de un disco o un
//!   controlador) se distinguen de los cambios de pieza.
//! - Los contadores que solo crecen (horas de uso, ciclos) delatan un disco o
//!   una batería distintos aunque alguien copie el número de serie.

use crate::model::{
    Component, Kind, Snapshot, COUNTER_BATTERY_CYCLES, COUNTER_POWER_CYCLES, COUNTER_POWER_ON_HOURS,
};
use crate::{t, tf};
use std::collections::BTreeSet;

/// Gravedad de un hallazgo (el orden importa: Ok < Info < Warning < Critical).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Default)]
pub enum Severity {
    #[default]
    Ok,
    Info,
    Warning,
    Critical,
}

impl Severity {
    /// Clase CSS para el reporte HTML.
    pub fn css(self) -> &'static str {
        match self {
            Severity::Ok => "ok",
            Severity::Info => "info",
            Severity::Warning => "warn",
            Severity::Critical => "crit",
        }
    }
}

/// Estado de un componente al comparar.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Status {
    Same,
    Changed,
    Missing,
    New,
    /// Uno de los dos escaneos no pudo leer este tipo de pieza.
    NotRead,
}

impl Status {
    pub fn label(self) -> &'static str {
        match self {
            Status::Same => t!("Sin cambios", "Unchanged", "Sem alterações"),
            Status::Changed => t!("Cambió", "Changed", "Mudou"),
            Status::Missing => t!("Ya no está", "Missing", "Não está mais"),
            Status::New => t!("Pieza nueva", "New part", "Peça nova"),
            Status::NotRead => t!(
                "No se pudo comparar",
                "Could not compare",
                "Não foi possível comparar"
            ),
        }
    }
}

/// Un dato que cambió.
#[derive(Debug, Clone)]
pub struct Change {
    pub field: String,
    pub before: String,
    pub after: String,
    pub severity: Severity,
    pub note: String,
}

/// Comparación de un componente.
#[derive(Debug, Clone)]
pub struct ComponentResult {
    pub kind: Kind,
    pub slot: String,
    pub title: String,
    pub status: Status,
    pub severity: Severity,
    pub before: Option<Component>,
    pub after: Option<Component>,
    pub changes: Vec<Change>,
    pub notes: Vec<String>,
    /// Falta una pieza y apareció otra del mismo tipo: probable reemplazo.
    pub replacement: bool,
}

impl ComponentResult {
    fn new(c: &Component, status: Status) -> Self {
        ComponentResult {
            kind: c.kind,
            slot: c.slot.clone(),
            title: c.title(),
            status,
            severity: Severity::Ok,
            before: None,
            after: None,
            changes: Vec::new(),
            notes: Vec::new(),
            replacement: false,
        }
    }

    fn raise(&mut self, s: Severity) {
        self.severity = self.severity.max(s);
    }

    fn change(&mut self, field: &str, before: String, after: String, sev: Severity, note: &str) {
        self.changes.push(Change {
            field: field.to_string(),
            before,
            after,
            severity: sev,
            note: note.to_string(),
        });
        self.raise(sev);
    }

    /// El componente más reciente disponible (el de "después" si existe).
    pub fn component(&self) -> &Component {
        self.after
            .as_ref()
            .or(self.before.as_ref())
            .expect("resultado sin componente")
    }
}

/// Resultado completo de la comparación.
#[derive(Debug, Clone)]
pub struct Report {
    pub before: Snapshot,
    pub after: Snapshot,
    pub results: Vec<ComponentResult>,
    pub severity: Severity,
    /// Notas generales (integridad de los registros, permisos, reloj...).
    pub notes: Vec<String>,
}

impl Report {
    pub fn count(&self, s: Status) -> usize {
        self.results.iter().filter(|r| r.status == s).count()
    }

    /// Hubo piezas que no se pudieron comparar.
    pub fn incomplete(&self) -> bool {
        self.count(Status::NotRead) > 0
    }

    /// Resume el resultado en una frase. Nunca dice "sin cambios" si la
    /// comparación quedó incompleta.
    pub fn verdict(&self) -> String {
        match self.severity {
            Severity::Critical => t!(
                "Se detectaron cambios importantes en el hardware",
                "Important hardware changes were detected",
                "Foram detectadas mudanças importantes no hardware"
            )
            .into(),
            Severity::Warning if self.incomplete() => t!(
                "Comparación incompleta: algunas piezas no se pudieron leer (revisa el detalle)",
                "Incomplete comparison: some parts could not be read (see the details)",
                "Comparação incompleta: algumas peças não puderam ser lidas (veja os detalhes)"
            )
            .into(),
            Severity::Warning => t!(
                "Hay diferencias que conviene revisar",
                "There are differences worth reviewing",
                "Há diferenças que vale a pena revisar"
            )
            .into(),
            _ => t!(
                "Sin cambios de hardware",
                "No hardware changes",
                "Sem alterações de hardware"
            )
            .into(),
        }
    }

    /// Agrega una nota general al principio y sube la gravedad del reporte.
    pub fn flag(&mut self, note: String, sev: Severity) {
        self.notes.insert(0, note);
        self.severity = self.severity.max(sev);
    }

    /// Hallazgos que merecen un aviso en el modo vigilancia: todo lo que sea
    /// aviso o crítico, salvo conectar o desconectar dispositivos externos.
    pub fn alerts(&self) -> Vec<&ComponentResult> {
        self.results
            .iter()
            .filter(|r| r.severity >= Severity::Warning)
            .filter(|r| {
                let plug = matches!(r.status, Status::Missing | Status::New);
                !(plug && r.severity < Severity::Critical && r.component().is_external())
            })
            .collect()
    }
}

/// Empareja las piezas de ambos escaneos: primero por número de serie (así un
/// disco que pasó de "sda" a "sdb" se reconoce) y luego por posición.
/// Devuelve, para cada pieza de `before`, el índice de su pareja en `after`.
fn pair(before: &[Component], after: &[Component]) -> Vec<Option<usize>> {
    let mut used = vec![false; after.len()];
    let mut pairs = vec![None; before.len()];
    for (i, b) in before.iter().enumerate() {
        if b.serial.is_empty() {
            continue;
        }
        let same = |a: &Component| a.kind == b.kind && a.serial == b.serial;
        // Si hay varias con el mismo número de serie, se prefiere la que está
        // en la misma posición.
        let found = (0..after.len())
            .filter(|&j| !used[j] && same(&after[j]))
            .min_by_key(|&j| after[j].slot != b.slot);
        if let Some(j) = found {
            used[j] = true;
            pairs[i] = Some(j);
        }
    }
    for (i, b) in before.iter().enumerate() {
        if pairs[i].is_some() {
            continue;
        }
        if let Some(j) = (0..after.len())
            .find(|&j| !used[j] && after[j].kind == b.kind && after[j].slot == b.slot)
        {
            used[j] = true;
            pairs[i] = Some(j);
        }
    }
    pairs
}

/// Notas generales que no dependen de una pieza concreta.
fn general_notes(rep: &mut Report, elapsed_h: f64) {
    let (before, after) = (rep.before.clone(), rep.after.clone());
    if elapsed_h < 0.0 {
        rep.flag(
            t!(
                "El escaneo «después» tiene una fecha anterior al «antes». Revisa el orden de los archivos o el reloj del equipo.",
                "The «after» scan is dated before the «before» scan. Check the order of the files or the computer's clock.",
                "A varredura «depois» tem data anterior à «antes». Confira a ordem dos arquivos ou o relógio do computador."
            )
            .into(),
            Severity::Warning,
        );
    }
    if before.elevated && !after.elevated {
        rep.flag(
            t!(
                "El primer escaneo se hizo como administrador y este no: ejecuta de nuevo como administrador para una comparación completa.",
                "The first scan ran as administrator and this one did not: run again as administrator for a complete comparison.",
                "A primeira varredura foi feita como administrador e esta não: execute de novo como administrador para uma comparação completa."
            )
            .into(),
            Severity::Warning,
        );
    }
    if !before.host.is_empty() && !after.host.is_empty() && before.host != after.host {
        let (b, a) = (&before.host, &after.host);
        rep.flag(
            tf!(
                "Los escaneos son de equipos con nombre distinto («{b}» y «{a}»). Si no cambiaste el nombre del equipo, quizá elegiste el registro equivocado.",
                "The scans come from computers with different names («{b}» and «{a}»). If you did not rename the computer, you may have picked the wrong record.",
                "As varreduras são de computadores com nomes diferentes («{b}» e «{a}»). Se você não renomeou o computador, talvez tenha escolhido o registro errado."
            ),
            Severity::Warning,
        );
    }
    // Máquina virtual: el hardware "visto" lo inventa el hipervisor.
    match (
        before.virtual_machine.is_empty(),
        after.virtual_machine.is_empty(),
    ) {
        (true, false) => {
            let vm = &after.virtual_machine;
            rep.flag(
                tf!(
                    "El escaneo «después» se hizo dentro de una máquina virtual ({vm}): sus datos no son del hardware real. Escanea de nuevo en el equipo físico.",
                    "The «after» scan ran inside a virtual machine ({vm}): its data does not come from real hardware. Scan again on the physical computer.",
                    "A varredura «depois» foi feita dentro de uma máquina virtual ({vm}): seus dados não são do hardware real. Faça a varredura de novo no computador físico."
                ),
                Severity::Critical,
            );
        }
        (false, _) => {
            let vm = &before.virtual_machine;
            rep.flag(
                tf!(
                    "El primer escaneo se hizo dentro de una máquina virtual ({vm}): no describe hardware físico.",
                    "The first scan ran inside a virtual machine ({vm}): it does not describe physical hardware.",
                    "A primeira varredura foi feita dentro de uma máquina virtual ({vm}): não descreve hardware físico."
                ),
                Severity::Warning,
            );
        }
        _ => {}
    }
    // El programa que escaneó cambió: una copia manipulada podría mentir.
    if !before.program.is_empty() && !after.program.is_empty() && before.program != after.program {
        let (vb, va) = (&before.tool, &after.tool);
        let note = if vb == va {
            tf!(
                "El programa que hizo este escaneo no es el mismo archivo que hizo el primero, aunque dice ser la misma versión ({va}). Si no lo recompilaste tú, podría ser una copia manipulada: descarga Hardware Guard de nuevo desde GitHub y comprueba su huella con el archivo SHA256SUMS.",
                "The program that made this scan is not the same file that made the first one, although it claims to be the same version ({va}). If you did not rebuild it yourself, it could be a tampered copy: download Hardware Guard again from GitHub and check its fingerprint against the SHA256SUMS file.",
                "O programa que fez esta varredura não é o mesmo arquivo que fez a primeira, embora diga ser a mesma versão ({va}). Se não foi você quem o recompilou, pode ser uma cópia manipulada: baixe o Hardware Guard de novo no GitHub e confira sua impressão digital com o arquivo SHA256SUMS."
            )
        } else {
            tf!(
                "Los escaneos se hicieron con programas distintos ({vb} y {va}). Si no actualizaste Hardware Guard tú, descárgalo de nuevo desde GitHub y comprueba su huella con el archivo SHA256SUMS.",
                "The scans were made with different programs ({vb} and {va}). If you did not update Hardware Guard yourself, download it again from GitHub and check its fingerprint against the SHA256SUMS file.",
                "As varreduras foram feitas com programas diferentes ({vb} e {va}). Se não foi você quem atualizou o Hardware Guard, baixe-o de novo no GitHub e confira sua impressão digital com o arquivo SHA256SUMS."
            )
        };
        rep.flag(note, Severity::Warning);
    }
}

/// Compara el escaneo "antes" con el escaneo "después".
pub fn compare(before: &Snapshot, after: &Snapshot) -> Report {
    let mut rep = Report {
        before: before.clone(),
        after: after.clone(),
        results: Vec::new(),
        severity: Severity::Ok,
        notes: Vec::new(),
    };
    let elapsed_h = (after.created - before.created).num_seconds() as f64 / 3600.0;
    general_notes(&mut rep, elapsed_h);

    let pairs = pair(&before.components, &after.components);
    let mut used = vec![false; after.components.len()];

    for (b, p) in before.components.iter().zip(&pairs) {
        let mut res = match p {
            // El "después" no pudo leer este tipo de pieza: no se sabe si está.
            None if after.unread.contains(&b.kind) => {
                let mut res = ComponentResult::new(b, Status::NotRead);
                res.raise(Severity::Warning);
                res.notes.push(not_read_after_note());
                res
            }
            None => {
                let mut res = ComponentResult::new(b, Status::Missing);
                if b.is_external() {
                    res.raise(Severity::Warning);
                    res.notes.push(
                        t!(
                            "Si es un dispositivo externo, conéctalo y vuelve a escanear.",
                            "If it is an external device, plug it in and scan again.",
                            "Se for um dispositivo externo, conecte-o e faça a varredura de novo."
                        )
                        .into(),
                    );
                } else {
                    res.raise(Severity::Critical);
                }
                res
            }
            Some(j) => {
                used[*j] = true;
                let a = &after.components[*j];
                let mut res = ComponentResult::new(a, Status::Same);
                compare_component(&mut res, b, a, elapsed_h, before.elevated, after.elevated);
                if !res.changes.is_empty() {
                    res.status = Status::Changed;
                }
                res.after = Some(a.clone());
                res
            }
        };
        res.before = Some(b.clone());
        rep.results.push(res);
    }
    for (a, _) in after.components.iter().zip(&used).filter(|(_, u)| !**u) {
        // El "antes" no pudo leer este tipo: no hay con qué comparar.
        let mut res = if before.unread.contains(&a.kind) {
            let mut res = ComponentResult::new(a, Status::NotRead);
            res.notes.push(
                t!(
                    "El primer escaneo no pudo leer este tipo de pieza: no se puede confirmar que sea la original.",
                    "The first scan could not read this kind of part: it cannot be confirmed to be the original.",
                    "A primeira varredura não pôde ler este tipo de peça: não dá para confirmar que seja a original."
                )
                .into(),
            );
            res
        } else {
            ComponentResult::new(a, Status::New)
        };
        res.after = Some(a.clone());
        res.raise(Severity::Warning);
        rep.results.push(res);
    }

    mark_replacements(&mut rep);

    rep.results
        .sort_by(|a, b| (a.kind, &a.slot).cmp(&(b.kind, &b.slot)));
    rep.severity = rep
        .results
        .iter()
        .map(|r| r.severity)
        .fold(rep.severity, Severity::max);
    rep
}

fn not_read_after_note() -> String {
    t!(
        "Este escaneo no pudo leer este tipo de pieza (permisos o herramienta faltante): ejecuta como administrador o instala la herramienta indicada en los avisos, y vuelve a comparar.",
        "This scan could not read this kind of part (permissions or a missing tool): run as administrator or install the tool mentioned in the warnings, and compare again.",
        "Esta varredura não pôde ler este tipo de peça (permissões ou ferramenta ausente): execute como administrador ou instale a ferramenta indicada nos avisos e compare de novo."
    )
    .into()
}

/// Una pieza que "falta" y otra "nueva" del mismo tipo suelen ser un reemplazo.
fn mark_replacements(rep: &mut Report) {
    let missing = idx(&rep.results, Status::Missing);
    let new = idx(&rep.results, Status::New);
    for &m in &missing {
        for &n in &new {
            if rep.results[m].kind != rep.results[n].kind {
                continue;
            }
            let new_desc = rep.results[n].component().describe();
            let old_desc = rep.results[m].component().describe();
            rep.results[m].notes.push(tf!(
                "Posible reemplazo por: {new_desc}",
                "Possibly replaced by: {new_desc}",
                "Possível substituição por: {new_desc}"
            ));
            rep.results[n].notes.push(tf!(
                "Posiblemente reemplaza a: {old_desc}",
                "Possibly replaces: {old_desc}",
                "Possivelmente substitui: {old_desc}"
            ));
            rep.results[m].replacement = true;
            rep.results[n].replacement = true;
            if !rep.results[m].component().is_external() {
                rep.results[m].raise(Severity::Critical);
                rep.results[n].raise(Severity::Critical);
            }
        }
    }
}

fn idx(results: &[ComponentResult], s: Status) -> Vec<usize> {
    (0..results.len())
        .filter(|&i| results[i].status == s)
        .collect()
}

fn unreadable() -> &'static str {
    t!(
        "(no se pudo leer)",
        "(could not be read)",
        "(não foi possível ler)"
    )
}

fn run_as_admin() -> &'static str {
    t!(
        "Ejecuta como administrador para leer este dato.",
        "Run as administrator to read this value.",
        "Execute como administrador para ler este dado."
    )
}

/// Gravedad y explicación del cambio de un detalle, según qué significa.
fn detail_rule(kind: Kind, key: &str) -> (Severity, &'static str) {
    match key {
        // Identifican la pieza física: si cambian, es otra pieza.
        "uuid" | "ids_pci" | "tamaño" | "wwn" | "processor_id" => (Severity::Critical, ""),
        "firmware" => (
            Severity::Warning,
            t!(
                "Cambió el firmware: puede ser una actualización o una pieza distinta del mismo modelo.",
                "The firmware changed: it may be an update or a different unit of the same model.",
                "O firmware mudou: pode ser uma atualização ou uma peça diferente do mesmo modelo."
            ),
        ),
        // El controlador es software, no hardware.
        "controlador" => (
            Severity::Info,
            t!(
                "Cambió el controlador (software), no necesariamente la pieza.",
                "The driver (software) changed, not necessarily the part.",
                "O driver (software) mudou, não necessariamente a peça."
            ),
        ),
        "fecha" if kind == Kind::Bios => (
            Severity::Warning,
            t!(
                "La BIOS fue actualizada o reprogramada.",
                "The BIOS was updated or reflashed.",
                "A BIOS foi atualizada ou regravada."
            ),
        ),
        "hilos" | "nucleos" => (
            Severity::Warning,
            t!(
                "Puede deberse a un ajuste de la BIOS (Hyper-Threading/SMT) o a otro procesador.",
                "It may be a BIOS setting (Hyper-Threading/SMT) or a different processor.",
                "Pode ser um ajuste da BIOS (Hyper-Threading/SMT) ou outro processador."
            ),
        ),
        "velocidad" => (
            Severity::Warning,
            t!(
                "Puede deberse a un ajuste de la BIOS (perfil XMP/EXPO) o a otro módulo.",
                "It may be a BIOS setting (XMP/EXPO profile) or a different module.",
                "Pode ser um ajuste da BIOS (perfil XMP/EXPO) ou outro módulo."
            ),
        ),
        _ => (Severity::Warning, ""),
    }
}

/// Diferencias que vienen de la medición y no de la pieza: la capacidad de
/// diseño de una batería que Linux calcula con el voltaje del momento varía
/// unas décimas entre lecturas. Se toleran diferencias de hasta un 3 %.
fn measurement_noise(key: &str, before: &str, after: &str) -> bool {
    if key != "capacidad_diseño" {
        return false;
    }
    let num = |s: &str| -> Option<(f64, String)> {
        let (n, unit) = s.trim().split_once(' ')?;
        Some((n.parse().ok()?, unit.to_string()))
    };
    match (num(before), num(after)) {
        (Some((b, ub)), Some((a, ua))) if ub == ua && b > 0.0 => ((a - b) / b).abs() <= 0.03,
        _ => false,
    }
}

fn compare_component(
    res: &mut ComponentResult,
    b: &Component,
    a: &Component,
    elapsed_h: f64,
    before_elevated: bool,
    after_elevated: bool,
) {
    // Registra el cambio de un campo. Un dato vacío por falta de permisos no
    // es un cambio de pieza: se informa como aviso con la solución.
    let field = |res: &mut ComponentResult,
                 name: &str,
                 bv: &str,
                 av: &str,
                 shown: (String, String),
                 sev: Severity,
                 note: &str| {
        if bv == av {
            return;
        }
        if av.is_empty() && !after_elevated {
            res.change(
                name,
                shown.0,
                unreadable().into(),
                Severity::Warning,
                run_as_admin(),
            );
        } else if bv.is_empty() && !before_elevated {
            res.change(
                name,
                unreadable().into(),
                shown.1,
                Severity::Warning,
                t!(
                    "El primer escaneo se hizo sin permisos de administrador y no tenía este dato: no se puede confirmar que sea la misma pieza.",
                    "The first scan ran without administrator rights and lacked this value: it cannot be confirmed to be the same part.",
                    "A primeira varredura foi feita sem permissões de administrador e não tinha este dado: não dá para confirmar que seja a mesma peça."
                ),
            );
        } else {
            res.change(name, shown.0, shown.1, sev, note);
        }
    };
    // Los números de serie se muestran revelando caracteres parecidos (una
    // "А" cirílica no debe pasar por una "A" latina).
    let reveal = |b: &str, a: &str| (crate::util::reveal(b), crate::util::reveal(a));
    let plain = |b: &str, a: &str| (b.to_string(), a.to_string());

    if b.slot != a.slot {
        if b.kind == Kind::Ram {
            res.change(
                t!("Posición", "Position", "Posição"),
                b.slot.clone(),
                a.slot.clone(),
                Severity::Warning,
                t!(
                    "El mismo módulo está ahora en otra ranura: alguien lo movió.",
                    "The same module is now in another slot: someone moved it.",
                    "O mesmo módulo está agora em outro slot: alguém o moveu."
                ),
            );
        } else {
            let (bs, as_) = (&b.slot, &a.slot);
            res.notes.push(tf!(
                "Cambió de posición: {bs} → {as_} (es la misma pieza).",
                "Changed position: {bs} → {as_} (it is the same part).",
                "Mudou de posição: {bs} → {as_} (é a mesma peça)."
            ));
            res.raise(Severity::Info);
        }
    }

    field(
        res,
        t!("Número de serie", "Serial number", "Número de série"),
        &b.serial,
        &a.serial,
        reveal(&b.serial, &a.serial),
        Severity::Critical,
        "",
    );
    field(
        res,
        t!("Fabricante", "Manufacturer", "Fabricante"),
        &b.vendor,
        &a.vendor,
        reveal(&b.vendor, &a.vendor),
        Severity::Critical,
        "",
    );
    // La "versión" de la BIOS es su modelo: cambiarla es actualizarla, no
    // cambiar una pieza (la placa se delata por su número de serie).
    let (model_sev, model_note) = if b.kind == Kind::Bios {
        detail_rule(Kind::Bios, "fecha")
    } else {
        (Severity::Critical, "")
    };
    field(
        res,
        t!("Modelo", "Model", "Modelo"),
        &b.model,
        &a.model,
        reveal(&b.model, &a.model),
        model_sev,
        model_note,
    );

    if b.serial.is_empty()
        && a.serial.is_empty()
        && !matches!(b.kind, Kind::Bios | Kind::Cpu | Kind::Gpu)
    {
        res.notes.push(
            t!(
                "Esta pieza no informa número de serie: la comparación se basa en modelo y características.",
                "This part does not report a serial number: the comparison relies on model and characteristics.",
                "Esta peça não informa número de série: a comparação se baseia em modelo e características."
            )
            .into(),
        );
    }

    let keys: BTreeSet<&String> = b.details.keys().chain(a.details.keys()).collect();
    for k in keys {
        let (sev, note) = detail_rule(b.kind, k);
        let get = |c: &Component| c.details.get(k).cloned().unwrap_or_default();
        let (bv, av) = (get(b), get(a));
        if bv == av || measurement_noise(k, &bv, &av) {
            continue;
        }
        let shown = plain(
            &crate::i18n::display_value(k, &bv),
            &crate::i18n::display_value(k, &av),
        );
        // Un dato que el primer registro no tenía (lo agregó una versión más
        // nueva del programa) no indica un cambio de pieza: solo se informa.
        if bv.is_empty() && before_elevated && !av.is_empty() {
            res.notes.push(tf!(
                "{}: {} (el primer registro no tenía este dato; puede deberse a una versión distinta del programa)",
                "{}: {} (the first record lacked this value; it may come from a different program version)",
                "{}: {} (o primeiro registro não tinha este dado; pode ser de uma versão diferente do programa)",
                label_for(k),
                shown.1
            ));
            res.raise(Severity::Info);
            continue;
        }
        field(res, label_for(k), &bv, &av, shown, sev, note);
    }

    let keys: BTreeSet<&String> = b.counters.keys().chain(a.counters.keys()).collect();
    for k in keys {
        let label = label_for(k);
        match (b.counters.get(k).copied(), a.counters.get(k).copied()) {
            (None, _) => {} // el contador no existía antes: no hay con qué comparar
            (Some(bv), None) => {
                let (after, note) = if after_elevated {
                    (
                        t!("(no disponible)", "(not available)", "(indisponível)"),
                        "",
                    )
                } else {
                    (unreadable(), run_as_admin())
                };
                res.change(label, bv.to_string(), after.into(), Severity::Warning, note);
            }
            (Some(bv), Some(av)) if av < bv => res.change(
                label,
                bv.to_string(),
                av.to_string(),
                Severity::Critical,
                t!(
                    "El contador retrocedió: indica una pieza distinta o datos manipulados.",
                    "The counter went backwards: this means a different part or tampered data.",
                    "O contador retrocedeu: indica uma peça diferente ou dados manipulados."
                ),
            ),
            (Some(bv), Some(av))
                if k == COUNTER_POWER_ON_HOURS
                    && av.saturating_sub(bv) as f64 > elapsed_h.max(0.0) + 2.0 =>
            {
                let added = av.saturating_sub(bv);
                let hours = format!("{:.0}", elapsed_h.max(0.0));
                res.change(
                    label,
                    bv.to_string(),
                    av.to_string(),
                    Severity::Critical,
                    &tf!(
                        "Sumó {added} horas de uso, pero solo pasaron {hours} horas entre escaneos: es imposible con el mismo disco.",
                        "It added {added} hours of use, but only {hours} hours passed between scans: impossible for the same disk.",
                        "Somou {added} horas de uso, mas só passaram {hours} horas entre as varreduras: impossível com o mesmo disco."
                    ),
                )
            }
            (Some(bv), Some(av)) if av > bv => {
                let added = av.saturating_sub(bv);
                let note = if k == COUNTER_POWER_ON_HOURS {
                    tf!(
                        "{label}: +{added} horas desde el primer escaneo (de {bv} a {av}).",
                        "{label}: +{added} hours since the first scan (from {bv} to {av}).",
                        "{label}: +{added} horas desde a primeira varredura (de {bv} para {av})."
                    )
                } else {
                    tf!(
                        "{label}: +{added} ciclos desde el primer escaneo (de {bv} a {av}).",
                        "{label}: +{added} cycles since the first scan (from {bv} to {av}).",
                        "{label}: +{added} ciclos desde a primeira varredura (de {bv} para {av})."
                    )
                };
                res.notes.push(note);
                res.raise(Severity::Info);
            }
            _ => {}
        }
    }
}

/// Nombre legible de un campo de detalle o contador, en el idioma activo.
pub fn label_for(k: &str) -> &str {
    match k {
        "version" => t!("Versión", "Version", "Versão"),
        "sku" => "SKU",
        "familia" => t!("Familia", "Family", "Família"),
        "uuid" => "UUID",
        "fecha" => t!("Fecha", "Date", "Data"),
        "modelo" => t!("ID de modelo", "Model ID", "ID do modelo"),
        "stepping" => "Stepping",
        "hilos" => t!("Hilos", "Threads", "Threads"),
        "nucleos" => t!("Núcleos", "Cores", "Núcleos"),
        "socket" => "Socket",
        "processor_id" => "Processor ID",
        "tamaño" => t!("Capacidad", "Capacity", "Capacidade"),
        "tipo" => t!("Tipo", "Type", "Tipo"),
        "velocidad" => t!("Velocidad", "Speed", "Velocidade"),
        "conexion" => t!("Conexión", "Connection", "Conexão"),
        "firmware" => "Firmware",
        "wwn" => "WWN",
        "medio" => t!("Tipo de medio", "Media type", "Tipo de mídia"),
        "ids_pci" => t!("IDs PCI", "PCI IDs", "IDs PCI"),
        "subsistema" => t!("Subsistema", "Subsystem", "Subsistema"),
        "controlador" => t!("Controlador", "Driver", "Driver"),
        "tecnologia" => t!("Tecnología", "Technology", "Tecnologia"),
        "capacidad_diseño" => t!(
            "Capacidad de diseño",
            "Design capacity",
            "Capacidade de projeto"
        ),
        "codigo_producto" => t!("Código de producto", "Product code", "Código do produto"),
        "fabricado" => t!("Fabricación", "Manufactured", "Fabricação"),
        "serie_bios" => t!("Serie (BIOS)", "Serial (BIOS)", "Série (BIOS)"),
        "chip" => "Chip",
        COUNTER_POWER_ON_HOURS => t!("Horas de encendido", "Power-on hours", "Horas ligado"),
        COUNTER_POWER_CYCLES => t!("Ciclos de encendido", "Power cycles", "Ciclos de energia"),
        COUNTER_BATTERY_CYCLES => t!("Ciclos de carga", "Charge cycles", "Ciclos de carga"),
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, TimeZone, Utc};

    fn base() -> Snapshot {
        let mut s = Snapshot::new("pc".into());
        s.created = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        s.elevated = true;
        s.components = vec![
            Component::new(Kind::Placa, "")
                .vendor("HP")
                .model("8707")
                .serial("PCB123"),
            Component::new(Kind::Ram, "DIMM 0")
                .vendor("Samsung")
                .model("M471A1K43")
                .serial("AAA111")
                .detail("tamaño", "8 GB"),
            Component::new(Kind::Ram, "DIMM 1")
                .vendor("Samsung")
                .model("M471A1K43")
                .serial("BBB222")
                .detail("tamaño", "8 GB"),
            Component::new(Kind::Disco, "nvme0n1")
                .vendor("SK hynix")
                .model("BC511")
                .serial("NY12")
                .detail("firmware", "11002101")
                .counter(COUNTER_POWER_ON_HOURS, Some(1000))
                .counter(COUNTER_POWER_CYCLES, Some(500)),
            Component::new(Kind::Monitor, "HDMI-1")
                .vendor("DEL")
                .serial("MON1"),
            Component::new(Kind::Bios, "")
                .vendor("Insyde")
                .model("F.21")
                .detail("fecha", "2022-01-10"),
            Component::new(Kind::Bateria, "BAT0")
                .vendor("HP")
                .serial("BAT1")
                .counter(COUNTER_BATTERY_CYCLES, Some(200)),
            Component::new(Kind::Monitor, "eDP-1")
                .vendor("BOE")
                .serial("LCD9")
                .detail("conexion", "interna"),
        ];
        s
    }

    fn later(s: &Snapshot, hours: i64) -> Snapshot {
        let mut c = s.clone();
        c.created = s.created + Duration::hours(hours);
        c
    }

    fn find(r: &Report, kind: Kind) -> &ComponentResult {
        r.results.iter().find(|x| x.kind == kind).unwrap()
    }

    fn get(s: &mut Snapshot, kind: Kind) -> &mut Component {
        s.components.iter_mut().find(|c| c.kind == kind).unwrap()
    }

    fn hours(s: &mut Snapshot, h: i64) {
        get(s, Kind::Disco)
            .counters
            .insert(COUNTER_POWER_ON_HOURS.into(), h);
    }

    #[test]
    fn no_changes() {
        let b = base();
        let mut a = later(&b, 72);
        hours(&mut a, 1010); // uso normal del técnico
        let r = compare(&b, &a);
        assert!(r.severity <= Severity::Info, "{:#?}", r.results);
        assert_eq!(r.count(Status::Same), b.components.len());
        assert_eq!(r.verdict(), "Sin cambios de hardware");
    }

    #[test]
    fn swapped_ram_detected() {
        let b = base();
        let mut a = later(&b, 24);
        a.components[1].serial = "ZZZ999".into();
        let r = compare(&b, &a);
        let res = find(&r, Kind::Ram);
        assert_eq!(res.status, Status::Changed);
        assert_eq!(res.severity, Severity::Critical);
    }

    #[test]
    fn moved_ram_is_warning_not_replacement() {
        let b = base();
        let mut a = later(&b, 24);
        a.components[1].slot = "DIMM 1".into();
        a.components[2].slot = "DIMM 0".into();
        let r = compare(&b, &a);
        assert_eq!(r.severity, Severity::Warning, "{:#?}", r.results);
        assert_eq!(r.count(Status::Missing), 0);
    }

    #[test]
    fn renamed_disk_is_same_piece() {
        let b = base();
        let mut a = later(&b, 24);
        get(&mut a, Kind::Disco).slot = "nvme1n1".into();
        let r = compare(&b, &a);
        assert!(r.severity <= Severity::Info, "{:#?}", r.results);
    }

    #[test]
    fn disk_counter_regression() {
        let b = base();
        let mut a = later(&b, 24);
        hours(&mut a, 40); // disco distinto con el mismo serial falsificado
        assert_eq!(
            find(&compare(&b, &a), Kind::Disco).severity,
            Severity::Critical
        );
    }

    #[test]
    fn impossible_hours() {
        let b = base();
        let mut a = later(&b, 24);
        hours(&mut a, 1500); // +500 h en 24 h
        assert_eq!(
            find(&compare(&b, &a), Kind::Disco).severity,
            Severity::Critical
        );
    }

    #[test]
    fn missing_and_replaced() {
        let b = base();
        let mut a = later(&b, 24);
        let d = get(&mut a, Kind::Disco);
        d.slot = "sda".into();
        d.serial = "OTRO".into();
        let r = compare(&b, &a);
        assert_eq!(r.count(Status::Missing), 1);
        assert_eq!(r.count(Status::New), 1);
        assert_eq!(r.severity, Severity::Critical);
        assert!(r.results.iter().filter(|x| x.replacement).count() == 2);
    }

    #[test]
    fn external_monitor_is_only_warning() {
        let b = base();
        let mut a = later(&b, 1);
        a.components.retain(|c| c.slot != "HDMI-1");
        let r = compare(&b, &a);
        let res = r.results.iter().find(|x| x.slot == "HDMI-1").unwrap();
        assert_eq!(res.status, Status::Missing);
        assert_eq!(res.severity, Severity::Warning);
        assert_eq!(r.severity, Severity::Warning);
    }

    #[test]
    fn laptop_screen_replaced_is_critical() {
        let b = base();
        let mut a = later(&b, 24);
        a.components.retain(|c| c.slot != "eDP-1");
        a.components.push(
            Component::new(Kind::Monitor, "eDP-1")
                .vendor("AUO")
                .serial("OTRA")
                .detail("conexion", "interna"),
        );
        let r = compare(&b, &a);
        let res = r.results.iter().find(|x| x.slot == "eDP-1").unwrap();
        assert_eq!(res.severity, Severity::Critical);
    }

    #[test]
    fn battery_cycles_backwards_is_critical() {
        let b = base();
        let mut a = later(&b, 24);
        get(&mut a, Kind::Bateria)
            .counters
            .insert(COUNTER_BATTERY_CYCLES.into(), 15);
        assert_eq!(
            find(&compare(&b, &a), Kind::Bateria).severity,
            Severity::Critical
        );
    }

    #[test]
    fn bios_update_is_warning_not_replacement() {
        let b = base();
        let mut a = later(&b, 24);
        let bios = get(&mut a, Kind::Bios);
        bios.model = "F.24".into();
        bios.details.insert("fecha".into(), "2024-05-02".into());
        let r = compare(&b, &a);
        let res = find(&r, Kind::Bios);
        assert_eq!(res.severity, Severity::Warning);
        assert!(res.changes.iter().all(|c| !c.note.is_empty()));
    }

    #[test]
    fn disk_firmware_update_is_warning() {
        let b = base();
        let mut a = later(&b, 24);
        get(&mut a, Kind::Disco)
            .details
            .insert("firmware".into(), "11003101".into());
        assert_eq!(
            find(&compare(&b, &a), Kind::Disco).severity,
            Severity::Warning
        );
    }

    #[test]
    fn ram_upgrade_shows_new_module() {
        let b = base();
        let mut a = later(&b, 24);
        a.components.push(
            Component::new(Kind::Ram, "DIMM 2")
                .vendor("Kingston")
                .serial("KKK333"),
        );
        let r = compare(&b, &a);
        assert_eq!(r.count(Status::New), 1);
        assert_eq!(r.severity, Severity::Warning);
    }

    #[test]
    fn unread_ram_is_not_reported_as_missing() {
        // El "después" se hizo sin sudo: dmidecode no pudo leer la RAM.
        let b = base();
        let mut a = later(&b, 1);
        a.elevated = false;
        a.components.retain(|c| c.kind != Kind::Ram);
        a.unread.push(Kind::Ram);
        let r = compare(&b, &a);
        assert_eq!(r.count(Status::Missing), 0);
        assert_eq!(r.count(Status::NotRead), 2);
        assert_eq!(
            r.severity,
            Severity::Warning,
            "no es crítico, pero tampoco 'sin cambios'"
        );
        assert!(r.verdict().contains("incompleta"));
    }

    #[test]
    fn unread_before_is_not_new_part() {
        let mut b = base();
        b.components.retain(|c| c.kind != Kind::Ram);
        b.unread.push(Kind::Ram);
        let a = later(&base(), 1);
        let r = compare(&b, &a);
        assert_eq!(r.count(Status::New), 0);
        assert_eq!(r.count(Status::NotRead), 2);
        assert_eq!(r.severity, Severity::Warning);
    }

    #[test]
    fn virtual_machine_after_is_critical() {
        let b = base();
        let mut a = later(&b, 1);
        a.virtual_machine = "QEMU".into();
        assert_eq!(compare(&b, &a).severity, Severity::Critical);
    }

    #[test]
    fn different_program_is_flagged() {
        let mut b = base();
        b.program = "aa".repeat(32);
        let mut a = later(&b, 1);
        a.program = "bb".repeat(32);
        let r = compare(&b, &a);
        assert_eq!(r.severity, Severity::Warning);
        assert!(r.notes[0].contains("SHA256SUMS"));
    }

    #[test]
    fn lookalike_serial_is_revealed() {
        let b = base();
        let mut a = later(&b, 1);
        a.components[0].serial = "PCB12\u{0417}".into(); // "З" cirílica parecida a "3"
        let r = compare(&b, &a);
        let ch = &find(&r, Kind::Placa).changes[0];
        assert_eq!(ch.after, "PCB12\\u{0417}");
        assert_eq!(ch.severity, Severity::Critical);
    }

    #[test]
    fn not_elevated_after_is_not_critical() {
        let b = base();
        let mut a = later(&b, 1);
        a.elevated = false;
        a.components[0].serial.clear();
        assert_eq!(
            find(&compare(&b, &a), Kind::Placa).severity,
            Severity::Warning
        );
    }

    #[test]
    fn not_elevated_before_is_not_critical() {
        let mut b = base();
        b.elevated = false;
        b.components[0].serial.clear();
        let a = later(&base(), 1);
        assert_eq!(
            find(&compare(&b, &a), Kind::Placa).severity,
            Severity::Warning
        );
    }

    #[test]
    fn battery_design_capacity_noise_is_ignored() {
        let mut b = base();
        get(&mut b, Kind::Bateria)
            .details
            .insert("capacidad_diseño".into(), "34.5 Wh".into());
        let mut a = later(&b, 24);
        get(&mut a, Kind::Bateria)
            .details
            .insert("capacidad_diseño".into(), "34.8 Wh".into());
        assert!(compare(&b, &a).severity <= Severity::Info);
        // Una batería de otra capacidad sí es un cambio.
        get(&mut a, Kind::Bateria)
            .details
            .insert("capacidad_diseño".into(), "41.0 Wh".into());
        assert_eq!(compare(&b, &a).severity, Severity::Warning);
    }

    #[test]
    fn data_added_by_newer_version_is_info() {
        let b = base();
        let mut a = later(&b, 24);
        get(&mut a, Kind::Placa)
            .details
            .insert("version".into(), "KBC 1.2".into());
        assert_eq!(compare(&b, &a).severity, Severity::Info);
    }

    #[test]
    fn verdict_is_translated() {
        let b = base();
        let r = compare(&b, &later(&b, 1));
        crate::i18n::with(crate::i18n::Lang::En, || {
            assert_eq!(r.verdict(), "No hardware changes");
        });
        crate::i18n::with(crate::i18n::Lang::Pt, || {
            assert_eq!(r.verdict(), "Sem alterações de hardware");
        });
    }
}
