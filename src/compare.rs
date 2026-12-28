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
//! - El nombre de una pieza no es su identidad: si los IDs PCI coinciden, un
//!   nombre distinto solo refleja otra base de datos de nombres; y entre dos
//!   sistemas operativos solo se compara lo que ambos informan igual.

use crate::identity::{self, PciId};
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
    /// El valor nuevo varía solo con el uso (horas, ciclos) o con la medición:
    /// que siga variando no es un hallazgo nuevo (ver el modo vigilancia).
    pub volatile: bool,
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
            volatile: false,
        });
        self.raise(sev);
    }

    /// En la misma posición hay ahora otro dispositivo externo (se conectó
    /// otro monitor al mismo puerto).
    fn swapped_external(&self) -> bool {
        self.status == Status::Changed
            && [&self.before, &self.after]
                .into_iter()
                .all(|c| c.as_ref().is_some_and(Component::is_pluggable))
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

    /// Hubo piezas o datos que no se pudieron comparar (piezas sin leer o
    /// algún escaneo sin permisos de administrador).
    pub fn incomplete(&self) -> bool {
        self.count(Status::NotRead) > 0 || !self.before.elevated || !self.after.elevated
    }

    /// Los escaneos son de sistemas operativos distintos: solo se compara lo
    /// que ambos informan igual.
    pub fn different_os(&self) -> bool {
        identity::different_os(&self.before, &self.after)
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
            Severity::Warning if self.different_os() => t!(
                "Comparación parcial entre sistemas operativos distintos: no se puede afirmar que no haya cambios (revisa el detalle)",
                "Partial comparison between different operating systems: it cannot be stated that nothing changed (see the details)",
                "Comparação parcial entre sistemas operacionais diferentes: não dá para afirmar que não houve mudanças (veja os detalhes)"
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
    /// aviso o crítico, salvo conectar, desconectar o cambiar dispositivos
    /// externos.
    pub fn alerts(&self) -> Vec<&ComponentResult> {
        self.results
            .iter()
            .filter(|r| r.severity >= Severity::Warning)
            .filter(|r| {
                let plug = matches!(r.status, Status::Missing | Status::New);
                let unplugged = plug && r.component().is_external();
                !((unplugged || r.swapped_external()) && r.severity < Severity::Critical)
            })
            .collect()
    }
}

/// Empareja las piezas de ambos escaneos: primero por número de serie (así un
/// disco que pasó de "sda" a "sdb" se reconoce) y luego por posición.
/// Entre sistemas operativos distintos (`cross`) las posiciones tienen otro
/// nombre: se usan además los IDs PCI y, si solo queda una pieza de un tipo a
/// cada lado, se comparan entre sí.
/// Devuelve, para cada pieza de `before`, el índice de su pareja en `after`.
fn pair(before: &[Component], after: &[Component], cross: bool) -> Vec<Option<usize>> {
    let mut used = vec![false; after.len()];
    let mut pairs = vec![None; before.len()];
    for (i, b) in before.iter().enumerate() {
        if b.serial.is_empty() {
            continue;
        }
        let same = |a: &Component| {
            a.kind == b.kind
                && (a.serial == b.serial || (cross && identity::same_serial_across_os(b, a)))
        };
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
    if !cross {
        return pairs;
    }
    for (i, b) in before.iter().enumerate() {
        let Some(id) = PciId::of(b).filter(|_| pairs[i].is_none()) else {
            continue;
        };
        if let Some(j) = (0..after.len()).find(|&j| {
            !used[j] && after[j].kind == b.kind && PciId::of(&after[j]).is_some_and(|x| x.same(&id))
        }) {
            used[j] = true;
            pairs[i] = Some(j);
        }
    }
    for i in 0..before.len() {
        let kind = before[i].kind;
        let left_before =
            (0..before.len()).filter(|&x| pairs[x].is_none() && before[x].kind == kind);
        let left_after: Vec<usize> = (0..after.len())
            .filter(|&j| !used[j] && after[j].kind == kind)
            .collect();
        if let (None, 1, [j]) = (pairs[i], left_before.count(), left_after.as_slice()) {
            used[*j] = true;
            pairs[i] = Some(*j);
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
    if rep.different_os() {
        let (b, a) = (&before.os, &after.os);
        rep.flag(
            tf!(
                "Los escaneos se hicieron desde sistemas operativos distintos ({b} y {a}), que nombran las piezas de otra forma: solo se comparó lo que ambos informan igual. Para una comparación completa, haz los dos escaneos desde el mismo sistema (por ejemplo, la misma USB de Linux «live»).",
                "The scans were made from different operating systems ({b} and {a}), which name parts differently: only what both report the same way was compared. For a complete comparison, run both scans from the same system (for example, the same «live» Linux USB).",
                "As varreduras foram feitas em sistemas operacionais diferentes ({b} e {a}), que dão outros nomes às peças: só foi comparado o que ambos informam igual. Para uma comparação completa, faça as duas varreduras no mesmo sistema (por exemplo, o mesmo pendrive Linux «live»)."
            ),
            Severity::Warning,
        );
    }
    // Sin permisos de administrador faltan números de serie y contadores: la
    // comparación nunca puede darse por completa.
    let elevation_note = match (before.elevated, after.elevated) {
        (true, false) => Some(t!(
            "El primer escaneo se hizo como administrador y este no: ejecuta de nuevo como administrador para una comparación completa.",
            "The first scan ran as administrator and this one did not: run again as administrator for a complete comparison.",
            "A primeira varredura foi feita como administrador e esta não: execute de novo como administrador para uma comparação completa."
        )),
        (false, true) => Some(t!(
            "El primer escaneo se hizo sin permisos de administrador: le faltan números de serie y horas de uso, así que esos datos no se pudieron comparar.",
            "The first scan ran without administrator rights: it lacks serial numbers and usage hours, so those values could not be compared.",
            "A primeira varredura foi feita sem permissões de administrador: faltam números de série e horas de uso, então esses dados não puderam ser comparados."
        )),
        (false, false) => Some(t!(
            "Ninguno de los dos escaneos se hizo como administrador: faltan números de serie y horas de uso, así que la comparación es incompleta. Para una comparación completa, escanea como administrador antes de entregar el equipo y al recogerlo.",
            "Neither scan ran as administrator: serial numbers and usage hours are missing, so the comparison is incomplete. For a complete comparison, scan as administrator before handing over the computer and when picking it up.",
            "Nenhuma das duas varreduras foi feita como administrador: faltam números de série e horas de uso, então a comparação está incompleta. Para uma comparação completa, faça a varredura como administrador antes de entregar o computador e ao buscá-lo."
        )),
        (true, true) => None,
    };
    if let Some(note) = elevation_note {
        rep.flag(note.into(), Severity::Warning);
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

    let cross = rep.different_os();
    let ctx = Context {
        elapsed_h,
        before_elevated: before.elevated,
        after_elevated: after.elevated,
        cross,
    };
    let pairs = pair(&before.components, &after.components, cross);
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
                } else if cross && !identity::serial_is_portable(b) {
                    res.raise(Severity::Warning);
                    res.notes.push(other_os_note().into());
                } else {
                    res.raise(Severity::Critical);
                }
                res
            }
            Some(j) => {
                used[*j] = true;
                let a = &after.components[*j];
                let mut res = ComponentResult::new(a, Status::Same);
                compare_component(&mut res, b, a, &ctx);
                if b.is_pluggable() && a.is_pluggable() {
                    soften_external(&mut res);
                }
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

    // Un tipo de pieza que no se pudo leer y del que no quedó ninguna fila
    // (por ejemplo, la RAM sin sudo en los dos escaneos): sin esta fila el
    // resultado diría "sin cambios" sin haberla comparado nunca.
    let mut unread: Vec<Kind> = before.unread.iter().chain(&after.unread).copied().collect();
    unread.sort();
    unread.dedup();
    for kind in unread {
        if rep.results.iter().any(|r| r.kind == kind) {
            continue;
        }
        let c = Component::new(kind, "").model(t!(
            "(no se pudo leer)",
            "(could not be read)",
            "(não foi possível ler)"
        ));
        let mut res = ComponentResult::new(&c, Status::NotRead);
        let note = match (before.unread.contains(&kind), after.unread.contains(&kind)) {
            (true, true) => t!(
                "No se pudo leer en ninguno de los dos escaneos: esta pieza no se comparó.",
                "It could not be read in either scan: this part was not compared.",
                "Não foi possível ler em nenhuma das duas varreduras: esta peça não foi comparada."
            )
            .to_string(),
            (false, true) => not_read_after_note(),
            _ => t!(
                "El primer escaneo no pudo leer este tipo de pieza: no se puede confirmar que sea la original.",
                "The first scan could not read this kind of part: it cannot be confirmed to be the original.",
                "A primeira varredura não pôde ler este tipo de peça: não dá para confirmar que seja a original."
            )
            .to_string(),
        };
        res.notes.push(note);
        res.raise(Severity::Warning);
        res.after = Some(c);
        rep.results.push(res);
    }

    mark_replacements(&mut rep, cross);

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

/// Candidatos de reemplazo que se describen por pieza. Un equipo real tiene
/// muy pocos; sin límite, dos registros fabricados con cientos de piezas
/// distintas generarían cientos de MB de notas.
const MAX_CANDIDATES: usize = 4;

/// Una pieza que "falta" y otra "nueva" del mismo tipo suelen ser un reemplazo.
fn mark_replacements(rep: &mut Report, cross: bool) {
    let missing = idx(&rep.results, Status::Missing);
    let new = idx(&rep.results, Status::New);
    let mut candidates = vec![0; rep.results.len()];
    for &m in &missing {
        for &n in &new {
            if rep.results[m].kind != rep.results[n].kind {
                continue;
            }
            candidates[m] += 1;
            candidates[n] += 1;
            if candidates[m] <= MAX_CANDIDATES {
                let new_desc = rep.results[n].component().describe();
                rep.results[m].notes.push(tf!(
                    "Posible reemplazo por: {new_desc}",
                    "Possibly replaced by: {new_desc}",
                    "Possível substituição por: {new_desc}"
                ));
            }
            if candidates[n] <= MAX_CANDIDATES {
                let old_desc = rep.results[m].component().describe();
                rep.results[n].notes.push(tf!(
                    "Posiblemente reemplaza a: {old_desc}",
                    "Possibly replaces: {old_desc}",
                    "Possivelmente substitui: {old_desc}"
                ));
            }
            rep.results[m].replacement = true;
            rep.results[n].replacement = true;
            let certain = !cross
                || (identity::serial_is_portable(rep.results[m].component())
                    && identity::serial_is_portable(rep.results[n].component()));
            if certain && !rep.results[m].component().is_external() {
                rep.results[m].raise(Severity::Critical);
                rep.results[n].raise(Severity::Critical);
            }
        }
    }
    for (res, total) in rep.results.iter_mut().zip(candidates) {
        let more = total.saturating_sub(MAX_CANDIDATES);
        if more > 0 {
            res.notes.push(tf!(
                "…y {more} más del mismo tipo.",
                "…and {more} more of the same kind.",
                "…e mais {more} do mesmo tipo."
            ));
        }
    }
}

fn idx(results: &[ComponentResult], s: Status) -> Vec<usize> {
    (0..results.len())
        .filter(|&i| results[i].status == s)
        .collect()
}

/// Condiciones en que se hicieron los dos escaneos.
struct Context {
    /// Horas entre un escaneo y otro.
    elapsed_h: f64,
    before_elevated: bool,
    after_elevated: bool,
    /// Sistemas operativos distintos.
    cross: bool,
}

/// Conectar otro monitor en el mismo puerto no es un cambio de pieza del
/// equipo: se informa como aviso, igual que desconectarlo.
fn soften_external(res: &mut ComponentResult) {
    if res.changes.is_empty() {
        return;
    }
    for c in &mut res.changes {
        c.severity = c.severity.min(Severity::Warning);
    }
    res.severity = res.severity.min(Severity::Warning);
    res.notes.push(
        t!(
            "Es un dispositivo externo: puede ser otro aparato conectado en el mismo puerto.",
            "This is an external device: it may be another one plugged into the same port.",
            "É um dispositivo externo: pode ser outro aparelho conectado na mesma porta."
        )
        .into(),
    );
}

fn other_os_note() -> &'static str {
    t!(
        "Cada sistema operativo informa este dato de otra forma: no se puede confirmar si es la misma pieza.",
        "Each operating system reports this value differently: it cannot be confirmed whether it is the same part.",
        "Cada sistema operacional informa este dado de outra forma: não dá para confirmar se é a mesma peça."
    )
}

fn renamed_note() -> &'static str {
    t!(
        "Es la misma pieza (coincide su identificador): solo cambió el nombre que le da el sistema.",
        "It is the same part (its identifier matches): only the name given by the system changed.",
        "É a mesma peça (o identificador coincide): só mudou o nome dado pelo sistema."
    )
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

/// Diferencia relativa entre dos capacidades de diseño de batería en la misma
/// unidad (0.032 = 3,2 %).
fn capacity_drift(before: &str, after: &str) -> Option<f64> {
    let num = |s: &str| -> Option<(f64, String)> {
        let (n, unit) = s.trim().split_once(' ')?;
        Some((n.parse().ok()?, unit.to_string()))
    };
    let ((b, ub), (a, ua)) = (num(before)?, num(after)?);
    (ub == ua && b > 0.0).then(|| ((a - b) / b).abs())
}

/// Algunas baterías recalculan la capacidad "de diseño" que informan. Hasta un
/// 3 % no se menciona; hasta un 10 %, solo se informa, y únicamente si el
/// resto de los datos coincide y los ciclos de carga no bajaron.
const CAPACITY_NOISE: f64 = 0.03;
const CAPACITY_RECALCULATED: f64 = 0.10;

fn same_battery_evidence(b: &Component, a: &Component) -> bool {
    let cycles = |c: &Component| c.counters.get(COUNTER_BATTERY_CYCLES).copied();
    b.serial == a.serial
        && b.vendor == a.vendor
        && b.model == a.model
        && matches!((cycles(b), cycles(a)), (Some(b), Some(a)) if a >= b)
}

/// La BIOS nueva es más antigua que la anterior. Acepta los dos formatos en
/// que se guarda la fecha: "08/17/2021" (Linux) y "2021-08-17" (Windows).
fn older_bios(before: &str, after: &str) -> bool {
    let date = |s: &str| {
        ["%m/%d/%Y", "%Y-%m-%d"]
            .iter()
            .find_map(|f| chrono::NaiveDate::parse_from_str(s.trim(), f).ok())
    };
    matches!((date(before), date(after)), (Some(b), Some(a)) if a < b)
}

fn compare_component(res: &mut ComponentResult, b: &Component, a: &Component, ctx: &Context) {
    let &Context {
        elapsed_h,
        before_elevated,
        after_elevated,
        cross,
    } = ctx;
    // Registra el cambio de un campo. Un dato vacío por falta de permisos no
    // es un cambio de pieza: se informa como aviso con la solución.
    let field = |res: &mut ComponentResult,
                 name: &str,
                 bv: &str,
                 av: &str,
                 shown: (String, String),
                 sev: Severity,
                 note: &str| {
        // Entre sistemas distintos, que uno no informe un dato es lo normal.
        if bv == av || (cross && (bv.is_empty() || av.is_empty())) {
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

    if b.slot != a.slot && (!cross || b.kind == Kind::Ram) {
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

    let same_serial = if cross {
        identity::same_serial_across_os(b, a)
    } else {
        b.serial == a.serial
    };
    if !same_serial {
        let portable =
            !cross || (identity::serial_is_portable(b) && identity::serial_is_portable(a));
        let no_factory_mac = b.kind == Kind::Red && (b.serial.is_empty() || a.serial.is_empty());
        let (sev, note) = if no_factory_mac {
            (
                Severity::Warning,
                t!(
                    "Uno de los escaneos no pudo leer la dirección de fábrica (por ejemplo, con la MAC aleatoria activada): no se puede confirmar que sea el mismo adaptador.",
                    "One of the scans could not read the factory address (for example, with a random MAC enabled): it cannot be confirmed to be the same adapter.",
                    "Uma das varreduras não conseguiu ler o endereço de fábrica (por exemplo, com o MAC aleatório ativado): não dá para confirmar que seja o mesmo adaptador."
                ),
            )
        } else if portable {
            (Severity::Critical, "")
        } else {
            (Severity::Warning, other_os_note())
        };
        field(
            res,
            t!("Número de serie", "Serial number", "Número de série"),
            &b.serial,
            &a.serial,
            reveal(&b.serial, &a.serial),
            sev,
            note,
        );
    }

    // Los IDs PCI identifican la pieza; su nombre sale de una base de datos
    // del sistema (pci.ids, el controlador de Windows) que cambia al actualizar.
    let pci = PciId::of(b).zip(PciId::of(a));
    let same_pci = pci.as_ref().is_some_and(|(b, a)| b.same(a));
    if let Some((bi, ai)) = pci.filter(|_| cross && !same_pci) {
        res.change(
            label_for("ids_pci"),
            bi.text(),
            ai.text(),
            Severity::Critical,
            "",
        );
    }
    let only_name = same_pci || (cross && same_serial);
    // La "versión" de la BIOS es su modelo: cambiarla es actualizarla, no
    // cambiar una pieza (la placa se delata por su número de serie).
    let name_rule = |bios_model: bool| {
        if only_name {
            (Severity::Info, renamed_note())
        } else if cross && !identity::name_is_portable(b.kind) {
            (Severity::Warning, other_os_note())
        } else if bios_model {
            detail_rule(Kind::Bios, "fecha")
        } else {
            (Severity::Critical, "")
        }
    };
    let (sev, note) = name_rule(false);
    field(
        res,
        t!("Fabricante", "Manufacturer", "Fabricante"),
        &b.vendor,
        &a.vendor,
        reveal(&b.vendor, &a.vendor),
        sev,
        note,
    );
    let (sev, note) = name_rule(b.kind == Kind::Bios);
    field(
        res,
        t!("Modelo", "Model", "Modelo"),
        &b.model,
        &a.model,
        reveal(&b.model, &a.model),
        sev,
        note,
    );

    if b.serial.is_empty()
        && a.serial.is_empty()
        && !matches!(b.kind, Kind::Bios | Kind::Cpu | Kind::Gpu)
    {
        // Sin permisos no se sabe si la pieza no tiene número de serie o si
        // simplemente no se pudo leer: se dice lo que se sabe.
        let note = if before_elevated && after_elevated {
            t!(
                "Esta pieza no informa número de serie: la comparación se basa en modelo y características.",
                "This part does not report a serial number: the comparison relies on model and characteristics.",
                "Esta peça não informa número de série: a comparação se baseia em modelo e características."
            )
        } else {
            t!(
                "No hay número de serie en ninguno de los dos escaneos (sin permisos de administrador suele no poder leerse): la comparación se basa en modelo y características.",
                "Neither scan has a serial number (it usually cannot be read without administrator rights): the comparison relies on model and characteristics.",
                "Nenhuma das varreduras tem número de série (sem permissões de administrador normalmente não dá para lê-lo): a comparação se baseia em modelo e características."
            )
        };
        res.notes.push(note.into());
    }

    let keys: BTreeSet<&String> = b.details.keys().chain(a.details.keys()).collect();
    for k in keys {
        if cross && !identity::detail_is_portable(k) {
            continue;
        }
        let (sev, note) = if k == "subsistema" && same_pci {
            (Severity::Info, renamed_note())
        } else {
            detail_rule(b.kind, k)
        };
        let get = |c: &Component| c.details.get(k).cloned().unwrap_or_default();
        let (bv, av) = (get(b), get(a));
        if bv == av {
            continue;
        }
        if k == "capacidad_diseño" {
            let drift = capacity_drift(&bv, &av).unwrap_or(f64::INFINITY);
            if drift <= CAPACITY_NOISE {
                continue;
            }
            if drift <= CAPACITY_RECALCULATED && !cross && same_battery_evidence(b, a) {
                res.notes.push(tf!(
                    "La capacidad de diseño que informa la batería pasó de {bv} a {av}. Algunas la recalculan; el resto de sus datos coincide y los ciclos no bajaron.",
                    "The design capacity reported by the battery went from {bv} to {av}. Some batteries recalculate it; its other data matches and the cycle count did not go down.",
                    "A capacidade de projeto informada pela bateria passou de {bv} para {av}. Algumas a recalculam; os demais dados coincidem e os ciclos não diminuíram."
                ));
                res.raise(Severity::Info);
                continue;
            }
        }
        if cross && identity::same_detail_across_os(k, &bv, &av) {
            continue;
        }
        let shown = plain(
            &crate::i18n::display_value(k, &bv),
            &crate::i18n::display_value(k, &av),
        );
        // Un dato que el primer registro no tenía (lo agregó una versión más
        // nueva del programa) no indica un cambio de pieza: solo se informa.
        if bv.is_empty() && before_elevated && !av.is_empty() && !cross {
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
        let note = if b.kind == Kind::Bios && k == "fecha" && older_bios(&bv, &av) {
            t!(
                "La BIOS es ahora MÁS ANTIGUA que antes: una actualización normal no hace eso. Pregunta por qué la cambiaron.",
                "The BIOS is now OLDER than before: a normal update does not do that. Ask why it was changed.",
                "A BIOS agora é MAIS ANTIGA que antes: uma atualização normal não faz isso. Pergunte por que foi trocada."
            )
        } else {
            note
        };
        let n = res.changes.len();
        field(res, label_for(k), &bv, &av, shown, sev, note);
        if k == "capacidad_diseño" {
            res.changes[n..].iter_mut().for_each(|c| c.volatile = true);
        }
    }

    // Windows guarda la hora local en el reloj del equipo y Linux la lee como
    // UTC: al cambiar de sistema, la hora puede correrse hasta 14 horas.
    let clock_slack = if cross { 16.0 } else { 2.0 };
    let first_counter = res.changes.len();
    let keys: BTreeSet<&String> = b.counters.keys().chain(a.counters.keys()).collect();
    for k in keys {
        // Windows cuenta arranques del motor y Linux encendidos: no es lo mismo.
        if cross && k == COUNTER_POWER_CYCLES {
            continue;
        }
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
                    && av.saturating_sub(bv) as f64 > elapsed_h.max(0.0) + clock_slack =>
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
    res.changes[first_counter..]
        .iter_mut()
        .for_each(|c| c.volatile = true);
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
    fn ram_unread_in_both_scans_is_never_unchanged() {
        // Caso real: dos escaneos sin sudo. La RAM no aparece en ninguno y
        // antes el resultado decía "sin cambios" sin haberla comparado.
        let mut b = base();
        b.elevated = false;
        b.components.retain(|c| c.kind != Kind::Ram);
        b.unread.push(Kind::Ram);
        let a = later(&b, 2);
        let r = compare(&b, &a);
        let ram: Vec<_> = r.results.iter().filter(|x| x.kind == Kind::Ram).collect();
        assert_eq!(ram.len(), 1);
        assert_eq!(ram[0].status, Status::NotRead);
        assert!(r.incomplete());
        assert_eq!(r.severity, Severity::Warning);
        assert!(r.verdict().contains("incompleta"));
    }

    #[test]
    fn two_unprivileged_scans_are_incomplete() {
        let mut b = base();
        b.elevated = false;
        let a = later(&b, 2);
        let r = compare(&b, &a);
        assert!(r.incomplete());
        assert_eq!(r.severity, Severity::Warning);
        assert!(r.verdict().contains("incompleta"));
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
    fn battery_that_recalculates_its_capacity_is_not_a_change() {
        // Caso real: la misma batería informó 34.5 Wh y ocho días después 35.6.
        let set = |s: &mut Snapshot, cap: &str, cycles: i64| {
            let bat = get(s, Kind::Bateria);
            bat.serial.clear();
            bat.details.insert("capacidad_diseño".into(), cap.into());
            bat.counters.insert(COUNTER_BATTERY_CYCLES.into(), cycles);
        };
        let mut b = base();
        set(&mut b, "34.5 Wh", 310);
        let mut a = later(&b, 24 * 8);
        set(&mut a, "35.6 Wh", 320);
        let r = compare(&b, &a);
        let bat = find(&r, Kind::Bateria);
        assert_eq!(bat.severity, Severity::Info);
        assert!(bat.notes.iter().any(|n| n.contains("de 34.5 Wh a 35.6 Wh")));
        // Con menos ciclos es otra batería; sin ciclos no hay prueba de que
        // sea la misma; y más de un 10 % ya no se explica por un recálculo.
        set(&mut a, "35.6 Wh", 12);
        assert_eq!(compare(&b, &a).severity, Severity::Critical);
        set(&mut a, "35.6 Wh", 320);
        get(&mut a, Kind::Bateria).counters.clear();
        assert_eq!(compare(&b, &a).severity, Severity::Warning);
        set(&mut a, "39.0 Wh", 320);
        assert_eq!(compare(&b, &a).severity, Severity::Warning);
    }

    #[test]
    fn adapter_without_factory_mac_is_a_warning() {
        let with = |mac: &str, pci: &str| {
            let mut s = base();
            s.add(
                Component::new(Kind::Red, "wlo1")
                    .vendor("Realtek")
                    .serial(mac)
                    .detail("ids_pci", pci),
            );
            s
        };
        let b = with("74:12:B3:01:02:03", "10ec:c821 sub 103c:831a");
        let sev = |a: Snapshot| compare(&b, &a).severity;
        assert_eq!(sev(with("", "10ec:c821 sub 103c:831a")), Severity::Warning);
        // Otra tarjeta u otra dirección de fábrica siguen siendo críticas.
        assert_eq!(sev(with("", "8086:2723 sub 8086:0084")), Severity::Critical);
        let other = with("74:12:B3:01:02:04", "10ec:c821 sub 103c:831a");
        assert_eq!(sev(other), Severity::Critical);
    }

    #[test]
    fn bios_downgrade_is_pointed_out() {
        let note = |before: &str, after: &str| {
            let mut b = base();
            let date = |s: &mut Snapshot, d: &str| {
                get(s, Kind::Bios).details.insert("fecha".into(), d.into())
            };
            date(&mut b, before);
            let mut a = later(&b, 24);
            date(&mut a, after);
            let r = compare(&b, &a);
            let res = find(&r, Kind::Bios);
            assert_eq!(res.severity, Severity::Warning);
            res.changes[0].note.clone()
        };
        assert!(note("08/17/2021", "03/02/2020").contains("MÁS ANTIGUA"));
        assert!(note("2021-08-17", "2020-12-30").contains("MÁS ANTIGUA"));
        assert!(!note("12/30/2020", "01/05/2021").contains("MÁS ANTIGUA"));
        assert!(!note("sin fecha", "01/05/2021").contains("MÁS ANTIGUA"));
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

    fn gpu(vendor: &str, model: &str, ids: &str) -> Component {
        Component::new(Kind::Gpu, "0000:03:00.0")
            .vendor(vendor)
            .model(model)
            .detail("ids_pci", ids)
            .detail("subsistema", format!("{vendor} {model}"))
    }

    #[test]
    fn renamed_gpu_with_same_pci_ids_is_info() {
        // Actualizar la base de datos pci.ids cambia el nombre, no la tarjeta.
        let ids = "1002:1636 sub 103c:8707";
        let mut b = base();
        b.components.push(gpu("AMD", "Device 1636", ids));
        let mut a = later(&b, 24);
        *get(&mut a, Kind::Gpu) = gpu("AMD/ATI", "Renoir", ids);
        let r = compare(&b, &a);
        assert_eq!(r.severity, Severity::Info, "{:#?}", r.results);
        assert_eq!(r.verdict(), "Sin cambios de hardware");
        assert!(r.alerts().is_empty());
        // Otra tarjeta en la misma ranura sigue siendo un cambio crítico.
        *get(&mut a, Kind::Gpu) = gpu("AMD/ATI", "Navi", "1002:7340 sub 103c:8707");
        assert_eq!(compare(&b, &a).severity, Severity::Critical);
        // Y una con el mismo chip pero de otro fabricante, también.
        *get(&mut a, Kind::Gpu) = gpu("AMD/ATI", "Renoir", "1002:1636 sub 1043:8707");
        assert_eq!(compare(&b, &a).severity, Severity::Critical);
    }

    #[test]
    fn other_external_monitor_in_same_port_is_warning_without_alert() {
        let b = base();
        let mut a = later(&b, 1);
        let m = a.components.iter_mut().find(|c| c.slot == "HDMI-1");
        let m = m.unwrap();
        m.vendor = "SAM".into();
        m.serial = "OFICINA".into();
        let r = compare(&b, &a);
        assert_eq!(r.severity, Severity::Warning, "{:#?}", r.results);
        assert!(r.alerts().is_empty());
        // Un registro antiguo no marcaba la pantalla interna: su conector basta.
        let mut b = base();
        let lcd = b.components.iter_mut().find(|c| c.slot == "eDP-1").unwrap();
        lcd.details.clear();
        let mut a = later(&b, 1);
        let lcd = a.components.iter_mut().find(|c| c.slot == "eDP-1").unwrap();
        lcd.serial = "OTRA".into();
        assert_eq!(compare(&b, &a).severity, Severity::Critical);
    }

    /// El mismo equipo visto desde Windows y desde Linux.
    fn windows_and_linux() -> (Snapshot, Snapshot) {
        let mut w = Snapshot::new("pc".into());
        w.created = Utc.with_ymd_and_hms(2026, 12, 1, 10, 0, 0).unwrap();
        w.elevated = true;
        let mut l = later(&w, 24);
        w.os = "windows/x86_64".into();
        l.os = "linux/x86_64".into();
        w.components = vec![
            Component::new(Kind::Sistema, "")
                .vendor("HP")
                .serial("5CD1")
                .detail("uuid", "ABCD-12"),
            Component::new(Kind::Bios, "")
                .vendor("Insyde")
                .model("F.21")
                .detail("fecha", "2022-01-10"),
            Component::new(Kind::Ram, "BANK 0 / DIMM 0")
                .vendor("Samsung")
                .serial("AAA111")
                .detail("tamaño", "8 GB")
                .detail("velocidad", "3200"),
            Component::new(Kind::Disco, "Disco 0")
                .model("NVMe SSD 980")
                .serial("0025_3844_11B0_1234.")
                .detail("tamaño", "512 GB")
                .counter(COUNTER_POWER_ON_HOURS, Some(1000))
                .counter(COUNTER_POWER_CYCLES, Some(900)),
            Component::new(
                Kind::Gpu,
                "PCI\\VEN_1002&DEV_1636&SUBSYS_8707103C&REV_C3\\4&1",
            )
            .vendor("Advanced Micro Devices, Inc.")
            .model("AMD Radeon(TM) Graphics"),
            Component::new(Kind::Bateria, "ACPI\\PNP0C0A\\0_0")
                .vendor("HP")
                .model("Primary")
                .serial("SerialNumber"),
        ];
        l.components = vec![
            Component::new(Kind::Sistema, "")
                .vendor("HP")
                .serial("5CD1")
                .detail("sku", "2B1")
                .detail("uuid", "abcd-12"),
            Component::new(Kind::Bios, "")
                .vendor("Insyde")
                .model("F.21")
                .detail("fecha", "01/10/2022"),
            Component::new(Kind::Ram, "BANK 0 / DIMM 0")
                .vendor("Samsung")
                .serial("AAA111")
                .detail("tamaño", "8192 MB")
                .detail("velocidad", "3200 MT/s"),
            Component::new(Kind::Disco, "nvme0n1")
                .model("Samsung SSD 980")
                .serial("S64DNX0R")
                .detail("tamaño", "512 GB")
                .detail("wwn", "eui.0025384411b01234")
                .counter(COUNTER_POWER_ON_HOURS, Some(1010))
                .counter(COUNTER_POWER_CYCLES, Some(300)),
            gpu("AMD/ATI", "Renoir", "1002:1636 sub 103c:8707"),
            Component::new(Kind::Bateria, "BAT0")
                .vendor("Hewlett-Packard")
                .model("Primary"),
        ];
        (w, l)
    }

    #[test]
    fn same_computer_from_another_os_is_partial_not_critical() {
        let (w, l) = windows_and_linux();
        for (b, a) in [(w.clone(), l.clone()), (l, w)] {
            let mut a = a;
            a.created = b.created + Duration::hours(24);
            get(&mut a, Kind::Disco)
                .counters
                .insert(COUNTER_POWER_ON_HOURS.into(), 1010);
            let mut b = b;
            get(&mut b, Kind::Disco)
                .counters
                .insert(COUNTER_POWER_ON_HOURS.into(), 1000);
            let r = compare(&b, &a);
            assert_eq!(r.severity, Severity::Warning, "{:#?}", r.results);
            assert_eq!(r.count(Status::Missing) + r.count(Status::New), 0);
            assert!(r.verdict().contains("parcial"), "{}", r.verdict());
            assert!(r.notes[0].contains("sistemas operativos distintos"));
        }
    }

    #[test]
    fn real_swaps_are_still_critical_from_another_os() {
        type Edit = fn(&mut Snapshot);
        let edits: [(&str, Edit); 6] = [
            ("serie de RAM", |l| get(l, Kind::Ram).serial = "ZZZ".into()),
            ("falta la RAM", |l| {
                l.components.retain(|c| c.kind != Kind::Ram)
            }),
            ("serie del equipo", |l| {
                get(l, Kind::Sistema).serial = "OTRO".into()
            }),
            ("tamaño del disco", |l| {
                let d = get(l, Kind::Disco);
                d.details.insert("tamaño".into(), "256 GB".into());
            }),
            ("horas que retroceden", |l| hours(l, 40)),
            ("otra GPU", |l| {
                *get(l, Kind::Gpu) = gpu("NVIDIA", "TU117", "10de:1f91 sub 103c:8707")
            }),
        ];
        for (name, edit) in edits {
            let (w, mut l) = windows_and_linux();
            edit(&mut l);
            assert_eq!(compare(&w, &l).severity, Severity::Critical, "{name}");
        }
    }

    #[test]
    fn go_era_macos_name_is_the_same_os() {
        let mut b = base();
        b.os = "darwin/arm64".into();
        let mut a = later(&b, 1);
        a.os = "macos/aarch64".into();
        assert!(!compare(&b, &a).different_os());
    }

    #[test]
    fn replacement_notes_are_bounded() {
        let mk = |prefix: &str| {
            let mut s = base();
            s.components = (0..crate::model::MAX_COMPONENTS)
                .map(|i| {
                    Component::new(Kind::Ram, format!("{prefix}{i}"))
                        .model("m".repeat(500))
                        .serial(format!("{prefix}{i}"))
                })
                .collect();
            s
        };
        let r = compare(&mk("a"), &mk("b"));
        let bytes: usize = r
            .results
            .iter()
            .flat_map(|x| &x.notes)
            .map(String::len)
            .sum();
        assert!(bytes < 4 * 1024 * 1024, "{bytes}");
        assert!(r.results.iter().all(|x| x.replacement
            && x.severity == Severity::Critical
            && x.notes.last().unwrap().contains("508 más")));
    }
}
