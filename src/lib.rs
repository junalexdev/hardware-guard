//! Hardware Guard: registra el hardware de la computadora antes de llevarla al
//! servicio técnico y detecta si alguna pieza fue cambiada al recogerla.
//!
//! Organización:
//! - [`collector`]: lee el hardware (un módulo por sistema operativo).
//! - [`model`]: estructuras del registro (lo que se guarda y se firma).
//! - [`snapshot`]: guarda, lee y verifica registros con su código.
//! - [`compare`]: compara dos registros y decide la gravedad de cada cambio.
//! - [`identity`]: qué hace que una pieza sea la misma en otro sistema operativo.
//! - [`report`]: reportes en terminal y HTML verificables.
//! - [`backup`]: copia el reporte a una memoria USB.
//! - [`watch`]: modo vigilancia (revisión automática y avisos al celular).
//! - [`i18n`]: idiomas de la interfaz.
//! - [`util`]: utilidades de seguridad (archivos, texto, programas).

#![forbid(unsafe_code)]

pub mod i18n;
pub mod identity;

pub mod backup;
pub mod collector;
pub mod compare;
pub mod model;
pub mod report;
pub mod snapshot;
pub mod util;
pub mod watch;
