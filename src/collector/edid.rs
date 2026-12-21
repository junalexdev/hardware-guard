//! Interpretación del bloque EDID que identifica a una pantalla.

/// Datos de identificación de una pantalla.
#[derive(Debug, Default, PartialEq)]
pub struct Edid {
    pub vendor: String,
    pub product: String,
    pub name: String,
    pub serial: String,
    pub made: String,
}

const HEADER: [u8; 8] = [0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0];

/// Interpreta el bloque EDID base de 128 bytes.
pub fn parse(d: &[u8]) -> Option<Edid> {
    if d.len() < 128 || d[..8] != HEADER {
        return None;
    }
    let m = u16::from_be_bytes([d[8], d[9]]);
    let letter = |shift: u16| (((m >> shift) & 0x1f) as u8 + b'@') as char;
    let mut e = Edid {
        vendor: [letter(10), letter(5), letter(0)].iter().collect(),
        product: format!("{:04X}", u16::from_le_bytes([d[10], d[11]])),
        ..Default::default()
    };
    let num_serial = u32::from_le_bytes([d[12], d[13], d[14], d[15]]);
    if d[17] > 0 {
        e.made = format!("semana {} de {}", d[16], d[17] as u32 + 1990);
    }
    for off in (54..=108).step_by(18) {
        let b = &d[off..off + 18];
        if b[0] != 0 || b[1] != 0 || b[2] != 0 {
            continue; // descriptor de modo de video, no de texto
        }
        let txt = String::from_utf8_lossy(&b[5..]);
        let txt = txt.split('\n').next().unwrap_or("").trim().to_string();
        match b[3] {
            0xFF => e.serial = txt,
            0xFC => e.name = txt,
            _ => {}
        }
    }
    if e.serial.is_empty() && num_serial != 0 {
        e.serial = num_serial.to_string();
    }
    Some(e)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_dell_monitor() {
        let mut d = vec![0u8; 128];
        d[..8].copy_from_slice(&HEADER);
        d[8] = 0x10;
        d[9] = 0xAC; // "DEL"
        d[10] = 0x34;
        d[11] = 0x12;
        d[16] = 10;
        d[17] = 30; // semana 10 de 2020
        let desc = |tag: u8, txt: &str| {
            let mut v = vec![0, 0, 0, tag, 0];
            v.extend_from_slice(txt.as_bytes());
            v.resize(18, b' ');
            v
        };
        d[54..72].copy_from_slice(&desc(0xFF, "CN0ABC123\n"));
        d[72..90].copy_from_slice(&desc(0xFC, "DELL P2419H\n"));
        let e = parse(&d).unwrap();
        assert_eq!(e.vendor, "DEL");
        assert_eq!(e.product, "1234");
        assert_eq!(e.serial, "CN0ABC123");
        assert_eq!(e.name, "DELL P2419H");
        assert_eq!(e.made, "semana 10 de 2020");
    }

    #[test]
    fn rejects_garbage() {
        assert!(parse(&[0u8; 128]).is_none());
        assert!(parse(&[1, 2, 3]).is_none());
    }
}
