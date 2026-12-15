//! Lectura pura de la tabla SMBIOS (sin APIs de Windows, se prueba en cualquier SO).

/// Devuelve (UUID del sistema, serie de la placa base) a partir de los datos
/// de `GetSystemFirmwareTable('RSMB')`: cabecera de 8 bytes y luego las estructuras.
pub fn parse_smbios(raw: &[u8]) -> (Option<String>, Option<String>) {
    let mut uuid = None;
    let mut board = None;
    if raw.len() < 8 {
        return (None, None);
    }
    let len = u32::from_le_bytes([raw[4], raw[5], raw[6], raw[7]]) as usize;
    let data = &raw[8..raw.len().min(8 + len)];
    let mut i = 0;
    while i + 4 <= data.len() {
        let (ty, flen) = (data[i], data[i + 1] as usize);
        if flen < 4 || i + flen > data.len() {
            break;
        }
        let formatted = &data[i..i + flen];
        let mut j = i + flen;
        let mut strings: Vec<&[u8]> = Vec::new();
        // Cadenas terminadas en NUL; una cadena vacía (doble NUL) cierra la estructura.
        while j < data.len() {
            let end = data[j..].iter().position(|&b| b == 0).map_or(data.len(), |p| j + p);
            if end == j {
                break;
            }
            strings.push(&data[j..end]);
            j = end + 1;
        }
        j += 1; // el NUL final
        let string_at = |idx: u8| -> Option<String> {
            (idx > 0).then(|| strings.get(idx as usize - 1)).flatten().map(|s| String::from_utf8_lossy(s).trim().to_string())
        };
        match ty {
            1 if flen >= 0x19 => {
                let u = &formatted[8..24];
                uuid = Some(format!(
                    "{:08x}-{:04x}-{:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
                    u32::from_le_bytes([u[0], u[1], u[2], u[3]]),
                    u16::from_le_bytes([u[4], u[5]]),
                    u16::from_le_bytes([u[6], u[7]]),
                    u[8], u[9], u[10], u[11], u[12], u[13], u[14], u[15]
                ));
            }
            2 if flen >= 8 => board = string_at(formatted[7]),
            127 => break,
            _ => {}
        }
        i = j;
    }
    (uuid, board)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn table() -> Vec<u8> {
        let mut t = Vec::new();
        // Tipo 1: 0x1B bytes formateados, UUID en 8..24
        let mut s1 = vec![1u8, 0x1B, 1, 0, 1, 2, 3, 4];
        s1.extend_from_slice(&[0x78, 0x56, 0x34, 0x12, 0xBC, 0x9A, 0xF0, 0xDE, 1, 2, 3, 4, 5, 6, 7, 8]);
        s1.resize(0x1B, 0);
        t.extend(s1);
        t.extend(b"ACME\0PC\0\0");
        // Tipo 2: serie de la placa = cadena 2
        let mut s2 = vec![2u8, 8, 2, 0, 1, 0, 0, 1];
        s2[7] = 2;
        t.extend(s2);
        t.extend(b"ASUS\0SN-BOARD-77\0\0");
        t.extend([127u8, 4, 0, 0, 0, 0]);
        let mut raw = vec![0u8, 3, 0, 0];
        raw.extend((t.len() as u32).to_le_bytes());
        raw.extend(t);
        raw
    }

    #[test]
    fn parses_uuid_and_board_serial() {
        let (u, b) = parse_smbios(&table());
        assert_eq!(u.as_deref(), Some("12345678-9abc-def0-0102-030405060708"));
        assert_eq!(b.as_deref(), Some("SN-BOARD-77"));
    }

    #[test]
    fn garbage_input_does_not_panic() {
        assert_eq!(parse_smbios(&[]), (None, None));
        assert_eq!(parse_smbios(&[0; 7]), (None, None));
        let _ = parse_smbios(&[0xFF; 64]);
    }
}
