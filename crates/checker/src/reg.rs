//! Lectura del registro. En sistemas que no son Windows todo devuelve `None`.

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Hive {
    Hklm,
    Hkcu,
}

impl Hive {
    pub fn name(self) -> &'static str {
        match self {
            Hive::Hklm => "HKLM",
            Hive::Hkcu => "HKCU",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RegValue {
    Dword(u32),
    Str(String),
    Other,
}

impl RegValue {
    pub fn as_u32(&self) -> Option<u32> {
        if let RegValue::Dword(v) = self { Some(*v) } else { None }
    }
    pub fn show(&self) -> String {
        match self {
            RegValue::Dword(v) => v.to_string(),
            RegValue::Str(s) => format!("{s:?}"),
            RegValue::Other => "<binario>".into(),
        }
    }
}

#[cfg(windows)]
mod imp {
    use super::*;
    use winreg::{enums::*, RegKey, RegValue as Raw};

    fn open(h: Hive, path: &str) -> Option<RegKey> {
        let root = RegKey::predef(if h == Hive::Hklm { HKEY_LOCAL_MACHINE } else { HKEY_CURRENT_USER });
        root.open_subkey_with_flags(path, KEY_READ | KEY_WOW64_64KEY).ok()
    }

    fn conv(r: Raw) -> RegValue {
        match r.vtype {
            REG_DWORD if r.bytes.len() >= 4 => RegValue::Dword(u32::from_le_bytes([r.bytes[0], r.bytes[1], r.bytes[2], r.bytes[3]])),
            REG_SZ | REG_EXPAND_SZ => {
                let u: Vec<u16> = r.bytes.chunks_exact(2).map(|c| u16::from_le_bytes([c[0], c[1]])).collect();
                RegValue::Str(String::from_utf16_lossy(&u).trim_end_matches('\0').to_string())
            }
            _ => RegValue::Other,
        }
    }

    pub fn reg_val(h: Hive, path: &str, name: &str) -> Option<RegValue> {
        open(h, path)?.get_raw_value(name).ok().map(conv)
    }
    pub fn reg_values(h: Hive, path: &str) -> Option<Vec<(String, RegValue)>> {
        Some(open(h, path)?.enum_values().filter_map(Result::ok).map(|(n, v)| (n, conv(v))).collect())
    }
    pub fn reg_subkeys(h: Hive, path: &str) -> Option<Vec<String>> {
        Some(open(h, path)?.enum_keys().filter_map(Result::ok).collect())
    }
}

#[cfg(not(windows))]
mod imp {
    use super::*;
    pub fn reg_val(_: Hive, _: &str, _: &str) -> Option<RegValue> { None }
    pub fn reg_values(_: Hive, _: &str) -> Option<Vec<(String, RegValue)>> { None }
    pub fn reg_subkeys(_: Hive, _: &str) -> Option<Vec<String>> { None }
}

pub use imp::{reg_subkeys, reg_val, reg_values};
