use crate::payload::SourceHash;
use sha2::{Digest, Sha256};

pub const SOURCES: [&str; 4] = ["bios_uuid", "board_serial", "disk_serial", "machine_guid"];

fn sha_hex(s: &str) -> String {
    Sha256::digest(s.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn normalize(raw: &str) -> String {
    raw.trim().to_lowercase()
}

/// Valor vacío o de relleno de fabricante: no sirve para identificar un PC.
pub fn is_junk(raw: &str) -> bool {
    let n = normalize(raw);
    if n.is_empty() || n.chars().all(|c| c == '0' || c == '-' || c == 'f') {
        return true;
    }
    const JUNK: [&str; 12] = [
        "to be filled by o.e.m.",
        "to be filled by oem",
        "default string",
        "none",
        "n/a",
        "not applicable",
        "not specified",
        "system serial number",
        "unknown",
        "base board serial number",
        "123456789",
        "o.e.m.",
    ];
    JUNK.contains(&n.as_str())
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hwid {
    pub hwid: String,
    pub sources: Vec<SourceHash>,
    pub low_reliability: bool,
}

/// HWID derivado de las fuentes fiables, en el orden de `SOURCES`.
pub fn hwid_from_sources(sources: &[SourceHash]) -> String {
    let parts: Vec<String> = SOURCES
        .iter()
        .filter_map(|n| sources.iter().find(|s| s.name == *n && s.reliable))
        .filter_map(|s| s.hash.as_ref().map(|h| format!("{}={h}", s.name)))
        .collect();
    sha_hex(&parts.join("\n"))
}

pub fn compute_hwid(raw: &[(&str, Option<String>)]) -> Hwid {
    let mut sources = Vec::new();
    let mut parts = Vec::new();
    for name in SOURCES {
        let value = raw.iter().find(|(n, _)| *n == name).and_then(|(_, v)| v.as_deref());
        let sh = match value {
            Some(v) if !is_junk(v) => {
                let h = sha_hex(&normalize(v));
                parts.push(format!("{name}={h}"));
                SourceHash { name: name.into(), hash: Some(h), reliable: true }
            }
            _ => SourceHash { name: name.into(), hash: None, reliable: false },
        };
        sources.push(sh);
    }
    Hwid { hwid: hwid_from_sources(&sources), low_reliability: parts.len() < 2, sources }
}

/// Mismo PC probable: 3 o más fuentes fiables coinciden. Las no fiables nunca cuentan.
pub fn likely_same_pc(a: &[SourceHash], b: &[SourceHash]) -> bool {
    let matches = a
        .iter()
        .filter(|x| x.reliable && x.hash.is_some())
        .filter(|x| b.iter().any(|y| y.reliable && y.name == x.name && y.hash == x.hash))
        .count();
    matches >= 3
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw(v: [&str; 4]) -> Vec<(&'static str, Option<String>)> {
        SOURCES.iter().zip(v).map(|(n, s)| (*n, Some(s.to_string()))).collect()
    }

    #[test]
    fn junk_values_are_unreliable() {
        for j in ["To be filled by O.E.M.", "00000000-0000-0000-0000-000000000000", "", "   ", "Default string"] {
            assert!(is_junk(j), "{j}");
        }
        assert!(!is_junk("S3Z9NB0K123456"));
    }

    #[test]
    fn normalization_ignores_case_and_whitespace() {
        let a = compute_hwid(&raw(["AbC-1", "SN1", "D1", "G1"]));
        let b = compute_hwid(&raw(["  abc-1 ", "sn1", "d1", "g1"]));
        assert_eq!(a, b);
    }

    #[test]
    fn hwid_from_sources_matches_compute() {
        let h = compute_hwid(&raw(["u1", "", "d1", "g1"]));
        assert_eq!(hwid_from_sources(&h.sources), h.hwid);
    }

    #[test]
    fn junk_source_is_never_hashed() {
        let h = compute_hwid(&raw(["To be filled by O.E.M.", "SN1", "D1", "G1"]));
        assert_eq!(h.sources[0].hash, None);
        assert!(!h.sources[0].reliable);
        assert!(h.sources[1].reliable);
    }

    #[test]
    fn fewer_than_two_reliable_sets_low_reliability() {
        assert!(compute_hwid(&raw(["", "", "", "G1"])).low_reliability);
        assert!(compute_hwid(&raw(["", "", "", ""])).low_reliability);
        assert!(!compute_hwid(&raw(["U", "", "D", ""])).low_reliability);
    }

    #[test]
    fn same_inputs_same_hwid_and_different_inputs_differ() {
        let a = compute_hwid(&raw(["u1", "s1", "d1", "g1"]));
        assert_eq!(a.hwid, compute_hwid(&raw(["u1", "s1", "d1", "g1"])).hwid);
        assert_ne!(a.hwid, compute_hwid(&raw(["u1", "s1", "d1", "g2"])).hwid);
    }

    #[test]
    fn likely_same_pc_needs_three_of_four_reliable_matches() {
        let a = compute_hwid(&raw(["u1", "s1", "d1", "g1"]));
        let three = compute_hwid(&raw(["u1", "s1", "dX", "g1"]));
        let two = compute_hwid(&raw(["u1", "sX", "dX", "g1"]));
        assert!(likely_same_pc(&a.sources, &three.sources));
        assert!(!likely_same_pc(&a.sources, &two.sources));
    }

    #[test]
    fn junk_sources_never_count_as_match() {
        let a = compute_hwid(&raw(["", "", "", "g1"]));
        let b = compute_hwid(&raw(["", "", "", "g1"]));
        assert!(!likely_same_pc(&a.sources, &b.sources));
    }
}
