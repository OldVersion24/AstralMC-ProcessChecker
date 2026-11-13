use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Status {
    #[serde(rename = "OK")]
    Ok,
    #[serde(rename = "INFO")]
    Info,
    #[serde(rename = "WARN")]
    Warn,
    #[serde(rename = "FAIL")]
    Fail,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Finding {
    pub cat: String,
    pub title: String,
    pub status: Status,
    pub detail: String,
    pub fix: String,
}

/// SHA-256 (hex) del JSON de los resultados, en el orden dado.
pub fn findings_hash(f: &[Finding]) -> String {
    let json = serde_json::to_string(f).expect("Finding siempre serializa");
    Sha256::digest(json.as_bytes())
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn f(title: &str, detail: &str) -> Finding {
        Finding { cat: "Servicios".into(), title: title.into(), status: Status::Ok, detail: detail.into(), fix: String::new() }
    }

    #[test]
    fn findings_hash_is_stable_and_order_sensitive() {
        let a = vec![f("bam", "ok"), f("DPS", "ok")];
        assert_eq!(findings_hash(&a), findings_hash(&a.clone()));
        let mut b = a.clone();
        b[0].detail = "otro".into();
        assert_ne!(findings_hash(&a), findings_hash(&b));
        let c = vec![a[1].clone(), a[0].clone()];
        assert_ne!(findings_hash(&a), findings_hash(&c));
        assert_eq!(serde_json::to_string(&Status::Warn).unwrap(), "\"WARN\"");
    }
}
