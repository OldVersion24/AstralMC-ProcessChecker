use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceHash {
    pub name: String,
    pub hash: Option<String>,
    pub reliable: bool,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IdPayload {
    pub v: u8,
    pub hwid: String,
    pub low_reliability: bool,
    pub sources: Vec<SourceHash>,
    pub findings_hash: String,
    pub utc: String,
    pub checker: String,
}
