use crate::payload::IdPayload;
use base64::engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD};
use base64::Engine;
use crypto_box::aead::OsRng;
use crypto_box::{PublicKey, SecretKey};
use std::fmt;

pub const PREFIX: &str = "AST1-";

#[derive(Debug, PartialEq, Eq)]
pub enum IdError {
    BadPrefix,
    BadEncoding,
    BadKey,
    Decrypt,
    BadPayload,
}

impl fmt::Display for IdError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            IdError::BadPrefix => "el ID no empieza por AST1- (formato o clave desconocidos)",
            IdError::BadEncoding => "el ID está dañado o incompleto",
            IdError::BadKey => "la clave no es válida",
            IdError::Decrypt => "no se pudo descifrar: clave equivocada o ID alterado",
            IdError::BadPayload => "el contenido del ID no tiene el formato esperado",
        })
    }
}

impl std::error::Error for IdError {}

fn key32(b64: &str) -> Result<[u8; 32], IdError> {
    STANDARD
        .decode(b64.trim())
        .map_err(|_| IdError::BadKey)?
        .try_into()
        .map_err(|_| IdError::BadKey)
}

/// Devuelve (secreta, pública) en base64.
pub fn generate_keypair() -> (String, String) {
    let sk = SecretKey::generate(&mut OsRng);
    let pk = sk.public_key();
    (STANDARD.encode(sk.to_bytes()), STANDARD.encode(pk.as_bytes()))
}

pub fn seal(p: &IdPayload, pubkey_b64: &str) -> Result<String, IdError> {
    let pk = PublicKey::from(key32(pubkey_b64)?);
    let json = serde_json::to_vec(p).map_err(|_| IdError::BadPayload)?;
    let ct = pk.seal(&mut OsRng, &json).map_err(|_| IdError::Decrypt)?;
    Ok(format!("{PREFIX}{}", URL_SAFE_NO_PAD.encode(ct)))
}

pub fn open(token: &str, secret_b64: &str) -> Result<IdPayload, IdError> {
    let body = token.trim().strip_prefix(PREFIX).ok_or(IdError::BadPrefix)?;
    let ct = URL_SAFE_NO_PAD.decode(body).map_err(|_| IdError::BadEncoding)?;
    let sk = SecretKey::from(key32(secret_b64)?);
    let json = sk.unseal(&ct).map_err(|_| IdError::Decrypt)?;
    serde_json::from_slice(&json).map_err(|_| IdError::BadPayload)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::payload::SourceHash;

    fn payload() -> IdPayload {
        IdPayload {
            v: 1,
            hwid: "abc123".into(),
            low_reliability: false,
            sources: vec![SourceHash { name: "bios_uuid".into(), hash: Some("h".into()), reliable: true }],
            findings_hash: "ff".into(),
            utc: "2026-11-13T00:00:00Z".into(),
            checker: "1.0.0".into(),
        }
    }

    #[test]
    fn roundtrip_returns_same_payload() {
        let (sk, pk) = generate_keypair();
        let t = seal(&payload(), &pk).unwrap();
        assert!(t.starts_with("AST1-"));
        assert_eq!(open(&t, &sk).unwrap(), payload());
    }

    #[test]
    fn two_seals_of_same_payload_differ() {
        let (_, pk) = generate_keypair();
        assert_ne!(seal(&payload(), &pk).unwrap(), seal(&payload(), &pk).unwrap());
    }

    #[test]
    fn wrong_secret_gives_decrypt_error() {
        let (_, pk) = generate_keypair();
        let (other_sk, _) = generate_keypair();
        let t = seal(&payload(), &pk).unwrap();
        assert_eq!(open(&t, &other_sk), Err(IdError::Decrypt));
    }

    #[test]
    fn ast9_prefix_gives_bad_prefix() {
        let (sk, _) = generate_keypair();
        assert_eq!(open("AST9-abcd", &sk), Err(IdError::BadPrefix));
    }

    #[test]
    fn truncated_token_gives_error_not_panic() {
        let (sk, pk) = generate_keypair();
        let t = seal(&payload(), &pk).unwrap();
        for n in [0, 5, 6, 20, t.len() - 3] {
            assert!(open(&t[..n], &sk).is_err());
        }
    }

    #[test]
    fn garbage_base64_gives_bad_encoding() {
        let (sk, _) = generate_keypair();
        assert_eq!(open("AST1-@@@@", &sk), Err(IdError::BadEncoding));
    }
}
