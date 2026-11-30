use argon2::{
    password_hash::{rand_core::OsRng, SaltString},
    Argon2, PasswordHash, PasswordHasher, PasswordVerifier,
};
use chrono::{Duration, Utc};
use jsonwebtoken::{decode, encode, DecodingKey, EncodingKey, Header, Validation};
use serde::{Deserialize, Serialize};

#[derive(Debug, thiserror::Error)]
pub enum AuthError {
    #[error("hash error: {0}")]
    Hash(String),
    #[error("token error: {0}")]
    Token(String),
    #[error("expired")]
    Expired,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Claims {
    pub sub: u64,
    pub tenant_id: u64,
    pub role: String,
    pub exp: i64,
    pub jti: String,
}

pub fn hash_password(password: &str) -> Result<String, AuthError> {
    let salt = SaltString::generate(&mut OsRng);
    Argon2::default()
        .hash_password(password.as_bytes(), &salt)
        .map(|h| h.to_string())
        .map_err(|e| AuthError::Hash(e.to_string()))
}

pub fn verify_password(password: &str, hash: &str) -> bool {
    let parsed = match PasswordHash::new(hash) {
        Ok(p) => p,
        Err(_) => return false,
    };
    Argon2::default()
        .verify_password(password.as_bytes(), &parsed)
        .is_ok()
}

pub fn issue_jwt(
    user_id: u64,
    tenant_id: u64,
    role: &str,
    secret: &[u8],
    ttl_min: i64,
) -> Result<String, AuthError> {
    let claims = Claims {
        sub: user_id,
        tenant_id,
        role: role.to_string(),
        exp: (Utc::now() + Duration::minutes(ttl_min)).timestamp(),
        jti: uuid::Uuid::new_v4().to_string(),
    };
    encode(
        &Header::default(),
        &claims,
        &EncodingKey::from_secret(secret),
    )
    .map_err(|e| AuthError::Token(e.to_string()))
}

pub fn verify_jwt(token: &str, secret: &[u8]) -> Result<Claims, AuthError> {
    let data = decode::<Claims>(
        token,
        &DecodingKey::from_secret(secret),
        &Validation::default(),
    )
    .map_err(|e| AuthError::Token(e.to_string()))?;
    if data.claims.exp < Utc::now().timestamp() {
        return Err(AuthError::Expired);
    }
    Ok(data.claims)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn password_roundtrip() {
        let h = hash_password("S3cret!pass").unwrap();
        assert!(verify_password("S3cret!pass", &h));
        assert!(!verify_password("wrong", &h));
    }
    #[test]
    fn jwt_roundtrip() {
        let s = b"test-secret-that-is-long-enough-1234";
        let t = issue_jwt(7, 3, "Employee", s, 15).unwrap();
        let c = verify_jwt(&t, s).unwrap();
        assert_eq!(c.sub, 7);
        assert_eq!(c.tenant_id, 3);
    }
    #[test]
    fn jwt_wrong_secret_rejected() {
        let s = b"test-secret-that-is-long-enough-1234";
        let t = issue_jwt(7, 3, "Employee", s, 15).unwrap();
        assert!(verify_jwt(&t, b"other-secret-that-is-long-enough!!").is_err());
    }
}
