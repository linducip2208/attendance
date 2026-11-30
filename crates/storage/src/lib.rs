use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ObjectRef {
    pub bucket: String,
    pub key: String,
    pub content_type: String,
    pub size_bytes: u64,
}

#[derive(Debug, thiserror::Error)]
pub enum StorageError {
    #[error("invalid content type: {0}")]
    ContentType(String),
    #[error("too large: {0} bytes")]
    TooLarge(u64),
    #[error("backend: {0}")]
    Backend(String),
}

/// Selfie evidence goes to S3-compatible storage, NEVER MySQL BLOB.
pub fn validate_selfie(content_type: &str, size_bytes: u64) -> Result<(), StorageError> {
    match content_type {
        "image/jpeg" | "image/webp" => {},
        other => return Err(StorageError::ContentType(other.into())),
    }
    if size_bytes > 5 * 1024 * 1024 {
        return Err(StorageError::TooLarge(size_bytes));
    }
    Ok(())
}

pub fn object_key(tenant_id: u64, employee_id: u64, attendance_id: &str) -> String {
    format!("t{tenant_id}/e{employee_id}/{attendance_id}.jpg")
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn selfie_rules() {
        assert!(validate_selfie("image/jpeg", 100_000).is_ok());
        assert!(validate_selfie("image/png", 100_000).is_err());
        assert!(validate_selfie("image/jpeg", 9_000_000).is_err());
    }
}
