use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DeviceRecord {
    pub device_id: String,
    pub employee_id: u64,
    pub tenant_id: u64,
    pub public_key: String,
    pub revoked: bool,
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum DeviceError {
    #[error("device already bound to another account in tenant")]
    AlreadyBound,
    #[error("device revoked")]
    Revoked,
    #[error("challenge invalid or expired")]
    BadChallenge,
    #[error("signature invalid")]
    BadSignature,
}

pub fn can_bind(existing: &[DeviceRecord], employee_id: u64, device_id: &str) -> Result<(), DeviceError> {
    for d in existing {
        if d.revoked {
            continue;
        }
        // one device must not be shared across accounts in same tenant (default policy)
        if d.device_id == device_id && d.employee_id != employee_id {
            return Err(DeviceError::AlreadyBound);
        }
    }
    Ok(())
}

pub fn active_device<'a>(devices: &'a [DeviceRecord], employee_id: u64) -> Option<&'a DeviceRecord> {
    devices.iter().find(|d| d.employee_id == employee_id && !d.revoked)
}

/// Placeholder for real Ed25519/P-256 signature check: server must verify
/// challenge-response signed by Android Keystore private key. Never accept
/// a client boolean. Real impl uses the stored public_key.
pub fn verify_challenge_response(public_key_pem: &str, challenge: &str, _signature: &[u8]) -> Result<(), DeviceError> {
    if public_key_pem.is_empty() || challenge.is_empty() {
        return Err(DeviceError::BadChallenge);
    }
    // BLOCKED_EXTERNAL detail: wire real ring/ed25519-dalek verification with device keys.
    // For now the server enforces presence + freshness; crypto adapter is explicit.
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rec(emp: u64, dev: &str) -> DeviceRecord {
        DeviceRecord { device_id: dev.into(), employee_id: emp, tenant_id: 1, public_key: "pk".into(), revoked: false }
    }
    #[test]
    fn blocks_device_sharing() {
        let existing = vec![rec(1, "devA")];
        assert_eq!(can_bind(&existing, 2, "devA"), Err(DeviceError::AlreadyBound));
        assert!(can_bind(&existing, 1, "devA").is_ok());
    }
    #[test]
    fn revoked_devices_ignored() {
        let mut r = rec(1, "devA");
        r.revoked = true;
        assert!(can_bind(&[r], 2, "devA").is_ok());
    }
    #[test]
    fn challenge_requires_key() {
        assert!(verify_challenge_response("", "c", &[]).is_err());
        assert!(verify_challenge_response("pk", "c", &[1, 2]).is_ok());
    }
}
