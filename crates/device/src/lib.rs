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

pub fn can_bind(
    existing: &[DeviceRecord],
    employee_id: u64,
    device_id: &str,
) -> Result<(), DeviceError> {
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

pub fn active_device(devices: &[DeviceRecord], employee_id: u64) -> Option<&DeviceRecord> {
    devices
        .iter()
        .find(|d| d.employee_id == employee_id && !d.revoked)
}

/// Verifies a P-256 ECDSA (SHA-256) signature over the raw challenge bytes.
///
/// This is the REAL server-side check for Android Keystore challenge-response:
/// the private key never leaves the device; only the public key is registered.
///
/// Accepted public-key encodings (stored in `employee_devices.public_key`):
/// - PEM SubjectPublicKeyInfo (`-----BEGIN PUBLIC KEY-----`, P-256)
/// - base64 of the SEC1 uncompressed point (65 bytes, `0x04 || X || Y`)
///
/// Accepted signatures: ASN.1 DER ECDSA (what Android Keystore produces).
/// Verification is bound to the exact challenge bytes; any substitution,
/// truncation, or replay with a different challenge fails closed.
pub fn verify_challenge_response(
    public_key: &str,
    challenge: &str,
    signature_der: &[u8],
) -> Result<(), DeviceError> {
    use p256::ecdsa::{signature::Verifier, Signature, VerifyingKey};
    if public_key.is_empty() || challenge.is_empty() || signature_der.is_empty() {
        return Err(DeviceError::BadChallenge);
    }
    let key_bytes: Vec<u8> = if public_key.contains("BEGIN PUBLIC KEY") {
        use p256::pkcs8::DecodePublicKey;
        let key =
            VerifyingKey::from_public_key_pem(public_key).map_err(|_| DeviceError::BadSignature)?;
        key.to_encoded_point(false).as_bytes().to_vec()
    } else {
        base64::Engine::decode(
            &base64::engine::general_purpose::STANDARD,
            public_key.trim(),
        )
        .map_err(|_| DeviceError::BadSignature)?
    };
    let vk = VerifyingKey::from_sec1_bytes(&key_bytes).map_err(|_| DeviceError::BadSignature)?;
    let sig = Signature::from_der(signature_der).map_err(|_| DeviceError::BadSignature)?;
    vk.verify(challenge.as_bytes(), &sig)
        .map_err(|_| DeviceError::BadSignature)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn rec(emp: u64, dev: &str) -> DeviceRecord {
        DeviceRecord {
            device_id: dev.into(),
            employee_id: emp,
            tenant_id: 1,
            public_key: "pk".into(),
            revoked: false,
        }
    }
    #[test]
    fn blocks_device_sharing() {
        let existing = vec![rec(1, "devA")];
        assert_eq!(
            can_bind(&existing, 2, "devA"),
            Err(DeviceError::AlreadyBound)
        );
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
        assert!(verify_challenge_response("pk", "c", &[1, 2]).is_err());
    }
    #[test]
    fn p256_roundtrip_and_tamper() {
        use p256::ecdsa::{signature::Signer, Signature, SigningKey};
        use p256::pkcs8::EncodePublicKey;
        let sk = SigningKey::random(&mut rand_core::OsRng);
        let vk = sk.verifying_key();
        let challenge = "server-nonce-9f3a";
        let sig: Signature = sk.sign(challenge.as_bytes());
        let der = sig.to_der();
        // PEM encoding path
        let pem = vk.to_public_key_pem(Default::default()).unwrap();
        assert!(verify_challenge_response(&pem, challenge, der.as_bytes()).is_ok());
        // base64 SEC1 path
        let sec1b64 = base64::Engine::encode(
            &base64::engine::general_purpose::STANDARD,
            vk.to_encoded_point(false).as_bytes(),
        );
        assert!(verify_challenge_response(&sec1b64, challenge, der.as_bytes()).is_ok());
        // Tampered challenge / wrong key / garbage sig all fail closed
        assert!(verify_challenge_response(&pem, "other-nonce", der.as_bytes()).is_err());
        let other = SigningKey::random(&mut rand_core::OsRng);
        let other_pem = other
            .verifying_key()
            .to_public_key_pem(Default::default())
            .unwrap();
        assert!(verify_challenge_response(&other_pem, challenge, der.as_bytes()).is_err());
        assert!(verify_challenge_response(&pem, challenge, &[0u8; 8]).is_err());
    }
}
