use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LivenessChallenge {
    pub id: String,
    pub action: LivenessAction,
    pub nonce: String,
    pub expires_at: chrono::DateTime<chrono::Utc>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum LivenessAction {
    Blink,
    TurnLeft,
    TurnRight,
    Smile,
}

impl LivenessAction {
    pub fn random() -> Self {
        // deterministic rotation is fine server-side; nonce provides unpredictability
        use std::time::{SystemTime, UNIX_EPOCH};
        let n = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos())
            .unwrap_or(0);
        match n % 4 {
            0 => Self::Blink,
            1 => Self::TurnLeft,
            2 => Self::TurnRight,
            _ => Self::Smile,
        }
    }
}

#[derive(Debug, thiserror::Error, PartialEq)]
pub enum BioError {
    #[error("challenge expired")]
    Expired,
    #[error("nonce mismatch / replay detected")]
    Replay,
    #[error("similarity {0:.3} below threshold {1:.3}")]
    BelowThreshold(f32, f32),
    #[error("provider not configured")]
    NotConfigured,
}

/// Abstraction — real provider (e.g. ONNX/ArcFace/TFLite) implements this.
/// No fake image-diffing allowed to claim liveness.
#[async_trait::async_trait]
pub trait BiometricProvider: Send + Sync {
    async fn enroll(&self, employee_id: u64, template: &[u8]) -> Result<String, BioError>;
    async fn match_faces(&self, enrolled: &[u8], probe: &[u8]) -> Result<f32, BioError>;
}

pub struct NoopProvider;
#[async_trait::async_trait]
impl BiometricProvider for NoopProvider {
    async fn enroll(&self, _e: u64, _t: &[u8]) -> Result<String, BioError> {
        Err(BioError::NotConfigured)
    }
    async fn match_faces(&self, _a: &[u8], _b: &[u8]) -> Result<f32, BioError> {
        Err(BioError::NotConfigured)
    }
}

pub fn verify_similarity(score: f32, threshold: f32) -> Result<(), BioError> {
    if score >= threshold {
        Ok(())
    } else {
        Err(BioError::BelowThreshold(score, threshold))
    }
}

pub fn challenge_valid(
    ch: &LivenessChallenge,
    nonce: &str,
    now: chrono::DateTime<chrono::Utc>,
) -> Result<(), BioError> {
    if now > ch.expires_at {
        return Err(BioError::Expired);
    }
    if ch.nonce != nonce {
        return Err(BioError::Replay);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use chrono::{Duration, Utc};
    #[test]
    fn threshold_logic() {
        assert!(verify_similarity(0.82, 0.75).is_ok());
        assert!(verify_similarity(0.5, 0.75).is_err());
    }
    #[test]
    fn challenge_expiry_and_replay() {
        let ch = LivenessChallenge {
            id: "c1".into(),
            action: LivenessAction::Blink,
            nonce: "n123".into(),
            expires_at: Utc::now() + Duration::minutes(2),
        };
        assert!(challenge_valid(&ch, "n123", Utc::now()).is_ok());
        assert_eq!(
            challenge_valid(&ch, "wrong", Utc::now()),
            Err(BioError::Replay)
        );
        let expired = LivenessChallenge {
            expires_at: Utc::now() - Duration::minutes(1),
            ..ch
        };
        assert_eq!(
            challenge_valid(&expired, "n123", Utc::now()),
            Err(BioError::Expired)
        );
    }
}
