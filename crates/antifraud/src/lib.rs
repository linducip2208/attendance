use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Signal {
    pub code: &'static str,
    pub weight: u32,
    pub present: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RiskConfig {
    pub weights: std::collections::HashMap<String, u32>,
    pub review_threshold: u32,
    pub reject_threshold: u32,
}

impl Default for RiskConfig {
    fn default() -> Self {
        let mut weights = std::collections::HashMap::new();
        weights.insert("MOCK_LOCATION".into(), 30);
        weights.insert("FACE_MISMATCH".into(), 35);
        weights.insert("LIVENESS_FAILURE".into(), 30);
        weights.insert("IMPOSSIBLE_TRAVEL".into(), 25);
        weights.insert("INVALID_CHALLENGE".into(), 30);
        weights.insert("DEVICE_INTEGRITY_FAILURE".into(), 20);
        weights.insert("REPEATED_EVIDENCE".into(), 20);
        weights.insert("DEVICE_SHARING".into(), 25);
        Self {
            weights,
            review_threshold: 40,
            reject_threshold: 75,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Verdict {
    Pass,
    Warning,
    ReviewRequired,
    Rejected,
}

pub fn score(signals: &[Signal], cfg: &RiskConfig) -> (u32, Vec<String>, Verdict) {
    let mut total = 0u32;
    let mut reasons = vec![];
    for s in signals {
        if s.present {
            let w = cfg.weights.get(s.code).copied().unwrap_or(s.weight);
            total = total.saturating_add(w);
            reasons.push(s.code.to_string());
        }
    }
    let verdict = if total >= cfg.reject_threshold {
        Verdict::Rejected
    } else if total >= cfg.review_threshold {
        Verdict::ReviewRequired
    } else if total > 0 {
        Verdict::Warning
    } else {
        Verdict::Pass
    };
    (total, reasons, verdict)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn clean_attendance_passes() {
        let cfg = RiskConfig::default();
        let (s, _, v) = score(&[], &cfg);
        assert_eq!((s, v), (0, Verdict::Pass));
    }
    #[test]
    fn mock_plus_face_triggers_review_or_reject() {
        let cfg = RiskConfig::default();
        let sigs = vec![
            Signal {
                code: "MOCK_LOCATION",
                weight: 30,
                present: true,
            },
            Signal {
                code: "FACE_MISMATCH",
                weight: 35,
                present: true,
            },
        ];
        let (s, reasons, v) = score(&sigs, &cfg);
        assert_eq!(s, 65);
        assert_eq!(reasons.len(), 2);
        assert_eq!(v, Verdict::ReviewRequired);
    }
    #[test]
    fn high_risk_rejected() {
        let cfg = RiskConfig::default();
        let sigs = vec![
            Signal {
                code: "MOCK_LOCATION",
                weight: 30,
                present: true,
            },
            Signal {
                code: "FACE_MISMATCH",
                weight: 35,
                present: true,
            },
            Signal {
                code: "LIVENESS_FAILURE",
                weight: 30,
                present: true,
            },
        ];
        let (_, _, v) = score(&sigs, &cfg);
        assert_eq!(v, Verdict::Rejected);
    }
    #[test]
    fn score_is_not_final_proof() {
        // risk score is advisory; HR decision required for REVIEW_REQUIRED/REJECTED
        let cfg = RiskConfig::default();
        let sigs = vec![Signal {
            code: "MOCK_LOCATION",
            weight: 30,
            present: true,
        }];
        let (_, _, v) = score(&sigs, &cfg);
        assert_eq!(v, Verdict::Warning); // warning only, no auto-accusation
    }
}
