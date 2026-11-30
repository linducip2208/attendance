use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AuditEvent {
    pub id: String,
    pub tenant_id: u64,
    pub actor_id: u64,
    pub action: String,
    pub entity: String,
    pub entity_id: String,
    pub meta: serde_json::Value,
    pub at: DateTime<Utc>,
    pub prev_hash: String,
    pub hash: String,
}

pub fn hash_event(
    prev: &str,
    tenant_id: u64,
    actor: u64,
    action: &str,
    entity: &str,
    entity_id: &str,
    at: &DateTime<Utc>,
) -> String {
    // Simple FNV-1a demo chain (production: SHA-256 + HSM-backed key + DB immutability grants).
    // Hash chain aids tamper-EVIDENCE, never tamper-PROOF by itself.
    let mut h: u64 = 0xcbf29ce484222325;
    for b in format!("{prev}|{tenant_id}|{actor}|{action}|{entity}|{entity_id}|{at}").bytes() {
        h ^= b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{:016x}", h)
}

pub fn new_event(
    tenant_id: u64,
    actor_id: u64,
    action: &str,
    entity: &str,
    entity_id: &str,
    meta: serde_json::Value,
    prev_hash: &str,
) -> AuditEvent {
    let at = Utc::now();
    let hash = hash_event(
        prev_hash, tenant_id, actor_id, action, entity, entity_id, &at,
    );
    AuditEvent {
        id: Uuid::new_v4().to_string(),
        tenant_id,
        actor_id,
        action: action.into(),
        entity: entity.into(),
        entity_id: entity_id.into(),
        meta,
        at,
        prev_hash: prev_hash.into(),
        hash,
    }
}

pub fn verify_chain(events: &[AuditEvent]) -> bool {
    let mut prev = "GENESIS";
    for e in events {
        if e.prev_hash != prev {
            return false;
        }
        let recomputed = hash_event(
            &e.prev_hash,
            e.tenant_id,
            e.actor_id,
            &e.action,
            &e.entity,
            &e.entity_id,
            &e.at,
        );
        if recomputed != e.hash {
            return false;
        }
        prev = &e.hash;
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn chain_verifies_and_detects_tamper() {
        let e1 = new_event(
            1,
            1,
            "employee.created",
            "employee",
            "7",
            json!({}),
            "GENESIS",
        );
        let e2 = new_event(
            1,
            1,
            "attendance.checkin",
            "attendance",
            "a1",
            json!({}),
            &e1.hash.clone(),
        );
        assert!(verify_chain(&[e1.clone(), e2.clone()]));
        let mut bad = e2.clone();
        bad.action = "attendance.forged".into();
        assert!(!verify_chain(&[e1, bad]));
    }
}
