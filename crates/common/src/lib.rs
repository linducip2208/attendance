use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TenantContext {
    pub tenant_id: u64,
    pub user_id: u64,
    pub role: Role,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum Role {
    SuperAdmin,
    CompanyOwner,
    CompanyAdmin,
    HrAdmin,
    AttendanceManager,
    BranchManager,
    Supervisor,
    Employee,
}

impl Role {
    pub fn can_manage_employees(&self) -> bool {
        matches!(
            self,
            Role::SuperAdmin
                | Role::CompanyOwner
                | Role::CompanyAdmin
                | Role::HrAdmin
                | Role::AttendanceManager
        )
    }
    pub fn can_review_fraud(&self) -> bool {
        matches!(
            self,
            Role::SuperAdmin
                | Role::CompanyOwner
                | Role::CompanyAdmin
                | Role::HrAdmin
                | Role::AttendanceManager
        )
    }
}

#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("unauthorized: {0}")]
    Unauthorized(String),
    #[error("forbidden: {0}")]
    Forbidden(String),
    #[error("validation: {0}")]
    Validation(String),
    #[error("not found: {0}")]
    NotFound(String),
    #[error("conflict: {0}")]
    Conflict(String),
    #[error("internal: {0}")]
    Internal(String),
}

pub fn enforce_tenant(resource_tenant: u64, ctx: &TenantContext) -> Result<(), AppError> {
    // NEVER trust tenant_id from client: caller must pass ctx derived from JWT.
    if resource_tenant != ctx.tenant_id {
        return Err(AppError::Forbidden("cross-tenant access denied (IDOR blocked)".into()));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn tenant_isolation_blocks_cross_access() {
        let ctx = TenantContext { tenant_id: 1, user_id: 9, role: Role::Employee };
        assert!(enforce_tenant(1, &ctx).is_ok());
        assert!(enforce_tenant(2, &ctx).is_err());
    }
    #[test]
    fn roles_have_correct_caps() {
        assert!(Role::HrAdmin.can_manage_employees());
        assert!(!Role::Employee.can_manage_employees());
    }
}
