use crate::{CheckId, DeviceId};
use chrono::{DateTime, Duration as ChronoDuration, Utc};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Maximum permitted duration for a check exception (365 days per RFC-0002 § 9).
pub const MAX_EXCEPTION_DAYS: i64 = 365;

/// Target scope for a check exception.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExceptionScope {
    /// Applies across the entire fleet.
    Fleet,
    /// Applies to a single enrolled device ID.
    Device,
    /// Applies to all members of a device group ID.
    Group,
}

/// Time-bounded risk acceptance for a failing check.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CheckException {
    /// Unique exception identifier.
    pub exception_id: String,
    /// Target check ID.
    pub check_id: CheckId,
    /// Scope kind (`fleet`, `device`, `group`).
    pub scope_kind: ExceptionScope,
    /// Target device UUID or group ID (`None` for `fleet` scope).
    #[serde(default)]
    pub scope_target_id: Option<String>,
    /// Justification explaining why this risk is accepted.
    pub reason: String,
    /// Admin identity who created the exception.
    pub created_by: String,
    /// Creation timestamp (UTC).
    pub created_at: DateTime<Utc>,
    /// Automatic expiration timestamp (UTC, at most 365 days from creation).
    pub expires_at: DateTime<Utc>,
}

/// Administrative request to create a [`CheckException`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CreateExceptionRequest {
    /// Target check ID.
    pub check_id: CheckId,
    /// Scope kind (`fleet`, `device`, `group`).
    pub scope_kind: ExceptionScope,
    /// Target device UUID or group ID (required for `device` and `group` scopes).
    #[serde(default)]
    pub scope_target_id: Option<String>,
    /// Required reason explaining the exception.
    pub reason: String,
    /// Expiration timestamp (must be in the future and at most 365 days ahead).
    pub expires_at: DateTime<Utc>,
}

/// Validates a [`CreateExceptionRequest`] against RFC-0002 § 9 bounds.
///
/// # Errors
///
/// Returns an error description if reason is empty, target ID is missing for scoped exceptions,
/// or expiry is not in `(now, now + 365 days]`.
pub fn validate_exception_request(
    req: &CreateExceptionRequest,
    now: DateTime<Utc>,
) -> Result<(), String> {
    if req.reason.trim().is_empty() {
        return Err("exception reason must not be empty".to_owned());
    }
    if req.scope_kind != ExceptionScope::Fleet
        && req
            .scope_target_id
            .as_deref()
            .is_none_or(|s| s.trim().is_empty())
    {
        return Err("scope_target_id is required for device and group exceptions".to_owned());
    }
    if req.expires_at <= now {
        return Err("expires_at must be in the future".to_owned());
    }
    if req.expires_at > now + ChronoDuration::days(MAX_EXCEPTION_DAYS) {
        return Err(format!(
            "expires_at cannot exceed {MAX_EXCEPTION_DAYS} days from now"
        ));
    }
    Ok(())
}

/// Returns `true` if `exception` is unexpired at `now` and covers `(device_id, group_ids)`.
#[must_use]
pub fn exception_applies_to_device(
    exception: &CheckException,
    device_id: DeviceId,
    group_ids: &[String],
    now: DateTime<Utc>,
) -> bool {
    if exception.expires_at <= now {
        return false;
    }
    match exception.scope_kind {
        ExceptionScope::Fleet => true,
        ExceptionScope::Device => {
            exception.scope_target_id.as_deref() == Some(&device_id.to_string())
        }
        ExceptionScope::Group => exception
            .scope_target_id
            .as_deref()
            .is_some_and(|gid| group_ids.iter().any(|g| g == gid)),
    }
}

/// Resolves all active exceptions for a device into a `CheckId -> max(expires_at)` map.
#[must_use]
pub fn resolve_excepted_checks_for_device(
    exceptions: &[CheckException],
    device_id: DeviceId,
    group_ids: &[String],
    now: DateTime<Utc>,
) -> BTreeMap<CheckId, DateTime<Utc>> {
    let mut map: BTreeMap<CheckId, DateTime<Utc>> = BTreeMap::new();
    for ex in exceptions {
        if exception_applies_to_device(ex, device_id, group_ids, now) {
            map.entry(ex.check_id.clone())
                .and_modify(|cur| {
                    if ex.expires_at > *cur {
                        *cur = ex.expires_at;
                    }
                })
                .or_insert(ex.expires_at);
        }
    }
    map
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn validates_reason_and_365_day_max_expiry() {
        let now = Utc::now();
        let too_long = CreateExceptionRequest {
            check_id: CheckId::parse("boot.secure_boot").expect("id"),
            scope_kind: ExceptionScope::Fleet,
            scope_target_id: None,
            reason: "legacy bios".to_owned(),
            expires_at: now + ChronoDuration::days(400),
        };
        assert!(validate_exception_request(&too_long, now).is_err());

        let valid = CreateExceptionRequest {
            expires_at: now + ChronoDuration::days(30),
            ..too_long
        };
        assert!(validate_exception_request(&valid, now).is_ok());
    }

    #[test]
    fn expires_exceptions_automatically_without_admin_action() {
        let now = Utc::now();
        let dev = DeviceId::new();
        let ex = CheckException {
            exception_id: "ex-1".to_owned(),
            check_id: CheckId::parse("boot.secure_boot").expect("id"),
            scope_kind: ExceptionScope::Device,
            scope_target_id: Some(dev.to_string()),
            reason: "known hardware".to_owned(),
            created_by: "admin@example.com".to_owned(),
            created_at: now - ChronoDuration::days(10),
            expires_at: now + ChronoDuration::hours(1),
        };

        assert!(
            !resolve_excepted_checks_for_device(std::slice::from_ref(&ex), dev, &[], now)
                .is_empty()
        );
        assert!(
            resolve_excepted_checks_for_device(&[ex], dev, &[], now + ChronoDuration::hours(2))
                .is_empty()
        );
    }
}
