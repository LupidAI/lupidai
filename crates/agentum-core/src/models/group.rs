//! Group primitive.
//!
//! Groups are tenant-scoped, non-hierarchical (AWS IAM Group / Google Groups
//! model). A group cannot be a workspace member; grants flow through
//! `role_grants`. Schema lives in `migrations/109_groups.sql`.

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct Group {
    pub group_id: Uuid,
    pub tenant_id: String,
    pub name: String,
    pub slug: String,
    pub description: Option<String>,
    pub created_by_email: String,
    pub created_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Clone, Debug, Serialize, Deserialize, sqlx::FromRow)]
pub struct GroupMembership {
    pub group_id: Uuid,
    pub operator_email: String,
    pub added_at: DateTime<Utc>,
    pub added_by_email: String,
}

#[derive(Clone, Debug, Deserialize)]
pub struct CreateGroupRequest {
    pub name: String,
    pub slug: Option<String>,
    pub description: Option<String>,
}

/// `PATCH /api/v1/groups/{group_id}`.
///
/// `slug` is immutable post-create (groups are referenced by slug in some
/// CLI flows); only `name` and `description` are editable.
#[derive(Clone, Debug, Deserialize)]
pub struct UpdateGroupRequest {
    pub name: Option<String>,
    pub description: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_group() -> Group {
        Group {
            group_id: Uuid::nil(),
            tenant_id: "tenant-a".into(),
            name: "On-Call".into(),
            slug: "on-call".into(),
            description: Some("primary responders".into()),
            created_by_email: "admin@lupid.local".into(),
            created_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            updated_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
        }
    }

    #[test]
    fn group_serde_round_trip() {
        let g = sample_group();
        let json = serde_json::to_string(&g).unwrap();
        let parsed: Group = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.group_id, g.group_id);
        assert_eq!(parsed.slug, g.slug);
        assert_eq!(parsed.description, g.description);
    }

    #[test]
    fn group_membership_serde_round_trip() {
        let m = GroupMembership {
            group_id: Uuid::nil(),
            operator_email: "alice@example.com".into(),
            added_at: DateTime::<Utc>::from_timestamp(1_700_000_000, 0).unwrap(),
            added_by_email: "admin@lupid.local".into(),
        };
        let json = serde_json::to_string(&m).unwrap();
        let parsed: GroupMembership = serde_json::from_str(&json).unwrap();
        assert_eq!(parsed.operator_email, m.operator_email);
        assert_eq!(parsed.added_by_email, m.added_by_email);
    }

    #[test]
    fn create_request_accepts_minimal_body() {
        let req: CreateGroupRequest = serde_json::from_str(r#"{"name":"On-Call"}"#).unwrap();
        assert_eq!(req.name, "On-Call");
        assert!(req.slug.is_none());
        assert!(req.description.is_none());
    }

    #[test]
    fn update_request_all_fields_optional() {
        let req: UpdateGroupRequest = serde_json::from_str("{}").unwrap();
        assert!(req.name.is_none());
        assert!(req.description.is_none());
    }

    #[test]
    #[ignore = "requires live Postgres; covered in integration tests once WS-07 lands"]
    fn group_from_row_smoke() {}
}
