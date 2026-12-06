//! Evaluation rules every Cedar engine shares (R21).
//!
//! The central engine (`agentum-authz`) and the local PDP (`agentum-pdp`)
//! each run Cedar themselves. The two rules here are the fail-closed core of
//! what they do around `is_authorized`, so they live once, in the crate both
//! link, and the planes cannot drift into different answers for one policy:
//!
//! * [`erroring_forbid`] — a `forbid` whose condition errored denies;
//! * [`strip_json_nulls`] — JSON `null` never reaches a Cedar context.

use std::borrow::Cow;

use cedar_policy::{AuthorizationError, Effect, Policy, PolicySet, Response};

/// The id of a `forbid` policy whose condition ERRORED while Cedar evaluated
/// `response` (the lowest id when several did, so the answer is stable), or
/// `None` when no forbid errored.
///
/// Cedar skips a policy that errors. For a `permit` that is already fail
/// closed; for a `forbid` it is a bypass — a typo or a context key the plane
/// does not send would silently disable the rule — so the caller denies with
/// reason `forbid_error:<policy_id>`. An erroring id the set does not know
/// cannot happen (the response was computed from this set) and is treated as
/// a forbid: fail closed.
pub fn erroring_forbid(response: &Response, policy_set: &PolicySet) -> Option<String> {
    response
        .diagnostics()
        .errors()
        .filter_map(|err| {
            let AuthorizationError::PolicyEvaluationError(e) = err;
            let id = e.policy_id();
            match policy_set.policy(id).map(Policy::effect) {
                Some(Effect::Permit) => None,
                Some(Effect::Forbid) | None => Some(id.to_string()),
            }
        })
        .min()
}

/// `value` without JSON `null`s — `null` object members and `null` array
/// elements are removed at every depth. Borrows when there is nothing to
/// remove (the common case), so a null-free context costs one read-only walk.
///
/// Cedar has no null value: `Context::from_json_value` rejects one anywhere
/// in the document, which denied legitimate calls (an SDK sending
/// `session_id: null`, a tool argument left unset). Dropping the key is the
/// faithful mapping — to a policy the attribute is absent: `context has k`
/// is false, and a `forbid` that reads it unguarded errors and therefore
/// denies ([`erroring_forbid`]). A top-level `null` is returned unchanged
/// (callers map it to the empty context).
pub fn strip_json_nulls(value: &serde_json::Value) -> Cow<'_, serde_json::Value> {
    fn has_null(v: &serde_json::Value) -> bool {
        match v {
            serde_json::Value::Null => true,
            serde_json::Value::Array(items) => items.iter().any(has_null),
            serde_json::Value::Object(map) => map.values().any(has_null),
            _ => false,
        }
    }
    fn remove_nulls(v: &mut serde_json::Value) {
        match v {
            serde_json::Value::Array(items) => {
                items.retain(|item| !item.is_null());
                items.iter_mut().for_each(remove_nulls);
            }
            serde_json::Value::Object(map) => {
                map.retain(|_, member| !member.is_null());
                map.values_mut().for_each(remove_nulls);
            }
            _ => {}
        }
    }
    if value.is_null() || !has_null(value) {
        return Cow::Borrowed(value);
    }
    let mut owned = value.clone();
    remove_nulls(&mut owned);
    Cow::Owned(owned)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cedar_policy::{Authorizer, Context, Decision, Entities, EntityUid, Request};
    use std::str::FromStr;

    fn evaluate(policies: &str, context: serde_json::Value) -> (Response, PolicySet) {
        let set = PolicySet::from_str(policies).expect("policies parse");
        let uid = |text: &str| EntityUid::from_str(text).expect("entity uid parses");
        let request = Request::new(
            uid(r#"Agentum::Agent::"a""#),
            uid(r#"Agentum::Action::"tool:x""#),
            uid(r#"Agentum::Resource::"*""#),
            Context::from_json_value(context, None).expect("context builds"),
            None,
        )
        .expect("request builds");
        let response = Authorizer::new().is_authorized(&request, &set, &Entities::empty());
        (response, set)
    }

    /// Cedar alone ALLOWS when the only forbid errors (it skips the policy):
    /// this is the bypass. `erroring_forbid` names the forbid so the engine
    /// can deny.
    #[test]
    fn an_erroring_forbid_is_reported_although_cedar_allows() {
        let (response, set) = evaluate(
            r#"permit(principal, action, resource);
               forbid(principal, action, resource) when { context.missing == "x" };"#,
            serde_json::json!({}),
        );
        assert_eq!(
            response.decision(),
            Decision::Allow,
            "Cedar skips the forbid"
        );
        assert_eq!(erroring_forbid(&response, &set).as_deref(), Some("policy1"));
    }

    /// An erroring `permit` is already fail closed and is not reported; a
    /// forbid that evaluates cleanly is not reported either.
    #[test]
    fn erroring_permits_and_clean_forbids_are_not_reported() {
        let (response, set) = evaluate(
            r#"permit(principal, action, resource) when { context.missing == "x" };
               forbid(principal, action, resource) when { context has missing };"#,
            serde_json::json!({}),
        );
        assert_eq!(response.diagnostics().errors().count(), 1);
        assert_eq!(erroring_forbid(&response, &set), None);
    }

    /// Several erroring forbids: the lowest id, so the reason is stable.
    #[test]
    fn the_lowest_erroring_forbid_id_is_reported() {
        let (response, set) = evaluate(
            r#"forbid(principal, action, resource) when { context.b == 1 };
               forbid(principal, action, resource) when { context.a == 1 };"#,
            serde_json::json!({}),
        );
        assert_eq!(erroring_forbid(&response, &set).as_deref(), Some("policy0"));
    }

    /// Nulls go at every depth, everything else stays, and a null-free value
    /// is borrowed, not cloned.
    #[test]
    fn strip_json_nulls_removes_nulls_at_every_depth() {
        let dirty = serde_json::json!({
            "a": null,
            "b": [null, 1, [null, "x"], { "c": null, "d": false }],
            "e": { "f": { "g": null, "h": 0 } },
            "i": ""
        });
        let clean = strip_json_nulls(&dirty);
        assert_eq!(
            *clean,
            serde_json::json!({
                "b": [1, ["x"], { "d": false }],
                "e": { "f": { "h": 0 } },
                "i": ""
            })
        );
        assert!(matches!(clean, Cow::Owned(_)));

        let already_clean = serde_json::json!({ "a": [1, { "b": "x" }], "c": false });
        assert!(matches!(strip_json_nulls(&already_clean), Cow::Borrowed(_)));
        // A top-level null is the caller's "no context".
        assert!(strip_json_nulls(&serde_json::Value::Null).is_null());
    }
}
