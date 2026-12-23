// ABOUTME: A permission that limits the values of named tags on events of given kinds
// ABOUTME: e.g. relay AUTH (kind 22242) only for listed relay URLs, chat events only in listed groups

use crate::{
    custom_permissions::{tag_values, PermissionDisplay},
    grant_scope::GrantScope,
    traits::CustomPermission,
    types::permission::{Permission, PermissionError},
};
use async_trait::async_trait;
use nostr_sdk::{PublicKey, UnsignedEvent};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

/// Most rules one permission may carry, and most values one rule may allow.
const MAX_RULES: usize = 32;
const MAX_VALUES: usize = 256;
const MAX_VALUE_BYTES: usize = 512;
/// Most organizations one rule may name.
const MAX_ORGS: usize = 256;

/// One rule: on events of `kinds`, every `tag` value must be one of `allowed`.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TagRule {
    /// The event kinds the rule applies to. Events of other kinds are not affected.
    pub kinds: Vec<u16>,
    /// The tag name, e.g. `relay` or `h`.
    pub tag: String,
    /// The values allowed for the tag. Relay URLs are compared normalized (see
    /// [`normalize_value`]).
    #[serde(default)]
    pub allowed: Vec<String>,
    /// More values, by the organization the grant was made in. A grant of another organization,
    /// or of none, gets only `allowed`, so one policy can serve several organizations.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub allowed_by_org: BTreeMap<String, Vec<String>>,
    /// Refuse an event of these kinds that does not carry the tag at all. Default `true`:
    /// a missing tag is not a way around the rule.
    #[serde(default = "default_required")]
    pub required: bool,
}

const fn default_required() -> bool {
    true
}

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct TagConstraintsConfig {
    pub rules: Vec<TagRule>,
}

pub struct TagConstraints {
    rules: Vec<TagRule>,
}

impl TagConstraintsConfig {
    /// Check the shape: at least one rule, each with kinds, a tag name and allowed values,
    /// within the size bounds.
    pub fn validate(&self) -> Result<(), PermissionError> {
        let invalid = |message: &str| Err(PermissionError::InvalidConfig(message.to_string()));
        if self.rules.is_empty() || self.rules.len() > MAX_RULES {
            return invalid("tag_constraints needs 1 to 32 rules");
        }
        for rule in &self.rules {
            if rule.kinds.is_empty() {
                return invalid("a tag_constraints rule needs at least one kind");
            }
            if rule.tag.is_empty() || rule.tag.len() > 64 {
                return invalid("a tag_constraints rule needs a tag name of 1 to 64 bytes");
            }
            if rule.allowed.is_empty() && rule.allowed_by_org.is_empty() {
                return invalid("a tag_constraints rule needs allowed values");
            }
            if rule.allowed_by_org.len() > MAX_ORGS
                || rule
                    .allowed_by_org
                    .iter()
                    .any(|(org, values)| org.trim().is_empty() || values.is_empty())
            {
                return invalid(
                    "allowed_by_org names 1 to 256 organizations, each with allowed values",
                );
            }
            let lists = || std::iter::once(&rule.allowed).chain(rule.allowed_by_org.values());
            if lists().any(|values| values.len() > MAX_VALUES) {
                return invalid("a tag_constraints rule needs 1 to 256 allowed values");
            }
            if lists()
                .flatten()
                .any(|value| normalize_value(value).is_empty() || value.len() > MAX_VALUE_BYTES)
            {
                return invalid("an allowed tag value must be 1 to 512 bytes, not only spaces");
            }
        }
        Ok(())
    }
}

/// Normalize a value for comparison: relay URLs (`ws://`, `wss://`) compare with the scheme
/// and host lowercased and trailing slashes removed, as NIP-42 clients and relays differ on
/// both. Other values compare exactly.
pub fn normalize_value(value: &str) -> String {
    let trimmed = value.trim();
    let lower = trimmed.to_ascii_lowercase();
    if !(lower.starts_with("ws://") || lower.starts_with("wss://")) {
        return trimmed.to_string();
    }
    let scheme_end = lower.find("://").map(|i| i + 3).unwrap_or(0);
    let rest = &trimmed[scheme_end..];
    let (host, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, ""),
    };
    format!(
        "{}{}{}",
        &lower[..scheme_end],
        host.to_ascii_lowercase(),
        path.trim_end_matches('/')
    )
}

impl TagConstraints {
    /// The first rule for the event's kind that the event breaks, if any.
    fn refusing_rule(&self, event: &UnsignedEvent, org: Option<&str>) -> Option<&TagRule> {
        let kind: u16 = event.kind.into();
        self.rules
            .iter()
            .filter(|rule| rule.kinds.contains(&kind))
            .find(|rule| !rule_allows(rule, event, org))
    }
}

/// Whether the event's values of the rule's tag are all listed (and present, if required).
fn rule_allows(rule: &TagRule, event: &UnsignedEvent, org: Option<&str>) -> bool {
    let values = tag_values(event, &rule.tag);
    if values.is_empty() {
        return !rule.required;
    }
    let org_values = org.and_then(|org| rule.allowed_by_org.get(org));
    values.iter().all(|value| {
        rule.allowed
            .iter()
            .chain(org_values.into_iter().flatten())
            .any(|allowed| normalize_value(allowed) == normalize_value(value))
    })
}

#[async_trait]
impl CustomPermission for TagConstraints {
    fn from_permission(
        permission: &Permission,
    ) -> Result<Box<dyn CustomPermission>, PermissionError> {
        let config: TagConstraintsConfig = serde_json::from_value(permission.config.0.clone())
            .map_err(|e| PermissionError::InvalidConfig(e.to_string()))?;
        config.validate()?;
        Ok(Box::new(Self {
            rules: config.rules,
        }))
    }

    fn identifier(&self) -> &'static str {
        "tag_constraints"
    }

    fn can_sign(&self, event: &UnsignedEvent) -> bool {
        self.refusing_rule(event, None).is_none()
    }

    fn needs_grant_scope(&self, event: &UnsignedEvent) -> bool {
        let kind = event.kind.as_u16();
        self.rules
            .iter()
            .any(|rule| rule.kinds.contains(&kind) && !rule.allowed_by_org.is_empty())
    }

    fn refusal_in(&self, event: &UnsignedEvent, scope: &GrantScope) -> Option<String> {
        self.refusing_rule(event, scope.org.as_deref())
            .map(|rule| format!("tag {} value not allowed", rule.tag))
    }

    fn sign_denial(&self, event: &UnsignedEvent) -> String {
        match self.refusing_rule(event, None) {
            Some(rule) => format!("tag {} value not allowed", rule.tag),
            None => "tag_constraints refused the event".to_string(),
        }
    }

    // A creator-binding payload is not an event and has no tags: nothing to constrain.
    fn can_sign_creator_binding(&self, _payload: &[u8]) -> bool {
        true
    }

    fn can_encrypt(
        &self,
        _plaintext: &str,
        _sender_pubkey: &PublicKey,
        _recipient_pubkey: &PublicKey,
    ) -> bool {
        true
    }

    fn can_decrypt(
        &self,
        _ciphertext: &str,
        _sender_pubkey: &PublicKey,
        _recipient_pubkey: &PublicKey,
    ) -> bool {
        true
    }

    fn display(&self) -> PermissionDisplay {
        let mut parts = Vec::new();
        for rule in &self.rules {
            let mut places = rule.allowed.clone();
            if !rule.allowed_by_org.is_empty() {
                places.push("your organization's own".to_string());
            }
            let places = places.join(", ");
            if rule.tag == "relay" && rule.kinds == [22242] {
                parts.push(format!("Sign in only to {places}"));
            } else {
                parts.push(format!(
                    "Kinds {} only with {} = {places}",
                    rule.kinds
                        .iter()
                        .map(u16::to_string)
                        .collect::<Vec<_>>()
                        .join(", "),
                    rule.tag
                ));
            }
        }
        PermissionDisplay {
            icon: "🔒",
            title: "Limited to these places",
            description: parts.join("; "),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::permission::JsonConfig;
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag};

    fn permission(config: serde_json::Value) -> Permission {
        Permission {
            id: 1,
            identifier: "tag_constraints".to_string(),
            config: JsonConfig(config),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    fn relay_auth_only(relays: &[&str]) -> Box<dyn CustomPermission> {
        TagConstraints::from_permission(&permission(serde_json::json!({
            "rules": [{ "kinds": [22242], "tag": "relay", "allowed": relays }]
        })))
        .expect("valid config")
    }

    fn event(kind: u16, tags: Vec<Vec<&str>>) -> UnsignedEvent {
        let tags = tags
            .into_iter()
            .map(|parts| Tag::parse(parts).expect("tag"))
            .collect::<Vec<_>>();
        EventBuilder::new(Kind::from(kind), "")
            .tags(tags)
            .build(Keys::generate().public_key())
    }

    #[test]
    fn relay_auth_is_signed_only_for_a_listed_relay() {
        let permission = relay_auth_only(&["wss://relay.example.org"]);
        let ok = event(
            22242,
            vec![
                vec!["relay", "wss://relay.example.org"],
                vec!["challenge", "c"],
            ],
        );
        assert!(permission.can_sign(&ok));
        let other = event(
            22242,
            vec![
                vec!["relay", "wss://other.example.net"],
                vec!["challenge", "c"],
            ],
        );
        assert!(!permission.can_sign(&other));
    }

    #[test]
    fn a_refusal_names_the_tag_not_its_value() {
        let permission = relay_auth_only(&["wss://relay.example.org"]);
        let other = event(
            22242,
            vec![
                vec!["relay", "wss://other.example.net"],
                vec!["challenge", "c"],
            ],
        );
        assert!(!permission.can_sign(&other));
        assert_eq!(
            permission.sign_denial(&other),
            "tag relay value not allowed"
        );
    }

    #[test]
    fn relay_urls_compare_normalized() {
        let permission = relay_auth_only(&["wss://Relay.Example.org/"]);
        for relay in [
            "wss://relay.example.org",
            "WSS://RELAY.EXAMPLE.ORG",
            "wss://relay.example.org/",
        ] {
            assert!(
                permission.can_sign(&event(22242, vec![vec!["relay", relay]])),
                "{relay}"
            );
        }
        assert!(!permission.can_sign(&event(22242, vec![vec!["relay", "ws://relay.example.org"]])));
        assert!(!permission.can_sign(&event(
            22242,
            vec![vec!["relay", "wss://relay.example.org/other"]]
        )));
    }

    #[test]
    fn a_missing_or_extra_tag_does_not_get_around_the_rule() {
        let permission = relay_auth_only(&["wss://relay.example.org"]);
        assert!(!permission.can_sign(&event(22242, vec![vec!["challenge", "c"]])));
        assert!(!permission.can_sign(&event(
            22242,
            vec![
                vec!["relay", "wss://relay.example.org"],
                vec!["relay", "wss://other.example.net"]
            ]
        )));
        assert!(!permission.can_sign(&event(22242, vec![vec!["relay"]])));
    }

    #[test]
    fn other_kinds_are_not_affected() {
        let permission = relay_auth_only(&["wss://relay.example.org"]);
        assert!(permission.can_sign(&event(1, vec![])));
        assert!(permission.can_sign(&event(7, vec![vec!["relay", "wss://x.example.net"]])));
        assert!(permission.can_sign_creator_binding(b"{}"));
    }

    #[test]
    fn an_optional_tag_may_be_absent_but_not_wrong() {
        let permission = TagConstraints::from_permission(&permission(serde_json::json!({
            "rules": [{ "kinds": [9, 11], "tag": "h", "allowed": ["group-a"], "required": false }]
        })))
        .unwrap();
        assert!(permission.can_sign(&event(9, vec![])));
        assert!(permission.can_sign(&event(9, vec![vec!["h", "group-a"]])));
        assert!(!permission.can_sign(&event(11, vec![vec!["h", "group-b"]])));
    }

    #[test]
    fn malformed_configs_are_refused() {
        for config in [
            serde_json::json!({}),
            serde_json::json!({ "rules": [] }),
            serde_json::json!({ "rules": [{ "kinds": [], "tag": "relay", "allowed": ["wss://a"] }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "", "allowed": ["wss://a"] }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed": [] }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed": [""] }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed": ["   "] }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed": ["wss://a"], "extra": 1 }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay" }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed_by_org": { "org-1": [] } }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed_by_org": { " ": ["wss://a"] } }] }),
            serde_json::json!({ "rules": [{ "kinds": [22242], "tag": "relay", "allowed_by_org": { "org-1": [""] } }] }),
        ] {
            assert!(
                TagConstraints::from_permission(&permission(config.clone())).is_err(),
                "{config}"
            );
        }
    }

    #[test]
    fn an_organizations_values_serve_its_own_grants_only() {
        let permission = TagConstraints::from_permission(&permission(serde_json::json!({
            "rules": [{
                "kinds": [22242], "tag": "relay", "allowed": ["https://id.example.org"],
                "allowed_by_org": {
                    "org-1": ["wss://one.example.org"], "org-2": ["wss://two.example.org"]
                }
            }]
        })))
        .unwrap();
        let signs = |org: Option<&str>, relay| {
            let scope = GrantScope {
                org: org.map(str::to_string),
                ..Default::default()
            };
            let event = event(22242, vec![vec!["relay", relay]]);
            assert!(permission.needs_grant_scope(&event));
            permission.refusal_in(&event, &scope).is_none()
        };
        assert!(signs(Some("org-1"), "wss://one.example.org/"));
        assert!(!signs(Some("org-1"), "wss://two.example.org"));
        assert!(signs(Some("org-2"), "wss://two.example.org"));
        for org in [None, Some("org-1"), Some("org-3")] {
            assert!(signs(org, "https://id.example.org"), "{org:?}");
        }
        for org in [None, Some("org-3")] {
            assert!(!signs(org, "wss://one.example.org"), "{org:?}");
        }
        // A caller that loads no scope, and the consent screen, name no other organization.
        assert!(!permission.can_sign(&event(22242, vec![vec!["relay", "wss://one.example.org"]])));
        assert!(!permission.display().description.contains("one.example.org"));
    }

    #[test]
    fn it_is_registered() {
        assert!(crate::custom_permissions::AVAILABLE_PERMISSIONS.contains(&"tag_constraints"));
        let loaded = permission(serde_json::json!({
            "rules": [{ "kinds": [22242], "tag": "relay", "allowed": ["wss://relay.example.org"] }]
        }))
        .to_custom_permission()
        .expect("registered");
        assert_eq!(loaded.identifier(), "tag_constraints");
        assert!(loaded
            .display()
            .description
            .contains("wss://relay.example.org"));
    }
}
