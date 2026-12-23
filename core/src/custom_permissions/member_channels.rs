// ABOUTME: A permission that signs channel events only for channels on the person's list
// ABOUTME: The list is per person and organization, kept in member_channels by the identity service

use crate::{
    custom_permissions::{tag_values, PermissionDisplay},
    grant_scope::{GrantScope, CHANNEL_TAG},
    traits::CustomPermission,
    types::permission::{Permission, PermissionError},
};
use async_trait::async_trait;
use nostr_sdk::{PublicKey, UnsignedEvent};
use serde::{Deserialize, Serialize};

const MAX_KINDS: usize = 256;

/// Events of `kinds` need at least one `h` tag, and every `h` must be on the list. An event of
/// any other kind may have no `h`, but each one it has must be on the list too.
#[derive(Debug, Serialize, Deserialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct MemberChannelsConfig {
    /// The kinds that must name a channel.
    pub kinds: Vec<u16>,
}

pub struct MemberChannels {
    kinds: Vec<u16>,
}

#[async_trait]
impl CustomPermission for MemberChannels {
    fn from_permission(
        permission: &Permission,
    ) -> Result<Box<dyn CustomPermission>, PermissionError> {
        let config: MemberChannelsConfig = serde_json::from_value(permission.config.0.clone())
            .map_err(|e| PermissionError::InvalidConfig(e.to_string()))?;
        if config.kinds.is_empty() || config.kinds.len() > MAX_KINDS {
            return Err(PermissionError::InvalidConfig(
                "member_channels needs 1 to 256 kinds".to_string(),
            ));
        }
        Ok(Box::new(Self {
            kinds: config.kinds,
        }))
    }

    fn identifier(&self) -> &'static str {
        "member_channels"
    }

    /// Without the grant's scope no channel is known to be listed.
    fn can_sign(&self, event: &UnsignedEvent) -> bool {
        self.refusal_in(event, &GrantScope::default()).is_none()
    }

    fn needs_grant_scope(&self, event: &UnsignedEvent) -> bool {
        !tag_values(event, CHANNEL_TAG).is_empty()
    }

    fn refusal_in(&self, event: &UnsignedEvent, scope: &GrantScope) -> Option<String> {
        let channels = tag_values(event, CHANNEL_TAG);
        let allowed = if channels.is_empty() {
            !self.kinds.contains(&event.kind.as_u16())
        } else {
            channels
                .iter()
                .all(|channel| scope.listed_channels.contains(channel))
        };
        (!allowed).then(|| self.sign_denial(event))
    }

    fn sign_denial(&self, _event: &UnsignedEvent) -> String {
        format!("tag {CHANNEL_TAG} value not allowed")
    }

    // A creator-binding payload is not an event and names no channel.
    fn can_sign_creator_binding(&self, _payload: &[u8]) -> bool {
        true
    }

    fn can_encrypt(&self, _: &str, _: &PublicKey, _: &PublicKey) -> bool {
        true
    }

    fn can_decrypt(&self, _: &str, _: &PublicKey, _: &PublicKey) -> bool {
        true
    }

    fn display(&self) -> PermissionDisplay {
        PermissionDisplay {
            icon: "💬",
            title: "Your channels only",
            description: "Post, reply, react and delete only in channels you are a member of"
                .to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custom_permissions::test_support::{event, permission};

    fn channels_for(kinds: &[u16]) -> Box<dyn CustomPermission> {
        permission("member_channels", serde_json::json!({ "kinds": kinds }))
            .to_custom_permission()
            .expect("registered, valid config")
    }

    fn listed(channels: &[&str]) -> GrantScope {
        GrantScope {
            org: Some("org-1".to_string()),
            listed_channels: channels.iter().map(ToString::to_string).collect(),
        }
    }

    #[test]
    fn every_channel_must_be_listed_and_one_must_be_named() {
        let permission = channels_for(&[9]);
        let scope = listed(&["a", "b"]);
        let refusal = |tags| permission.refusal_in(&event(9, tags), &scope);
        assert_eq!(refusal(vec![vec!["h", "a"]]), None);
        assert_eq!(refusal(vec![vec!["h", "a"], vec!["h", "b"]]), None);
        for refused in [
            vec![],
            vec![vec!["h", "c"]],
            vec![vec!["h", "a"], vec!["h", "c"]],
            vec![vec!["h", "A"]],
            vec![vec!["h", "a "]],
            vec![vec!["h"]],
            vec![vec!["h", ""]],
        ] {
            assert_eq!(
                refusal(refused.clone()).as_deref(),
                Some("tag h value not allowed"),
                "{refused:?}"
            );
        }
    }

    #[test]
    fn another_kind_may_name_no_channel_but_not_an_unlisted_one() {
        let permission = channels_for(&[9]);
        let scope = listed(&["a"]);
        assert_eq!(permission.refusal_in(&event(30078, vec![]), &scope), None);
        assert_eq!(
            permission.refusal_in(&event(30078, vec![vec!["h", "a"]]), &scope),
            None
        );
        assert!(permission
            .refusal_in(&event(30078, vec![vec!["h", "c"]]), &scope)
            .is_some());
    }

    #[test]
    fn a_caller_that_loads_no_scope_can_sign_for_no_channel() {
        let permission = channels_for(&[9]);
        assert!(!permission.can_sign(&event(9, vec![vec!["h", "a"]])));
        assert!(permission.can_sign(&event(22242, vec![])));
    }

    #[test]
    fn a_config_without_kinds_is_refused() {
        for config in [
            serde_json::json!({}),
            serde_json::json!({ "kinds": [] }),
            serde_json::json!({ "kinds": [9], "tag": "h" }),
        ] {
            assert!(
                permission("member_channels", config.clone())
                    .to_custom_permission()
                    .is_err(),
                "{config}"
            );
        }
    }
}
