// ABOUTME: A permission that signs application data (kind 30078) only as a client's read state
// ABOUTME: Keeps a chat grant from writing any other app's data under the person's key

use crate::{
    custom_permissions::{tag_values, PermissionDisplay},
    traits::CustomPermission,
    types::permission::{Permission, PermissionError},
};
use async_trait::async_trait;
use nostr_sdk::{PublicKey, UnsignedEvent};
use serde::{Deserialize, Serialize};

/// Arbitrary application data (NIP-78).
const APP_DATA_KIND: u16 = 30078;
const READ_STATE: &str = "read-state";

#[derive(Debug, Serialize, Deserialize, Clone, Default, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct ReadStateConfig {}

/// Events of kind 30078 need exactly one `d` tag, `read-state:` and 32 lowercase hex digits,
/// and exactly one `t` tag, `read-state`. Other kinds are not affected.
pub struct ReadState;

impl ReadState {
    /// The tag that keeps the event from being read state, if any.
    fn wrong_tag(event: &UnsignedEvent) -> Option<&'static str> {
        if event.kind.as_u16() != APP_DATA_KIND {
            return None;
        }
        let is_slot = |value: &str| {
            value
                .strip_prefix(READ_STATE)
                .and_then(|rest| rest.strip_prefix(':'))
                .is_some_and(|slot| {
                    slot.len() == 32 && slot.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
        };
        if !matches!(tag_values(event, "d").as_slice(), [value] if is_slot(value)) {
            return Some("d");
        }
        if !matches!(tag_values(event, "t").as_slice(), [value] if value == READ_STATE) {
            return Some("t");
        }
        None
    }
}

#[async_trait]
impl CustomPermission for ReadState {
    fn from_permission(
        permission: &Permission,
    ) -> Result<Box<dyn CustomPermission>, PermissionError> {
        let ReadStateConfig {} = serde_json::from_value(permission.config.0.clone())
            .map_err(|e| PermissionError::InvalidConfig(e.to_string()))?;
        Ok(Box::new(Self))
    }

    fn identifier(&self) -> &'static str {
        "read_state"
    }

    fn can_sign(&self, event: &UnsignedEvent) -> bool {
        Self::wrong_tag(event).is_none()
    }

    fn sign_denial(&self, event: &UnsignedEvent) -> String {
        format!(
            "tag {} value not allowed",
            Self::wrong_tag(event).unwrap_or("d")
        )
    }

    // A creator-binding payload is not an event and has no tags.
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
            icon: "✓",
            title: "Read state",
            description: "Save which messages you have read, and no other app data".to_string(),
        }
    }
}

#[cfg(test)]
mod tests {
    use crate::custom_permissions::test_support::{event, permission};

    #[test]
    fn only_read_state_is_signed_as_app_data() {
        let read_state = permission("read_state", serde_json::json!({}))
            .to_custom_permission()
            .expect("registered");
        let slot = format!("read-state:{}", "0a".repeat(16));
        let (d, t) = (vec!["d", slot.as_str()], vec!["t", "read-state"]);
        assert!(read_state.can_sign(&event(30078, vec![d.clone(), t.clone()])));
        assert!(read_state.can_sign(&event(9, vec![])));

        let upper = format!("read-state:{}", "0A".repeat(16));
        let long = format!("read-state:{}", "0a".repeat(17));
        for (tags, wrong) in [
            (vec![t.clone()], "d"),
            (vec![vec!["d", "settings"], t.clone()], "d"),
            (vec![vec!["d", "read-state:"], t.clone()], "d"),
            (vec![vec!["d", upper.as_str()], t.clone()], "d"),
            (vec![vec!["d", long.as_str()], t.clone()], "d"),
            (vec![d.clone(), d.clone(), t.clone()], "d"),
            (vec![d.clone()], "t"),
            (vec![d.clone(), vec!["t", "other"]], "t"),
            (vec![d.clone(), t.clone(), t.clone()], "t"),
        ] {
            let event = event(30078, tags.clone());
            assert!(!read_state.can_sign(&event), "{tags:?}");
            assert_eq!(
                read_state.sign_denial(&event),
                format!("tag {wrong} value not allowed"),
                "{tags:?}"
            );
        }
    }
}
