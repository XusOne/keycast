pub mod allowed_kinds;
pub mod challenge_actions;
pub mod content_filter;
pub mod decrypt_only;
pub mod encrypt_to_self;
pub mod full_access;
pub mod member_channels;
pub mod read_state;
pub mod tag_constraints;

use nostr_sdk::UnsignedEvent;
use serde::Serialize;

/// The list of available permissions
pub static AVAILABLE_PERMISSIONS: [&str; 9] = [
    "allowed_kinds",
    "challenge_actions",
    "content_filter",
    "decrypt_only",
    "encrypt_to_self",
    "full_access",
    "member_channels",
    "read_state",
    "tag_constraints",
];

/// User-friendly description of a permission for display on authorization pages
#[derive(Debug, Clone, Serialize)]
pub struct PermissionDisplay {
    pub icon: &'static str,
    pub title: &'static str,
    pub description: String,
}

/// Every value of the event's `name` tags, exactly as sent; a tag with no value counts as empty.
pub(crate) fn tag_values(event: &UnsignedEvent, name: &str) -> Vec<String> {
    event
        .tags
        .iter()
        .map(|tag| tag.as_slice())
        .filter(|parts| parts.first().map(String::as_str) == Some(name))
        .map(|parts| parts.get(1).cloned().unwrap_or_default())
        .collect()
}

#[cfg(test)]
pub(crate) mod test_support {
    use crate::types::permission::{JsonConfig, Permission};
    use nostr_sdk::{EventBuilder, Keys, Kind, Tag, UnsignedEvent};

    pub fn permission(identifier: &str, config: serde_json::Value) -> Permission {
        Permission {
            id: 1,
            identifier: identifier.to_string(),
            config: JsonConfig(config),
            created_at: chrono::Utc::now(),
            updated_at: chrono::Utc::now(),
        }
    }

    pub fn event(kind: u16, tags: Vec<Vec<&str>>) -> UnsignedEvent {
        EventBuilder::new(Kind::from(kind), "")
            .tags(tags.into_iter().map(|tag| Tag::parse(tag).expect("tag")))
            .build(Keys::generate().public_key())
    }
}
