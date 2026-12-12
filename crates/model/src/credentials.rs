//! Ephemeral credentials, intentionally neither Serialize nor Debug.
//! This is not an OS keychain or a memory-locking/zeroization mechanism.
use std::collections::BTreeMap;
use serde_json::{Value, json};
use crate::{outbound::{Outbound, Protocol}, workspace::WorkspaceDraft};

struct BoundCredential {
    profile: Outbound,
    value: String,
}

#[derive(Default)]
pub struct SessionCredentials {
    entries: BTreeMap<String, BoundCredential>,
}

fn valid_uuid(value: &str) -> bool {
    let bytes = value.as_bytes();
    if bytes.len() != 36 {
        return false;
    }
    let mut nonzero = false;
    let mut nonmax = false;
    for (index, &byte) in bytes.iter().enumerate() {
        if matches!(index, 8 | 13 | 18 | 23) {
            if byte != b'-' { return false; }
        } else {
            if !byte.is_ascii_hexdigit() { return false; }
            nonzero |= byte != b'0';
            nonmax |= !matches!(byte, b'f' | b'F');
        }
    }
    nonzero && nonmax
}

impl SessionCredentials {
    /// Bind credentials to exact metadata, not just an editable tag.
    /// A failed replacement does not alter the previous credential.
    pub fn set(&mut self, profile: &Outbound, value: String) -> Result<(), &'static str> {
        profile.native_json()?;
        if profile.protocol.credential_key().is_none() {
            return Err("This profile does not accept a session credential");
        }
        if profile.protocol == Protocol::Vless {
            if !valid_uuid(&value) {
                return Err("Enter a standard nonzero, non-max UUID");
            }
        } else if value.is_empty() || value.len() > 4096 || value.chars().any(char::is_control) {
            return Err("Enter a nonempty password of at most 4096 UTF-8 bytes without controls");
        }
        self.entries.insert(profile.tag.clone(), BoundCredential { profile: profile.clone(), value });
        Ok(())
    }

    pub fn ready(&self, profile: &Outbound) -> bool {
        self.entries.get(&profile.tag).is_some_and(|entry| entry.profile == *profile)
    }

    pub fn remove(&mut self, tag: &str) {
        self.entries.remove(tag);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
    }

    /// Future Core adapter only: output contains secrets and must not be logged,
    /// persisted as a draft, or copied to the clipboard. No network activity.
    pub fn materialize(&self, draft: &WorkspaceDraft) -> Result<Value, String> {
        let mut native = draft.native_json()?;
        let mut entries = Vec::new();
        for profile in draft.outbounds.entries() {
            let mut entry = profile.native_json()?;
            if let Some(key) = profile.protocol.credential_key() {
                let credential = self.entries.get(&profile.tag)
                    .filter(|credential| credential.profile == *profile)
                    .ok_or_else(|| format!("Session credential missing for {}", profile.tag))?;
                entry["settings"][key] = json!(credential.value);
            }
            entries.push(entry);
        }
        for group in draft.groups() {
            entries.push(group.native_json()?);
        }
        if !entries.is_empty() {
            native["outbound"] = Value::Array(entries);
        }
        Ok(native)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn profile(protocol: Protocol) -> Outbound {
        Outbound { tag: "test".into(), protocol, address: "example.com".into(),
            port: "443".into(), ..Default::default() }
    }

    #[test]
    fn secrets_are_not_serialized_and_materialization_fails_closed() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        let mut node = profile(Protocol::Trojan);
        draft.save_outbound(false, node.clone())?;
        let mut session = SessionCredentials::default();
        assert!(session.materialize(&draft).is_err());
        session.set(&node, "fixture-password".into())?;
        assert!(session.ready(&node));
        assert!(!draft.encode()?.contains("fixture-password"));
        assert!(!draft.native_json()?.to_string().contains("fixture-password"));
        let config = session.materialize(&draft)?;
        assert_eq!(config["outbound"][0]["settings"]["password"], "fixture-password");
        assert_eq!(config["outbound"][0]["security"]["type"], "tls");
        node.address = "other.example".into();
        draft.save_outbound(true, node.clone())?;
        assert!(!session.ready(&node));
        assert!(session.materialize(&draft).is_err());
        session.clear();
        assert!(session.materialize(&draft).is_err());
        Ok(())
    }

    #[test]
    fn invalid_uuid_never_replaces_valid_credential() -> Result<(), String> {
        let node = profile(Protocol::Vless);
        let mut session = SessionCredentials::default();
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        session.set(&node, uuid.into())?;
        for invalid in ["", "short", "00000000-0000-0000-0000-000000000000", "ffffffff-ffff-ffff-ffff-ffffffffffff"] {
            assert!(session.set(&node, invalid.into()).is_err());
        }
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, node)?;
        assert_eq!(session.materialize(&draft)?["outbound"][0]["settings"]["uuid"], uuid);
        Ok(())
    }
}
