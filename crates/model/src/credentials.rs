//! Ephemeral credentials, intentionally neither Serialize nor Debug.
//! This is not an OS keychain or a memory-locking/zeroization mechanism.
use std::collections::BTreeMap;
use serde_json::{Value, json};
use crate::{outbound::{Outbound, Protocol, SsMethod}, workspace::WorkspaceDraft, endpoint::{Endpoint, valid_key}};

struct BoundCredential {
    profile: Outbound,
    value: String,
    password: Option<String>,
    short_id: Option<String>,
}

struct EndpointCredentials {
    endpoint: Endpoint,
    private_key: String,
    psks: Vec<Option<String>>,
}

#[derive(Default)]
pub struct SessionCredentials {
    entries: BTreeMap<String, BoundCredential>,
    endpoint_keys: BTreeMap<String, EndpointCredentials>,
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

// Validate fixed-size standard Base64 without allocating decoded secret bytes.
// The final sextet must have zero unused bits; both padded and unpadded encodings are accepted.
pub(crate) fn valid_psk(segment: &str, bytes: usize) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let encoded = segment.trim_end_matches('=');
    let padding = segment.len() - encoded.len();
    let symbols = (bytes * 8).div_ceil(6);
    let expected_padding = (4 - symbols % 4) % 4;
    if encoded.len() != symbols || (padding != 0 && padding != expected_padding) {
        return false;
    }
    if !encoded.bytes().all(|byte| ALPHABET.contains(&byte)) {
        return false;
    }
    let Some(last) = encoded.as_bytes().last().and_then(|byte| ALPHABET.iter().position(|item| item == byte)) else {
        return false;
    };
    let unused = symbols * 6 - bytes * 8;
    last & ((1 << unused) - 1) == 0
}

fn valid_ss2022(method: SsMethod, password: &str) -> bool {
    let Some(bytes) = method.key_bytes() else { return true; };
    if method == SsMethod::Blake3Chacha20 && password.contains(':') {
        return false;
    }
    password.split(':').all(|segment| valid_psk(segment, bytes))
}

impl SessionCredentials {
    /// Bind credentials to exact metadata, not just an editable tag.
    /// A failed replacement does not alter the previous credential.
    pub fn set(&mut self, profile: &Outbound, value: String) -> Result<(), &'static str> {
        self.set_with_password(profile, value, None)
    }

    /// TUIC additionally accepts an optional password; an empty password is valid.
    pub fn set_with_password(&mut self, profile: &Outbound, value: String, password: Option<String>) -> Result<(), &'static str> {
        self.set_with_options(profile, value, password, None)
    }

    pub fn set_with_options(&mut self, profile: &Outbound, value: String, password: Option<String>, short_id: Option<String>) -> Result<(), &'static str> {
        profile.native_json()?;
        if let Some(id) = &short_id {
            if profile.reality.is_none() || id.len() > 16 || id.len() % 2 != 0 || !id.bytes().all(|byte| byte.is_ascii_hexdigit()) {
                return Err("REALITY short ID must be 0–16 hexadecimal digits of even length");
            }
        }
        if profile.protocol.credential_key().is_none() {
            return Err("This profile does not accept a session credential");
        }
        if profile.protocol != Protocol::Tuic && password.is_some() {
            return Err("Secondary password is only supported for TUIC");
        }
        if password.as_ref().is_some_and(|value| value.len() > 4096) {
            return Err("Password exceeds 4096 UTF-8 bytes");
        }
        if profile.protocol.credential_key() == Some("uuid") {
            if !valid_uuid(&value) {
                return Err("Enter a standard nonzero, non-max UUID");
            }
        } else if value.is_empty() || value.len() > 4096 || value.bytes().all(|byte| byte.is_ascii_whitespace()) || value.chars().any(char::is_control) {
            return Err("Enter a nonempty password of at most 4096 UTF-8 bytes without controls");
        }
        if profile.protocol == Protocol::Hysteria2 && !value.bytes().all(|byte| (0x21..=0x7e).contains(&byte)) {
            return Err("Hysteria 2 password must contain visible ASCII without spaces");
        }
        if let Some(method) = profile.ss_method
            && !valid_ss2022(method, &value) {
            return Err("Invalid SS-2022 Base64 key length, padding, or key chain");
        }
        self.entries.insert(profile.tag.clone(), BoundCredential { profile: profile.clone(), value, password, short_id });
        Ok(())
    }

    pub(crate) fn merge_imported(&mut self, staged: Self) {
        self.entries.extend(staged.entries);
    }

    pub fn ready(&self, profile: &Outbound) -> bool {
        self.entries.get(&profile.tag).is_some_and(|entry| entry.profile == *profile)
    }

    pub fn set_endpoint(&mut self, endpoint: &Endpoint, private_key: String) -> Result<(), &'static str> {
        self.set_endpoint_with_psks(endpoint, private_key, (0..endpoint.peers.len()).map(|_| None).collect())
    }

    /// Replace all credentials atomically, bound to exact endpoint and peer metadata.
    pub fn set_endpoint_with_psks(&mut self, endpoint: &Endpoint, private_key: String, psks: Vec<Option<String>>) -> Result<(), &'static str> {
        endpoint.native_json()?;
        if !valid_key(&private_key) { return Err("Invalid WireGuard private key"); }
        if psks.len() != endpoint.peers.len() { return Err("Peer credential count mismatch"); }
        for (peer, psk) in endpoint.peers.iter().zip(&psks) {
            if peer.requires_psk != psk.is_some() || psk.as_ref().is_some_and(|value| !valid_key(value)) {
                return Err("Required peer PSK missing, invalid, or not enabled");
            }
        }
        self.endpoint_keys.insert(endpoint.tag.clone(), EndpointCredentials { endpoint: endpoint.clone(), private_key, psks });
        Ok(())
    }

    pub fn endpoint_ready(&self, endpoint: &Endpoint) -> bool {
        self.endpoint_keys.get(&endpoint.tag).is_some_and(|bound| bound.endpoint == *endpoint)
    }

    pub fn remove(&mut self, tag: &str) {
        self.endpoint_keys.remove(tag);
        self.entries.remove(tag);
    }

    pub fn clear(&mut self) {
        self.entries.clear();
        self.endpoint_keys.clear();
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
                if let Some(password) = &credential.password {
                    entry["settings"]["password"] = json!(password);
                }
                if let Some(id) = &credential.short_id {
                    entry["security"]["settings"]["shortId"] = json!(id);
                }
            }
            entries.push(entry);
        }
        for group in draft.groups() {
            entries.push(group.native_json()?);
        }
        if !entries.is_empty() {
            native["outbound"] = Value::Array(entries);
        }
        for (index, endpoint) in draft.endpoints().iter().enumerate() {
            let bound = self.endpoint_keys.get(&endpoint.tag).filter(|bound| bound.endpoint == *endpoint)
                .ok_or_else(|| format!("Session endpoint credentials missing for {}", endpoint.tag))?;
            native["endpoints"][index]["settings"]["privateKey"] = json!(bound.private_key);
            for (peer_index, psk) in bound.psks.iter().enumerate() {
                if let Some(psk) = psk {
                    native["endpoints"][index]["settings"]["peers"][peer_index]["preSharedKey"] = json!(psk);
                }
            }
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
    fn new_protocol_credentials_are_validated_and_not_persisted() -> Result<(), String> {
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        for protocol in [Protocol::Vmess, Protocol::Tuic, Protocol::Hysteria2, Protocol::Shadowsocks] {
            let mut node = profile(protocol);
            if protocol == Protocol::Shadowsocks {
                node.ss_method = Some(crate::outbound::SsMethod::Aes256Gcm);
            }
            let mut draft = WorkspaceDraft::default();
            draft.save_outbound(false, node.clone())?;
            let mut session = SessionCredentials::default();
            let primary = if protocol.credential_key() == Some("uuid") { uuid } else { "fixture:password" };
            let secondary = (protocol == Protocol::Tuic).then(|| " fixture secondary ".to_owned());
            session.set_with_password(&node, primary.into(), secondary)?;
            assert!(session.ready(&node));
            let materialized = session.materialize(&draft)?;
            let key = protocol.credential_key().ok_or("Missing credential key")?;
            assert_eq!(materialized["outbound"][0]["settings"][key], primary);
            assert!(!draft.encode()?.contains(primary));
            assert!(!draft.native_json()?.to_string().contains(primary));
            if protocol == Protocol::Tuic {
                assert_eq!(materialized["outbound"][0]["settings"]["password"], " fixture secondary ");
                assert!(!draft.encode()?.contains("fixture secondary"));
                session.set_with_password(&node, uuid.into(), Some(String::new()))?;
                assert_eq!(session.materialize(&draft)?["outbound"][0]["settings"]["password"], "");
                session.set(&node, uuid.into())?;
                assert!(session.materialize(&draft)?["outbound"][0]["settings"].get("password").is_none());
            } else {
                assert!(session.set_with_password(&node, primary.into(), Some("unexpected".into())).is_err());
            }
            if protocol == Protocol::Hysteria2 {
                for invalid in ["a b", "中文", " a", "a\n"] {
                    assert!(session.set(&node, invalid.into()).is_err());
                }
                assert_eq!(session.materialize(&draft)?["outbound"][0]["settings"]["password"], primary);
            }
        }
        Ok(())
    }

    #[test]
    fn peer_psk_requirement_survives_backup_without_secret() -> Result<(), String> {
        let mut endpoint = crate::endpoint::tests::fixture();
        endpoint.peers[0].requires_psk = true;
        let private_key = format!("D{}=", "A".repeat(42));
        let psk = format!("E{}=", "A".repeat(42));
        let mut draft = WorkspaceDraft::default();
        draft.save_endpoint(false, endpoint.clone())?;
        let mut session = SessionCredentials::default();
        assert!(session.set_endpoint(&endpoint, private_key.clone()).is_err());
        assert!(session.materialize(&draft).is_err());
        session.set_endpoint_with_psks(&endpoint, private_key.clone(), vec![Some(psk.clone())])?;
        let value = session.materialize(&draft)?;
        assert_eq!(value["endpoints"][0]["settings"]["peers"][0]["preSharedKey"], psk);
        assert!(session.set_endpoint_with_psks(&endpoint, private_key.clone(), vec![Some(format!("{}=", "A".repeat(43)))]).is_err());
        assert_eq!(session.materialize(&draft)?, value);
        let backup = draft.encode()?;
        assert!(!backup.contains(&psk) && !backup.contains(&private_key));
        let restored = WorkspaceDraft::decode(&backup)?;
        assert!(restored.endpoints()[0].peers[0].requires_psk);
        assert!(SessionCredentials::default().materialize(&restored).is_err());
        endpoint.peers[0].address = "changed.example".into();
        draft.save_endpoint(true, endpoint)?;
        assert!(session.materialize(&draft).is_err());
        Ok(())
    }

    #[test]
    fn reality_short_id_is_session_only() -> Result<(), String> {
        let mut node = profile(Protocol::Vless);
        node.server_name = "example.org".into();
        node.reality = Some(crate::outbound::Reality { public_key: format!("{}E", "A".repeat(42)) });
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, node.clone())?;
        let mut session = SessionCredentials::default();
        let uuid = "123e4567-e89b-42d3-a456-426614174000";
        let id = "abcdef0123456789";
        session.set_with_options(&node, uuid.into(), None, Some(id.into()))?;
        for invalid in ["a", "zz", "1234567890abcdef00"] {
            assert!(session.set_with_options(&node, uuid.into(), None, Some(invalid.into())).is_err());
        }
        assert_eq!(session.materialize(&draft)?["outbound"][0]["security"]["settings"]["shortId"], id);
        assert!(!draft.encode()?.contains(id));
        assert!(!draft.native_json()?.to_string().contains(id));
        node.reality = None;
        assert!(session.set_with_options(&node, uuid.into(), None, Some(id.into())).is_err());
        Ok(())
    }

    #[test]
    fn ss2022_checks_exact_key_lengths_and_chain_shape() -> Result<(), String> {
        let k16 = "AAAAAAAAAAAAAAAAAAAAAA";
        let k32 = "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA";
        let mut node = profile(Protocol::Shadowsocks);
        let mut session = SessionCredentials::default();
        node.ss_method = Some(SsMethod::Blake3Aes128);
        for key in [k16.to_owned(), format!("{k16}=="), format!("{k16}:{k16}==")] {
            session.set(&node, key)?;
        }
        for key in [k32.to_owned(), format!("{k16}="), format!("{k16}:"), format!(":{k16}"),
            format!("{}B", &k16[..21]), format!("_{}", &k16[1..]), format!("{k16}===")] {
            assert!(session.set(&node, key).is_err());
        }
        node.ss_method = Some(SsMethod::Blake3Aes256);
        session.set(&node, format!("{k32}=:{k32}"))?;
        assert!(session.set(&node, k16.into()).is_err());
        node.ss_method = Some(SsMethod::Blake3Chacha20);
        session.set(&node, format!("{k32}="))?;
        assert!(session.set(&node, format!("{k32}:{k32}")).is_err());
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, node)?;
        assert_eq!(session.materialize(&draft)?["outbound"][0]["settings"]["password"], format!("{k32}="));
        assert!(!draft.encode()?.contains(k32));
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
