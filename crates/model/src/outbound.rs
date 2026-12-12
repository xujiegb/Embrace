//! Outbound metadata drafts. Credentials are deliberately excluded from serialization.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Direct,
    Socks,
    Http,
    Vless,
    Trojan,
    Anytls,
    Vmess,
    Shadowsocks,
    Hysteria2,
    Tuic,
}

impl Protocol {
    pub const ALL: [Self; 10] = [Self::Direct, Self::Socks, Self::Http, Self::Vless, Self::Trojan, Self::Anytls, Self::Vmess, Self::Shadowsocks, Self::Hysteria2, Self::Tuic];

    pub fn requires_tls(self) -> bool {
        matches!(self, Self::Http | Self::Vless | Self::Trojan | Self::Anytls | Self::Vmess | Self::Hysteria2 | Self::Tuic)
    }

    pub fn credential_key(self) -> Option<&'static str> {
        match self {
            Self::Vless | Self::Vmess | Self::Tuic => Some("uuid"),
            Self::Trojan | Self::Anytls | Self::Shadowsocks | Self::Hysteria2 => Some("password"),
            _ => None,
        }
    }

    pub fn native_name(self) -> &'static str {
        match self {
            Self::Direct => "direct",
            Self::Socks => "socks",
            Self::Http => "http",
            Self::Vless => "vless",
            Self::Trojan => "trojan",
            Self::Anytls => "anytls",
            Self::Vmess => "vmess",
            Self::Shadowsocks => "shadowsocks",
            Self::Hysteria2 => "hysteria2",
            Self::Tuic => "tuic",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Socks => "SOCKS5",
            Self::Http => "HTTPS CONNECT",
            Self::Vless => "VLESS / TLS",
            Self::Trojan => "Trojan / TLS",
            Self::Anytls => "AnyTLS",
            Self::Vmess => "VMess / TLS",
            Self::Shadowsocks => "Shadowsocks AEAD",
            Self::Hysteria2 => "Hysteria 2",
            Self::Tuic => "TUIC v5",
        }
    }
}

/// Only traditional authenticated ciphers are exposed by this initial editor.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum SsMethod {
    #[serde(rename = "aes-128-gcm")]
    Aes128Gcm,
    #[serde(rename = "aes-256-gcm")]
    Aes256Gcm,
    #[serde(rename = "chacha20-ietf-poly1305")]
    Chacha20,
    #[serde(rename = "xchacha20-ietf-poly1305")]
    Xchacha20,
}

impl SsMethod {
    pub const ALL: [Self; 4] = [Self::Aes128Gcm, Self::Aes256Gcm, Self::Chacha20, Self::Xchacha20];

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20 => "chacha20-ietf-poly1305",
            Self::Xchacha20 => "xchacha20-ietf-poly1305",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    pub tag: String,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_method: Option<SsMethod>,
}

impl Outbound {
    /// A metadata-only fragment; it is not a runnable config for credential-bearing protocols.
    pub fn native_json(&self) -> Result<Value, &'static str> {
        if self.tag.is_empty() || self.tag.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Tag must be nonempty without whitespace or control characters");
        }
        if self.name.chars().any(char::is_control) {
            return Err("Name contains control characters");
        }
        if self.protocol != Protocol::Shadowsocks && self.ss_method.is_some() {
            return Err("Shadowsocks method is not applicable to this protocol");
        }
        let mut value = match self.protocol {
            Protocol::Direct => {
                if !self.address.is_empty() || !self.port.is_empty() || !self.server_name.is_empty() {
                    return Err("Direct cannot specify a server");
                }
                json!({"tag": self.tag, "protocol": "direct"})
            }
            protocol => {
                if self.address.is_empty() || self.address.chars().any(|c| c.is_control() || c.is_whitespace())
                    || self.address.contains(['/', '@', '?', '#']) {
                    return Err("Expected a server IP address or hostname, not a URI");
                }
                if !self.port.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("Expected decimal port");
                }
                let port = self.port.parse::<u16>().map_err(|_| "Invalid port")?;
                if port == 0 {
                    return Err("Port must be in 1–65535");
                }
                let mut entry = json!({"tag": self.tag, "protocol": protocol.native_name(),
                    "server": {"address": self.address, "port": port}});
                if protocol == Protocol::Socks {
                    entry["settings"] = json!({"version": "5"});
                }
                if protocol == Protocol::Http {
                    entry["settings"] = json!({"httpVersion": "h1"});
                }
                if protocol == Protocol::Shadowsocks {
                    let method = self.ss_method.ok_or("Select a Shadowsocks AEAD method")?;
                    entry["settings"] = json!({"method": method.name()});
                }
                if protocol == Protocol::Vmess {
                    entry["settings"] = json!({"cipher": "auto"});
                }
                if protocol.requires_tls() {
                    if !self.server_name.is_empty() && (self.server_name.chars().any(|c| c.is_control() || c.is_whitespace())
                        || self.server_name.contains(['/', '@', '?', '#', ':'])) {
                        return Err("Invalid TLS server name");
                    }
                    entry["security"] = json!({"type": "tls"});
                    if !self.server_name.is_empty() {
                        entry["security"]["settings"] = json!({"serverName": self.server_name});
                    }
                } else if !self.server_name.is_empty() {
                    return Err("This profile does not use TLS");
                }
                entry
            }
        };
        if !self.name.is_empty() {
            value["name"] = json!(self.name);
        }
        Ok(value)
    }
}

#[derive(Default)]
pub struct Outbounds {
    entries: Vec<Outbound>,
}

impl Outbounds {
    pub fn entries(&self) -> &[Outbound] {
        &self.entries
    }

    pub fn from_entries(entries: Vec<Outbound>) -> Result<Self, &'static str> {
        let mut tags = BTreeSet::new();
        for item in &entries {
            item.native_json()?;
            if !tags.insert(item.tag.as_str()) {
                return Err("Duplicate outbound tag");
            }
        }
        Ok(Self { entries })
    }

    /// Tags are stable identities. Editing an existing entry cannot rename its tag.
    pub fn save(&mut self, editing: bool, entry: Outbound) -> Result<(), &'static str> {
        entry.native_json()?;
        match self.entries.iter().position(|item| item.tag == entry.tag) {
            Some(index) if editing => self.entries[index] = entry,
            None if !editing => self.entries.push(entry),
            Some(_) => return Err("Duplicate outbound tag"),
            None => return Err("Outbound no longer exists"),
        }
        Ok(())
    }

    pub fn remove(&mut self, tag: &str) {
        self.entries.retain(|item| item.tag != tag);
    }

    pub fn native_json(&self) -> Result<Vec<Value>, &'static str> {
        self.entries.iter().map(Outbound::native_json).collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn stable_tags_and_native_shape() -> Result<(), &'static str> {
        let mut nodes = Outbounds::default();
        let mut entry = Outbound { tag: "local".into(), ..Default::default() };
        nodes.save(false, entry.clone())?;
        assert!(nodes.save(false, entry.clone()).is_err());
        entry.name = "Direct connection".into();
        nodes.save(true, entry)?;
        assert_eq!(nodes.native_json()?, vec![json!({"tag":"local","protocol":"direct","name":"Direct connection"})]);
        nodes.remove("local");
        assert!(nodes.entries().is_empty());
        Ok(())
    }

    #[test]
    fn new_protocols_emit_native_metadata() -> Result<(), &'static str> {
        for protocol in [Protocol::Vmess, Protocol::Hysteria2, Protocol::Tuic, Protocol::Shadowsocks] {
            let mut node = Outbound { tag: "test".into(), protocol, address: "example.com".into(), port: "443".into(), ..Default::default() };
            if protocol == Protocol::Shadowsocks {
                assert!(node.native_json().is_err());
                for method in SsMethod::ALL {
                    node.ss_method = Some(method);
                    let value = node.native_json()?;
                    assert_eq!(value["settings"]["method"], method.name());
                    assert!(value.get("security").is_none());
                }
            } else {
                let value = node.native_json()?;
                assert_eq!(value["protocol"], protocol.native_name());
                assert_eq!(value["security"]["type"], "tls");
                assert!(value.get("transport").is_none());
                assert!(value["settings"].get("uuid").is_none());
                assert!(value["settings"].get("password").is_none());
                if protocol == Protocol::Vmess { assert_eq!(value["settings"]["cipher"], "auto"); }
                node.ss_method = Some(SsMethod::Aes128Gcm);
                assert!(node.native_json().is_err());
            }
        }
        Ok(())
    }

    #[test]
    fn socks_rejects_bad_ports_and_uris() {
        let mut node = Outbound { tag: "proxy".into(), protocol: Protocol::Socks, address: "proxy.example".into(), port: "1080".into(), ..Default::default() };
        assert!(node.native_json().is_ok());
        for port in ["0", "65536", "1e3", "-1"] {
            node.port = port.into();
            assert!(node.native_json().is_err());
        }
        node.port = "1080".into();
        node.address = "socks://user:secret@example".into();
        assert!(node.native_json().is_err());
    }
}
