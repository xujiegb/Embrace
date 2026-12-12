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
}

impl Protocol {
    pub const ALL: [Self; 6] = [Self::Direct, Self::Socks, Self::Http, Self::Vless, Self::Trojan, Self::Anytls];

    pub fn requires_tls(self) -> bool {
        matches!(self, Self::Http | Self::Vless | Self::Trojan | Self::Anytls)
    }

    pub fn credential_key(self) -> Option<&'static str> {
        match self {
            Self::Vless => Some("uuid"),
            Self::Trojan | Self::Anytls => Some("password"),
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
