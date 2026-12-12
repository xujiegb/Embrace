//! Credential-free outbound drafts. Full validation remains the Core's responsibility.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::BTreeSet;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    #[default]
    Direct,
    Socks,
}

impl Protocol {
    pub fn label(self) -> &'static str {
        match self {
            Self::Direct => "Direct",
            Self::Socks => "SOCKS5",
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
}

impl Outbound {
    pub fn native_json(&self) -> Result<Value, &'static str> {
        if self.tag.is_empty() || self.tag.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Tag must be nonempty without whitespace or control characters");
        }
        if self.name.chars().any(char::is_control) {
            return Err("Name contains control characters");
        }
        let mut value = match self.protocol {
            Protocol::Direct => {
                if !self.address.is_empty() || !self.port.is_empty() {
                    return Err("Direct cannot specify a server");
                }
                json!({"tag": self.tag, "protocol": "direct"})
            }
            Protocol::Socks => {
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
                json!({"tag": self.tag, "protocol": "socks", "server": {"address": self.address, "port": port}, "settings": {"version": "5"}})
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
