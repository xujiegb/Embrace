//! Outbound metadata drafts. Credentials are deliberately excluded from serialization.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, num::NonZeroU64};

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

    pub fn supports_optional_tls(self) -> bool {
        matches!(self, Self::Socks | Self::Shadowsocks)
    }

    pub fn supports_reality(self) -> bool {
        matches!(self, Self::Vless | Self::Vmess | Self::Trojan | Self::Anytls)
    }

    pub fn supports_vision(self) -> bool {
        matches!(self, Self::Vless | Self::Trojan)
    }

    pub fn supports_xhttp(self) -> bool {
        matches!(self, Self::Vless | Self::Vmess | Self::Trojan)
    }

    pub fn supports_transport(self) -> bool {
        matches!(self, Self::Vless | Self::Vmess | Self::Trojan | Self::Shadowsocks)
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
            Self::Vless => "VLESS",
            Self::Trojan => "Trojan",
            Self::Anytls => "AnyTLS",
            Self::Vmess => "VMess",
            Self::Shadowsocks => "Shadowsocks AEAD",
            Self::Hysteria2 => "Hysteria 2",
            Self::Tuic => "TUIC v5",
        }
    }
}

/// Authenticated Shadowsocks methods; plaintext is not offered.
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
    #[serde(rename = "2022-blake3-aes-128-gcm")]
    Blake3Aes128,
    #[serde(rename = "2022-blake3-aes-256-gcm")]
    Blake3Aes256,
    #[serde(rename = "2022-blake3-chacha20-poly1305")]
    Blake3Chacha20,
}

impl SsMethod {
    pub const ALL: [Self; 7] = [Self::Aes128Gcm, Self::Aes256Gcm, Self::Chacha20, Self::Xchacha20, Self::Blake3Aes128, Self::Blake3Aes256, Self::Blake3Chacha20];

    pub fn key_bytes(self) -> Option<usize> {
        match self {
            Self::Blake3Aes128 => Some(16),
            Self::Blake3Aes256 | Self::Blake3Chacha20 => Some(32),
            _ => None,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Aes128Gcm => "aes-128-gcm",
            Self::Aes256Gcm => "aes-256-gcm",
            Self::Chacha20 => "chacha20-ietf-poly1305",
            Self::Xchacha20 => "xchacha20-ietf-poly1305",
            Self::Blake3Aes128 => "2022-blake3-aes-128-gcm",
            Self::Blake3Aes256 => "2022-blake3-aes-256-gcm",
            Self::Blake3Chacha20 => "2022-blake3-chacha20-poly1305",
        }
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TransportKind {
    #[default]
    Tcp,
    Ws,
    Httpupgrade,
    Grpc,
    Xhttp,
    Quic,
    Mkcp,
}

impl TransportKind {
    pub const ALL: [Self; 7] = [Self::Tcp, Self::Ws, Self::Httpupgrade, Self::Grpc, Self::Xhttp, Self::Quic, Self::Mkcp];

    pub fn name(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Ws => "ws",
            Self::Httpupgrade => "httpupgrade",
            Self::Grpc => "grpc",
            Self::Xhttp => "xhttp",
            Self::Quic => "quic",
            Self::Mkcp => "mkcp",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum XhttpMode {
    Auto,
    PacketUp,
    StreamUp,
    StreamOne,
}

impl XhttpMode {
    pub const ALL: [Self; 4] = [Self::Auto, Self::PacketUp, Self::StreamUp, Self::StreamOne];

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::PacketUp => "packet-up",
            Self::StreamUp => "stream-up",
            Self::StreamOne => "stream-one",
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum XhttpVersion {
    Auto,
    H1,
    H2,
    H3,
}

impl XhttpVersion {
    pub const ALL: [Self; 4] = [Self::Auto, Self::H1, Self::H2, Self::H3];

    pub fn name(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::H1 => "h1",
            Self::H2 => "h2",
            Self::H3 => "h3",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Transport {
    pub kind: TransportKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_mode: Option<XhttpMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub xhttp_version: Option<XhttpVersion>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_keep_alive_secs: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub quic_idle_timeout_secs: Option<u32>,
}

impl Transport {
    pub fn native_json(&self) -> Result<Value, &'static str> {
        let mut value = json!({"type": self.kind.name()});
        if self.kind != TransportKind::Xhttp && (self.xhttp_mode.is_some() || self.xhttp_version.is_some()) {
            return Err("XHTTP settings are only valid for XHTTP");
        }
        if let Some(mode) = self.xhttp_mode {
            value["settings"]["mode"] = json!(mode.name());
        }
        if let Some(version) = self.xhttp_version {
            value["settings"]["httpVersion"] = json!(version.name());
        }
        if self.kind != TransportKind::Quic && (self.quic_keep_alive_secs.is_some() || self.quic_idle_timeout_secs.is_some()) {
            return Err("QUIC timeouts are only valid for standalone QUIC");
        }
        if matches!(self.kind, TransportKind::Tcp | TransportKind::Quic | TransportKind::Mkcp) {
            if self.path.is_some() || self.host.is_some() || self.service_name.is_some() {
                return Err("TCP, QUIC and mKCP cannot have HTTP or gRPC fields");
            }
            if let Some(seconds) = self.quic_keep_alive_secs {
                value["settings"]["keepAliveSecs"] = json!(seconds);
            }
            if let Some(seconds) = self.quic_idle_timeout_secs {
                if seconds == 0 { return Err("QUIC idle timeout must be positive"); }
                value["settings"]["maxIdleTimeoutSecs"] = json!(seconds);
            }
            return Ok(value);
        }
        if let Some(host) = &self.host {
            if host.is_empty() || host.len() > 512 || host.chars().any(|c| c.is_control() || c.is_whitespace())
                || host.contains(['/', '@', '?', '#', '\\']) {
                return Err("Invalid transport host or authority");
            }
            let key = if self.kind == TransportKind::Grpc { "authority" } else { "host" };
            value["settings"][key] = json!(host);
        }
        if self.kind == TransportKind::Grpc {
            if self.path.is_some() {
                return Err("gRPC uses serviceName, not path");
            }
            if let Some(service) = &self.service_name {
                if service.len() > 4096 || service.contains('|') || service.chars().any(char::is_control)
                    || (service.starts_with('/') && {
                        let mut parts = service[1..].split('/');
                        let count = parts.clone().count();
                        count < 2 || parts.any(str::is_empty)
                    }) {
                    return Err("Invalid gRPC service name or absolute method path");
                }
                value["settings"]["serviceName"] = json!(service);
            }
        } else {
            if self.service_name.is_some() {
                return Err("Service name is only valid for gRPC");
            }
            if let Some(path) = &self.path {
                if !path.starts_with('/') || path.len() > 4096 || path.chars().any(|c| c.is_control() || c.is_whitespace()) || path.contains('#') {
                    return Err("HTTP transport path must begin with / and contain no whitespace, fragment or controls");
                }
                value["settings"]["path"] = json!(path);
            }
        }
        Ok(value)
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Reality {
    pub public_key: String,
}

// Validate canonical, unpadded base64url for a 32-byte X25519 public key.
// Actual cryptographic key validity and peer authentication belong to Core.
fn valid_public_key(key: &str) -> bool {
    const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    key.len() == 43
        && key.bytes().all(|byte| ALPHABET.contains(&byte))
        && key.as_bytes().last().and_then(|byte| ALPHABET.iter().position(|item| item == byte))
            .is_some_and(|index| index % 4 == 0)
        && !key.bytes().all(|byte| byte == b'A')
}

fn valid_reality_name(name: &str) -> bool {
    // This editor accepts ASCII DNS names; IDNs can be entered as A-labels.
    let name = name.strip_suffix('.').unwrap_or(name);
    !name.is_empty() && name.len() <= 253 && name.parse::<std::net::IpAddr>().is_err()
        && name.split('.').all(|label| !label.is_empty() && label.len() <= 63
            && !label.starts_with('-') && !label.ends_with('-')
            && label.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'-'))
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Fingerprint {
    Rustls,
    Golang,
    Chrome,
    Firefox,
    Safari,
    Randomized,
}

impl Fingerprint {
    pub const ALL: [Self; 6] = [Self::Rustls, Self::Golang, Self::Chrome, Self::Firefox, Self::Safari, Self::Randomized];

    pub fn name(self) -> &'static str {
        match self {
            Self::Rustls => "rustls",
            Self::Golang => "golang",
            Self::Chrome => "chrome",
            Self::Firefox => "firefox",
            Self::Safari => "safari",
            Self::Randomized => "randomized",
        }
    }
}

fn is_false(value: &bool) -> bool { !*value }

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Outbound {
    pub tag: String,
    /// Local provenance only. Not derived from link data or exported to Native JSON.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub import_batch: Option<NonZeroU64>,
    pub name: String,
    pub protocol: Protocol,
    pub address: String,
    pub port: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub server_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ss_method: Option<SsMethod>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Transport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reality: Option<Reality>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub vision: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub tls_wrap: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fingerprint: Option<Fingerprint>,
}

impl Outbound {
    pub fn uses_tls(&self) -> bool {
        self.protocol.requires_tls() || (self.protocol.supports_optional_tls() && self.tls_wrap)
    }

    fn needs_tls13(&self) -> bool {
        self.vision || matches!(self.protocol, Protocol::Hysteria2 | Protocol::Tuic)
            || self.transport.as_ref().is_some_and(|t| t.kind == TransportKind::Quic
                || (t.kind == TransportKind::Xhttp && t.xhttp_version == Some(XhttpVersion::H3)))
    }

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
        if self.transport.is_some() && !self.protocol.supports_transport() {
            return Err("This protocol does not accept a transport object");
        }
        if self.tls_wrap && !self.protocol.supports_optional_tls() {
            return Err("Optional TLS is not applicable to this protocol");
        }
        if self.fingerprint.is_some() && !self.uses_tls() {
            return Err("Fingerprint requires TLS or REALITY");
        }
        if self.transport.as_ref().is_some_and(|t| matches!(t.kind, TransportKind::Quic | TransportKind::Mkcp)) && self.reality.is_some() {
            return Err("QUIC and mKCP do not support REALITY");
        }
        if self.transport.as_ref().is_some_and(|t| t.kind == TransportKind::Quic) && !self.uses_tls() {
            return Err("Standalone QUIC requires TLS");
        }
        if let Some(reality) = &self.reality {
            if !self.protocol.supports_reality() {
                return Err("REALITY is not supported by this profile type");
            }
            if !valid_public_key(&reality.public_key) || !valid_reality_name(&self.server_name) {
                return Err("REALITY requires a DNS server name and canonical 32-byte base64url public key");
            }
        }
        if self.vision && (!self.protocol.supports_vision()
            || self.transport.as_ref().is_some_and(|t| t.kind != TransportKind::Tcp)) {
            return Err("Vision requires VLESS or Trojan with plain TCP and TLS/REALITY");
        }
        if let Some(transport) = &self.transport
            && transport.kind == TransportKind::Xhttp {
            if !self.protocol.supports_xhttp() {
                return Err("XHTTP is not supported by this profile type");
            }
            if self.reality.is_some() && matches!(transport.xhttp_version, Some(XhttpVersion::H1 | XhttpVersion::H3)) {
                return Err("REALITY XHTTP requires automatic HTTP version or HTTP/2");
            }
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
                if self.uses_tls() {
                    if !self.server_name.is_empty() && (self.server_name.chars().any(|c| c.is_control() || c.is_whitespace())
                        || self.server_name.contains(['/', '@', '?', '#', ':'])) {
                        return Err("Invalid TLS server name");
                    }
                    entry["security"] = json!({"type": if self.reality.is_some() { "reality" } else { "tls" }});
                    if !self.server_name.is_empty() {
                        entry["security"]["settings"] = json!({"serverName": self.server_name});
                    }
                    if let Some(reality) = &self.reality {
                        entry["security"]["settings"]["publicKey"] = json!(reality.public_key);
                    } else if self.needs_tls13() {
                        entry["security"]["settings"]["minVersion"] = json!("1.3");
                        entry["security"]["settings"]["maxVersion"] = json!("1.3");
                    }
                    if let Some(fingerprint) = self.fingerprint {
                        entry["security"]["settings"]["fingerprint"] = json!(fingerprint.name());
                    }
                    if self.vision {
                        entry["settings"]["flow"] = json!("vision");
                    }
                } else if !self.server_name.is_empty() {
                    return Err("This profile does not use TLS");
                }
                entry
            }
        };
        if let Some(transport) = &self.transport {
            value["transport"] = transport.native_json()?;
        }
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
    pub fn save(&mut self, editing: bool, mut entry: Outbound) -> Result<(), &'static str> {
        entry.native_json()?;
        match self.entries.iter().position(|item| item.tag == entry.tag) {
            Some(index) if editing => {
                entry.import_batch = self.entries[index].import_batch;
                self.entries[index] = entry;
            }
            None if !editing => {
                entry.import_batch = None;
                self.entries.push(entry);
            }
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
    fn udp_transports_and_optional_tls() -> Result<(), &'static str> {
        let mut node = Outbound { tag: "ss".into(), protocol: Protocol::Shadowsocks,
            address: "example.com".into(), port: "443".into(), ss_method: Some(SsMethod::Aes128Gcm),
            transport: Some(Transport { kind: TransportKind::Quic, quic_keep_alive_secs: Some(0),
                quic_idle_timeout_secs: Some(30), ..Default::default() }), ..Default::default() };
        assert!(node.native_json().is_err());
        node.tls_wrap = true;
        node.fingerprint = Some(Fingerprint::Rustls);
        let value = node.native_json()?;
        assert_eq!(value["transport"], json!({"type":"quic","settings":{"keepAliveSecs":0,"maxIdleTimeoutSecs":30}}));
        assert_eq!(value["security"]["settings"], json!({"minVersion":"1.3","maxVersion":"1.3","fingerprint":"rustls"}));
        if let Some(t) = &mut node.transport { t.quic_idle_timeout_secs = Some(0); }
        assert!(node.native_json().is_err());
        node.transport = Some(Transport { kind: TransportKind::Mkcp, ..Default::default() });
        node.tls_wrap = false;
        assert!(node.native_json().is_err());
        node.fingerprint = None;
        assert_eq!(node.native_json()?["transport"], json!({"type":"mkcp"}));
        assert!(node.native_json()?.get("security").is_none());
        node.protocol = Protocol::Vless;
        node.ss_method = None;
        node.server_name = "example.org".into();
        node.reality = Some(Reality { public_key: format!("{}E", "A".repeat(42)) });
        assert!(node.native_json().is_err());
        node.transport = Some(Transport { kind: TransportKind::Quic, ..Default::default() });
        assert!(node.native_json().is_err());
        node.reality = None;
        node.vision = true;
        assert!(node.native_json().is_err());
        node.vision = false;
        assert_eq!(node.native_json()?["security"]["settings"]["minVersion"], "1.3");
        node.transport = Some(Transport { kind: TransportKind::Mkcp, quic_keep_alive_secs: Some(0), ..Default::default() });
        assert!(node.native_json().is_err());
        Ok(())
    }

    #[test]
    fn reality_vision_and_xhttp_cross_layer_rules() -> Result<(), &'static str> {
        let mut node = Outbound { tag: "test".into(), protocol: Protocol::Vless, address: "example.com".into(),
            port: "443".into(), server_name: "example.org".into(), vision: true, ..Default::default() };
        assert_eq!(node.native_json()?["security"]["settings"]["minVersion"], "1.3");
        node.reality = Some(Reality { public_key: format!("{}E", "A".repeat(42)) });
        let value = node.native_json()?;
        assert_eq!(value["settings"]["flow"], "vision");
        assert_eq!(value["security"]["type"], "reality");
        assert!(value["security"]["settings"].get("shortId").is_none());
        node.transport = Some(Transport { kind: TransportKind::Xhttp, xhttp_mode: Some(XhttpMode::StreamOne), xhttp_version: Some(XhttpVersion::H2), ..Default::default() });
        assert!(node.native_json().is_err());
        node.vision = false;
        assert_eq!(node.native_json()?["transport"]["settings"], json!({"mode":"stream-one","httpVersion":"h2"}));
        for version in [XhttpVersion::H1, XhttpVersion::H3] {
            if let Some(transport) = &mut node.transport { transport.xhttp_version = Some(version); }
            assert!(node.native_json().is_err());
        }
        node.reality = None;
        assert_eq!(node.native_json()?["transport"]["settings"]["httpVersion"], "h3");
        node.transport = None;
        node.reality = Some(Reality { public_key: "invalid".into() });
        assert!(node.native_json().is_err());
        node.reality = Some(Reality { public_key: format!("{}E", "A".repeat(42)) });
        node.server_name = "127.0.0.1".into();
        assert!(node.native_json().is_err());
        Ok(())
    }

    #[test]
    fn transport_cross_layer_and_omission_rules() -> Result<(), &'static str> {
        let mut node = Outbound { tag: "v".into(), protocol: Protocol::Vless, address: "example.com".into(),
            port: "443".into(), ..Default::default() };
        assert!(node.native_json()?.get("transport").is_none());
        node.transport = Some(Transport { kind: TransportKind::Ws, path: Some("/ws".into()), host: Some("example.com".into()), ..Default::default() });
        assert_eq!(node.native_json()?["transport"], json!({"type":"ws","settings":{"path":"/ws","host":"example.com"}}));
        node.transport = Some(Transport { kind: TransportKind::Grpc, service_name: Some(String::new()), ..Default::default() });
        assert_eq!(node.native_json()?["transport"]["settings"]["serviceName"], "");
        node.transport = Some(Transport { kind: TransportKind::Grpc, ..Default::default() });
        assert!(node.native_json()?["transport"].get("settings").is_none());
        node.transport = Some(Transport { kind: TransportKind::Grpc, service_name: Some("/bad".into()), ..Default::default() });
        assert!(node.native_json().is_err());
        node.transport = Some(Transport::default());
        for protocol in [Protocol::Socks, Protocol::Http, Protocol::Anytls, Protocol::Tuic, Protocol::Hysteria2] {
            node.protocol = protocol;
            assert!(node.native_json().is_err());
        }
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
