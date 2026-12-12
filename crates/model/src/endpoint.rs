//! Credential-free client WireGuard/WARP endpoint metadata.
use std::{collections::BTreeSet, net::IpAddr};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

fn is_false(value: &bool) -> bool { !*value }

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Junk {
    pub count: u8,
    pub min_bytes: u16,
    pub max_bytes: u16,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct Paddings {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init_bytes: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response_bytes: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie_bytes: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport_bytes: Option<u16>,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Header {
    Single(u32),
    Range(HeaderRange),
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HeaderRange {
    pub min: u32,
    pub max: u32,
}

impl Header {
    fn bounds(self) -> (u32, u32) {
        match self {
            Self::Single(value) => (value, value),
            Self::Range(range) => (range.min, range.max),
        }
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Headers {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub init: Option<Header>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub response: Option<Header>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cookie: Option<Header>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transport: Option<Header>,
}

/// Typed AWG subset; unsupported fields are deliberately rejected.
#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Amnezia {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub junk: Option<Junk>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub paddings: Option<Paddings>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub headers: Option<Headers>,
}

impl Amnezia {
    fn validate(&self, warp: bool) -> Result<(), &'static str> {
        if let Some(junk) = &self.junk
            && (junk.count > 128 || junk.min_bytes > junk.max_bytes || (junk.count > 0 && junk.max_bytes == 0)) {
            return Err("Invalid AmneziaWG junk count or length range");
        }
        if warp && self.paddings.as_ref().is_some_and(|p| [
            p.init_bytes, p.response_bytes, p.cookie_bytes, p.transport_bytes
        ].into_iter().flatten().any(|v| v > 0)) {
            return Err("WARP reserved bytes conflict with AmneziaWG nonzero paddings");
        }
        if let Some(headers) = &self.headers {
            let ranges = [headers.init, headers.response, headers.cookie, headers.transport]
                .map(|header| header.map(Header::bounds));
            let effective = std::array::from_fn::<_, 4, _>(|i| ranges[i].unwrap_or((i as u32 + 1, i as u32 + 1)));
            for (i, &(min, max)) in effective.iter().enumerate() {
                if min > max { return Err("Reversed AmneziaWG header range"); }
                if warp && (min, max) != (i as u32 + 1, i as u32 + 1) {
                    return Err("WARP reserved bytes conflict with nonstandard AmneziaWG headers");
                }
                if effective[..i].iter().any(|&(a, b)| min <= b && a <= max) {
                    return Err("AmneziaWG header ranges overlap");
                }
            }
        }
        Ok(())
    }
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Peer {
    pub public_key: String,
    pub address: String,
    pub port: u16,
    pub allowed_ips: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub keepalive: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub reserved: Option<[u8; 3]>,
    /// Local metadata only: never serialize the actual preshared key in a draft.
    #[serde(default, skip_serializing_if = "is_false")]
    pub requires_psk: bool,
}

#[derive(Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Endpoint {
    pub tag: String,
    pub name: String,
    pub addresses: Vec<String>,
    pub peers: Vec<Peer>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtu: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub amnezia: Option<Amnezia>,
}

// Canonical padded standard Base64 for 32 bytes. Core must also check
// X25519 low-order points and self-peering using the actual private key.
pub(crate) fn valid_key(key: &str) -> bool {
    key.len() == 44 && key.ends_with('=')
        && crate::credentials::valid_psk(key, 32)
        && !key.bytes().take(43).all(|byte| byte == b'A')
}

fn cidr(value: &str, network: bool) -> Result<(IpAddr, u8), &'static str> {
    let (address, prefix) = value.split_once('/').ok_or("CIDR prefix required")?;
    let ip = address.parse::<IpAddr>().map_err(|_| "Invalid CIDR address")?;
    if prefix.is_empty() || !prefix.bytes().all(|b| b.is_ascii_digit()) {
        return Err("Invalid CIDR prefix");
    }
    let prefix = prefix.parse::<u8>().map_err(|_| "Invalid CIDR prefix")?;
    let normalized = match ip {
        IpAddr::V4(ip) if prefix <= 32 => {
            let mask = if prefix == 0 { 0 } else { u32::MAX << (32 - prefix) };
            IpAddr::V4((u32::from(ip) & if network { mask } else { u32::MAX }).into())
        }
        IpAddr::V6(ip) if prefix <= 128 => {
            let mask = if prefix == 0 { 0 } else { u128::MAX << (128 - prefix) };
            IpAddr::V6((u128::from(ip) & if network { mask } else { u128::MAX }).into())
        }
        _ => return Err("CIDR prefix out of range"),
    };
    Ok((normalized, prefix))
}

fn valid_address(address: &str) -> bool {
    address.parse::<IpAddr>().is_ok() || {
        let host = address.strip_suffix('.').unwrap_or(address);
        !host.is_empty() && host.len() <= 253 && host.split('.').all(|label| {
            !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
        })
    }
}

impl Endpoint {
    pub fn native_json(&self) -> Result<Value, &'static str> {
        if self.tag.is_empty() || self.tag.chars().any(|c| c.is_control() || c.is_whitespace())
            || self.name.chars().any(char::is_control) {
            return Err("Invalid endpoint tag or name");
        }
        if self.addresses.is_empty() || self.peers.is_empty() {
            return Err("A client endpoint needs addresses and at least one peer");
        }
        if let Some(amnezia) = &self.amnezia {
            amnezia.validate(self.peers.iter().any(|p| p.reserved.is_some_and(|r| r != [0; 3])))?;
        }
        let mut addresses = BTreeSet::new();
        let mut ipv6 = false;
        for address in &self.addresses {
            let parsed = cidr(address, false)?;
            ipv6 |= parsed.0.is_ipv6();
            if !addresses.insert(parsed) { return Err("Duplicate tunnel address"); }
        }
        if self.mtu.is_some_and(|mtu| mtu < if ipv6 { 1280 } else { 576 }) {
            return Err("MTU is below the tunnel address-family minimum");
        }
        let mut keys = BTreeSet::new();
        let mut prefixes = BTreeSet::new();
        let mut peers = Vec::new();
        for peer in &self.peers {
            if !valid_key(&peer.public_key) || !keys.insert(peer.public_key.as_str()) {
                return Err("Invalid or duplicate peer public key");
            }
            if !valid_address(&peer.address) || peer.port == 0 || peer.allowed_ips.is_empty() {
                return Err("Peer needs an IP/hostname, nonzero port and allowed CIDRs");
            }
            for allowed in &peer.allowed_ips {
                if !prefixes.insert(cidr(allowed, true)?) {
                    return Err("Duplicate normalized allowed CIDR");
                }
            }
            let mut value = json!({"publicKey":peer.public_key,
                "endpoint":{"address":peer.address,"port":peer.port},"allowedIps":peer.allowed_ips});
            if let Some(seconds) = peer.keepalive { value["persistentKeepaliveSecs"] = json!(seconds); }
            if let Some(reserved) = peer.reserved { value["reserved"] = json!(reserved); }
            peers.push(value);
        }
        let mut value = json!({"tag":self.tag,"type":"wireguard","settings":{
            "address":self.addresses,"acceptInbound":false,"peers":peers}});
        if !self.name.is_empty() { value["name"] = json!(self.name); }
        if let Some(mtu) = self.mtu { value["settings"]["mtu"] = json!(mtu); }
        if let Some(amnezia) = &self.amnezia { value["settings"]["amnezia"] = json!(amnezia); }
        Ok(value)
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub(crate) fn fixture() -> Endpoint {
        Endpoint { tag: "wg".into(), addresses: vec!["10.0.0.2/32".into()],
            peers: vec![Peer { public_key: format!("B{}=", "A".repeat(42)),
                address: "example.org".into(), port: 51820,
                allowed_ips: vec!["0.0.0.0/0".into()], reserved: Some([1,2,3]),
                ..Default::default() }], ..Default::default() }
    }

    #[test]
    fn awg_ranges_and_warp_conflicts() -> Result<(), &'static str> {
        let mut endpoint = fixture();
        endpoint.amnezia = Some(Amnezia { junk: Some(Junk { count: 5, min_bytes: 10, max_bytes: 20 }), ..Default::default() });
        assert_eq!(endpoint.native_json()?["settings"]["amnezia"]["junk"], json!({"count":5,"minBytes":10,"maxBytes":20}));
        let awg = endpoint.amnezia.as_mut().ok_or("missing AWG")?;
        awg.paddings = Some(Paddings { init_bytes: Some(12), ..Default::default() });
        assert!(endpoint.native_json().is_err());
        endpoint.peers[0].reserved = Some([0; 3]);
        assert!(endpoint.native_json().is_ok());
        let awg = endpoint.amnezia.as_mut().ok_or("missing AWG")?;
        awg.headers = Some(Headers { init: Some(Header::Range(HeaderRange { min: 1, max: 2 })), ..Default::default() });
        assert!(endpoint.native_json().is_err());
        let awg = endpoint.amnezia.as_mut().ok_or("missing AWG")?;
        awg.headers = Some(Headers { init: Some(Header::Range(HeaderRange { min: 10, max: 20 })), ..Default::default() });
        assert_eq!(endpoint.native_json()?["settings"]["amnezia"]["headers"]["init"], json!({"min":10,"max":20}));
        let awg = endpoint.amnezia.as_mut().ok_or("missing AWG")?;
        awg.junk = Some(Junk { count: 129, min_bytes: 0, max_bytes: 10 });
        assert!(endpoint.native_json().is_err());
        Ok(())
    }

    #[test]
    fn peer_prefixes_and_mtu() -> Result<(), &'static str> {
        let mut endpoint = fixture();
        assert_eq!(endpoint.native_json()?["settings"]["peers"][0]["reserved"], json!([1,2,3]));
        let mut peer = Peer { public_key: format!("C{}=", "A".repeat(42)),
            address: "example.net".into(), port: 51820,
            allowed_ips: vec!["10.0.0.7/0".into()], ..Default::default() };
        endpoint.peers.push(peer.clone());
        assert!(endpoint.native_json().is_err());
        peer.allowed_ips = vec!["10.0.0.0/8".into()];
        endpoint.peers[1] = peer;
        assert!(endpoint.native_json().is_ok());
        endpoint.addresses.push("fd00::2/128".into());
        endpoint.mtu = Some(1279);
        assert!(endpoint.native_json().is_err());
        endpoint.mtu = Some(1280);
        assert!(endpoint.native_json().is_ok());
        Ok(())
    }
}
