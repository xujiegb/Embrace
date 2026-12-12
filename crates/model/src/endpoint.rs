//! Credential-free client WireGuard/WARP endpoint metadata.
use std::{collections::BTreeSet, net::IpAddr};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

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
