//! Strict, offline subset of common share links. Unknown options are rejected
//! rather than silently changing the connection. Never log input or errors from parsers.
use std::{collections::{BTreeMap, BTreeSet}, net::IpAddr};
use crate::{credentials::SessionCredentials, outbound::{Fingerprint, Outbound, Protocol, Reality, Transport, TransportKind, XhttpMode, XhttpVersion}, workspace::WorkspaceDraft};

const MAX_BYTES: usize = 256 * 1024;
const MAX_LINKS: usize = 256;
const MAX_LINK_BYTES: usize = 16 * 1024;

struct Imported {
    profile: Outbound,
    primary: String,
    password: Option<String>,
    short_id: Option<String>,
}

// Intentionally not Clone, Debug or Serialize: contains credentials.
pub struct Batch {
    entries: Vec<Imported>,
}

fn decode(raw: &str) -> Result<String, &'static str> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'%' {
            let pair = bytes.get(i+1..i+3).ok_or("Malformed percent encoding")?;
            let hi = (pair[0] as char).to_digit(16).ok_or("Malformed percent encoding")?;
            let lo = (pair[1] as char).to_digit(16).ok_or("Malformed percent encoding")?;
            out.push((hi * 16 + lo) as u8);
            i += 3;
        } else {
            // URI percent encoding, not application/x-www-form-urlencoded.
            out.push(bytes[i]);
            i += 1;
        }
    }
    let value = String::from_utf8(out).map_err(|_| "Invalid UTF-8")?;
    if value.chars().any(char::is_control) { return Err("Control character in URI"); }
    Ok(value)
}

fn server(raw: &str) -> Result<(String, String), &'static str> {
    let (host, port) = raw.rsplit_once(':').ok_or("Explicit port required")?;
    let host = if let Some(ip) = host.strip_prefix('[').and_then(|s| s.strip_suffix(']')) {
        ip.parse::<std::net::Ipv6Addr>().map_err(|_| "Invalid IPv6 address")?;
        ip
    } else {
        let dns = host.strip_suffix('.').unwrap_or(host);
        if host.parse::<std::net::Ipv4Addr>().is_err() &&
            (dns.is_empty() || dns.len() > 253 || !dns.split('.').all(|label| {
                !label.is_empty() && label.len() <= 63 && !label.starts_with('-') && !label.ends_with('-')
                    && label.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
            })) { return Err("Invalid server address"); }
        if host.contains(':') { return Err("Bracket IPv6 addresses"); }
        host
    };
    if !port.bytes().all(|b| b.is_ascii_digit()) { return Err("Invalid port"); }
    let port = port.parse::<u16>().map_err(|_| "Invalid port")?;
    if port == 0 { return Err("Invalid port"); }
    // Canonicalize IP addresses, preserve DNS names.
    Ok((host.parse::<IpAddr>().map_or_else(|_| host.to_owned(), |ip| ip.to_string()), port.to_string()))
}

fn parse(line: &str) -> Result<Imported, &'static str> {
    if line.len() > MAX_LINK_BYTES || line.chars().any(char::is_whitespace) {
        return Err("URI too long or contains unescaped whitespace");
    }
    let (scheme, rest) = line.split_once("://").ok_or("Expected a share URI")?;
    let protocol = match scheme {
        "vless" => Protocol::Vless,
        "trojan" => Protocol::Trojan,
        "anytls" => Protocol::Anytls,
        "hysteria2" | "hy2" => Protocol::Hysteria2,
        "tuic" => Protocol::Tuic,
        _ => return Err("Unsupported share URI scheme"),
    };
    let (rest, name) = match rest.split_once('#') {
        Some((head, fragment)) => {
            if fragment.contains('#') { return Err("Unexpected fragment separator"); }
            (head, decode(fragment)?)
        }
        None => (rest, String::new()),
    };
    let (authority, query) = rest.split_once('?').unwrap_or((rest, ""));
    let authority = authority.strip_suffix('/').unwrap_or(authority);
    let (userinfo, host) = authority.rsplit_once('@').ok_or("Missing credentials")?;
    if userinfo.contains(['@', '/']) { return Err("Invalid credential encoding"); }
    let (address, port) = server(host)?;
    let (primary, password) = if protocol == Protocol::Tuic {
        match userinfo.split_once(':') {
            Some((uuid, pass)) => (decode(uuid)?, Some(decode(pass)?)),
            None => (decode(userinfo)?, None),
        }
    } else {
        (decode(userinfo)?, None)
    };
    let mut options = BTreeMap::new();
    for option in query.split('&').filter(|_| !query.is_empty()) {
        let (key, value) = option.split_once('=').ok_or("Invalid URI option")?;
        if options.insert(decode(key)?, decode(value)?).is_some() {
            return Err("Duplicate URI option");
        }
    }
    let mut profile = Outbound { tag: "import-preview".into(), name, protocol, address, port, ..Default::default() };
    let security = options.remove("security");
    match security.as_deref() {
        Some("tls") => {}
        Some("reality") if protocol.supports_reality() => {
            profile.reality = Some(Reality { public_key: options.remove("pbk").ok_or("REALITY public key required")? });
        }
        None if matches!(protocol, Protocol::Hysteria2 | Protocol::Tuic | Protocol::Anytls) => {}
        _ => return Err("This importer requires TLS or REALITY; unsupported or ambiguous security"),
    }
    profile.server_name = options.remove("sni").unwrap_or_default();
    if let Some(fp) = options.remove("fp") {
        profile.fingerprint = Some(Fingerprint::ALL.into_iter().find(|f| f.name() == fp).ok_or("Unsupported TLS fingerprint")?);
    }
    let short_id = options.remove("sid");
    if let Some(encryption) = options.remove("encryption") {
        if protocol != Protocol::Vless || encryption != "none" { return Err("Unsupported encryption option"); }
    }
    if let Some(flow) = options.remove("flow") {
        if !flow.is_empty() {
            if flow != "xtls-rprx-vision" || !protocol.supports_vision() { return Err("Unsupported flow"); }
            profile.vision = true;
        }
    }
    if let Some(kind) = options.remove("type") {
        if !protocol.supports_transport() { return Err("Transport not supported for protocol"); }
        let kind = match kind.as_str() {
            "tcp" | "raw" => TransportKind::Tcp,
            "ws" => TransportKind::Ws,
            "httpupgrade" => TransportKind::Httpupgrade,
            "grpc" => TransportKind::Grpc,
            "xhttp" => TransportKind::Xhttp,
            _ => return Err("Unsupported share URI transport"),
        };
        let mut transport = Transport { kind, ..Default::default() };
        match kind {
            TransportKind::Ws | TransportKind::Httpupgrade | TransportKind::Xhttp => {
                transport.path = options.remove("path");
                transport.host = options.remove("host");
            }
            TransportKind::Grpc => {
                transport.service_name = options.remove("serviceName");
                transport.host = options.remove("authority");
            }
            _ => {}
        }
        if kind == TransportKind::Xhttp {
            if let Some(mode) = options.remove("mode") {
                transport.xhttp_mode = Some(XhttpMode::ALL.into_iter().find(|m| m.name() == mode).ok_or("Unsupported XHTTP mode")?);
            }
            if let Some(version) = options.remove("httpVersion") {
                transport.xhttp_version = Some(XhttpVersion::ALL.into_iter().find(|v| v.name() == version).ok_or("Unsupported HTTP version")?);
            }
        }
        profile.transport = Some(transport);
    }
    // Do not silently discard unsupported knobs, including insecure verification.
    if !options.is_empty() { return Err("Unsupported or inapplicable URI option"); }
    profile.native_json()?;
    Ok(Imported { profile, primary, password, short_id })
}

impl Batch {
    /// Accept a bounded newline-delimited list, or reject the entire batch.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_BYTES { return Err("Import exceeds 256 KiB".into()); }
        let mut entries = Vec::new();
        for (index, line) in raw.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() { continue; }
            if entries.len() == MAX_LINKS { return Err("Import exceeds 256 links".into()); }
            let entry = parse(line).map_err(|e| format!("Line {}: {e}", index + 1))?;
            // Validate secrets before review, without retaining extra copies.
            let mut validation = SessionCredentials::default();
            validation.set_with_options(&entry.profile, entry.primary.clone(), entry.password.clone(), entry.short_id.clone())
                .map_err(|e| format!("Line {}: {e}", index + 1))?;
            entries.push(entry);
        }
        if entries.is_empty() { return Err("No share links found".into()); }
        Ok(Self { entries })
    }

    pub fn len(&self) -> usize { self.entries.len() }
    pub fn is_empty(&self) -> bool { self.entries.is_empty() }

    /// Commit metadata and staged session credentials only after the entire batch
    /// passes validation against the current workspace. Existing tags are untouched.
    pub fn commit(self, draft: &mut WorkspaceDraft, credentials: &mut SessionCredentials) -> Result<usize, String> {
        let mut used: BTreeSet<String> = draft.outbounds.entries().iter().map(|p| p.tag.clone())
            .chain(draft.groups().iter().map(|g| g.tag.clone()))
            .chain(draft.endpoints().iter().map(|e| e.tag.clone())).collect();
        let count = self.entries.len();
        let mut index = 0u64;
        let mut profiles = Vec::with_capacity(count);
        let mut staged = SessionCredentials::default();
        for Imported { mut profile, primary, password, short_id } in self.entries {
            loop {
                index = index.checked_add(1).ok_or("Import tag space exhausted")?;
                let tag = format!("import-{index}");
                if used.insert(tag.clone()) { profile.tag = tag; break; }
            }
            staged.set_with_options(&profile, primary, password, short_id)?;
            profiles.push(profile);
        }
        draft.append_outbounds(profiles)?;
        credentials.merge_imported(staged);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

    #[test]
    fn batch_is_atomic_and_credentials_are_not_exported() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, Outbound { tag:"import-1".into(), ..Default::default() })?;
        let mut credentials = SessionCredentials::default();
        let raw = format!("vless://{UUID}@example.org:443?security=tls&type=ws&path=%2Fws#%E6%B5%8B%E8%AF%95\n trojan://fixture%2Bsecret@example.net:443?security=tls");
        let batch = Batch::parse(&raw)?;
        assert_eq!(batch.len(), 2);
        assert_eq!(batch.commit(&mut draft, &mut credentials)?, 2);
        let value = credentials.materialize(&draft)?;
        assert_eq!(value["outbound"][1]["tag"], "import-2");
        assert_eq!(value["outbound"][1]["name"], "测试");
        assert_eq!(value["outbound"][1]["transport"]["settings"]["path"], "/ws");
        assert_eq!(value["outbound"][2]["settings"]["password"], "fixture+secret");
        let backup = draft.encode()?;
        assert!(!backup.contains(UUID) && !backup.contains("fixture+secret"));
        let error = Batch::parse(&format!("{raw}\ntrojan://private-fixture@example.org:443?security=tls&unknown=secret")).err().ok_or("Expected rejection")?;
        assert!(!error.contains("private-fixture") && !error.contains("secret"));
        assert_eq!(draft.encode()?, backup);
        Ok(())
    }

    #[test]
    fn unsupported_and_ambiguous_links_fail_closed() {
        for link in [
            "trojan://pw@example.org:443?security=tls&allowInsecure=1",
            "trojan://pw@example.org:443?security=tls&security=tls",
            "trojan://pw%GG@example.org:443?security=tls",
            "trojan://pw@example.org:0?security=tls",
            "trojan://pw@example.org:443",
            "trojan://pw@example.org:443?security=tls&pbk=unused",
            "hy2://pw@example.org:443?type=ws",
            "tuic://invalid@example.org:443",
            "vmess://encoded",
        ] { assert!(Batch::parse(link).is_err()); }
        assert!(Batch::parse(&" ".repeat(MAX_BYTES+1)).is_err());
        assert!(Batch::parse(&"hy2://pw@example.org:443\n".repeat(MAX_LINKS+1)).is_err());
    }

    #[test]
    fn tuic_ipv6_and_reality_are_mapped() -> Result<(), String> {
        let key = format!("{}E", "A".repeat(42));
        let raw = format!("tuic://{UUID}:p%3Ass@[2001:db8::1]:443\nvless://{UUID}@example.org:443?security=reality&sni=example.net&pbk={key}&sid=abcd&flow=xtls-rprx-vision");
        let mut draft = WorkspaceDraft::default();
        let mut session = SessionCredentials::default();
        Batch::parse(&raw)?.commit(&mut draft, &mut session)?;
        let value = session.materialize(&draft)?;
        assert_eq!(value["outbound"][0]["server"]["address"], "2001:db8::1");
        assert_eq!(value["outbound"][0]["settings"]["password"], "p:ss");
        assert_eq!(value["outbound"][1]["security"]["settings"]["shortId"], "abcd");
        Ok(())
    }
}
