//! Strict, offline subset of common share links. Unknown options are rejected
//! rather than silently changing the connection. Never log input or errors from parsers.
use std::{collections::{BTreeMap, BTreeSet}, net::IpAddr, num::NonZeroU64};
use crate::{credentials::SessionCredentials, outbound::{Fingerprint, Outbound, Protocol, Reality, SsMethod, Transport, TransportKind, XhttpMode, XhttpVersion}, workspace::{WorkspaceDraft, Subscription}, outbound::Outbounds};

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

// Strict RFC 4648 decoding, accepting padded or unpadded standard or URL-safe
// alphabets, never mixed alphabets or noncanonical trailing bits.
fn base64(raw: &str) -> Result<String, &'static str> {
    let raw = raw.trim();
    let encoded = raw.trim_end_matches('=');
    let padding = raw.len() - encoded.len();
    let remainder = encoded.len() % 4;
    if encoded.is_empty() || remainder == 1 || (padding != 0 && padding != (4-remainder)%4) {
        return Err("Invalid Base64 length or padding");
    }
    let mut output = Vec::with_capacity(encoded.len() / 4 * 3 + 2);
    let mut bits = 0u32;
    let mut count = 0u32;
    let mut standard = false;
    let mut url_safe = false;
    for byte in encoded.bytes() {
        let digit = match byte {
            b'A'..=b'Z' => byte-b'A',
            b'a'..=b'z' => byte-b'a'+26,
            b'0'..=b'9' => byte-b'0'+52,
            b'+' => { standard = true; 62 }
            b'/' => { standard = true; 63 }
            b'-' => { url_safe = true; 62 }
            b'_' => { url_safe = true; 63 }
            _ => return Err("Invalid Base64 character"),
        };
        if standard && url_safe { return Err("Mixed Base64 alphabets"); }
        bits = (bits << 6) | u32::from(digit);
        count += 6;
        if count >= 8 {
            count -= 8;
            output.push((bits >> count) as u8);
            bits &= (1 << count)-1;
        }
    }
    if bits != 0 { return Err("Noncanonical Base64 trailing bits"); }
    String::from_utf8(output).map_err(|_| "Base64 content is not UTF-8")
}

fn parse_ss(rest: &str) -> Result<Imported, &'static str> {
    let (body, name) = match rest.split_once('#') {
        Some((body, name)) if !name.contains('#') => (body, decode(name)?),
        Some(_) => return Err("Unexpected fragment separator"),
        None => (rest, String::new()),
    };
    if body.contains('?') { return Err("Shadowsocks plugin or query options are not supported"); }
    let (method, primary, address, port, encoded) = if let Some((userinfo, host)) = body.rsplit_once('@') {
        let host = host.strip_suffix('/').unwrap_or(host);
        if userinfo.contains(['@', '/']) { return Err("Invalid Shadowsocks user information"); }
        let (method, pass, encoded) = if let Some((method, pass)) = userinfo.split_once(':') {
            (decode(method)?, decode(pass)?, false)
        } else {
            let decoded = base64(&decode(userinfo)?)?;
            let (method, pass) = decoded.split_once(':').ok_or("Missing Shadowsocks method or password")?;
            (method.to_owned(), pass.to_owned(), true)
        };
        let (address, port) = server(host)?;
        (method, pass, address, port, encoded)
    } else {
        // Legacy ss://BASE64(method:password@host:port).
        let decoded = base64(body)?;
        let (userinfo, host) = decoded.rsplit_once('@').ok_or("Missing Shadowsocks server")?;
        let (method, pass) = userinfo.split_once(':').ok_or("Missing Shadowsocks method or password")?;
        let (address, port) = server(host)?;
        (method.to_owned(), pass.to_owned(), address, port, true)
    };
    let method = SsMethod::ALL.into_iter().find(|m| m.name() == method).ok_or("Unsupported Shadowsocks method")?;
    if encoded && method.key_bytes().is_some() {
        return Err("SS-2022 requires percent-encoded, not Base64-encoded user information");
    }
    let profile = Outbound { tag: "import-preview".into(), name, protocol: Protocol::Shadowsocks,
        address, port, ss_method: Some(method), ..Default::default() };
    profile.native_json()?;
    Ok(Imported { profile, primary, password: None, short_id: None })
}

#[derive(serde::Deserialize)]
#[serde(untagged)]
enum Decimal {
    Text(String),
    Number(u64),
}
impl Decimal {
    fn value(self) -> Result<u64, &'static str> {
        match self {
            Self::Number(n) => Ok(n),
            Self::Text(s) if !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit()) =>
                s.parse().map_err(|_| "Invalid VMess integer"),
            Self::Text(_) => Err("Invalid VMess integer"),
        }
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct VmessLink {
    v: Decimal,
    #[serde(default)]
    ps: String,
    add: String,
    port: Decimal,
    id: String,
    aid: Decimal,
    #[serde(default)]
    scy: String,
    net: String,
    #[serde(rename = "type", default)]
    disguise: String,
    #[serde(default)]
    host: String,
    #[serde(default)]
    path: String,
    tls: String,
    #[serde(default)]
    sni: String,
    #[serde(default)]
    fp: String,
    #[serde(default)]
    alpn: String,
}

fn parse_vmess(rest: &str) -> Result<Imported, &'static str> {
    let decoded = base64(rest)?;
    if !decoded.trim_start().starts_with('{') { return Err("Expected VMess JSON object"); }
    // Do not expose serde errors; malformed fields can contain credentials.
    let link: VmessLink = serde_json::from_str(&decoded).map_err(|_| "Invalid or unsupported VMess JSON")?;
    if link.v.value()? != 2 || link.aid.value()? != 0 || !matches!(link.scy.as_str(), "" | "auto")
        || link.tls != "tls" || !matches!(link.disguise.as_str(), "" | "none") || !link.alpn.is_empty() {
        return Err("VMess import requires v2, AEAD, auto cipher, TLS and no unsupported options");
    }
    let port = link.port.value()?;
    let host = if link.add.parse::<std::net::Ipv6Addr>().is_ok() { format!("[{}]", link.add) } else { link.add };
    let (address, port) = server(&format!("{host}:{port}"))?;
    let kind = match link.net.as_str() {
        "tcp" | "raw" => TransportKind::Tcp,
        "ws" => TransportKind::Ws,
        "httpupgrade" => TransportKind::Httpupgrade,
        "grpc" => TransportKind::Grpc,
        _ => return Err("Unsupported VMess transport"),
    };
    let mut transport = Transport { kind, ..Default::default() };
    match kind {
        TransportKind::Tcp => {
            if !link.host.is_empty() || !link.path.is_empty() { return Err("Unsupported VMess TCP disguise settings"); }
        }
        TransportKind::Grpc => {
            transport.service_name = (!link.path.is_empty()).then_some(link.path);
            transport.host = (!link.host.is_empty()).then_some(link.host);
        }
        _ => {
            transport.path = (!link.path.is_empty()).then_some(link.path);
            transport.host = (!link.host.is_empty()).then_some(link.host);
        }
    }
    let fingerprint = if link.fp.is_empty() { None } else {
        Some(Fingerprint::ALL.into_iter().find(|f| f.name() == link.fp).ok_or("Unsupported VMess fingerprint")?)
    };
    let profile = Outbound { tag: "import-preview".into(), name: link.ps, protocol: Protocol::Vmess,
        address, port, server_name: link.sni, fingerprint, transport: Some(transport), ..Default::default() };
    profile.native_json()?;
    Ok(Imported { profile, primary: link.id, password: None, short_id: None })
}

fn parse(line: &str) -> Result<Imported, &'static str> {
    if line.len() > MAX_LINK_BYTES || line.chars().any(char::is_whitespace) {
        return Err("URI too long or contains unescaped whitespace");
    }
    let (scheme, rest) = line.split_once("://").ok_or("Expected a share URI")?;
    if scheme == "ss" { return parse_ss(rest); }
    if scheme == "vmess" { return parse_vmess(rest); }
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

/// Snapshot-bound subscription replacement plan. No serialization of credentials.
pub struct SubscriptionUpdate {
    snapshot: String,
    outbounds: Outbounds,
    subscriptions: Vec<Subscription>,
    staged: SessionCredentials,
    removed: Vec<String>,
    retained: usize,
    added: usize,
}

fn identity(profile: &Outbound) -> Result<String, String> {
    let mut value = profile.native_json()?;
    let object = value.as_object_mut().ok_or("Invalid outbound metadata")?;
    object.remove("tag");
    object.remove("name");
    serde_json::to_string(&value).map_err(|_| "Cannot compare node metadata".into())
}

impl SubscriptionUpdate {
    pub fn counts(&self) -> (usize, usize, usize) { (self.retained, self.added, self.removed.len()) }

    pub fn commit(self, draft: &mut WorkspaceDraft, credentials: &mut SessionCredentials) -> Result<(), String> {
        if draft.encode()? != self.snapshot { return Err("Workspace changed; review the subscription again".into()); }
        draft.apply_subscription(self.outbounds, self.subscriptions);
        for tag in self.removed { credentials.remove(&tag); }
        credentials.merge_imported(self.staged);
        Ok(())
    }
}

impl Batch {
    /// Match by exact non-secret connection configuration, excluding display name
    /// and tag. Refuse ambiguous matches; never guess based on server address alone.
    pub fn review_subscription(self, draft: &WorkspaceDraft, id: &str) -> Result<SubscriptionUpdate, String> {
        let snapshot = draft.encode()?;
        let source = draft.subscriptions().iter().find(|source| source.id == id).ok_or("Subscription no longer exists")?;
        let mut old = BTreeMap::new();
        let old_tags: BTreeSet<_> = source.members.iter().map(String::as_str).collect();
        for profile in draft.outbounds.entries().iter().filter(|profile| old_tags.contains(profile.tag.as_str())) {
            if old.insert(identity(profile)?, profile.tag.as_str()).is_some() {
                return Err("Ambiguous previous subscription node identity".into());
            }
        }
        let mut used: BTreeSet<String> = draft.outbounds.entries().iter().map(|p| p.tag.clone())
            .chain(draft.groups().iter().map(|g| g.tag.clone()))
            .chain(draft.endpoints().iter().map(|e| e.tag.clone())).collect();
        let mut seen = BTreeSet::new();
        let mut profiles = Vec::with_capacity(self.len());
        let mut staged = SessionCredentials::default();
        let mut retained = 0;
        let mut added = 0;
        let mut index = 0u64;
        for Imported { mut profile, primary, password, short_id } in self.entries {
            let key = identity(&profile)?;
            if !seen.insert(key.clone()) { return Err("Ambiguous duplicate subscription node identity".into()); }
            if let Some(tag) = old.remove(&key) {
                profile.tag = tag.to_owned();
                retained += 1;
            } else {
                loop {
                    index = index.checked_add(1).ok_or("Subscription tag space exhausted")?;
                    let tag = format!("{id}-{index}");
                    if used.insert(tag.clone()) { profile.tag = tag; break; }
                }
                added += 1;
            }
            staged.set_with_options(&profile, primary, password, short_id)?;
            profiles.push(profile);
        }
        let removed = old.into_values().map(str::to_owned).collect();
        let (outbounds, subscriptions) = draft.subscription_candidate(id, profiles)?;
        Ok(SubscriptionUpdate { snapshot, outbounds, subscriptions, staged, removed, retained, added })
    }


    /// Accept a bounded newline-delimited list, or reject the entire batch.
    pub fn parse(raw: &str) -> Result<Self, String> {
        if raw.len() > MAX_BYTES { return Err("Import exceeds 256 KiB".into()); }
        let decoded;
        let raw = if raw.contains("://") {
            raw
        } else {
            let compact: String = raw.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            decoded = base64(&compact)?;
            if decoded.len() > MAX_BYTES { return Err("Decoded subscription exceeds 256 KiB".into()); }
            decoded.as_str()
        };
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

    /// Resolve tags once against the entire workspace namespace, without changing it.
    pub fn review(self, draft: &WorkspaceDraft) -> Result<ReviewedBatch, String> {
        let batch_id = draft.next_import_batch()?;
        let used: BTreeSet<&str> = draft.outbounds.entries().iter().map(|p| p.tag.as_str())
            .chain(draft.groups().iter().map(|g| g.tag.as_str()))
            .chain(draft.endpoints().iter().map(|e| e.tag.as_str())).collect();
        let mut index = 0u64;
        let mut profiles = Vec::with_capacity(self.len());
        let mut staged = SessionCredentials::default();
        for Imported { mut profile, primary, password, short_id } in self.entries {
            // The index only advances, so tags within this batch are already distinct.
            loop {
                index = index.checked_add(1).ok_or("Import tag space exhausted")?;
                let tag = format!("import-{index}");
                if !used.contains(tag.as_str()) { profile.tag = tag; break; }
            }
            profile.import_batch = Some(batch_id);
            staged.set_with_options(&profile, primary, password, short_id)?;
            profiles.push(profile);
        }
        Ok(ReviewedBatch { batch_id, profiles, staged })
    }

    pub fn commit(self, draft: &mut WorkspaceDraft, credentials: &mut SessionCredentials) -> Result<usize, String> {
        self.review(draft)?.commit(draft, credentials)
    }
}

/// Immutable, single-use import plan. Never expose credentials or free-form link fields to the UI.
pub struct ReviewedBatch {
    batch_id: NonZeroU64,
    profiles: Vec<Outbound>,
    staged: SessionCredentials,
}

/// Only generated tags, known protocol variants and validated server fields.
pub struct PreviewRow<'a> {
    pub tag: &'a str,
    pub protocol: Protocol,
    pub address: &'a str,
    pub port: &'a str,
}

impl ReviewedBatch {
    pub fn batch_id(&self) -> NonZeroU64 { self.batch_id }

    pub fn rows(&self) -> impl ExactSizeIterator<Item = PreviewRow<'_>> {
        self.profiles.iter().map(|p| PreviewRow {
            tag: &p.tag,
            protocol: p.protocol,
            address: &p.address,
            port: &p.port,
        })
    }

    /// Revalidate the exact reviewed tags at append time. A new collision rejects
    /// the entire batch rather than changing a tag or replacing a credential.
    pub fn commit(self, draft: &mut WorkspaceDraft, credentials: &mut SessionCredentials) -> Result<usize, String> {
        let count = self.profiles.len();
        draft.append_outbounds(self.profiles)?;
        credentials.merge_imported(self.staged);
        Ok(count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const UUID: &str = "123e4567-e89b-42d3-a456-426614174000";

    // Independent test encoder for fixture generation only.
    fn encode(raw: &str) -> String {
        const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut output = String::new();
        for chunk in raw.as_bytes().chunks(3) {
            let a = u32::from(chunk[0]);
            let b = u32::from(*chunk.get(1).unwrap_or(&0));
            let c = u32::from(*chunk.get(2).unwrap_or(&0));
            let value = (a << 16) | (b << 8) | c;
            for i in 0..4 {
                output.push(if i > chunk.len() { '=' } else { ALPHABET[((value >> (18-i*6)) & 63) as usize] as char });
            }
        }
        output
    }

    #[test]
    fn base64_subscription_ss_and_vmess() -> Result<(), String> {
        let vmess = format!(r#"{{"v":"2","ps":"VMess","add":"example.org","port":443,"id":"{UUID}","aid":0,"scy":"auto","net":"ws","type":"none","host":"example.org","path":"/ws","tls":"tls","sni":"example.org"}}"#);
        let ss = encode("aes-128-gcm:fixture:password").trim_end_matches('=').replace('+', "-").replace('/', "_");
        let legacy = encode("aes-256-gcm:legacy-fixture@example.net:8388");
        let key = format!("{}%3D%3D", "A".repeat(22));
        let links = format!("ss://{ss}@example.org:8388/#SS\nss://{legacy}\nss://2022-blake3-aes-128-gcm:{key}@example.org:443\nvmess://{}", encode(&vmess));
        let subscription = encode(&links);
        let wrapped = subscription.as_bytes().chunks(64).map(|chunk| std::str::from_utf8(chunk).unwrap_or_default()).collect::<Vec<_>>().join("\n");
        let mut draft = WorkspaceDraft::default();
        let mut credentials = SessionCredentials::default();
        assert_eq!(Batch::parse(&wrapped)?.commit(&mut draft, &mut credentials)?, 4);
        let native = credentials.materialize(&draft)?;
        assert_eq!(native["outbound"][0]["settings"]["password"], "fixture:password");
        assert_eq!(native["outbound"][1]["settings"]["password"], "legacy-fixture");
        assert_eq!(native["outbound"][2]["settings"]["password"], format!("{}==", "A".repeat(22)));
        assert_eq!(native["outbound"][3]["settings"]["uuid"], UUID);
        assert_eq!(native["outbound"][3]["transport"]["settings"]["path"], "/ws");
        let backup = draft.encode()?;
        assert!(!backup.contains(UUID) && !backup.contains("fixture:password"));
        assert!(Batch::parse(&format!("vmess://{}", encode(&vmess.replace("\"aid\":0", "\"aid\":1")))).is_err());
        assert!(Batch::parse(&format!("vmess://{}", encode(&vmess.replace("\"tls\":\"tls\"", "\"tls\":\"none\"")))).is_err());
        assert!(Batch::parse(&format!("vmess://{}", encode(&vmess.replace("\"aid\":0", "\"aid\":0,\"aid\":0")))).is_err());
        assert!(Batch::parse(&format!("ss://{}@example.org:443", encode(&format!("2022-blake3-aes-128-gcm:{}==", "A".repeat(22))))).is_err());
        assert!(Batch::parse("ss://aes-128-gcm:pw@example.org:443/?plugin=unsupported").is_err());
        for invalid in ["Zh==", "Zg=", "Zg===", "A", "AA+-", "Zg==extra"] {
            assert!(base64(invalid).is_err());
        }
        assert_eq!(base64("Zg==")?, "f");
        assert_eq!(base64("Zg")?, "f");
        Ok(())
    }

    #[test]
    fn successful_refresh_removes_only_owned_nodes_and_credentials() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        let mut session = SessionCredentials::default();
        let id = draft.add_subscription()?;
        let other = draft.add_subscription()?;
        Batch::parse("trojan://first@example.org:443?security=tls\ntrojan://second@example.net:443?security=tls")?
            .review_subscription(&draft, &id)?.commit(&mut draft, &mut session)?;
        Batch::parse("trojan://other-secret@example.com:443?security=tls")?
            .review_subscription(&draft, &other)?.commit(&mut draft, &mut session)?;
        let old = draft.outbounds.entries()[0].clone();
        let plan = Batch::parse("trojan://second@example.net:443?security=tls\ntrojan://third@example.test:443?security=tls")?
            .review_subscription(&draft, &id)?;
        assert_eq!(plan.counts(), (1, 1, 1));
        plan.commit(&mut draft, &mut session)?;
        assert!(!session.ready(&old));
        assert!(draft.outbounds.entries().iter().all(|p| p.tag != old.tag));
        assert_eq!(draft.subscriptions()[1].members.len(), 1);
        let value = session.materialize(&draft)?.to_string();
        assert!(value.contains("other-secret") && value.contains("third"));
        assert!(!value.contains("\"password\":\"first\""));
        Ok(())
    }

    #[test]
    fn subscription_refresh_preserves_tags_and_manual_nodes() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        let mut session = SessionCredentials::default();
        draft.save_outbound(false, Outbound { tag: "manual".into(), ..Default::default() })?;
        let id = draft.add_subscription()?;
        let first = Batch::parse("trojan://old-secret@example.org:443?security=tls#old")?.review_subscription(&draft, &id)?;
        assert_eq!(first.counts(), (0, 1, 0));
        first.commit(&mut draft, &mut session)?;
        let tag = draft.subscriptions()[0].members[0].clone();
        draft.save_group(false, crate::group::Group { tag: "select".into(), members: vec![tag.clone()], ..Default::default() })?;
        assert!(draft.remove_outbound(&tag).is_err());
        assert!(draft.rename_tag(&tag, "renamed").is_err());
        let before = draft.encode()?;
        assert!(Batch::parse("trojan://new-secret@other.example:443?security=tls")?.review_subscription(&draft, &id).is_err());
        assert_eq!(draft.encode()?, before);
        let plan = Batch::parse("trojan://new-secret@example.org:443?security=tls#renamed")?.review_subscription(&draft, &id)?;
        assert_eq!(plan.counts(), (1, 0, 0));
        plan.commit(&mut draft, &mut session)?;
        assert_eq!(draft.subscriptions()[0].members[0], tag);
        assert_eq!(session.materialize(&draft)?["outbound"][1]["settings"]["password"], "new-secret");
        assert!(draft.outbounds.entries().iter().any(|p| p.tag == "manual"));
        assert!(!draft.encode()?.contains("new-secret"));
        assert_eq!(WorkspaceDraft::decode(&draft.encode()?)?.subscriptions()[0].members[0], tag);
        let duplicate = "trojan://a@example.org:443?security=tls\ntrojan://b@example.org:443?security=tls";
        assert!(Batch::parse(duplicate)?.review_subscription(&draft, &id).is_err());
        let stale = Batch::parse("trojan://third-secret@example.org:443?security=tls")?.review_subscription(&draft, &id)?;
        draft.add_subscription()?;
        assert!(stale.commit(&mut draft, &mut session).is_err());
        draft.detach_subscription(&id)?;
        assert!(draft.subscription_owner(&tag).is_none());
        Ok(())
    }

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
    fn review_reserves_tags_across_all_kinds_without_mutating_the_draft() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, Outbound { tag: "import-1".into(), ..Default::default() })?;
        draft.save_group(false, crate::group::Group {
            tag: "import-3".into(), members: vec!["import-1".into()], ..Default::default()
        })?;
        let mut endpoint = crate::endpoint::tests::fixture();
        endpoint.tag = "import-4".into();
        draft.save_endpoint(false, endpoint)?;
        let before = draft.encode()?;
        let links = "hy2://first@example.org:443#Name\ntrojan://second@[2001:db8::1]:8443?security=tls";
        let body = encode(links);
        let review = Batch::parse(&body)?.review(&draft)?;
        let batch = review.batch_id();
        assert_eq!(batch.get(), 1);
        let rows: Vec<_> = review.rows().map(|r| (r.tag, r.protocol, r.address, r.port)).collect();
        assert_eq!(rows, [
            ("import-2", Protocol::Hysteria2, "example.org", "443"),
            ("import-5", Protocol::Trojan, "2001:db8::1", "8443"),
        ]);
        assert_eq!(draft.encode()?, before);
        let mut session = SessionCredentials::default();
        assert_eq!(review.commit(&mut draft, &mut session)?, 2);
        let added = &draft.outbounds.entries()[1..];
        assert_eq!(added.iter().map(|p| p.tag.as_str()).collect::<Vec<_>>(), ["import-2", "import-5"]);
        assert!(added.iter().all(|p| session.ready(p) && p.import_batch == Some(batch)));
        assert_eq!(draft.outbounds.entries()[0].import_batch, None);
        draft.rename_tag("import-2", "renamed")?;
        let mut edited = draft.outbounds.entries()[1].clone();
        edited.import_batch = None;
        edited.name = "edited".into();
        draft.save_outbound(true, edited)?;
        let saved = draft.encode()?;
        for private in [&body[..], "hy2://", "trojan://", "first", "second"] {
            assert!(!saved.contains(private));
        }
        let restored = WorkspaceDraft::decode(&saved)?;
        assert_eq!(restored.outbounds.entries()[1].import_batch, Some(batch));
        assert!(!restored.native_json()?.to_string().contains("import_batch"));
        for invalid in ["0", "2", r#""https://example.org/""#] {
            assert!(WorkspaceDraft::decode(&saved.replace(r#""import_batch":1"#, &format!(r#""import_batch":{invalid}"#))).is_err());
        }
        Ok(())
    }

    #[test]
    fn stale_batch_cannot_reuse_an_id_even_after_removing_all_members() -> Result<(), String> {
        let mut draft = WorkspaceDraft::decode(r#"{"version":1,"fields":{},"outbounds":[]}"#)?;
        let mut session = SessionCredentials::default();
        let link = "hy2://fixture@example.org:443";
        let stale = Batch::parse(link)?.review(&draft)?;
        Batch::parse(link)?.commit(&mut draft, &mut session)?;
        draft.remove_outbound("import-1")?;
        session.remove("import-1");
        let saved = draft.encode()?;
        let mut restored = WorkspaceDraft::decode(&saved)?;
        assert!(stale.commit(&mut restored, &mut session).is_err());
        assert_eq!(restored.encode()?, saved);
        assert_eq!(Batch::parse(link)?.review(&restored)?.batch_id().get(), 2);
        let exhausted = WorkspaceDraft::decode(&saved.replace(
            r#""last_import_batch":1"#, &format!(r#""last_import_batch":{}"#, u64::MAX),
        ))?;
        assert!(Batch::parse(link)?.review(&exhausted).is_err());
        Ok(())
    }

    #[test]
    fn late_collision_cannot_retag_or_overwrite_an_existing_credential() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        let mut session = SessionCredentials::default();
        let link = "hy2://incoming@example.org:443";
        let review = Batch::parse(&format!("{link}\n{link}"))?.review(&draft)?;
        // A manual add collides with the second reviewed tag without advancing the batch ID.
        let existing = Outbound {
            tag: "import-2".into(), protocol: Protocol::Hysteria2,
            address: "example.org".into(), port: "443".into(), ..Default::default()
        };
        session.set(&existing, "keep".into())?;
        draft.save_outbound(false, existing)?;
        let before = session.materialize(&draft)?;
        let saved = draft.encode()?;
        assert!(review.commit(&mut draft, &mut session).is_err());
        assert_eq!(session.materialize(&draft)?, before);
        assert_eq!(draft.encode()?, saved);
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
