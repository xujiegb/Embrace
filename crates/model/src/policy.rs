//! A deliberately small, credential-free subset of Native JSON v1.0.
//! No matching, DNS resolution or network activity is performed here.
use std::collections::BTreeSet;
use serde::{Deserialize, Deserializer, Serialize, de};
use serde_json::Value;
use crate::{Page, group::Group, outbound::Outbounds, endpoint::Endpoint};

#[derive(Clone, Copy, PartialEq, Eq)]
pub enum PolicyPage {
    Dns,
    Routing,
    RuleSets,
    Bundle,
}

impl PolicyPage {
    pub fn for_page(page: Page) -> Option<Self> {
        match page {
            Page::Dns => Some(Self::Dns),
            Page::Routing => Some(Self::Routing),
            Page::RuleSets => Some(Self::RuleSets),
            _ => None,
        }
    }

    pub fn key(self) -> &'static str {
        match self {
            Self::Dns => "dns",
            Self::Routing => "route",
            Self::RuleSets => "ruleSets",
            Self::Bundle => "dns / route / ruleSets",
        }
    }

    pub const fn max_bytes(self) -> usize {
        match self {
            Self::Bundle => 768 * 1024,
            _ => 256 * 1024,
        }
    }

    /// Examples are opt-in: opening a page never inserts defaults.
    pub fn example(self) -> &'static str {
        match self {
            Self::Dns => r#"{
  "resolvers": [{"tag": "system", "type": "system"}],
  "final": "system"
}"#,
            Self::Routing => r#"{
  "rules": [
    {"when": {"domainSuffix": ["example.com"]},
     "action": {"type": "reject"}}
  ]
}"#,
            Self::RuleSets => r#"[
  {"tag": "example", "type": "inline",
   "settings": {"rules": [{"domainSuffix": ["example.com"]}]}}
]"#,
            Self::Bundle => r#"{
  "dns": {
    "resolvers": [{"tag": "system", "type": "system"}],
    "final": "system"
  },
  "route": {
    "rules": [
      {"when": {"ruleSet": ["example"]}, "action": {"type": "reject"}}
    ]
  },
  "ruleSets": [
    {"tag": "example", "type": "inline",
     "settings": {"rules": [{"domainSuffix": ["example.com"]}]}}
  ]
}"#,
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
enum Condition {
    Domain(Vec<String>),
    DomainSuffix(Vec<String>),
    RuleSet(Vec<String>),
}

impl Condition {
    fn validate(&self, sets: Option<&BTreeSet<&str>>) -> Result<(), String> {
        let values = match self {
            Self::Domain(values) | Self::DomainSuffix(values) => values,
            Self::RuleSet(values) => {
                let sets = sets.ok_or("Rule sets cannot contain rule set references")?;
                if let Some(tag) = values.iter().find(|tag| !sets.contains(tag.as_str())) {
                    return Err(format!("Unknown rule set: {tag}"));
                }
                values
            }
        };
        if values.is_empty() || values.iter().any(|value| !valid_text(value)) {
            return Err("Condition must contain nonempty values without whitespace or controls".into());
        }
        Ok(())
    }
}

// Explicit null is not an omitted condition or an inherited value.
fn present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

// Keep Serde's duplicate-key checks and require named fields, not positional arrays.
fn object<'de, D: Deserializer<'de>, T: Deserialize<'de>>(deserializer: D) -> Result<T, D::Error> {
    struct Object<T>(std::marker::PhantomData<T>);

    impl<'de, T: Deserialize<'de>> de::Visitor<'de> for Object<T> {
        type Value = T;

        fn expecting(&self, fmt: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            fmt.write_str("a JSON object with named fields")
        }

        fn visit_map<M: de::MapAccess<'de>>(self, map: M) -> Result<T, M::Error> {
            T::deserialize(de::value::MapAccessDeserializer::new(map))
        }
    }

    deserializer.deserialize_map(Object(std::marker::PhantomData))
}

fn parse_object<T: de::DeserializeOwned>(raw: &str) -> Result<T, String> {
    let mut deserializer = serde_json::Deserializer::from_str(raw);
    let value = object(&mut deserializer).map_err(|e| e.to_string())?;
    deserializer.end().map_err(|e| e.to_string())?;
    Ok(value)
}

fn valid_text(value: &str) -> bool {
    !value.is_empty() && !value.chars().any(|c| c.is_control() || c.is_whitespace())
}

fn require_tag(tag: &str, tags: &BTreeSet<&str>, namespace: &str) -> Result<(), String> {
    if !tags.contains(tag) {
        return Err(format!("Unknown {namespace} tag: {tag}"));
    }
    Ok(())
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
enum InlineType {
    Inline,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InlineSettings {
    rules: Vec<Condition>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RuleSet {
    tag: String,
    #[serde(rename = "type")]
    kind: InlineType,
    settings: InlineSettings,
}

impl RuleSet {
    fn validate(&self) -> Result<(), String> {
        let tag = self.tag.as_str();
        let stem = tag.split('.').next().unwrap_or(tag).to_ascii_uppercase();
        let reserved = matches!(stem.as_str(), "CON" | "PRN" | "AUX" | "NUL")
            || (["COM", "LPT"].iter().any(|prefix| stem.strip_prefix(prefix).is_some_and(|tail| matches!(tail, "1" | "2" | "3" | "4" | "5" | "6" | "7" | "8" | "9" | "¹" | "²" | "³"))));
        if !valid_text(tag) || tag == "." || tag.ends_with('.') || tag.contains("..")
            || tag.contains(['/', '\\', ':', '*', '?', '"', '<', '>', '|']) || reserved {
            return Err("Invalid rule set tag".into());
        }
        if self.settings.rules.is_empty() {
            return Err("Inline rule set cannot be empty".into());
        }
        for rule in &self.settings.rules {
            rule.validate(None)?;
        }
        Ok(())
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
enum ResolverKind {
    System,
    Udp,
    Tcp,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsServer {
    address: std::net::IpAddr,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    port: Option<u16>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Resolver {
    tag: String,
    #[serde(rename = "type")]
    kind: ResolverKind,
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    server: Option<DnsServer>,
}

impl Resolver {
    fn validate(&self) -> Result<(), String> {
        if !valid_text(&self.tag) {
            return Err("Invalid resolver tag".into());
        }
        match (&self.kind, &self.server) {
            (ResolverKind::System, None) => Ok(()),
            (ResolverKind::Udp | ResolverKind::Tcp, Some(server)) if server.port != Some(0) => Ok(()),
            _ => Err("System resolver must omit server; UDP/TCP requires an IP address and optional nonzero port".into()),
        }
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum DnsAction {
    Route { resolver: String },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct DnsRule {
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    when: Option<Condition>,
    action: DnsAction,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Dns {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    resolvers: Vec<Resolver>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<DnsRule>,
    #[serde(rename = "final", default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    final_resolver: Option<String>,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "lowercase", deny_unknown_fields)]
enum RouteAction {
    Route { outbound: String },
    Reject {},
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RouteRule {
    #[serde(default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    when: Option<Condition>,
    action: RouteAction,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Route {
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<RouteRule>,
    #[serde(rename = "final", default, deserialize_with = "present", skip_serializing_if = "Option::is_none")]
    final_outbound: Option<String>,
}

#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    #[serde(default, deserialize_with = "object")]
    dns: Dns,
    #[serde(default, deserialize_with = "object")]
    route: Route,
    #[serde(default, rename = "ruleSets")]
    rule_sets: Vec<RuleSet>,
}

impl Policy {
    pub fn section_json(&self, page: PolicyPage) -> Result<String, String> {
        match page {
            PolicyPage::Dns => serde_json::to_string_pretty(&self.dns),
            PolicyPage::Routing => serde_json::to_string_pretty(&self.route),
            PolicyPage::RuleSets => serde_json::to_string_pretty(&self.rule_sets),
            PolicyPage::Bundle => {
                let mut fragment = Value::Object(serde_json::Map::new());
                self.append_native(&mut fragment)?;
                serde_json::to_string_pretty(&fragment)
            }
        }.map_err(|e| e.to_string())
    }

    pub fn replace(&mut self, page: PolicyPage, raw: &str, outbounds: &Outbounds, groups: &[Group], endpoints: &[Endpoint]) -> Result<(), String> {
        if raw.len() > page.max_bytes() {
            return Err(format!("Policy JSON exceeds the {} KiB editor limit", page.max_bytes() / 1024));
        }
        let candidate = match page {
            // Parse all sections together so reference checks see only the final state.
            PolicyPage::Bundle => parse_object(raw)?,
            PolicyPage::Dns => Self {
                dns: parse_object(raw)?,
                ..self.clone()
            },
            PolicyPage::Routing => Self {
                route: parse_object(raw)?,
                ..self.clone()
            },
            PolicyPage::RuleSets => Self {
                rule_sets: serde_json::from_str(raw).map_err(|e| e.to_string())?,
                ..self.clone()
            },
        };
        candidate.validate(outbounds, groups, endpoints)?;
        *self = candidate;
        Ok(())
    }

    pub fn validate(&self, outbounds: &Outbounds, groups: &[Group], endpoints: &[Endpoint]) -> Result<(), String> {
        let mut sets = BTreeSet::new();
        for set in &self.rule_sets {
            set.validate()?;
            if !sets.insert(set.tag.as_str()) {
                return Err("Duplicate rule set tag".into());
            }
        }
        let mut resolvers = BTreeSet::new();
        for resolver in &self.dns.resolvers {
            resolver.validate()?;
            if !resolvers.insert(resolver.tag.as_str()) {
                return Err("Duplicate DNS resolver tag".into());
            }
        }
        match &self.dns.final_resolver {
            Some(tag) => require_tag(tag, &resolvers, "DNS resolver")?,
            None if !resolvers.is_empty() => return Err("DNS final is required when resolvers are declared".into()),
            None => {}
        }
        for rule in &self.dns.rules {
            if let Some(condition) = &rule.when {
                condition.validate(Some(&sets))?;
            }
            let DnsAction::Route { resolver } = &rule.action;
            require_tag(resolver, &resolvers, "DNS resolver")?;
        }
        let outbound_tags: BTreeSet<_> = outbounds.entries().iter().map(|node| node.tag.as_str())
            .chain(groups.iter().map(|group| group.tag.as_str())).chain(endpoints.iter().map(|endpoint| endpoint.tag.as_str())).collect();
        if let Some(tag) = &self.route.final_outbound {
            require_tag(tag, &outbound_tags, "outbound")?;
        }
        for rule in &self.route.rules {
            if let Some(condition) = &rule.when {
                condition.validate(Some(&sets))?;
            }
            if let RouteAction::Route { outbound } = &rule.action {
                require_tag(outbound, &outbound_tags, "outbound")?;
            }
        }
        Ok(())
    }

    pub fn references_outbound(&self, tag: &str) -> bool {
        self.route.final_outbound.as_deref() == Some(tag)
            || self.route.rules.iter().any(|rule| matches!(&rule.action, RouteAction::Route { outbound } if outbound == tag))
    }

    pub(crate) fn rename_outbound_reference(&mut self, old: &str, new: &str) {
        if self.route.final_outbound.as_deref() == Some(old) {
            self.route.final_outbound = Some(new.to_owned());
        }
        for rule in &mut self.route.rules {
            if let RouteAction::Route { outbound } = &mut rule.action
                && outbound == old {
                *outbound = new.to_owned();
            }
        }
    }

    pub fn append_native(&self, root: &mut Value) -> Result<(), String> {
        for (key, value) in [
            ("dns", serde_json::to_value(&self.dns)),
            ("route", serde_json::to_value(&self.route)),
            ("ruleSets", serde_json::to_value(&self.rule_sets)),
        ] {
            let value = value.map_err(|e| e.to_string())?;
            if value.as_object().is_some_and(|object| object.is_empty())
                || value.as_array().is_some_and(|array| array.is_empty()) {
                continue;
            }
            root[key] = value;
        }
        Ok(())
    }
}
