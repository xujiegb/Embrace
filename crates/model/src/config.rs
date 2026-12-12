//! Shared field descriptions for the initial Weneed Native JSON v1.0 editor.
use std::collections::BTreeMap;
use serde_json::{Map, Value};
use crate::Language;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Section {
    Connection,
    Logging,
    Statistics,
}

impl Section {
    pub const ALL: [Self; 3] = [Self::Connection, Self::Logging, Self::Statistics];

    pub fn title(self, lang: Language) -> &'static str {
        match self {
            Self::Connection => lang.text("Connection policy", "连接策略"),
            Self::Logging => lang.text("Logging", "日志配置"),
            Self::Statistics => lang.text("Statistics", "统计"),
        }
    }
}

#[derive(Clone, Copy, Debug)]
pub enum Kind {
    Boolean,
    Choice(&'static [&'static str]),
    Integer { min: u64, max: u64 },
}

#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub path: &'static str,
    pub section: Section,
    pub en: &'static str,
    pub zh: &'static str,
    pub kind: Kind,
    pub default: &'static str,
}

const LEVELS: &[&str] = &["trace", "debug", "info", "warn", "error", "off"];
const MASKS: &[&str] = &["none", "partial", "full"];
const MAX_SAFE_INTEGER: u64 = 9_007_199_254_740_991;

pub const FIELDS: &[Field] = &[
    Field { path: "general.connectionPolicy.connectTimeoutSecs", section: Section::Connection, en: "Connect timeout (s)", zh: "连接超时（秒）", kind: Kind::Integer { min: 1, max: MAX_SAFE_INTEGER }, default: "10" },
    Field { path: "general.connectionPolicy.handshakeTimeoutSecs", section: Section::Connection, en: "Handshake timeout (s)", zh: "握手超时（秒）", kind: Kind::Integer { min: 1, max: MAX_SAFE_INTEGER }, default: "10" },
    Field { path: "general.connectionPolicy.connIdleTimeoutSecs", section: Section::Connection, en: "Idle timeout (s; 0 = unlimited)", zh: "空闲超时（秒；0 为不限）", kind: Kind::Integer { min: 0, max: MAX_SAFE_INTEGER }, default: "300" },
    Field { path: "general.connectionPolicy.udpIdleTimeoutSecs", section: Section::Connection, en: "UDP idle timeout (s)", zh: "UDP 空闲超时（秒）", kind: Kind::Integer { min: 0, max: MAX_SAFE_INTEGER }, default: "300" },
    Field { path: "general.log.runtime.level", section: Section::Logging, en: "Runtime log level", zh: "运行日志级别", kind: Kind::Choice(LEVELS), default: "info" },
    Field { path: "general.log.runtime.ipMask", section: Section::Logging, en: "IP masking", zh: "IP 脱敏", kind: Kind::Choice(MASKS), default: "none" },
    Field { path: "general.log.access.enabled", section: Section::Logging, en: "Access log", zh: "访问日志", kind: Kind::Boolean, default: "false" },
    Field { path: "general.log.dnsQuery.enabled", section: Section::Logging, en: "DNS query log", zh: "DNS 查询日志", kind: Kind::Boolean, default: "false" },
    Field { path: "general.stats.enabled", section: Section::Statistics, en: "Statistics enabled", zh: "启用统计", kind: Kind::Boolean, default: "false" },
    Field { path: "general.stats.inbound", section: Section::Statistics, en: "Inbound statistics", zh: "入站统计", kind: Kind::Boolean, default: "true" },
    Field { path: "general.stats.outbound", section: Section::Statistics, en: "Outbound statistics", zh: "出站统计", kind: Kind::Boolean, default: "true" },
    Field { path: "general.stats.users", section: Section::Statistics, en: "User statistics", zh: "用户统计", kind: Kind::Boolean, default: "false" },
    Field { path: "general.stats.connections", section: Section::Statistics, en: "Connection tracking", zh: "连接跟踪", kind: Kind::Boolean, default: "false" },
];

impl Field {
    pub fn label(self, lang: Language) -> &'static str {
        lang.text(self.en, self.zh)
    }

    fn parse(self, raw: &str) -> Result<Value, &'static str> {
        match self.kind {
            Kind::Boolean => match raw {
                "true" => Ok(Value::Bool(true)),
                "false" => Ok(Value::Bool(false)),
                _ => Err("Expected true or false"),
            },
            Kind::Choice(options) if options.contains(&raw) => Ok(Value::String(raw.into())),
            Kind::Choice(_) => Err("Unknown option"),
            Kind::Integer { min, max } => {
                if raw.is_empty() || !raw.bytes().all(|b| b.is_ascii_digit()) {
                    return Err("Expected a decimal integer");
                }
                let n = raw.parse::<u64>().map_err(|_| "Integer overflow")?;
                if !(min..=max).contains(&n) {
                    return Err("Integer out of range");
                }
                Ok(Value::from(n))
            }
        }
    }
}

/// Missing keys remain absent; explicit false and zero are preserved.
#[derive(Debug, Default)]
pub struct Draft {
    values: BTreeMap<&'static str, String>,
}

impl Draft {
    /// Accept only settings fragments this editor can round-trip without dropping data.
    /// Full Core configurations, unknown fields and incorrectly typed values are rejected.
    pub fn from_fragment(text: &str) -> Result<Self, String> {
        let source: Value = serde_json::from_str(text).map_err(|error| error.to_string())?;
        let mut draft = Self::default();
        for &field in FIELDS {
            let Some(value) = field
                .path
                .split('.')
                .try_fold(&source, |node, key| node.get(key))
            else {
                continue;
            };
            let raw = match (field.kind, value) {
                (Kind::Boolean, Value::Bool(value)) => value.to_string(),
                (Kind::Integer { .. }, Value::Number(value)) => value.to_string(),
                (Kind::Choice(_), Value::String(value)) => value.to_owned(),
                _ => return Err(format!("{}: unexpected JSON type", field.path)),
            };
            draft.set(field, Some(raw));
        }
        if draft.json()? != source {
            return Err("Unsupported settings or invalid fragment structure".into());
        }
        Ok(draft)
    }

    pub fn get(&self, field: Field) -> Option<&str> {
        self.values.get(field.path).map(String::as_str)
    }

    pub fn set(&mut self, field: Field, value: Option<String>) {
        if let Some(value) = value {
            self.values.insert(field.path, value);
        } else {
            self.values.remove(field.path);
        }
    }

    pub fn values(&self) -> BTreeMap<String, String> {
        self.values.iter().map(|(key, value)| ((*key).to_owned(), value.clone())).collect()
    }

    pub fn from_values(values: BTreeMap<String, String>) -> Result<Self, String> {
        let mut draft = Self::default();
        for (key, raw) in values {
            let field = FIELDS.iter().find(|field| field.path == key)
                .ok_or_else(|| format!("Unknown saved field: {key}"))?;
            field.parse(&raw).map_err(|e| format!("{key}: {e}"))?;
            draft.set(*field, Some(raw));
        }
        Ok(draft)
    }

    /// Only a fragment, not a validated or startable Core configuration.
    pub fn json(&self) -> Result<Value, String> {
        let mut root = Map::new();
        for &field in FIELDS {
            let Some(raw) = self.get(field) else { continue };
            let value = field.parse(raw).map_err(|e| format!("{}: {e}", field.path))?;
            let mut parts = field.path.split('.').peekable();
            let mut object = &mut root;
            while let Some(key) = parts.next() {
                if parts.peek().is_none() {
                    object.insert(key.into(), value);
                    break;
                }
                object = object.entry(key).or_insert_with(|| Value::Object(Map::new()))
                    .as_object_mut().ok_or_else(|| format!("Conflicting path: {}", field.path))?;
            }
        }
        Ok(Value::Object(root))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn round_trip_all_supported_fields() -> Result<(), String> {
        let mut draft = Draft::default();
        for &field in FIELDS {
            draft.set(field, Some(field.default.into()));
        }
        let value = draft.json()?;
        assert_eq!(Draft::from_fragment(&value.to_string())?.json()?, value);
        Ok(())
    }

    #[test]
    fn reject_unknown_fields_wrong_types_and_invalid_values() {
        for value in [
            json!([]),
            json!({"general":null}),
            json!({"outbound":[]}),
            json!({"general":{"stats":{"inbound":{"enabled":true}}}}),
            json!({"general":{"stats":{"enabled":"false"}}}),
            json!({"general":{"stats":{"enabled":false,"other":1}}}),
            json!({"general":{"connectionPolicy":{"connectTimeoutSecs":0}}}),
            json!({"general":{"connectionPolicy":{"connectTimeoutSecs":"10"}}}),
            json!({"general":{"log":{"runtime":{"level":"bad"}}}}),
        ] {
            assert!(Draft::from_fragment(&value.to_string()).is_err(), "{value}");
        }
    }

    #[test]
    fn omitted_and_explicit_values_differ() {
        let mut draft = Draft::default();
        assert_eq!(draft.json().ok(), Some(json!({})));
        draft.set(FIELDS[2], Some("0".into()));
        draft.set(FIELDS[8], Some("false".into()));
        assert_eq!(draft.json().ok(), Some(json!({"general": {
            "connectionPolicy": {"connIdleTimeoutSecs": 0},
            "stats": {"enabled": false}
        }})));
        draft.set(FIELDS[2], None);
        assert_eq!(draft.json().ok(), Some(json!({"general":{"stats":{"enabled":false}}})));
    }

    #[test]
    fn invalid_integer_is_rejected() {
        let mut draft = Draft::default();
        for raw in ["0", "-1", "1.0", "1e3", "9007199254740992", ""] {
            draft.set(FIELDS[0], Some(raw.into()));
            assert!(draft.json().is_err(), "{raw}");
        }
        draft.set(FIELDS[0], Some("10".into()));
        assert!(draft.json().is_ok());
    }

    #[test]
    fn field_paths_are_unique_and_defaults_valid() {
        let mut paths = std::collections::BTreeSet::new();
        for &field in FIELDS {
            assert!(paths.insert(field.path));
            assert!(field.parse(field.default).is_ok());
        }
    }
}
