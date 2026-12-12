//! Versioned persistence format for local, credential-free configuration drafts.
use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use crate::{config::Draft, outbound::{Outbound, Outbounds}};

#[derive(Default)]
pub struct WorkspaceDraft {
    pub general: Draft,
    pub outbounds: Outbounds,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    fields: BTreeMap<String, String>,
    outbounds: Vec<Outbound>,
}

impl WorkspaceDraft {
    pub fn encode(&self) -> Result<String, String> {
        self.native_json()?;
        serde_json::to_string(&Stored {
            version: 1,
            fields: self.general.values(),
            outbounds: self.outbounds.entries().to_vec(),
        }).map_err(|e| e.to_string())
    }

    pub fn decode(raw: &str) -> Result<Self, String> {
        let saved: Stored = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if saved.version != 1 {
            return Err("Unsupported draft storage version".into());
        }
        Ok(Self {
            general: Draft::from_values(saved.fields)?,
            outbounds: Outbounds::from_entries(saved.outbounds)?,
        })
    }

    pub fn native_json(&self) -> Result<Value, String> {
        let mut value = self.general.json()?;
        let outbounds = self.outbounds.native_json()?;
        if !outbounds.is_empty() {
            value["outbound"] = json!(outbounds);
        }
        Ok(value)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::FIELDS;

    #[test]
    fn roundtrip_preserves_explicit_false_zero_and_tags() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.general.set(FIELDS[2], Some("0".into()));
        draft.general.set(FIELDS[8], Some("false".into()));
        draft.outbounds.save(false, Outbound { tag: "direct".into(), ..Default::default() })?;
        let restored = WorkspaceDraft::decode(&draft.encode()?)?;
        assert_eq!(draft.native_json()?, restored.native_json()?);
        Ok(())
    }

    #[test]
    fn rejects_unknown_version_and_fields() {
        assert!(WorkspaceDraft::decode(r#"{"version":2,"fields":{},"outbounds":[]}"#).is_err());
        assert!(WorkspaceDraft::decode(r#"{"version":1,"fields":{"unknown":"1"},"outbounds":[]}"#).is_err());
    }
}
