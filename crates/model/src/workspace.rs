//! Versioned persistence format for local, credential-free configuration drafts.
use std::collections::BTreeMap;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use crate::{config::Draft, outbound::{Outbound, Outbounds}, group::{self, Group}};

#[derive(Default)]
pub struct WorkspaceDraft {
    pub general: Draft,
    pub outbounds: Outbounds,
    groups: Vec<Group>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    fields: BTreeMap<String, String>,
    outbounds: Vec<Outbound>,
    #[serde(default)]
    groups: Vec<Group>,
}

impl WorkspaceDraft {
    pub fn encode(&self) -> Result<String, String> {
        self.native_json()?;
        serde_json::to_string(&Stored {
            version: 1,
            fields: self.general.values(),
            outbounds: self.outbounds.entries().to_vec(),
            groups: self.groups.clone(),
        }).map_err(|e| e.to_string())
    }

    pub fn decode(raw: &str) -> Result<Self, String> {
        let saved: Stored = serde_json::from_str(raw).map_err(|e| e.to_string())?;
        if saved.version != 1 {
            return Err("Unsupported draft storage version".into());
        }
        let draft = Self {
            general: Draft::from_values(saved.fields)?,
            outbounds: Outbounds::from_entries(saved.outbounds)?,
            groups: saved.groups,
        };
        draft.native_json()?;
        Ok(draft)
    }

    pub fn groups(&self) -> &[Group] {
        &self.groups
    }

    pub fn save_group(&mut self, editing: bool, entry: Group) -> Result<(), String> {
        let mut candidate = self.groups.clone();
        match candidate.iter().position(|item| item.tag == entry.tag) {
            Some(index) if editing => candidate[index] = entry,
            None if !editing => candidate.push(entry),
            Some(_) => return Err("Duplicate group tag".into()),
            None => return Err("Group no longer exists".into()),
        }
        group::validate(&self.outbounds, &candidate)?;
        self.groups = candidate;
        Ok(())
    }

    pub fn save_outbound(&mut self, editing: bool, entry: Outbound) -> Result<(), String> {
        if self.groups.iter().any(|group| group.tag == entry.tag) {
            return Err("Tag already belongs to a strategy group".into());
        }
        self.outbounds.save(editing, entry)?;
        Ok(())
    }

    pub fn remove_outbound(&mut self, tag: &str) -> Result<(), String> {
        self.ensure_unreferenced(tag)?;
        self.outbounds.remove(tag);
        Ok(())
    }

    pub fn remove_group(&mut self, tag: &str) -> Result<(), String> {
        self.ensure_unreferenced(tag)?;
        self.groups.retain(|group| group.tag != tag);
        Ok(())
    }

    fn ensure_unreferenced(&self, tag: &str) -> Result<(), String> {
        if let Some(group) = self.groups.iter().find(|group| group.members.iter().any(|member| member == tag)) {
            return Err(format!("Still referenced by strategy group {}", group.tag));
        }
        Ok(())
    }

    pub fn native_json(&self) -> Result<Value, String> {
        let mut value = self.general.json()?;
        group::validate(&self.outbounds, &self.groups)?;
        let mut outbounds = self.outbounds.native_json()?;
        for group in &self.groups {
            outbounds.push(group.native_json()?);
        }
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
    fn groups_preserve_order_and_reject_cycles_and_dangling_references() -> Result<(), String> {
        use crate::group::GroupKind;
        let mut draft = WorkspaceDraft::default();
        for tag in ["direct", "other"] {
            draft.save_outbound(false, Outbound { tag: tag.into(), ..Default::default() })?;
        }
        draft.save_group(false, Group { tag: "outer".into(), members: vec!["direct".into()], ..Default::default() })?;
        draft.save_group(false, Group { tag: "inner".into(), kind: GroupKind::Fallback,
            members: vec!["other".into(), "outer".into()], ..Default::default() })?;
        assert!(draft.remove_outbound("direct").is_err());
        assert!(draft.remove_group("outer").is_err());
        assert!(draft.save_outbound(false, Outbound { tag: "inner".into(), ..Default::default() }).is_err());
        assert!(draft.save_group(true, Group { tag: "outer".into(), members: vec!["inner".into()], ..Default::default() }).is_err());
        assert!(draft.save_group(false, Group { tag: "invalid".into(), members: vec!["missing".into()], ..Default::default() }).is_err());
        assert!(draft.save_group(false, Group { tag: "invalid".into(), members: vec!["direct".into(), "direct".into()], ..Default::default() }).is_err());
        assert_eq!(draft.native_json()?["outbound"][3]["settings"]["members"], json!(["other", "outer"]));
        let restored = WorkspaceDraft::decode(&draft.encode()?)?;
        assert_eq!(draft.native_json()?, restored.native_json()?);
        Ok(())
    }

    #[test]
    fn older_saved_drafts_without_groups_still_load() {
        assert!(WorkspaceDraft::decode(r#"{"version":1,"fields":{},"outbounds":[]}"#).is_ok());
    }

    #[test]
    fn rejects_unknown_version_and_fields() {
        assert!(WorkspaceDraft::decode(r#"{"version":2,"fields":{},"outbounds":[]}"#).is_err());
        assert!(WorkspaceDraft::decode(r#"{"version":1,"fields":{"unknown":"1"},"outbounds":[]}"#).is_err());
    }
}
