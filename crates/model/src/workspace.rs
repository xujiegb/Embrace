//! Versioned persistence format for local, credential-free configuration drafts.
use std::{collections::{BTreeMap, BTreeSet}, num::NonZeroU64};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use crate::{config::Draft, outbound::{Outbound, Outbounds}, group::{self, Group}, policy::{Policy, PolicyPage}, endpoint::Endpoint};

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Subscription {
    pub id: String,
    pub members: Vec<String>,
}

#[derive(Default)]
pub struct WorkspaceDraft {
    pub general: Draft,
    pub outbounds: Outbounds,
    // Keep the high-water mark even when the last imported node is removed.
    last_import_batch: Option<NonZeroU64>,
    groups: Vec<Group>,
    policy: Policy,
    endpoints: Vec<Endpoint>,
    subscriptions: Vec<Subscription>,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Stored {
    version: u32,
    fields: BTreeMap<String, String>,
    outbounds: Vec<Outbound>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    last_import_batch: Option<NonZeroU64>,
    #[serde(default)]
    groups: Vec<Group>,
    #[serde(default)]
    policy: Policy,
    #[serde(default)]
    endpoints: Vec<Endpoint>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    subscriptions: Vec<Subscription>,
}

impl WorkspaceDraft {
    pub fn encode(&self) -> Result<String, String> {
        self.native_json()?;
        serde_json::to_string(&Stored {
            version: 1,
            fields: self.general.values(),
            outbounds: self.outbounds.entries().to_vec(),
            last_import_batch: self.last_import_batch,
            groups: self.groups.clone(),
            policy: self.policy.clone(),
            endpoints: self.endpoints.clone(),
            subscriptions: self.subscriptions.clone(),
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
            last_import_batch: saved.last_import_batch,
            groups: saved.groups,
            policy: saved.policy,
            endpoints: saved.endpoints,
            subscriptions: saved.subscriptions,
        };
        draft.native_json()?;
        Ok(draft)
    }

    pub fn subscriptions(&self) -> &[Subscription] { &self.subscriptions }

    pub fn subscription_owner(&self, tag: &str) -> Option<&str> {
        self.subscriptions.iter().find(|source| source.members.iter().any(|member| member == tag)).map(|source| source.id.as_str())
    }

    pub fn add_subscription(&mut self) -> Result<String, String> {
        let mut index = 0u64;
        loop {
            index = index.checked_add(1).ok_or("Subscription ID space exhausted")?;
            let id = format!("sub-{index}");
            if !self.subscriptions.iter().any(|source| source.id == id) {
                self.subscriptions.push(Subscription { id: id.clone(), members: Vec::new() });
                return Ok(id);
            }
        }
    }

    /// Detach the subscription without deleting its nodes or changing references.
    pub fn detach_subscription(&mut self, id: &str) -> Result<(), String> {
        let index = self.subscriptions.iter().position(|source| source.id == id).ok_or("Subscription no longer exists")?;
        self.subscriptions.remove(index);
        Ok(())
    }

    fn validate_subscriptions(outbounds: &Outbounds, subscriptions: &[Subscription]) -> Result<(), String> {
        let tags: BTreeSet<_> = outbounds.entries().iter().map(|entry| entry.tag.as_str()).collect();
        let mut ids = BTreeSet::new();
        let mut owned = BTreeSet::new();
        for source in subscriptions {
            if source.id.is_empty() || source.id.len() > 64 || !source.id.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-')
                || !ids.insert(source.id.as_str()) { return Err("Invalid or duplicate subscription ID".into()); }
            for tag in &source.members {
                if !tags.contains(tag.as_str()) || !owned.insert(tag.as_str()) {
                    return Err("Missing or multiply owned subscription node".into());
                }
            }
        }
        Ok(())
    }

    pub(crate) fn subscription_candidate(&self, id: &str, profiles: Vec<Outbound>) -> Result<(Outbounds, Vec<Subscription>), String> {
        let source = self.subscriptions.iter().find(|source| source.id == id).ok_or("Subscription no longer exists")?;
        let old: BTreeSet<_> = source.members.iter().map(String::as_str).collect();
        let mut all: Vec<_> = self.outbounds.entries().iter().filter(|entry| !old.contains(entry.tag.as_str())).cloned().collect();
        let mut subscriptions = self.subscriptions.clone();
        let source = subscriptions.iter_mut().find(|source| source.id == id).ok_or("Subscription no longer exists")?;
        source.members = profiles.iter().map(|profile| profile.tag.clone()).collect();
        all.extend(profiles);
        let candidate = Outbounds::from_entries(all)?;
        Self::validate_subscriptions(&candidate, &subscriptions)?;
        group::validate(&candidate, &self.groups, &self.endpoints)?;
        self.policy.validate(&candidate, &self.groups, &self.endpoints)?;
        Ok((candidate, subscriptions))
    }

    pub(crate) fn apply_subscription(&mut self, outbounds: Outbounds, subscriptions: Vec<Subscription>) {
        self.outbounds = outbounds;
        self.subscriptions = subscriptions;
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
        group::validate(&self.outbounds, &candidate, &self.endpoints)?;
        self.groups = candidate;
        Ok(())
    }

    pub fn save_outbound(&mut self, editing: bool, entry: Outbound) -> Result<(), String> {
        if editing && self.subscription_owner(&entry.tag).is_some() { return Err("Refresh the subscription instead of editing a managed node".into()); }
        if self.endpoints.iter().any(|endpoint| endpoint.tag == entry.tag) {
            return Err("Tag already belongs to an endpoint".into());
        }
        if self.groups.iter().any(|group| group.tag == entry.tag) {
            return Err("Tag already belongs to a strategy group".into());
        }
        self.outbounds.save(editing, entry)?;
        Ok(())
    }

    pub(crate) fn next_import_batch(&self) -> Result<NonZeroU64, &'static str> {
        self.last_import_batch.map_or(0, NonZeroU64::get)
            .checked_add(1).and_then(NonZeroU64::new).ok_or("Import batch IDs exhausted")
    }

    pub(crate) fn append_outbounds(&mut self, entries: Vec<Outbound>) -> Result<(), String> {
        let batch = self.next_import_batch()?;
        if entries.is_empty() || entries.iter().any(|entry| entry.import_batch != Some(batch)) {
            return Err("Import batch changed; review the links again".into());
        }
        let mut all = self.outbounds.entries().to_vec();
        all.extend(entries);
        let candidate = Outbounds::from_entries(all)?;
        group::validate(&candidate, &self.groups, &self.endpoints)?;
        self.policy.validate(&candidate, &self.groups, &self.endpoints)?;
        self.outbounds = candidate;
        self.last_import_batch = Some(batch);
        Ok(())
    }

    /// Rename a draft tag and its typed references, preserving order and unrelated metadata.
    /// Validate the proposed workspace before replacing any part of the current draft.
    pub fn rename_tag(&mut self, old: &str, new: &str) -> Result<(), String> {
        let outbound_index = self.outbounds.entries().iter().position(|entry| entry.tag == old);
        let group_index = self.groups.iter().position(|entry| entry.tag == old);
        if outbound_index.is_none() && group_index.is_none() {
            return Err("Tag no longer exists".into());
        }
        if self.subscription_owner(old).is_some() { return Err("Cannot rename a subscription-managed node".into()); }
        if old == new {
            return Ok(());
        }
        if new.is_empty() || new.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Tag must be nonempty without whitespace or control characters".into());
        }
        if self.outbounds.entries().iter().any(|entry| entry.tag == new)
            || self.groups.iter().any(|entry| entry.tag == new)
            || self.endpoints.iter().any(|entry| entry.tag == new) {
            return Err("Tag already in use".into());
        }

        let mut groups = self.groups.clone();
        if let Some(index) = group_index {
            groups[index].tag = new.to_owned();
        }
        for group in &mut groups {
            for member in &mut group.members {
                if member == old {
                    *member = new.to_owned();
                }
            }
            if group.default_member.as_deref() == Some(old) {
                group.default_member = Some(new.to_owned());
            }
        }
        let mut policy = self.policy.clone();
        policy.rename_outbound_reference(old, new);

        let replacement = if let Some(index) = outbound_index {
            let mut entries = self.outbounds.entries().to_vec();
            entries[index].tag = new.to_owned();
            Some(Outbounds::from_entries(entries)?)
        } else {
            None
        };
        let outbounds = replacement.as_ref().unwrap_or(&self.outbounds);
        self.general.json()?;
        group::validate(outbounds, &groups, &self.endpoints)?;
        policy.validate(outbounds, &groups, &self.endpoints)?;
        if let Some(outbounds) = replacement {
            self.outbounds = outbounds;
        }
        self.groups = groups;
        self.policy = policy;
        Ok(())
    }

    pub fn remove_outbound(&mut self, tag: &str) -> Result<(), String> {
        if self.subscription_owner(tag).is_some() { return Err("Refresh the subscription instead of removing a managed node".into()); }
        self.ensure_unreferenced(tag)?;
        self.outbounds.remove(tag);
        Ok(())
    }

    pub fn remove_group(&mut self, tag: &str) -> Result<(), String> {
        self.ensure_unreferenced(tag)?;
        self.groups.retain(|group| group.tag != tag);
        Ok(())
    }

    pub fn endpoints(&self) -> &[Endpoint] { &self.endpoints }

    pub fn save_endpoint(&mut self, editing: bool, endpoint: Endpoint) -> Result<(), String> {
        endpoint.native_json()?;
        if self.outbounds.entries().iter().any(|node| node.tag == endpoint.tag)
            || self.groups.iter().any(|group| group.tag == endpoint.tag) {
            return Err("Endpoint tag already exists in outbound namespace".into());
        }
        match self.endpoints.iter().position(|item| item.tag == endpoint.tag) {
            Some(index) if editing => self.endpoints[index] = endpoint,
            None if !editing => self.endpoints.push(endpoint),
            Some(_) => return Err("Duplicate endpoint tag".into()),
            None => return Err("Endpoint no longer exists".into()),
        }
        Ok(())
    }

    pub fn remove_endpoint(&mut self, tag: &str) -> Result<(), String> {
        self.ensure_unreferenced(tag)?;
        self.endpoints.retain(|item| item.tag != tag);
        Ok(())
    }

    pub fn policy_json(&self, page: PolicyPage) -> Result<String, String> {
        self.policy.section_json(page)
    }

    pub fn replace_policy(&mut self, page: PolicyPage, raw: &str) -> Result<(), String> {
        self.policy.replace(page, raw, &self.outbounds, &self.groups, &self.endpoints)
    }

    fn ensure_unreferenced(&self, tag: &str) -> Result<(), String> {
        if self.policy.references_outbound(tag) {
            return Err("Still referenced by routing configuration".into());
        }
        if let Some(group) = self.groups.iter().find(|group| group.members.iter().any(|member| member == tag)) {
            return Err(format!("Still referenced by strategy group {}", group.tag));
        }
        Ok(())
    }

    /// Metadata-only workspace export; never includes session credentials.
    pub fn native_json(&self) -> Result<Value, String> {
        if self.outbounds.entries().iter().any(|entry| entry.import_batch > self.last_import_batch) {
            return Err("Invalid import batch ID in draft".into());
        }
        let mut value = self.general.json()?;
        Self::validate_subscriptions(&self.outbounds, &self.subscriptions)?;
        group::validate(&self.outbounds, &self.groups, &self.endpoints)?;
        self.policy.validate(&self.outbounds, &self.groups, &self.endpoints)?;
        if !self.endpoints.is_empty() {
            value["endpoints"] = Value::Array(self.endpoints.iter().map(Endpoint::native_json).collect::<Result<Vec<_>, _>>()?);
        }
        let mut outbounds = self.outbounds.native_json()?;
        for group in &self.groups {
            outbounds.push(group.native_json()?);
        }
        if !outbounds.is_empty() {
            value["outbound"] = json!(outbounds);
        }
        self.policy.append_native(&mut value)?;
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
    fn policy_roundtrip_and_reference_integrity() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(false, Outbound { tag: "direct".into(), ..Default::default() })?;
        draft.replace_policy(PolicyPage::RuleSets, PolicyPage::RuleSets.example())?;
        draft.replace_policy(PolicyPage::Dns, PolicyPage::Dns.example())?;
        draft.replace_policy(PolicyPage::Routing, r#"{"rules":[{"when":{"ruleSet":["example"]},"action":{"type":"route","outbound":"direct"}}],"final":"direct"}"#)?;
        let snapshot = draft.native_json()?;
        assert!(draft.replace_policy(PolicyPage::RuleSets, "[]").is_err());
        assert!(draft.remove_outbound("direct").is_err());
        assert!(draft.replace_policy(PolicyPage::Dns, r#"{"resolvers":[{"tag":"a","type":"system"}]}"#).is_err());
        assert!(draft.replace_policy(PolicyPage::Dns, r#"{"resolvers":[{"tag":"a","type":"system"},{"tag":"a","type":"system"}],"final":"a"}"#).is_err());
        assert!(draft.replace_policy(PolicyPage::Routing, r#"{"final":"missing"}"#).is_err());
        assert!(draft.replace_policy(PolicyPage::RuleSets, r#"[{"tag":"a","type":"inline","settings":{"rules":[{"ruleSet":["example"]}]}}]"#).is_err());
        assert!(draft.replace_policy(PolicyPage::Routing, r#"{"rules":[{"when":{"domain":[]},"action":{"type":"reject"}}]}"#).is_err());
        assert!(draft.replace_policy(PolicyPage::Routing, r#"{"rules":[{"when":null,"action":{"type":"reject"}}]}"#).is_err());
        assert!(draft.replace_policy(PolicyPage::Routing, r#"{"rules":[{"action":{"type":"reject","unknown":true}}]}"#).is_err());
        assert_eq!(draft.native_json()?, snapshot);
        assert_eq!(WorkspaceDraft::decode(&draft.encode()?)?.native_json()?, snapshot);
        Ok(())
    }

    #[test]
    fn policy_bundle_changes_references_atomically_and_stays_policy_only() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.general.set(FIELDS[8], Some("false".into()));
        draft.save_outbound(false, Outbound { tag: "direct".into(), ..Default::default() })?;
        draft.save_group(false, Group {
            tag: "select".into(),
            members: vec!["direct".into()],
            ..Default::default()
        })?;
        let bundle = r#"{
            "dns": {"resolvers":[{"tag":"local","type":"system"}],"rules":[
                {"when":{"ruleSet":["old"]},"action":{"type":"route","resolver":"local"}}
            ],"final":"local"},
            "route": {"rules":[{"when":{"ruleSet":["old"]},"action":{"type":"reject"}}],"final":"select"},
            "ruleSets": [{"tag":"old","type":"inline","settings":{"rules":[{"domainSuffix":["example.com"]}]}}]
        }"#;
        draft.replace_policy(PolicyPage::Bundle, bundle)?;
        let old = draft.policy_json(PolicyPage::Bundle)?;
        let renamed = bundle.replace("\"old\"", "\"new\"");
        let new_sets = r#"[{"tag":"new","type":"inline","settings":{"rules":[{"domainSuffix":["example.com"]}]}}]"#;
        assert!(draft.replace_policy(PolicyPage::RuleSets, new_sets).is_err());
        assert_eq!(draft.policy_json(PolicyPage::Bundle)?, old);

        draft.replace_policy(PolicyPage::Bundle, &renamed)?;
        let snapshot = draft.native_json()?;
        let exported = draft.policy_json(PolicyPage::Bundle)?;
        assert_eq!(snapshot["dns"]["rules"][0]["when"]["ruleSet"], json!(["new"]));
        assert_eq!(snapshot["route"]["rules"][0]["when"]["ruleSet"], json!(["new"]));
        assert_eq!(snapshot["ruleSets"][0]["tag"], "new");
        assert!(!exported.contains("general"));
        assert!(!exported.contains("outbound"));
        for text in [
            bundle.replace(r#""tag":"old""#, r#""tag":"other""#),
            r#"{"outbound":[]}"#.into(),
            r#"{"route":null}"#.into(),
            r#"{"dns":[]}"#.into(),
            "[]".into(),
            "{}{}".into(),
            r#"{"dns":{},"dns":{}}"#.into(),
            " ".repeat(PolicyPage::Bundle.max_bytes() + 1),
        ] {
            assert!(draft.replace_policy(PolicyPage::Bundle, &text).is_err());
            assert_eq!(draft.native_json()?, snapshot);
        }
        draft.replace_policy(PolicyPage::Bundle, &exported)?;
        assert_eq!(WorkspaceDraft::decode(&draft.encode()?)?.native_json()?, snapshot);
        draft.replace_policy(PolicyPage::Bundle, "{}")?;
        assert_eq!(draft.native_json()?, json!({
            "general": snapshot["general"], "outbound": snapshot["outbound"]
        }));
        Ok(())
    }

    #[test]
    fn policy_examples_are_usable_in_an_empty_draft() -> Result<(), String> {
        for page in [PolicyPage::Dns, PolicyPage::Routing, PolicyPage::RuleSets, PolicyPage::Bundle] {
            WorkspaceDraft::default().replace_policy(page, page.example())?;
        }
        Ok(())
    }

    #[test]
    fn dns_and_route_preserve_order() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.replace_policy(PolicyPage::Dns, r#"{"resolvers":[{"tag":"local","type":"system"},{"tag":"remote","type":"udp","server":{"address":"192.0.2.1"}}],"rules":[{"when":{"domain":["example.com"]},"action":{"type":"route","resolver":"remote"}},{"action":{"type":"route","resolver":"local"}}],"final":"local"}"#)?;
        assert_eq!(draft.native_json()?["dns"]["rules"][0]["action"]["resolver"], "remote");
        assert_eq!(draft.native_json()?["dns"]["rules"][1]["action"]["resolver"], "local");
        Ok(())
    }

    #[test]
    fn endpoints_share_namespace_and_preserve_references() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        let endpoint = crate::endpoint::tests::fixture();
        draft.save_endpoint(false, endpoint.clone())?;
        assert!(draft.save_outbound(false, Outbound { tag: "wg".into(), ..Default::default() }).is_err());
        draft.save_group(false, Group { tag: "select".into(), members: vec!["wg".into()], ..Default::default() })?;
        assert!(draft.remove_endpoint("wg").is_err());
        draft.replace_policy(PolicyPage::Routing, r#"{"final":"wg"}"#)?;
        draft.remove_group("select")?;
        assert!(draft.remove_endpoint("wg").is_err());
        let mut credentials = crate::credentials::SessionCredentials::default();
        assert!(credentials.materialize(&draft).is_err());
        let secret = format!("D{}=", "A".repeat(42));
        credentials.set_endpoint(&endpoint, secret.clone())?;
        assert_eq!(credentials.materialize(&draft)?["endpoints"][0]["settings"]["privateKey"], secret);
        assert!(!draft.encode()?.contains(&secret));
        assert!(!draft.native_json()?.to_string().contains(&secret));
        assert_eq!(WorkspaceDraft::decode(&draft.encode()?)?.native_json()?, draft.native_json()?);
        draft.replace_policy(PolicyPage::Routing, "{}")?;
        draft.remove_endpoint("wg")?;
        Ok(())
    }

    #[test]
    fn rename_rewrites_typed_references_in_place_and_roundtrips() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.general.set(FIELDS[8], Some("false".into()));
        draft.save_endpoint(false, crate::endpoint::tests::fixture())?;
        draft.save_outbound(false, Outbound { tag: "old".into(), name: "old".into(), ..Default::default() })?;
        draft.save_outbound(false, Outbound { tag: "other".into(), ..Default::default() })?;
        draft.save_group(false, Group { tag: "inner".into(), members: vec!["old".into(), "wg".into()],
            default_member: Some("old".into()), ..Default::default() })?;
        draft.save_group(false, Group { tag: "outer".into(), members: vec!["other".into(), "inner".into(), "old".into()],
            default_member: Some("inner".into()), ..Default::default() })?;
        draft.replace_policy(PolicyPage::Bundle, r#"{
            "dns":{"resolvers":[{"tag":"old","type":"system"}],"final":"old"},
            "route":{"rules":[
                {"when":{"domain":["old"]},"action":{"type":"route","outbound":"old"}},
                {"when":{"ruleSet":["old"]},"action":{"type":"route","outbound":"inner"}}
            ],"final":"inner"},
            "ruleSets":[{"tag":"old","type":"inline","settings":{"rules":[{"domain":["old"]}]}}]
        }"#)?;
        let before = draft.native_json()?;
        draft.rename_tag("old", "new")?;
        draft.rename_tag("inner", "selected")?;
        let after = draft.native_json()?;
        assert_eq!(after["outbound"][0]["name"], "old");
        assert_eq!(after["outbound"][0]["tag"], "new");
        assert_eq!(after["outbound"][1], before["outbound"][1]);
        assert_eq!(after["outbound"][2]["tag"], "selected");
        assert_eq!(after["outbound"][2]["settings"], json!({"members":["new","wg"],"default":"new"}));
        assert_eq!(after["outbound"][3]["settings"], json!({"members":["other","selected","new"],"default":"selected"}));
        assert_eq!(after["route"]["final"], "selected");
        assert_eq!(after["route"]["rules"][0]["action"]["outbound"], "new");
        assert_eq!(after["route"]["rules"][1]["action"]["outbound"], "selected");
        for key in ["general", "dns", "ruleSets", "endpoints"] {
            assert_eq!(after[key], before[key]);
        }
        for i in 0..2 {
            assert_eq!(after["route"]["rules"][i]["when"], before["route"]["rules"][i]["when"]);
        }
        assert_eq!(WorkspaceDraft::decode(&draft.encode()?)?.native_json()?, after);
        Ok(())
    }

    #[test]
    fn rename_rejects_conflicts_without_changing_the_draft() -> Result<(), String> {
        let mut draft = WorkspaceDraft::default();
        draft.save_endpoint(false, crate::endpoint::tests::fixture())?;
        for tag in ["node", "other"] {
            draft.save_outbound(false, Outbound { tag: tag.into(), ..Default::default() })?;
        }
        draft.save_group(false, Group { tag: "group".into(), members: vec!["node".into()], ..Default::default() })?;
        draft.replace_policy(PolicyPage::Routing, r#"{"final":"node"}"#)?;
        let before = draft.encode()?;
        for (old, new) in [("missing", "new"), ("wg", "new"), ("node", "group"), ("group", "node"),
            ("node", "other"), ("node", "wg"), ("group", "wg"), ("node", ""), ("group", "bad tag"),
            ("group", "bad\ntg")] {
            assert!(draft.rename_tag(old, new).is_err(), "{old} → {new}");
            assert_eq!(draft.encode()?, before);
        }
        draft.rename_tag("node", "node")?;
        assert_eq!(draft.encode()?, before);
        draft.general.set(FIELDS[0], Some("0".into()));
        assert!(draft.rename_tag("node", "new").is_err());
        draft.general.set(FIELDS[0], None);
        assert_eq!(draft.encode()?, before);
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
