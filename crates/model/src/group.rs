//! Native outbound strategy groups. Scheduling and health checks belong to Weneed.
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use crate::{outbound::Outbounds, endpoint::Endpoint};

#[derive(Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum GroupKind {
    #[default]
    Selector,
    UrlTest,
    Fallback,
    LoadBalance,
}

impl GroupKind {
    pub const ALL: [Self; 4] = [Self::Selector, Self::UrlTest, Self::Fallback, Self::LoadBalance];

    pub fn native_name(self) -> &'static str {
        match self {
            Self::Selector => "selector",
            Self::UrlTest => "urlTest",
            Self::Fallback => "fallback",
            Self::LoadBalance => "loadBalance",
        }
    }
}

#[derive(Clone, Default, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Group {
    pub tag: String,
    pub name: String,
    pub kind: GroupKind,
    pub members: Vec<String>,
    pub default_member: Option<String>,
}

impl Group {
    pub fn native_json(&self) -> Result<Value, String> {
        if self.tag.is_empty() || self.tag.chars().any(|c| c.is_control() || c.is_whitespace()) {
            return Err("Group tag must be nonempty without whitespace or control characters".into());
        }
        if self.name.chars().any(char::is_control) {
            return Err("Group name contains control characters".into());
        }
        if self.members.is_empty() {
            return Err("A group must have at least one member".into());
        }
        let members: BTreeSet<_> = self.members.iter().collect();
        if members.len() != self.members.len() {
            return Err("Duplicate group member".into());
        }
        if let Some(default) = &self.default_member {
            if self.kind != GroupKind::Selector || !self.members.contains(default) {
                return Err("Default must be a direct member of a selector group".into());
            }
        }
        let mut value = json!({"tag": self.tag, "group": self.kind.native_name(),
            "settings": {"members": self.members}});
        if !self.name.is_empty() {
            value["name"] = json!(self.name);
        }
        if let Some(default) = &self.default_member {
            value["settings"]["default"] = json!(default);
        }
        Ok(value)
    }
}

/// Validate the supported subset's shared namespace and group graph in O(V + E)
/// graph operations (plus ordered-map lookups). No recursive traversal.
pub fn validate(outbounds: &Outbounds, groups: &[Group], endpoints: &[Endpoint]) -> Result<(), String> {
    let mut tags = BTreeSet::new();
    for node in outbounds.entries() {
        node.native_json()?;
        if !tags.insert(node.tag.as_str()) {
            return Err("Duplicate outbound tag".into());
        }
    }
    for endpoint in endpoints {
        endpoint.native_json()?;
        if !tags.insert(endpoint.tag.as_str()) { return Err("Duplicate endpoint tag".into()); }
    }
    let mut indices = BTreeMap::new();
    for (index, group) in groups.iter().enumerate() {
        group.native_json()?;
        if !tags.insert(group.tag.as_str()) {
            return Err(format!("Duplicate tag: {}", group.tag));
        }
        indices.insert(group.tag.as_str(), index);
    }
    let mut incoming = vec![0usize; groups.len()];
    let mut edges = vec![Vec::new(); groups.len()];
    for (index, group) in groups.iter().enumerate() {
        for member in &group.members {
            if !tags.contains(member.as_str()) {
                return Err(format!("{}: unknown member {}", group.tag, member));
            }
            if let Some(&target) = indices.get(member.as_str()) {
                edges[index].push(target);
                incoming[target] += 1;
            }
        }
    }
    let mut ready: VecDeque<_> = incoming.iter().enumerate()
        .filter_map(|(index, &count)| (count == 0).then_some(index)).collect();
    let mut visited = 0;
    while let Some(index) = ready.pop_front() {
        visited += 1;
        for &target in &edges[index] {
            incoming[target] -= 1;
            if incoming[target] == 0 {
                ready.push_back(target);
            }
        }
    }
    if visited != groups.len() {
        return Err("Strategy group graph contains a cycle".into());
    }
    Ok(())
}
