#![forbid(unsafe_code)]
//! Local redb persistence; no credentials or applied Core state are written here.
use std::path::Path;
use embrace_model::workspace::WorkspaceDraft;
use redb::{Database, ReadableDatabase, TableDefinition};

const DRAFTS: TableDefinition<&str, &str> = TableDefinition::new("drafts");
const KEY: &str = "workspace-v1";

pub struct Store {
    db: Database,
}

impl Store {
    pub fn open(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent().filter(|p| !p.as_os_str().is_empty()) {
            std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
        }
        let db = Database::builder().set_cache_size(1024 * 1024).create(path).map_err(|e| e.to_string())?;
        let write = db.begin_write().map_err(|e| e.to_string())?;
        {
            write.open_table(DRAFTS).map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())?;
        Ok(Self { db })
    }

    pub fn load(&self) -> Result<Option<WorkspaceDraft>, String> {
        let read = self.db.begin_read().map_err(|e| e.to_string())?;
        let table = read.open_table(DRAFTS).map_err(|e| e.to_string())?;
        let value = table.get_owned(KEY).map_err(|e| e.to_string())?;
        value.map(|entry| WorkspaceDraft::decode(entry.value())).transpose()
    }

    pub fn save(&self, draft: &WorkspaceDraft) -> Result<(), String> {
        // Validate before starting the write transaction. A rejected draft never replaces saved data.
        let encoded = draft.encode()?;
        let write = self.db.begin_write().map_err(|e| e.to_string())?;
        {
            let mut table = write.open_table(DRAFTS).map_err(|e| e.to_string())?;
            table.insert(KEY, encoded.as_str()).map_err(|e| e.to_string())?;
        }
        write.commit().map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use embrace_model::config::FIELDS;

    #[test]
    fn persisted_draft_survives_invalid_save_and_reopen() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("drafts.redb");
        let store = Store::open(&path)?;
        assert!(store.load()?.is_none());
        let mut draft = WorkspaceDraft::default();
        draft.general.set(FIELDS[0], Some("20".into()));
        store.save(&draft)?;
        draft.general.set(FIELDS[0], Some("0".into()));
        assert!(store.save(&draft).is_err());
        drop(store);
        let reopened = Store::open(&path)?;
        let restored = reopened.load()?.ok_or("Missing saved draft")?;
        assert_eq!(restored.general.get(FIELDS[0]), Some("20"));
        Ok(())
    }

    #[test]
    fn session_credential_is_not_in_redb_and_reopen_requires_reentry() -> Result<(), Box<dyn std::error::Error>> {
        use embrace_model::{credentials::SessionCredentials, outbound::{Outbound, Protocol}};
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("drafts.redb");
        let store = Store::open(&path)?;
        let mut draft = WorkspaceDraft::default();
        let node = Outbound { tag: "tls".into(), protocol: Protocol::Trojan,
            address: "example.com".into(), port: "443".into(), ..Default::default() };
        let mut session = SessionCredentials::default();
        session.set(&node, "fixture-session-password".into())?;
        draft.save_outbound(false, node)?;
        let link = "hy2://fixture-import-password@example.org:443";
        embrace_model::share::Batch::parse(link)?.commit(&mut draft, &mut session)?;
        store.save(&draft)?;
        {
            let read = store.db.begin_read()?;
            let table = read.open_table(DRAFTS)?;
            let raw = table.get_owned(KEY)?.ok_or("Missing saved draft")?;
            assert!(!raw.value().contains("fixture-session-password"));
            assert!(!raw.value().contains("fixture-import-password") && !raw.value().contains("hy2://"));
        }
        drop(store);
        let reopened = Store::open(&path)?;
        let restored = reopened.load()?.ok_or("Missing saved draft")?;
        assert!(SessionCredentials::default().materialize(&restored).is_err());
        assert_eq!(restored.native_json()?, draft.native_json()?);
        assert_eq!(restored.outbounds.entries()[0].import_batch, None);
        assert_eq!(restored.outbounds.entries()[1].import_batch, std::num::NonZeroU64::new(1));
        assert_eq!(embrace_model::share::Batch::parse(link)?.review(&restored)?.batch_id().get(), 2);
        Ok(())
    }

    #[test]
    fn unsupported_saved_data_is_not_silently_replaced() -> Result<(), Box<dyn std::error::Error>> {
        let dir = tempfile::tempdir()?;
        let path = dir.path().join("drafts.redb");
        let store = Store::open(&path)?;
        let raw = r#"{"version":2,"fields":{},"outbounds":[]}"#;
        let write = store.db.begin_write()?;
        write.open_table(DRAFTS)?.insert(KEY, raw)?;
        write.commit()?;
        drop(store);
        let reopened = Store::open(&path)?;
        assert!(reopened.load().is_err());
        let read = reopened.db.begin_read()?;
        let saved = read
            .open_table(DRAFTS)?
            .get_owned(KEY)?
            .ok_or("Missing future draft")?;
        assert_eq!(saved.value(), raw);
        Ok(())
    }

    #[test]
    fn policy_bundle_survives_a_database_reopen() -> Result<(), Box<dyn std::error::Error>> {
        use embrace_model::policy::PolicyPage;

        let dir = tempfile::tempdir()?;
        let path = dir.path().join("drafts.redb");
        let store = Store::open(&path)?;
        let mut draft = WorkspaceDraft::default();
        draft.replace_policy(PolicyPage::Bundle, PolicyPage::Bundle.example())?;
        store.save(&draft)?;
        let saved = draft.policy_json(PolicyPage::Bundle)?;
        assert!(draft.replace_policy(PolicyPage::Bundle, r#"{"route":{"final":"missing"}}"#).is_err());
        assert_eq!(draft.policy_json(PolicyPage::Bundle)?, saved);
        drop(store);
        let reopened = Store::open(&path)?;
        let restored = reopened.load()?.ok_or("Missing saved draft")?;
        assert_eq!(restored.policy_json(PolicyPage::Bundle)?, saved);
        Ok(())
    }

}
