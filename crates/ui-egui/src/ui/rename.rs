//! Rename local metadata only; protocol settings and endpoints are unchanged.
use super::{Embrace, Ui, egui};

pub(super) struct Rename {
    old: String,
    new: String,
    outbound: bool,
    error: Option<String>,
}

impl Rename {
    pub(super) fn new(tag: &str, outbound: bool) -> Self {
        Self {
            old: tag.into(),
            new: tag.into(),
            outbound,
            error: None,
        }
    }
}

impl Embrace {
    pub(super) fn can_rename(&self) -> bool {
        self.share_import.is_none()
            && self.restore.is_none()
            && self.node_editor.is_none()
            && self.group_editor.is_none()
            && self.endpoint_editor.is_none()
            && self.credential_editor.is_none()
            && self.endpoint_key.is_none()
            && !self.policy_pending()
    }

    pub(super) fn rename_dialog(&mut self, ctx: &egui::Context) {
        let Some(rename) = &mut self.rename else {
            return;
        };
        let lang = self.state.language;
        let dialog = egui::Modal::new(egui::Id::unique("rename-tag")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(160.0, 360.0));
            ui.heading(lang.text("Rename draft tag", "重命名草稿标签"));
            ui.label(lang.text("Group and routing references update together. Nothing is saved to disk until you save the draft.", "策略组和路由中的引用会一并更新。手动保存前不会写入本地数据库。"));
            if rename.outbound {
                ui.label(lang.text("Any session credentials for this outbound will be cleared.", "此出站的会话凭据将被清除。"));
            }
            ui.label(format!("{}: {}", lang.text("Current tag", "当前标签"), rename.old));
            ui.label(lang.text("New tag", "新标签"));
            if ui.text_edit_singleline(&mut rename.new).changed() {
                rename.error = None;
            }
            if let Some(error) = &rename.error {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button(lang.text("Cancel", "取消")).clicked() {
                    ui.close();
                }
                ui.add_enabled(rename.old != rename.new, egui::Button::new(lang.text(
                    "Rename in draft", "在草稿中重命名",
                ))).clicked()
            }).inner
        });
        if dialog.should_close() {
            self.rename = None;
        } else if dialog.inner {
            match self.draft.rename_tag(&rename.old, &rename.new) {
                Ok(()) => {
                    if rename.outbound {
                        self.credentials.remove(&rename.old);
                    }
                    self.rename = None;
                    self.policy_editor = None;
                    self.policy_message = None;
                    self.message = Some(
                        lang.text(
                            "Tag renamed in the draft. Not saved.",
                            "草稿标签已重命名，尚未保存。",
                        )
                        .into(),
                    );
                }
                Err(error) => rename.error = Some(error),
            }
        }
    }
}

pub(super) fn rename_button(
    ui: &mut Ui,
    label: &str,
    allowed: bool,
    lang: super::Language,
) -> bool {
    ui.add_enabled(allowed, egui::Button::new(label))
        .on_disabled_hover_text(lang.text(
            "Finish or cancel pending edits first.",
            "请先提交或取消尚未完成的编辑。",
        ))
        .clicked()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::backup::tests::click;
    use embrace_model::{
        Page,
        group::Group,
        outbound::{Outbound, Protocol},
        policy::PolicyPage,
    };

    #[test]
    fn rename_ui_preserves_edits_and_clears_only_renamed_outbound_credentials() -> Result<(), String>
    {
        let ctx = egui::Context::default();
        ctx.global_style_mut(|style| style.animation_time = 0.0);
        let mut app = Embrace::default();
        app.state.navigate(Page::Nodes);
        let node = Outbound {
            tag: "node".into(),
            protocol: Protocol::Trojan,
            address: "example.com".into(),
            port: "443".into(),
            ..Default::default()
        };
        app.credentials.set(&node, "fixture-secret".into())?;
        app.draft.save_outbound(false, node.clone())?;
        app.draft.save_group(
            false,
            Group {
                tag: "group".into(),
                members: vec!["node".into()],
                default_member: Some("node".into()),
                ..Default::default()
            },
        )?;
        app.draft
            .replace_policy(PolicyPage::Routing, r#"{"final":"group"}"#)?;

        let before = app.draft.encode()?;
        app.policy_editor = Some((PolicyPage::Routing, r#"{"final":"node"}"#.into()));
        click(&ctx, &mut app, "Rename outbound tag…");
        assert!(app.rename.is_none() && app.policy_pending());
        app.policy_editor = Some((
            PolicyPage::Routing,
            app.draft.policy_json(PolicyPage::Routing)?,
        ));

        click(&ctx, &mut app, "Rename outbound tag…");
        let edit = app.rename.as_mut().ok_or("Rename dialog did not open")?;
        edit.new = "group".into();
        click(&ctx, &mut app, "Rename in draft");
        assert!(app.rename.as_ref().is_some_and(|edit| edit.error.is_some()));
        assert!(app.credentials.ready(&node));
        assert_eq!(app.draft.encode()?, before);
        click(&ctx, &mut app, "Cancel");
        assert!(app.rename.is_none());
        assert_eq!(app.draft.encode()?, before);

        click(&ctx, &mut app, "Rename group tag…");
        let edit = app.rename.as_mut().ok_or("Group dialog did not open")?;
        edit.new = "choice".into();
        click(&ctx, &mut app, "Rename in draft");
        assert!(app.rename.is_none() && app.policy_editor.is_none());
        assert!(app.credentials.ready(&node));
        assert_eq!(app.draft.native_json()?["route"]["final"], "choice");

        click(&ctx, &mut app, "Rename outbound tag…");
        let edit = app
            .rename
            .as_mut()
            .ok_or("Outbound dialog did not reopen")?;
        edit.new = "renamed".into();
        click(&ctx, &mut app, "Rename in draft");
        assert!(app.rename.is_none());
        let renamed = app
            .draft
            .outbounds
            .entries()
            .first()
            .ok_or("Missing outbound")?;
        assert_eq!(renamed.tag, "renamed");
        assert!(!app.credentials.ready(renamed));
        assert!(!app.credentials.ready(&node));
        assert_eq!(app.draft.groups()[0].members, ["renamed"]);
        assert_eq!(
            app.draft.groups()[0].default_member.as_deref(),
            Some("renamed")
        );
        Ok(())
    }
}
