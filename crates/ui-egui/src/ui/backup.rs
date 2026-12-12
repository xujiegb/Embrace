//! Clipboard transfers use the versioned local draft, never materialized Core JSON.
use super::{Embrace, Language, Ui, WorkspaceDraft, egui};

const MAX_BYTES: usize = 1024 * 1024;

pub(super) enum Restore {
    Waiting,
    Rejected(&'static str),
    Review(Box<WorkspaceDraft>),
}

fn check_size(text: &str, lang: Language) -> Result<(), &'static str> {
    if text.len() > MAX_BYTES {
        return Err(lang.text("Backup exceeds 1 MiB.", "备份超过 1 MiB。"));
    }
    Ok(())
}

fn backup(draft: &WorkspaceDraft, lang: Language) -> Result<String, &'static str> {
    let text = draft.encode().map_err(|_| {
        lang.text(
            "Fix the draft before copying a backup.",
            "请先修正草稿，再复制备份。",
        )
    })?;
    check_size(&text, lang)?;
    Ok(text)
}

fn read_backup(text: &str, lang: Language) -> Result<WorkspaceDraft, &'static str> {
    check_size(text, lang)?;
    // Require a named JSON object. Serde also accepts structs as positional arrays.
    // Never echo a rejected payload or a parser error: it might contain a secret.
    let invalid = lang.text(
        "Invalid or unsupported Embrace backup. Do not paste Core JSON.",
        "Embrace 备份无效或版本不受支持。请勿粘贴 Core 配置。",
    );
    if !text.trim_start().starts_with('{') {
        return Err(invalid);
    }
    let draft = WorkspaceDraft::decode(text).map_err(|_| invalid)?;
    // Older drafts can grow when omitted fields are normalized. Keep them exportable.
    backup(&draft, lang)?;
    Ok(draft)
}

impl Embrace {
    pub(super) fn backup_actions(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        ui.collapsing(lang.text("Embrace draft backup", "Embrace 草稿备份"), |ui| {
            ui.label(lang.text(
                "Private: includes node names and addresses, not session credentials. Not a Core config. Limit: 1 MiB.",
                "备份包含节点名称和地址，请妥善保管。不含会话凭据，不是 Core 配置。上限 1 MiB。",
            ));
            ui.horizontal_wrapped(|ui| {
                if ui.button(lang.text("Copy backup", "复制备份")).clicked() {
                    match backup(&self.draft, lang) {
                        Ok(text) => ui.ctx().copy_text(text),
                        Err(error) => self.message = Some(error.into()),
                    }
                }
                if ui.button(lang.text("Paste backup…", "粘贴备份…")).clicked() {
                    self.restore = Some(Restore::Waiting);
                    ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
            });
        });
    }

    pub(super) fn restore_dialog(&mut self, ctx: &egui::Context) {
        let Some(restore) = &mut self.restore else {
            return;
        };
        let lang = self.state.language;
        // Consume paste before any editor sees it. No raw text in widget undo history.
        let paste = ctx.input_mut(|input| {
            input
                .raw
                .events
                .retain(|event| !matches!(event, egui::Event::Paste(_)));
            input
                .events
                .extract_if(.., |event| matches!(event, egui::Event::Paste(_)))
                .last()
        });
        let fresh = paste.is_some();
        if let Some(egui::Event::Paste(text)) = paste {
            ctx.request_repaint();
            *restore = match read_backup(&text, lang) {
                Ok(draft) => Restore::Review(Box::new(draft)),
                Err(error) => Restore::Rejected(error),
            };
        }

        let dialog = egui::Modal::new(egui::Id::unique("restore-backup")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(160.0, 380.0));
            ui.heading(lang.text("Restore draft backup", "恢复草稿备份"));
            if let Restore::Review(draft) = restore {
                ui.label(format!("{}: {} · {}: {} · {}: {}",
                    lang.text("Outbounds", "出站"), draft.outbounds.entries().len(),
                    lang.text("Groups", "策略组"), draft.groups().len(),
                    lang.text("Endpoints", "端点"), draft.endpoints().len()));
                ui.label(lang.text(
                    "Replace the entire draft and clear session credentials? Unsaved edits will be lost. The local database will not change until you save.",
                    "替换整个草稿并清除会话凭据？未保存的修改将丢失。手动保存前不会改写本地数据库。",
                ));
            } else {
                if let Restore::Rejected(error) = restore {
                    ui.colored_label(ui.visuals().error_fg_color, *error);
                }
                ui.label(lang.text("Paste an Embrace backup (Ctrl+V or ⌘V).", "请粘贴 Embrace 备份（Ctrl+V 或 ⌘V）。"));
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button(lang.text("Cancel", "取消")).clicked() {
                    ui.close();
                }
                if matches!(restore, Restore::Review(_)) {
                    // A second paste invalidates the previous review, even on a click frame.
                    return ui.add_enabled(!fresh, egui::Button::new(lang.text(
                        "Replace draft", "确认替换草稿",
                    ))).clicked();
                }
                if ui.button(lang.text("Paste again", "重新粘贴")).clicked() {
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                }
                false
            }).inner
        });
        if dialog.should_close() {
            self.restore = None;
        } else if dialog.inner
            && let Some(Restore::Review(draft)) = self.restore.take()
        {
            self.replace_draft(*draft);
            self.message = Some(
                lang.text(
                    "Backup restored, not saved. Session credentials cleared.",
                    "已恢复备份，尚未保存。已清除会话凭据。",
                )
                .into(),
            );
        }
    }
}

#[cfg(test)]
pub(super) mod tests {
    use super::*;
    use egui::{Context, Event, FullOutput};
    use embrace_model::{
        config::FIELDS,
        group::Group,
        outbound::{Outbound, Protocol},
        policy::PolicyPage,
    };

    #[test]
    fn backup_limits_use_utf8_bytes_and_reject_invalid_drafts() -> Result<(), String> {
        let lang = Language::English;
        let old = r#"{"version":1,"fields":{},"outbounds":[]}"#;
        let exact = format!("{old}{}", " ".repeat(MAX_BYTES - old.len()));
        assert!(read_backup(&exact, lang).is_ok());
        assert!(read_backup(&(exact + " "), lang).is_err());
        for raw in [
            "[1,{},[]]",
            r#"{"outbound":[{"settings":{"password":"fixture"}}]}"#,
            r#"{"version":1,"fields":{},"outbounds":[],"password":"fixture"}"#,
            "{}",
            r#"{"version":2,"fields":{},"outbounds":[]}"#,
            r#"{"version":1,"fields":{},"outbounds":[],"policy":{"route":{"final":"missing"}}}"#,
        ] {
            assert!(read_backup(raw, lang).is_err());
        }

        let mut draft = WorkspaceDraft::default();
        draft.save_outbound(
            false,
            Outbound {
                tag: "test".into(),
                name: "草".repeat(MAX_BYTES / 3),
                ..Default::default()
            },
        )?;
        let text = draft.encode()?;
        assert!(text.chars().count() < MAX_BYTES && text.len() > MAX_BYTES);
        assert!(read_backup(&text, lang).is_err());
        assert!(backup(&draft, lang).is_err());
        Ok(())
    }

    pub(in crate::ui) fn frame(ctx: &Context, app: &mut Embrace, events: Vec<Event>) -> FullOutput {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1000.0, 960.0),
            )),
            events,
            ..Default::default()
        };
        let mut output = ctx.run_ui(input, |ui| app.render(ui));
        output.textures_delta.clear();
        output
    }

    pub(in crate::ui) fn click(ctx: &Context, app: &mut Embrace, label: &str) -> FullOutput {
        let release = press(ctx, app, label);
        frame(ctx, app, vec![release])
    }

    pub(in crate::ui) fn press(ctx: &Context, app: &mut Embrace, label: &str) -> Event {
        frame(ctx, app, vec![]);
        let output = frame(ctx, app, vec![]);
        let pos = output
            .shapes
            .iter()
            .find_map(|shape| match &shape.shape {
                egui::Shape::Text(text) if text.galley.text() == label => {
                    Some(text.visual_bounding_rect().center())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing button: {label}"));
        let button = |pressed| Event::PointerButton {
            pos,
            button: egui::PointerButton::Primary,
            pressed,
            modifiers: Default::default(),
        };
        frame(ctx, app, vec![Event::PointerMoved(pos), button(true)]);
        button(false)
    }

    #[test]
    fn clipboard_restore_requires_confirmation_and_clears_only_on_success() -> Result<(), String> {
        let ctx = Context::default();
        ctx.global_style_mut(|style| style.animation_time = 0.0);
        let mut app = Embrace::default();
        app.state.navigate(embrace_model::Page::Settings);
        let node = Outbound {
            tag: "example".into(),
            address: "example.com".into(),
            port: "443".into(),
            protocol: Protocol::Trojan,
            ..Default::default()
        };
        app.credentials.set(&node, "secret-fixture".into())?;
        app.draft.save_outbound(false, node.clone())?;
        app.draft.save_group(
            false,
            Group {
                tag: "group".into(),
                members: vec![node.tag.clone()],
                ..Default::default()
            },
        )?;
        app.draft.general.set(FIELDS[2], Some("0".into()));
        app.draft.general.set(FIELDS[8], Some("false".into()));
        app.draft
            .replace_policy(PolicyPage::Bundle, PolicyPage::Bundle.example())?;

        click(&ctx, &mut app, "Embrace draft backup");
        let copied = click(&ctx, &mut app, "Copy backup");
        let text = copied
            .platform_output
            .commands
            .into_iter()
            .find_map(|cmd| match cmd {
                egui::OutputCommand::CopyText(text) => Some(text),
                _ => None,
            })
            .ok_or("No clipboard output")?;
        assert_eq!(text, app.draft.encode()?);
        assert!(text.contains("example.com") && !text.contains("secret-fixture"));
        app.draft.general.set(FIELDS[2], None);
        let current = app.draft.encode()?;
        let output = click(&ctx, &mut app, "Paste backup…");
        assert!(output.viewport_output.values().any(|v| {
            v.commands
                .iter()
                .any(|cmd| matches!(cmd, egui::ViewportCommand::RequestPaste))
        }));
        frame(&ctx, &mut app, vec![Event::Paste(text.clone())]);
        assert!(matches!(app.restore, Some(Restore::Review(_))));
        let rejected = r#"{"version":1,"fields":{"secret-fixture":"x"},"outbounds":[]}"#;
        frame(&ctx, &mut app, vec![Event::Paste(rejected.into())]);
        assert!(
            matches!(app.restore, Some(Restore::Rejected(error)) if !error.contains("secret-fixture"))
        );
        assert_eq!(app.draft.encode()?, current);
        assert!(app.credentials.ready(&node));
        frame(&ctx, &mut app, vec![Event::Paste(text.clone())]);
        click(&ctx, &mut app, "Cancel");
        assert!(app.restore.is_none());
        assert_eq!(app.draft.encode()?, current);
        assert!(app.credentials.ready(&node));

        click(&ctx, &mut app, "Paste backup…");
        frame(&ctx, &mut app, vec![Event::Paste(text.clone())]);
        assert_eq!(app.draft.encode()?, current);
        assert!(app.credentials.ready(&node));
        click(&ctx, &mut app, "Replace draft");
        assert!(app.restore.is_none());
        assert_eq!(app.draft.encode()?, text);
        assert!(!app.credentials.ready(&node));
        Ok(())
    }
}
