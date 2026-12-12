//! Secret-bearing clipboard imports never use a text editor.
use super::{Embrace, Ui, egui};
use embrace_model::share::{Batch, ReviewedBatch};

pub(super) enum Import {
    Waiting,
    Rejected(String),
    Review {
        batch: ReviewedBatch,
        pasted_at: u64,
        show_addresses: bool,
    },
}

impl Embrace {
    pub(super) fn share_actions(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        ui.label(lang.text("Import supported share links or a Base64 subscription body. VMess requires AEAD/TLS; SS plugins are unsupported.", "导入支持的节点链接或 Base64 订阅内容。VMess 仅支持 AEAD/TLS，SS 不支持插件。"));
        let available = self.restore.is_none() && self.share_import.is_none() && self.node_editor.is_none()
            && self.group_editor.is_none() && self.endpoint_editor.is_none() && !self.policy_pending();
        if ui.add_enabled(available, egui::Button::new(lang.text("Paste share links…", "粘贴节点链接…"))).clicked() {
            self.share_import = Some(Import::Waiting);
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
    }

    pub(super) fn share_dialog(&mut self, ctx: &egui::Context) {
        let Some(import) = &mut self.share_import else { return };
        let lang = self.state.language;
        let paste = ctx.input_mut(|input| {
            input.raw.events.retain(|event| !matches!(event, egui::Event::Paste(_)));
            input.events.extract_if(.., |event| matches!(event, egui::Event::Paste(_))).last()
        });
        if let Some(egui::Event::Paste(text)) = paste {
            *import = match Batch::parse(&text).and_then(|batch| batch.review(&self.draft)) {
                Ok(batch) => Import::Review {
                    batch,
                    pasted_at: ctx.cumulative_frame_nr(),
                    show_addresses: false,
                },
                Err(error) => Import::Rejected(error),
            };
            ctx.request_repaint();
        }
        let dialog = egui::Modal::new(egui::Id::unique("share-import")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(160.0, 440.0));
            ui.heading(lang.text("Import share links", "导入节点链接"));
            match import {
                Import::Review { batch, pasted_at, show_addresses } => {
                    ui.horizontal_wrapped(|ui| {
                        ui.strong(format!("{}: {}", lang.text("New nodes", "新增节点"), batch.rows().len()));
                        ui.label(format!("{} #{}", lang.text("Batch", "导入批次"), batch.batch_id()));
                        ui.push_id(("share-addresses", *pasted_at), |ui| {
                            ui.checkbox(show_addresses, lang.text("Show server addresses", "显示服务器地址"));
                        });
                    });
                    let row_height = ui.text_style_height(&egui::TextStyle::Body);
                    egui::ScrollArea::vertical()
                        .id_salt(("share-preview", *pasted_at))
                        .max_height((ctx.content_rect().height() * 0.35).min(220.0))
                        .show_rows(ui, row_height, batch.rows().len(), |ui, range| {
                            for row in batch.rows().skip(range.start).take(range.len()) {
                                let tag = row.tag;
                                let protocol = row.protocol.label();
                                let host = row.address;
                                let port = row.port;
                                let label = if !*show_addresses {
                                    format!("{tag} · {protocol}")
                                } else if host.contains(':') {
                                    format!("{tag} · {protocol} · [{host}]:{port}")
                                } else {
                                    format!("{tag} · {protocol} · {host}:{port}")
                                };
                                ui.add(egui::Label::new(label).truncate());
                            }
                        });
                    ui.label(lang.text("Append only. Credentials stay in this session. No network or automatic save.", "仅追加节点，凭据只保留在本次会话。不会联网或自动保存。"));
                }
                Import::Rejected(error) => { ui.colored_label(ui.visuals().error_fg_color, error.as_str()); }
                Import::Waiting => { ui.label(lang.text("Paste links (one per line) or a Base64 subscription body (Ctrl+V or ⌘V).", "粘贴每行一个的链接或 Base64 订阅内容（Ctrl+V 或 ⌘V）。")); }
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button(lang.text("Cancel", "取消")).clicked() { ui.close(); }
                if ui.button(lang.text("Paste again", "重新粘贴")).clicked() {
                    *import = Import::Waiting;
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    return false;
                }
                let Import::Review { pasted_at, .. } = import else { return false };
                // A click started on an earlier paste must never approve its replacement.
                ui.push_id(*pasted_at, |ui| {
                    ui.add_enabled(ctx.cumulative_frame_nr() != *pasted_at,
                        egui::Button::new(lang.text("Append nodes", "确认追加节点"))).clicked()
                }).inner
            }).inner
        });
        if dialog.should_close() { self.share_import = None; }
        else if dialog.inner && let Some(Import::Review { batch, .. }) = self.share_import.take() {
            match batch.commit(&mut self.draft, &mut self.credentials) {
                Ok(count) => {
                    self.batch_filter = None;
                    self.changed();
                    self.message = Some(format!("{}: {count}", lang.text("Imported; not saved", "已导入，尚未保存")));
                }
                Err(error) => self.share_import = Some(Import::Rejected(error)),
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ui::backup::tests::{click, frame, press};
    use egui::{Context, Event, FullOutput};
    use embrace_model::Page;

    fn visible(output: &FullOutput) -> String {
        output.shapes.iter().filter_map(|shape| match &shape.shape {
            egui::Shape::Text(text) => Some(text.galley.text()),
            _ => None,
        }).collect::<Vec<_>>().join("\n")
    }

    #[test]
    fn batch_filter_only_changes_the_visible_rows() -> Result<(), String> {
        let ctx = Context::default();
        ctx.global_style_mut(|style| style.animation_time = 0.0);
        let mut app = Embrace::default();
        app.state.navigate(Page::Nodes);
        for host in ["one", "two"] {
            Batch::parse(&format!("hy2://fixture@{host}.example:443"))?
                .commit(&mut app.draft, &mut app.credentials)?;
        }
        let before = app.draft.encode()?;
        click(&ctx, &mut app, "Batch #2");
        let filtered = visible(&frame(&ctx, &mut app, vec![]));
        assert!(filtered.contains("import-2") && !filtered.contains("import-1"));
        click(&ctx, &mut app, "Show all outbounds");
        let all = visible(&frame(&ctx, &mut app, vec![]));
        assert!(all.contains("import-1") && all.contains("import-2"));
        assert_eq!(app.draft.encode()?, before);
        assert!(app.credentials.materialize(&app.draft).is_ok());
        Ok(())
    }

    #[test]
    fn paste_preview_hides_private_fields_and_requires_a_new_confirmation() -> Result<(), String> {
        let ctx = Context::default();
        ctx.global_style_mut(|style| style.animation_time = 0.0);
        let mut app = Embrace::default();
        app.state.navigate(Page::Nodes);
        let before = app.draft.encode()?;
        let request = click(&ctx, &mut app, "Paste share links…");
        assert!(request.viewport_output.values().any(|v| v.commands.iter()
            .any(|cmd| matches!(cmd, egui::ViewportCommand::RequestPaste))));
        let first = "trojan://secret-one@example.org:443?security=tls&sni=private.org#untrusted-label";
        let second = "trojan://secret-two@[2001:db8::1]:443?security=tls";
        frame(&ctx, &mut app, vec![Event::Paste(first.into())]);
        let hidden = visible(&frame(&ctx, &mut app, vec![]));
        assert!(hidden.contains("import-1 · Trojan") && hidden.contains("Batch #1"));
        assert!(!hidden.contains("example.org"));
        click(&ctx, &mut app, "Show server addresses");
        let revealed = visible(&frame(&ctx, &mut app, vec![]));
        assert!(revealed.contains("example.org:443"));
        for private in ["secret-one", "trojan://", "private.org", "untrusted-label"] {
            assert!(!hidden.contains(private) && !revealed.contains(private));
        }

        // Identical button position and protocol; a held click still belongs to the old paste.
        let release = press(&ctx, &mut app, "Append nodes");
        frame(&ctx, &mut app, vec![Event::Paste(second.into())]);
        frame(&ctx, &mut app, vec![release]);
        assert_eq!(app.draft.encode()?, before);
        assert!(!visible(&frame(&ctx, &mut app, vec![])).contains("2001:db8"));
        click(&ctx, &mut app, "Show server addresses");
        assert!(visible(&frame(&ctx, &mut app, vec![])).contains("[2001:db8::1]:443"));

        let release = press(&ctx, &mut app, "Append nodes");
        frame(&ctx, &mut app, vec![Event::Paste("bad://secret-three".into()), release]);
        assert!(matches!(app.share_import, Some(Import::Rejected(_))));
        let rejected = visible(&frame(&ctx, &mut app, vec![]));
        assert!(!rejected.contains("secret-three") && !rejected.contains("Append nodes"));
        assert_eq!(app.draft.encode()?, before);

        let full = format!("{first}\n").repeat(256);
        frame(&ctx, &mut app, vec![Event::Paste(full)]);
        let page = visible(&frame(&ctx, &mut app, vec![]));
        assert!(page.contains("New nodes: 256") && page.contains("import-1 · Trojan"));
        assert!(!page.contains("import-256") && page.contains("Append nodes"));
        click(&ctx, &mut app, "Cancel");
        assert!(app.share_import.is_none());
        assert_eq!(app.draft.encode()?, before);
        click(&ctx, &mut app, "Paste share links…");
        frame(&ctx, &mut app, vec![Event::Paste(second.into())]);
        click(&ctx, &mut app, "Append nodes");
        assert!(app.share_import.is_none());
        let native = app.credentials.materialize(&app.draft)?;
        assert_eq!(native["outbound"][0]["settings"]["password"], "secret-two");
        assert!(!app.draft.encode()?.contains("secret-two"));
        assert_eq!(app.message.as_deref(), Some("Imported; not saved: 1"));
        Ok(())
    }
}
