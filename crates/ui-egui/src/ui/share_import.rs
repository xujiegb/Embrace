//! Secret-bearing clipboard imports never use a text editor.
use super::{Embrace, Ui, egui};
use embrace_model::share::Batch;

pub(super) enum Import {
    Waiting,
    Rejected(String),
    Review(Batch),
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
        let fresh = paste.is_some();
        if let Some(egui::Event::Paste(text)) = paste {
            *import = match Batch::parse(&text) {
                Ok(batch) => Import::Review(batch),
                Err(error) => Import::Rejected(error),
            };
            ctx.request_repaint();
        }
        let dialog = egui::Modal::new(egui::Id::unique("share-import")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(160.0, 380.0));
            ui.heading(lang.text("Import share links", "导入节点链接"));
            match import {
                Import::Review(batch) => {
                    ui.label(format!("{}: {}", lang.text("New nodes", "新增节点"), batch.len()));
                    ui.label(lang.text("Append only. Credentials remain in this session. Nothing is saved or applied yet.", "仅追加节点，凭据仅保存在本次会话中，尚未保存或应用。"));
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
                matches!(import, Import::Review(_)) && ui.add_enabled(!fresh, egui::Button::new(lang.text("Append nodes", "确认追加节点"))).clicked()
            }).inner
        });
        if dialog.should_close() { self.share_import = None; }
        else if dialog.inner && let Some(Import::Review(batch)) = self.share_import.take() {
            match batch.commit(&mut self.draft, &mut self.credentials) {
                Ok(count) => { self.changed(); self.message = Some(format!("{}: {count}", lang.text("Imported; not saved", "已导入，尚未保存"))); }
                Err(error) => self.share_import = Some(Import::Rejected(error)),
            }
        }
    }
}
