//! Offline subscription ownership and refresh. The remote downloader is not implemented.
use super::{Embrace, Ui, egui};
use embrace_model::share::{Batch, SubscriptionUpdate};

pub(super) struct Refresh {
    id: String,
    state: State,
}
enum State {
    Waiting,
    Rejected(String),
    Review(SubscriptionUpdate, u64),
}

impl Embrace {
    pub(super) fn subscriptions_page(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        ui.label(lang.text("Offline subscriptions. Paste a complete fresh list or Base64 body; no network requests are made.", "离线订阅。粘贴完整的新列表或 Base64 内容，不发起网络请求。"));
        let ready = self.restore.is_none() && self.rename.is_none() && self.share_import.is_none() && self.subscription_refresh.is_none()
            && self.node_editor.is_none() && self.group_editor.is_none() && self.endpoint_editor.is_none() && !self.policy_pending();
        if ui.add_enabled(ready, egui::Button::new(lang.text("Add subscription", "新增订阅"))).clicked() {
            match self.draft.add_subscription() {
                Ok(_) => self.changed(),
                Err(error) => self.message = Some(error),
            }
        }
        let mut refresh = None;
        let mut detach = None;
        for source in self.draft.subscriptions() {
            ui.push_id(&source.id, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.strong(&source.id);
                    ui.label(format!("{}: {}", lang.text("Nodes", "节点"), source.members.len()));
                    if ui.add_enabled(ready, egui::Button::new(lang.text("Paste update…", "粘贴更新…"))).clicked() {
                        refresh = Some(source.id.clone());
                    }
                    if ui.add_enabled(ready, egui::Button::new(lang.text("Detach (keep nodes)", "解除订阅（保留节点）"))).clicked() {
                        detach = Some(source.id.clone());
                    }
                });
            });
        }
        if let Some(id) = detach {
            match self.draft.detach_subscription(&id) {
                Ok(()) => self.changed(),
                Err(error) => self.message = Some(error),
            }
        }
        if let Some(id) = refresh {
            self.subscription_refresh = Some(Refresh { id, state: State::Waiting });
            ui.ctx().send_viewport_cmd(egui::ViewportCommand::RequestPaste);
        }
        self.draft_actions(ui);
    }

    pub(super) fn subscription_dialog(&mut self, ctx: &egui::Context) {
        let Some(refresh) = &mut self.subscription_refresh else { return };
        let lang = self.state.language;
        let paste = ctx.input_mut(|input| {
            input.raw.events.retain(|event| !matches!(event, egui::Event::Paste(_)));
            input.events.extract_if(.., |event| matches!(event, egui::Event::Paste(_))).last()
        });
        if let Some(egui::Event::Paste(text)) = paste {
            refresh.state = match Batch::parse(&text).and_then(|batch| batch.review_subscription(&self.draft, &refresh.id)) {
                Ok(plan) => State::Review(plan, ctx.cumulative_frame_nr()),
                Err(_) => State::Rejected(lang.text("Invalid update, ambiguous identity or referenced node would be removed. Existing nodes kept.", "更新无效、节点身份歧义或将移除被引用节点。原有节点已保留。").into()),
            };
            ctx.request_repaint();
        }
        let dialog = egui::Modal::new(egui::Id::unique("subscription-refresh")).show(ctx, |ui| {
            ui.set_width((ctx.content_rect().width() - 48.0).clamp(160.0, 440.0));
            ui.heading(lang.text("Review subscription update", "确认订阅更新"));
            match &refresh.state {
                State::Waiting => { ui.label(lang.text("Paste the complete subscription body.", "粘贴完整订阅内容。")); }
                State::Rejected(error) => { ui.colored_label(ui.visuals().error_fg_color, error); }
                State::Review(plan, _) => {
                    let (retained, added, removed) = plan.counts();
                    ui.label(format!("{}: {retained} · {}: {added} · {}: {removed}", lang.text("Retained", "保留"), lang.text("Added", "新增"), lang.text("Removed", "移除")));
                    ui.label(lang.text("Only this source changes. Credentials remain session-only; save manually.", "仅更新此订阅。凭据仅保留在会话中，请手动保存。"));
                }
            }
            ui.horizontal_wrapped(|ui| {
                if ui.button(lang.text("Cancel", "取消")).clicked() { ui.close(); }
                if ui.button(lang.text("Paste again", "重新粘贴")).clicked() {
                    refresh.state = State::Waiting;
                    ctx.send_viewport_cmd(egui::ViewportCommand::RequestPaste);
                    return false;
                }
                let State::Review(_, frame) = &refresh.state else { return false; };
                ui.push_id(*frame, |ui| ui.add_enabled(ctx.cumulative_frame_nr() != *frame,
                    egui::Button::new(lang.text("Apply update to draft", "更新草稿"))).clicked()).inner
            }).inner
        });
        if dialog.should_close() { self.subscription_refresh = None; }
        else if dialog.inner && let Some(Refresh { id, state: State::Review(plan, _) }) = self.subscription_refresh.take() {
            match plan.commit(&mut self.draft, &mut self.credentials) {
                Ok(()) => { self.changed(); self.message = Some(lang.text("Subscription updated; not saved.", "订阅已更新，尚未保存。").into()); }
                Err(_) => self.subscription_refresh = Some(Refresh { id, state: State::Rejected(lang.text("Workspace changed; review again.", "工作区已变更，请重新确认。").into()) }),
            }
        }
    }
}
