use eframe::egui::{self, Align, Color32, Frame, RichText, Stroke, Ui};
use embrace_model::config::{Draft, FIELDS, Kind, Section};
use embrace_model::outbound::{Outbound, Protocol, SsMethod, Transport, TransportKind, Reality, XhttpMode, XhttpVersion, Fingerprint};
use embrace_model::credentials::SessionCredentials;
use embrace_model::endpoint::{Amnezia, Endpoint, Header, HeaderRange, Headers, Junk, Paddings, Peer};
use embrace_model::group::{Group, GroupKind};
use embrace_model::policy::PolicyPage;
use embrace_model::workspace::WorkspaceDraft;
use embrace_storage::Store;
use embrace_model::{CoreState, Language, Layout, Page, Preview, Role, SAMPLE_NODES, Theme};

mod backup;
mod rename;
mod share_import;
mod subscription;

#[derive(Default)]
pub struct Embrace {
    state: Preview,
    draft: WorkspaceDraft,
    restore: Option<backup::Restore>,
    rename: Option<rename::Rename>,
    share_import: Option<share_import::Import>,
    subscription_refresh: Option<subscription::Refresh>,
    batch_filter: Option<std::num::NonZeroU64>,
    store: Option<Store>,
    message: Option<String>,
    node_editor: Option<(bool, Outbound)>,
    node_error: Option<String>,
    endpoint_editor: Option<(bool, Endpoint)>,
    endpoint_key: Option<(String, String, Vec<Option<String>>)>,
    endpoint_error: Option<String>,
    credentials: SessionCredentials,
    credential_editor: Option<(String, String, String, String)>,
    group_editor: Option<(bool, Group)>,
    group_error: Option<String>,
    settings_section: Option<Section>,
    search: String,
    import: String,
    policy_editor: Option<(PolicyPage, String)>,
    policy_message: Option<String>,
}

fn credential_input(ui: &mut Ui, value: &mut String, limit: usize) -> egui::Id {
    let mut output = egui::TextEdit::singleline(value)
        .password(true)
        .char_limit(limit)
        .show(ui);
    // Password masking doesn't stop egui from recording plaintext undo snapshots.
    output.state.clear_undoer();
    output.state.store(ui.ctx(), output.response.id);
    output.response.id
}

impl Embrace {
    pub fn new() -> Self {
        let mut app = Self::default();
        let path = std::env::var_os("EMBRACE_STATE_PATH").map(std::path::PathBuf::from)
            .or_else(|| dirs::data_local_dir().map(|dir| dir.join("Embrace").join("drafts.redb")));
        let result = path.ok_or_else(|| "No local data directory available".to_owned())
            .and_then(|path| Store::open(&path))
            .and_then(|store| {
                let draft = store.load()?.unwrap_or_default();
                Ok((store, draft))
            });
        match result {
            Ok((store, draft)) => {
                app.store = Some(store);
                app.draft = draft;
            }
            Err(error) => app.message = Some(format!("Draft storage unavailable: {error}")),
        }
        app
    }

    fn replace_draft(&mut self, draft: WorkspaceDraft) {
        self.draft = draft;
        self.rename = None;
        self.credentials.clear();
        self.share_import = None;
        self.subscription_refresh = None;
        self.batch_filter = None;
        self.credential_editor = None;
        self.node_editor = None;
        self.endpoint_editor = None;
        self.endpoint_key = None;
        self.endpoint_error = None;
        self.group_editor = None;
        self.policy_editor = None;
        self.policy_message = None;
        self.node_error = None;
        self.group_error = None;
        self.import.clear();
    }

    fn draft_actions(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        if self.policy_pending() {
            ui.label(lang.text("Keep or reset pending policy edits before saving the workspace.", "请先提交或重置策略编辑器中的修改，再保存工作区。"));
            return;
        }
        if self.node_editor.is_some() || self.group_editor.is_some() || self.endpoint_editor.is_some() {
            ui.label(lang.text(
                "Keep or cancel pending edits in Nodes before saving or copying the workspace.",
                "请先在节点页完成或取消正在编辑的内容，再保存或复制工作区。",
            ));
            return;
        }
        if !self.draft.endpoints().is_empty() || self.draft.outbounds.entries().iter().any(|entry| entry.protocol.credential_key().is_some()) {
            ui.label(lang.text("Workspace JSON excludes credentials; it is not a startable configuration.", "工作区 JSON 不含凭据，不能直接用于启动 Core。"));
        }
        match self.draft.native_json() {
            Ok(value) => {
                ui.horizontal_wrapped(|ui| {
                    if ui.button(lang.text("Copy workspace JSON", "复制工作区 JSON")).clicked() {
                        match serde_json::to_string_pretty(&value) {
                            Ok(json) => ui.ctx().copy_text(json),
                            Err(error) => self.message = Some(error.to_string()),
                        }
                    }
                    if ui.add_enabled(self.store.is_some(), egui::Button::new(lang.text("Save draft locally", "保存本地草稿"))).clicked() {
                        if let Some(store) = &self.store {
                            self.message = Some(match store.save(&self.draft) {
                                Ok(()) => lang.text("Draft saved; not applied to Core.", "草稿已保存，未应用至 Core。").to_owned(),
                                Err(error) => format!("Save failed: {error}"),
                            });
                        }
                    }
                });
            }
            Err(error) => { ui.colored_label(ui.visuals().error_fg_color, error); }
        }
        if let Some(store) = &self.store {
            if ui
                .button(lang.text("Revert all unsaved edits", "撤销所有未保存修改"))
                .clicked()
            {
                match store.load() {
                    Ok(draft) => {
                        self.replace_draft(draft.unwrap_or_default());
                        self.message = Some(
                            lang.text("Restored local draft; session credentials cleared.", "已恢复本机草稿，已清除会话凭据。")
                                .to_owned(),
                        );
                    }
                    Err(error) => self.message = Some(error),
                }
            }
        }
        self.backup_actions(ui);
        if let Some(message) = &self.message {
            ui.label(message);
        }
    }

    fn changed(&mut self) {
        if self.store.is_some() {
            self.message = Some(self.t("Unsaved changes", "修改尚未保存").into());
        }
    }

    fn t(&self, en: &'static str, zh: &'static str) -> &'static str {
        self.state.language.text(en, zh)
    }

    fn navigate(&mut self, ui: &mut Ui, page: Page) {
        let title = page.title(Role::Client, self.state.language);
        if ui.selectable_label(self.state.page == page, title).clicked() {
            if self.state.page != page {
                self.settings_section = None;
                self.credential_editor = None;
                self.endpoint_key = None;
            }
            self.state.navigate(page);
        }
    }

    fn sidebar(&mut self, ui: &mut Ui) {
        ui.heading("Embrace");
        ui.add_space(16.0);
        for &page in Page::navigation(Role::Client) {
            self.navigate(ui, page);
        }
        ui.with_layout(egui::Layout::bottom_up(Align::LEFT), |ui| {
            self.navigate(ui, Page::Settings);
            if self.state.update_available {
                self.navigate(ui, Page::Update);
            }
            ui.separator();
        });
    }

    fn compact_nav(&mut self, ui: &mut Ui) {
        ui.horizontal(|ui| {
            egui::ComboBox::from_id_salt("compact-navigation")
                .selected_text(self.state.page.title(Role::Client, self.state.language))
                .show_ui(ui, |ui| {
                    for &page in Page::navigation(Role::Client) {
                        self.navigate(ui, page);
                    }
                });
            self.navigate(ui, Page::Settings);
            if self.state.update_available {
                self.navigate(ui, Page::Update);
            }
        });
    }

    fn control_bar(&mut self, ui: &mut Ui, compact: bool) {
        let fill = ui.visuals().faint_bg_color;
        let outline = ui.visuals().widgets.noninteractive.bg_stroke;
        ui.vertical_centered(|ui| {
            Frame::new()
                .fill(fill)
                .stroke(outline)
                .corner_radius(24)
                .inner_margin(12)
                .show(ui, |ui| {
                    ui.horizontal(|ui| {
                        let running = self.state.core == CoreState::Running;
                        let label = if running {
                            self.t("Stop", "停止")
                        } else {
                            self.t("Start", "启动")
                        };
                        let button = egui::Button::new(label).corner_radius(14);
                        let button = if running {
                            button.fill(Color32::from_rgb(51, 113, 79))
                        } else {
                            button
                        };
                        if ui.add_sized([60.0, 32.0], button).clicked() {
                            self.state.toggle_proxy();
                        }
                        ui.separator();
                        ui.vertical(|ui| {
                            let selected = self.state.node().map_or("—", |node| node.name);
                            egui::ComboBox::from_id_salt("active-outbound")
                                .width(if compact { 112.0 } else { 155.0 })
                                .selected_text(selected)
                                .show_ui(ui, |ui| {
                                    for node in SAMPLE_NODES {
                                        let selected = self.state.node().is_some_and(|n| n.tag == node.tag);
                                        if ui.selectable_label(selected, node.name).clicked() {
                                            self.state.select(node.tag);
                                        }
                                    }
                                });
                            let status = match self.state.core {
                                CoreState::Stopped => self.t("Stopped", "已停止"),
                                CoreState::Starting => self.t("Starting", "启动中"),
                                CoreState::Running => self.t("Demo running", "模拟运行中"),
                                CoreState::Stopping => self.t("Stopping", "停止中"),
                                CoreState::Failed => self.t("Failed", "失败"),
                            };
                            ui.label(RichText::new(status).small().weak());
                        });
                        if !compact {
                            ui.separator();
                            ui.vertical(|ui| {
                                ui.label(RichText::new("DL  —").small());
                                ui.label(RichText::new("UL  —").small());
                            });
                        }
                    });
                });
        });
    }

    fn log_button(&mut self, ui: &mut Ui) {
        let label = if self.state.logs_open {
            self.t("Logs  v", "日志  v")
        } else {
            self.t("Logs  ^", "日志  ^")
        };
        ui.vertical_centered(|ui| {
            if ui.add(egui::Button::new(label).corner_radius(18)).clicked() {
                self.state.logs_open = !self.state.logs_open;
            }
        });
    }

    fn logs(&self, ui: &mut Ui) {
        egui::ScrollArea::vertical().stick_to_bottom(true).show(ui, |ui| {
            ui.label(RichText::new(self.t("Preview logs only", "仅模拟日志")).weak());
            for entry in self.state.logs() {
                ui.monospace(*entry);
            }
        });
    }

    fn home(&self, ui: &mut Ui) {
        ui.label(RichText::new(self.t("UI preview · Weneed is not connected", "界面预览 · 尚未连接 Weneed")).weak());
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            for (label, value) in [
                (self.t("Download", "下载"), "—"),
                (self.t("Upload", "上传"), "—"),
                (self.t("Connections", "活跃连接"), "—"),
            ] {
                Frame::new().fill(ui.visuals().faint_bg_color)
                    .corner_radius(10).inner_margin(14).show(ui, |ui| {
                        ui.set_min_width(90.0);
                        ui.label(RichText::new(label).small().weak());
                        ui.heading(value);
                    });
            }
        });
        ui.add_space(16.0);
        ui.label(self.t("Traffic", "实时流量"));
        let (rect, _) = ui.allocate_exact_size(
            egui::vec2(ui.available_width(), 150.0), egui::Sense::hover(),
        );
        let painter = ui.painter_at(rect);
        let stroke = Stroke::new(1.0, ui.visuals().faint_bg_color);
        for part in 0..=4 {
            let y = rect.top() + rect.height() * part as f32 / 4.0;
            painter.line_segment([egui::pos2(rect.left(), y), egui::pos2(rect.right(), y)], stroke);
        }
        painter.text(rect.center(), egui::Align2::CENTER_CENTER,
            self.t("No live samples", "暂无实时数据"),
            egui::FontId::proportional(13.0), ui.visuals().weak_text_color());
    }

    fn nodes(&mut self, ui: &mut Ui) {
        self.share_actions(ui);
        ui.separator();
        self.outbound_editor(ui);
        ui.separator();
        self.endpoint_editor(ui);
        ui.separator();
        self.group_editor(ui);
        self.draft_actions(ui);
        ui.separator();
        ui.label(RichText::new(self.t("Sample nodes · not real connections", "示例节点 · 非真实连接")).weak());
        ui.add_space(8.0);
        ui.add(egui::TextEdit::singleline(&mut self.search).hint_text("Search / 搜索"));
        let query = self.search.trim().to_lowercase();
        for node in SAMPLE_NODES.iter().filter(|node| {
            node.name.to_lowercase().contains(&query) || node.protocol.to_lowercase().contains(&query)
        }) {
            let selected = self.state.node().is_some_and(|n| n.tag == node.tag);
            Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(8)
                .inner_margin(10).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        if ui.selectable_label(selected, node.name).clicked() {
                            self.state.select(node.tag);
                        }
                        ui.label(RichText::new(node.protocol).small().weak());
                        ui.label(format!("{} ms (demo)", node.latency_ms));
                    });
                });
            ui.add_space(4.0);
        }
    }

    fn optional_seconds(ui: &mut Ui, label: &str, value: &mut Option<u32>, initial: u32, min: u32) {
        let mut explicit = value.is_some();
        if ui.checkbox(&mut explicit, label).changed() {
            *value = explicit.then_some(initial);
        }
        if let Some(seconds) = value {
            ui.add(egui::DragValue::new(seconds).range(min..=u32::MAX));
        }
    }

    fn optional_text(ui: &mut Ui, label: &str, value: &mut Option<String>, initial: &str) {
        let mut explicit = value.is_some();
        if ui.checkbox(&mut explicit, label).changed() {
            *value = explicit.then(|| initial.to_owned());
        }
        if let Some(text) = value {
            ui.text_edit_singleline(text);
        }
    }

    fn outbound_editor(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        let can_rename = self.can_rename();
        ui.label(RichText::new(lang.text("Local outbound drafts", "本地出站草稿")).strong());
        ui.label(RichText::new(lang.text("Basic protocol profiles; not connected.", "基础协议出站草稿，尚未接入 Core。")).weak());
        ui.label(lang.text("Credentials are session-only, excluded from saved drafts and clipboard exports.", "凭据仅在本次会话有效，不写入草稿或剪贴板导出。"));
        if self.node_editor.is_none() && ui.button(lang.text("Add outbound", "新增出站")).clicked() {
            self.credential_editor = None;
            self.batch_filter = None;
            self.node_editor = Some((false, Outbound::default()));
            self.node_error = None;
        }
        let mut edit = None;
        let mut remove = None;
        let mut credential_tag = None;
        let mut clear_tag = None;
        let rows = self.draft.outbounds.entries();
        if let Some(id) = self.batch_filter
            && (!rows.iter().any(|row| row.import_batch == Some(id))
                || ui.button(lang.text("Show all outbounds", "显示全部出站")).clicked()) {
            self.batch_filter = None;
        }
        let filter = self.batch_filter;
        for entry in rows.iter().filter(|row| filter.is_none() || row.import_batch == filter) {
            let owner = self.draft.subscription_owner(&entry.tag);
            ui.push_id(&entry.tag, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(if entry.name.is_empty() { &entry.tag } else { &entry.name });
                    ui.label(RichText::new(format!("{} · {}", entry.tag, entry.protocol.label())).weak());
                    if let Some(id) = entry.import_batch {
                        let selected = filter == Some(id);
                        if ui.selectable_label(selected, format!("{} #{id}", lang.text("Batch", "导入批次")))
                            .on_hover_text(lang.text("Toggle batch filter", "切换批次筛选")).clicked() {
                            self.batch_filter = (!selected).then_some(id);
                        }
                    }
                    if entry.protocol.credential_key().is_some() {
                        ui.label(if self.credentials.ready(entry) { lang.text("Session credential set", "会话凭据已设置") } else { lang.text("Credential missing", "缺少凭据") });
                        if self.node_editor.is_none() && ui.button(lang.text("Set credential", "设置凭据")).clicked() {
                            credential_tag = Some(entry.tag.clone());
                        }
                        if self.credentials.ready(entry) && ui.button(lang.text("Clear credential", "清除凭据")).clicked() {
                            clear_tag = Some(entry.tag.clone());
                        }
                    }
                    if let Some(owner) = owner { ui.label(owner); }
                    if self.node_editor.is_none() && ui.add_enabled(owner.is_none(), egui::Button::new(lang.text("Edit", "编辑"))).clicked() {
                        edit = Some(entry.clone());
                    }
                    if rename::rename_button(ui, lang.text("Rename outbound tag…", "重命名出站标签…"), can_rename && owner.is_none(), lang) {
                        self.rename = Some(rename::Rename::new(&entry.tag, true));
                    }
                    if self.node_editor.is_none() && ui.add_enabled(owner.is_none(), egui::Button::new(lang.text("Remove from draft", "从草稿移除"))).clicked() {
                        remove = Some(entry.tag.clone());
                    }
                });
            });
        }
        if let Some(tag) = clear_tag {
            self.credentials.remove(&tag);
            self.credential_editor = None;
        }
        if let Some(tag) = credential_tag {
            self.credential_editor = Some((tag, String::new(), String::new(), String::new()));
            self.node_error = None;
        }
        if let Some(entry) = edit {
            self.credential_editor = None;
            self.node_editor = Some((true, entry));
            self.node_error = None;
        }
        if let Some(tag) = remove {
            self.node_error = self.draft.remove_outbound(&tag).err();
            if self.node_error.is_none() {
                self.credentials.remove(&tag);
                self.credential_editor = None;
                self.changed();
            }
        }
        if let Some((editing, entry)) = &mut self.node_editor {
            ui.label("Tag");
            ui.add_enabled(!*editing, egui::TextEdit::singleline(&mut entry.tag));
            ui.label(lang.text("Name", "名称"));
            ui.text_edit_singleline(&mut entry.name);
            let before = entry.protocol;
            egui::ComboBox::from_id_salt("protocol").selected_text(entry.protocol.label()).show_ui(ui, |ui| {
                for protocol in Protocol::ALL {
                    ui.selectable_value(&mut entry.protocol, protocol, protocol.label());
                }
            });
            if before != entry.protocol && entry.protocol == Protocol::Direct {
                entry.address.clear();
                entry.port.clear();
            }
            if entry.protocol != Protocol::Shadowsocks {
                entry.ss_method = None;
            }
            if !entry.protocol.supports_transport() {
                entry.transport = None;
            }
            if !entry.protocol.supports_reality() { entry.reality = None; }
            if !entry.protocol.supports_vision() { entry.vision = false; }
            if !entry.protocol.supports_xhttp() && entry.transport.as_ref().is_some_and(|t| t.kind == TransportKind::Xhttp) {
                entry.transport = None;
            }
            if !entry.protocol.supports_optional_tls() { entry.tls_wrap = false; }
            if !entry.uses_tls() {
                entry.server_name.clear();
                entry.fingerprint = None;
            }
            if entry.protocol != Protocol::Direct {
                ui.label(lang.text("Server", "服务器"));
                ui.text_edit_singleline(&mut entry.address);
                ui.label(lang.text("Port", "端口"));
                ui.text_edit_singleline(&mut entry.port);
                if entry.protocol == Protocol::Shadowsocks {
                    ui.label(lang.text("AEAD method", "AEAD 加密算法"));
                    egui::ComboBox::from_id_salt("ss-method").selected_text(entry.ss_method.map_or(lang.text("Choose method", "选择算法"), SsMethod::name)).show_ui(ui, |ui| {
                        for method in SsMethod::ALL {
                            ui.selectable_value(&mut entry.ss_method, Some(method), method.name());
                        }
                    });
                }
                if entry.protocol.supports_reality() {
                    let mut reality = entry.reality.is_some();
                    if ui.checkbox(&mut reality, "REALITY").changed() {
                        entry.reality = reality.then(Reality::default);
                    }
                    if let Some(reality) = &mut entry.reality {
                        ui.label(lang.text("Public key (base64url)", "公钥（base64url）"));
                        ui.text_edit_singleline(&mut reality.public_key);
                        ui.label(lang.text("Short ID is entered with session credentials.", "短 ID 与会话凭据一起输入。"));
                    }
                }
                if entry.protocol.supports_vision() {
                    ui.checkbox(&mut entry.vision, "Vision");
                    if entry.vision { ui.label(lang.text("Vision requires plain TCP and TLS 1.3 or REALITY.", "Vision 要求纯 TCP 与 TLS 1.3 或 REALITY。")); }
                }
                if entry.protocol.supports_optional_tls() {
                    if ui.checkbox(&mut entry.tls_wrap, lang.text("TLS wrapping", "TLS 安全层")).changed() && !entry.tls_wrap {
                        entry.server_name.clear();
                        entry.fingerprint = None;
                    }
                }
                if entry.uses_tls() {
                    ui.label(if entry.reality.is_some() { lang.text("REALITY server name (required)", "REALITY 服务端域名（必填）") } else { lang.text("TLS server name (optional)", "TLS 服务端名称（可选）") });
                    ui.text_edit_singleline(&mut entry.server_name);
                    if entry.reality.is_none() { ui.label(lang.text("Certificate verification is required.", "强制校验证书。")); }
                    ui.label(lang.text("TLS fingerprint", "TLS 指纹"));
                    egui::ComboBox::from_id_salt("fingerprint").selected_text(entry.fingerprint.map_or(lang.text("Inherit", "继承"), Fingerprint::name)).show_ui(ui, |ui| {
                        ui.selectable_value(&mut entry.fingerprint, None, lang.text("Inherit", "继承"));
                        for fingerprint in Fingerprint::ALL { ui.selectable_value(&mut entry.fingerprint, Some(fingerprint), fingerprint.name()); }
                    });
                }
            }
            if entry.protocol.supports_transport() {
                ui.separator();
                ui.label(lang.text("Transport", "传输层"));
                let mut explicit = entry.transport.is_some();
                if ui.checkbox(&mut explicit, lang.text("Override transport (default TCP)", "显式传输层（默认 TCP）")).changed() {
                    entry.transport = explicit.then(Transport::default);
                }
                if let Some(transport) = &mut entry.transport {
                    let previous = transport.kind;
                    egui::ComboBox::from_id_salt("transport-kind").selected_text(transport.kind.name()).show_ui(ui, |ui| {
                        for kind in TransportKind::ALL {
                            if kind != TransportKind::Xhttp || entry.protocol.supports_xhttp() {
                                ui.selectable_value(&mut transport.kind, kind, kind.name());
                            }
                        }
                    });
                    if previous != transport.kind {
                        *transport = Transport { kind: transport.kind, ..Default::default() };
                    }
                    match transport.kind {
                        TransportKind::Tcp => {}
                        TransportKind::Mkcp => { ui.label(lang.text("Core defaults; advanced packet options are not editable yet.", "使用 Core 默认值，暂不编辑高级包参数。")); }
                        TransportKind::Quic => {
                            ui.label(lang.text("Requires TLS 1.3; no REALITY.", "需要 TLS 1.3，不支持 REALITY。"));
                            Self::optional_seconds(ui, lang.text("Keep-alive (seconds; 0 disables)", "保活（秒；0 关闭）"), &mut transport.quic_keep_alive_secs, 15, 0);
                            Self::optional_seconds(ui, lang.text("Idle timeout (seconds)", "空闲超时（秒）"), &mut transport.quic_idle_timeout_secs, 30, 1);
                        }
                        TransportKind::Ws | TransportKind::Httpupgrade | TransportKind::Xhttp => {
                            Self::optional_text(ui, lang.text("Path (default /)", "路径（默认 /）"), &mut transport.path, "/");
                            Self::optional_text(ui, lang.text("Host override", "覆盖 Host"), &mut transport.host, "");
                            if transport.kind == TransportKind::Xhttp {
                                ui.label("XHTTP mode");
                                egui::ComboBox::from_id_salt("xhttp-mode").selected_text(transport.xhttp_mode.map_or("Default (auto)", XhttpMode::name)).show_ui(ui, |ui| {
                                    ui.selectable_value(&mut transport.xhttp_mode, None, "Default (auto)");
                                    for mode in XhttpMode::ALL { ui.selectable_value(&mut transport.xhttp_mode, Some(mode), mode.name()); }
                                });
                                ui.label("HTTP version");
                                egui::ComboBox::from_id_salt("xhttp-version").selected_text(transport.xhttp_version.map_or("Default (auto)", XhttpVersion::name)).show_ui(ui, |ui| {
                                    ui.selectable_value(&mut transport.xhttp_version, None, "Default (auto)");
                                    for version in XhttpVersion::ALL { ui.selectable_value(&mut transport.xhttp_version, Some(version), version.name()); }
                                });
                            }
                        }
                        TransportKind::Grpc => {
                            Self::optional_text(ui, lang.text("Service name (default GunService)", "服务名（默认 GunService）"), &mut transport.service_name, "GunService");
                            Self::optional_text(ui, lang.text("Authority override", "覆盖 Authority"), &mut transport.host, "");
                        }
                    }
                }
            }
            let mut commit = false;
            let mut cancel = false;
            ui.horizontal(|ui| {
                commit = ui.button(lang.text("Keep in draft", "加入草稿")).clicked();
                cancel = ui.button(lang.text("Cancel", "取消")).clicked();
            });
            if commit {
                match self.draft.save_outbound(*editing, entry.clone()) {
                    Ok(()) => {
                        self.credentials.remove(&entry.tag);
                        self.node_editor = None;
                        self.changed();
                        self.node_error = None;
                    }
                    Err(error) => self.node_error = Some(error.to_owned()),
                }
            } else if cancel {
                self.node_editor = None;
                self.node_error = None;
            }
        }
        if let Some((tag, input, password, short_id)) = &mut self.credential_editor {
            let mut close = false;
            if let Some(entry) = self.draft.outbounds.entries().iter().find(|entry| entry.tag == *tag) {
                ui.push_id(("session-secret", tag.as_str()), |ui| {
                    ui.label(format!("{}: {}", lang.text("Session credential", "会话凭据"), tag));
                    ui.label(if entry.protocol.credential_key() == Some("uuid") { "UUID" } else { lang.text("Password", "密码") });
                    if entry.ss_method.is_some_and(|method| method.key_bytes().is_some()) {
                        ui.label(lang.text("SS-2022: standard Base64 keys; AES allows colon-separated key chains.", "SS-2022：标准 Base64 密钥；AES 支持冒号分隔键链。"));
                    }
                    credential_input(ui, input, 4096);
                    if entry.protocol == Protocol::Tuic {
                        ui.label(lang.text("Optional password (empty is valid)", "可选密码（允许为空）"));
                        credential_input(ui, password, 4096);
                    }
                    if entry.reality.is_some() {
                        ui.label(lang.text("REALITY short ID (optional)", "REALITY 短 ID（可选）"));
                        credential_input(ui, short_id, 16);
                    }
                    ui.horizontal(|ui| {
                        if ui.button(lang.text("Keep for this session", "仅本次会话保存")).clicked() {
                            let secondary = (entry.protocol == Protocol::Tuic).then(|| std::mem::take(password));
                            let id = (entry.reality.is_some() && !short_id.is_empty()).then(|| std::mem::take(short_id));
                            match self.credentials.set_with_options(entry, std::mem::take(input), secondary, id) {
                                Ok(()) => { self.node_error = None; close = true; }
                                Err(error) => self.node_error = Some(error.to_owned()),
                            }
                        }
                        if ui.button(lang.text("Cancel", "取消")).clicked() {
                            close = true;
                        }
                    });
                });
            } else {
                close = true;
            }
            if close { self.credential_editor = None; }
        }
        if let Some(error) = &self.node_error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
    }

    fn cidr_list(ui: &mut Ui, values: &mut Vec<String>, lang: Language) {
        let mut remove = None;
        for (index, value) in values.iter_mut().enumerate() {
            ui.push_id(index, |ui| {
                ui.horizontal(|ui| {
                    ui.text_edit_singleline(value);
                    if ui.button("−").clicked() { remove = Some(index); }
                });
            });
        }
        if let Some(index) = remove { values.remove(index); }
        if ui.button(lang.text("Add CIDR", "添加 CIDR")).clicked() { values.push(String::new()); }
    }

    fn amnezia_editor(ui: &mut Ui, value: &mut Option<Amnezia>, lang: Language) {
        ui.separator();
        let mut enabled = value.is_some();
        if ui.checkbox(&mut enabled, "AmneziaWG").changed() { *value = enabled.then(Amnezia::default); }
        let Some(awg) = value else { return };
        ui.label(lang.text("Basic parameters; advanced fields are not yet supported.", "基础参数；暂不支持高级字段。"));
        let mut junk = awg.junk.is_some();
        if ui.checkbox(&mut junk, "Jc / Jmin / Jmax").changed() {
            awg.junk = junk.then(Junk::default);
        }
        if let Some(junk) = &mut awg.junk {
            ui.add(egui::DragValue::new(&mut junk.count).range(0..=128).prefix("Jc "));
            ui.add(egui::DragValue::new(&mut junk.min_bytes).prefix("Jmin "));
            ui.add(egui::DragValue::new(&mut junk.max_bytes).prefix("Jmax "));
        }
        let mut paddings = awg.paddings.is_some();
        if ui.checkbox(&mut paddings, "S1–S4").changed() { awg.paddings = paddings.then(Paddings::default); }
        if let Some(p) = &mut awg.paddings {
            for (label, field) in [("S1", &mut p.init_bytes), ("S2", &mut p.response_bytes), ("S3", &mut p.cookie_bytes), ("S4", &mut p.transport_bytes)] {
                let mut explicit = field.is_some();
                if ui.checkbox(&mut explicit, label).changed() { *field = explicit.then_some(0); }
                if let Some(bytes) = field { ui.add(egui::DragValue::new(bytes)); }
            }
        }
        let mut headers = awg.headers.is_some();
        if ui.checkbox(&mut headers, "H1–H4").changed() { awg.headers = headers.then(Headers::default); }
        if let Some(h) = &mut awg.headers {
            for (index, field) in [&mut h.init, &mut h.response, &mut h.cookie, &mut h.transport].into_iter().enumerate() {
                ui.push_id(("awg-header", index), |ui| {
                    let mut explicit = field.is_some();
                    if ui.checkbox(&mut explicit, format!("H{}", index + 1)).changed() {
                        *field = explicit.then_some(Header::Single(index as u32 + 1));
                    }
                    if let Some(header) = field {
                        let mut range = matches!(header, Header::Range(_));
                        if ui.checkbox(&mut range, lang.text("Range", "区间")).changed() {
                            *header = match *header {
                                Header::Single(n) => Header::Range(HeaderRange { min: n, max: n }),
                                Header::Range(r) => Header::Single(r.min),
                            };
                        }
                        match header {
                            Header::Single(n) => { ui.add(egui::DragValue::new(n)); }
                            Header::Range(r) => {
                                ui.add(egui::DragValue::new(&mut r.min).prefix("Min "));
                                ui.add(egui::DragValue::new(&mut r.max).prefix("Max "));
                            }
                        }
                    }
                });
            }
        }
    }

    fn endpoint_editor(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        ui.label(RichText::new(lang.text("WireGuard / WARP / AmneziaWG endpoints", "WireGuard / WARP / AmneziaWG 对等端点")).strong());
        ui.label(lang.text("Client subset; private keys and PSKs are session-only. No live tunnel.", "仅客户端配置子集，私钥与预共享密钥仅在会话中保存，尚未建立隧道。"));
        if self.endpoint_editor.is_none() && ui.button(lang.text("Add endpoint", "新增端点")).clicked() {
            self.endpoint_key = None;
            self.endpoint_editor = Some((false, Endpoint::default()));
            self.endpoint_error = None;
        }
        let mut edit = None;
        let mut remove = None;
        let mut key = None;
        let mut clear = None;
        for endpoint in self.draft.endpoints() {
            ui.push_id(("endpoint", &endpoint.tag), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(if endpoint.name.is_empty() { &endpoint.tag } else { &endpoint.name });
                    ui.label(if self.credentials.endpoint_ready(endpoint) { lang.text("Credentials set", "已设置凭据") } else { lang.text("Credentials missing", "缺少凭据") });
                    if self.endpoint_editor.is_none() {
                        if ui.button(lang.text("Edit", "编辑")).clicked() { edit = Some(endpoint.clone()); }
                        if ui.button(lang.text("Remove", "移除")).clicked() { remove = Some(endpoint.tag.clone()); }
                        if ui.button(lang.text("Set credentials", "设置凭据")).clicked() { key = Some(endpoint.tag.clone()); }
                        if ui.button(lang.text("Clear credentials", "清除凭据")).clicked() { clear = Some(endpoint.tag.clone()); }
                    }
                });
            });
        }
        if let Some(tag) = clear {
            self.credentials.remove(&tag);
            self.endpoint_key = None;
        }
        if let Some(tag) = key
            && let Some(endpoint) = self.draft.endpoints().iter().find(|endpoint| endpoint.tag == tag) {
            let psks = endpoint.peers.iter().map(|peer| peer.requires_psk.then(String::new)).collect();
            self.endpoint_key = Some((tag, String::new(), psks));
        }
        if let Some(endpoint) = edit {
            self.endpoint_editor = Some((true, endpoint));
            self.endpoint_key = None;
        }
        if let Some(tag) = remove {
            match self.draft.remove_endpoint(&tag) {
                Ok(()) => { self.credentials.remove(&tag); self.endpoint_key = None; self.changed(); self.endpoint_error = None; }
                Err(error) => self.endpoint_error = Some(error),
            }
        }
        if let Some((editing, endpoint)) = &mut self.endpoint_editor {
            ui.push_id("endpoint-editor", |ui| {
                ui.label("Tag");
                ui.add_enabled(!*editing, egui::TextEdit::singleline(&mut endpoint.tag));
                ui.label(lang.text("Name", "名称"));
                ui.text_edit_singleline(&mut endpoint.name);
                ui.label(lang.text("Tunnel addresses", "隧道地址"));
                ui.push_id("addresses", |ui| Self::cidr_list(ui, &mut endpoint.addresses, lang));
                let mut mtu = endpoint.mtu.is_some();
                if ui.checkbox(&mut mtu, "MTU").changed() { endpoint.mtu = mtu.then_some(1408); }
                if let Some(value) = &mut endpoint.mtu { ui.add(egui::DragValue::new(value).range(576..=65535)); }
                let mut remove = None;
                for (index, peer) in endpoint.peers.iter_mut().enumerate() {
                    ui.push_id(("peer", index), |ui| {
                        ui.separator();
                        ui.label(format!("Peer {}", index + 1));
                        ui.label(lang.text("Public key", "公钥"));
                        ui.text_edit_singleline(&mut peer.public_key);
                        ui.label(lang.text("Host", "主机"));
                        ui.text_edit_singleline(&mut peer.address);
                        ui.label(lang.text("Port", "端口"));
                        ui.add(egui::DragValue::new(&mut peer.port).range(1..=65535));
                        ui.checkbox(&mut peer.requires_psk, lang.text("Require preshared key (session only)", "需要预共享密钥（仅会话）"));
                        ui.label("Allowed IPs");
                        Self::cidr_list(ui, &mut peer.allowed_ips, lang);
                        let mut keepalive = peer.keepalive.is_some();
                        if ui.checkbox(&mut keepalive, "Keepalive (s)").changed() { peer.keepalive = keepalive.then_some(25); }
                        if let Some(seconds) = &mut peer.keepalive { ui.add(egui::DragValue::new(seconds)); }
                        let mut warp = peer.reserved.is_some();
                        if ui.checkbox(&mut warp, "WARP reserved").changed() { peer.reserved = warp.then_some([0; 3]); }
                        if let Some(bytes) = &mut peer.reserved {
                            ui.horizontal(|ui| { for byte in bytes { ui.add(egui::DragValue::new(byte)); } });
                        }
                        if ui.button(lang.text("Remove peer", "移除对等节点")).clicked() { remove = Some(index); }
                    });
                }
                if let Some(index) = remove { endpoint.peers.remove(index); }
                if ui.button(lang.text("Add peer", "新增对等节点")).clicked() {
                    endpoint.peers.push(Peer { port: 51820, ..Default::default() });
                }
                Self::amnezia_editor(ui, &mut endpoint.amnezia, lang);
            });
            if ui.button(lang.text("Keep in draft", "加入草稿")).clicked() {
                match self.draft.save_endpoint(*editing, endpoint.clone()) {
                    Ok(()) => { self.credentials.remove(&endpoint.tag); self.endpoint_editor = None; self.endpoint_error = None; self.changed(); }
                    Err(error) => self.endpoint_error = Some(error),
                }
            } else if ui.button(lang.text("Cancel", "取消")).clicked() { self.endpoint_editor = None; }
        }
        if let Some((tag, input, psks)) = &mut self.endpoint_key {
            let mut close = false;
            if let Some(endpoint) = self.draft.endpoints().iter().find(|endpoint| endpoint.tag == *tag) {
                ui.push_id(("endpoint-key", tag.as_str()), |ui| {
                    ui.label(lang.text("Session private key", "会话私钥"));
                    credential_input(ui, input, 64);
                    for (index, psk) in psks.iter_mut().enumerate() {
                        if let Some(psk) = psk {
                            ui.push_id(index, |ui| {
                                ui.label(format!("Peer {} PSK", index + 1));
                                credential_input(ui, psk, 64);
                            });
                        }
                    }
                    if ui.button(lang.text("Keep for this session", "仅本次会话保存")).clicked() {
                        match self.credentials.set_endpoint_with_psks(endpoint, std::mem::take(input), psks.iter_mut().map(|psk| psk.as_mut().map(std::mem::take)).collect()) {
                            Ok(()) => { close = true; self.endpoint_error = None; }
                            Err(error) => self.endpoint_error = Some(error.into()),
                        }
                    }
                    if ui.button(lang.text("Cancel", "取消")).clicked() { close = true; }
                });
            } else { close = true; }
            if close { self.endpoint_key = None; }
        }
        if let Some(error) = &self.endpoint_error { ui.colored_label(ui.visuals().error_fg_color, error); }
    }

    fn group_editor(&mut self, ui: &mut Ui) {
        let lang = self.state.language;
        let can_rename = self.can_rename();
        ui.label(RichText::new(lang.text("Strategy groups", "策略组")).strong());
        ui.label(RichText::new(lang.text("Member order is significant. Health checks are handled by Weneed.", "成员顺序影响策略，健康检查由 Weneed 执行。")).weak());
        if self.group_editor.is_none() && ui.button(lang.text("Add group", "新增策略组")).clicked() {
            self.group_editor = Some((false, Group::default()));
            self.group_error = None;
        }
        let mut edit = None;
        let mut remove = None;
        for group in self.draft.groups() {
            ui.push_id(("group", &group.tag), |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(if group.name.is_empty() { &group.tag } else { &group.name });
                    ui.label(RichText::new(format!("{} · {}", group.tag, group.kind.native_name())).weak());
                    if self.group_editor.is_none() && ui.button(lang.text("Edit", "编辑")).clicked() {
                        edit = Some(group.clone());
                    }
                    if rename::rename_button(ui, lang.text("Rename group tag…", "重命名策略组标签…"), can_rename, lang) {
                        self.rename = Some(rename::Rename::new(&group.tag, false));
                    }
                    if self.group_editor.is_none() && ui.button(lang.text("Remove from draft", "从草稿移除")).clicked() {
                        remove = Some(group.tag.clone());
                    }
                });
                ui.label(group.members.join(" → "));
            });
        }
        if let Some(group) = edit {
            self.group_editor = Some((true, group));
            self.group_error = None;
        }
        if let Some(tag) = remove {
            self.group_error = self.draft.remove_group(&tag).err();
            if self.group_error.is_none() { self.changed(); }
        }
        if let Some((editing, group)) = &mut self.group_editor {
            ui.push_id("group-editor", |ui| {
                ui.label("Tag");
                ui.add_enabled(!*editing, egui::TextEdit::singleline(&mut group.tag));
                ui.label(lang.text("Name", "名称"));
                ui.text_edit_singleline(&mut group.name);
                egui::ComboBox::from_id_salt("kind").selected_text(group.kind.native_name()).show_ui(ui, |ui| {
                    for kind in GroupKind::ALL {
                        ui.selectable_value(&mut group.kind, kind, kind.native_name());
                    }
                });
                if group.kind != GroupKind::Selector {
                    group.default_member = None;
                }
                ui.label(lang.text("Available members", "可用成员"));
                let candidates = self.draft.outbounds.entries().iter().map(|node| &node.tag)
                    .chain(self.draft.groups().iter().map(|other| &other.tag))
                    .chain(self.draft.endpoints().iter().map(|endpoint| &endpoint.tag));
                for tag in candidates {
                    if tag == &group.tag {
                        continue;
                    }
                    let mut included = group.members.contains(tag);
                    if ui.checkbox(&mut included, tag.as_str()).changed() {
                        if included {
                            group.members.push(tag.clone());
                        } else {
                            group.members.retain(|member| member != tag);
                            if group.default_member.as_ref() == Some(tag) {
                                group.default_member = None;
                            }
                        }
                    }
                }
                ui.label(lang.text("Member order", "成员顺序"));
                let mut swap = None;
                for (index, member) in group.members.iter().enumerate() {
                    ui.push_id(index, |ui| {
                        ui.horizontal(|ui| {
                            ui.label(member);
                            if ui.add_enabled(index > 0, egui::Button::new("↑")).clicked() {
                                swap = Some((index, index - 1));
                            }
                            if ui.add_enabled(index + 1 < group.members.len(), egui::Button::new("↓")).clicked() {
                                swap = Some((index, index + 1));
                            }
                        });
                    });
                }
                if let Some((a, b)) = swap {
                    group.members.swap(a, b);
                }
                if group.kind == GroupKind::Selector {
                    ui.label(lang.text("Default member", "默认成员"));
                    egui::ComboBox::from_id_salt("default-member").selected_text(group.default_member.as_deref().unwrap_or("Auto"))
                        .show_ui(ui, |ui| {
                            ui.selectable_value(&mut group.default_member, None, lang.text("First member", "首个成员"));
                            for member in &group.members {
                                ui.selectable_value(&mut group.default_member, Some(member.clone()), member);
                            }
                        });
                }
            });
            let mut commit = false;
            let mut cancel = false;
            ui.horizontal(|ui| {
                commit = ui.button(lang.text("Keep in draft", "加入草稿")).clicked();
                cancel = ui.button(lang.text("Cancel", "取消")).clicked();
            });
            if commit {
                match self.draft.save_group(*editing, group.clone()) {
                    Ok(()) => {
                        self.group_editor = None;
                        self.changed();
                        self.group_error = None;
                    }
                    Err(error) => self.group_error = Some(error),
                }
            } else if cancel {
                self.group_editor = None;
                self.group_error = None;
            }
        }
        if let Some(error) = &self.group_error {
            ui.colored_label(ui.visuals().error_fg_color, error);
        }
    }

    fn settings(&mut self, ui: &mut Ui) {
        if let Some(section) = self.settings_section {
            self.config_section(ui, section);
            return;
        }
        ui.label(RichText::new(self.t("Appearance", "外观")).strong());
        ui.add_space(4.0);
        Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(10)
            .inner_margin(14).show(ui, |ui| {
                ui.horizontal_wrapped(|ui| {
                    ui.label(self.t("Language", "语言"));
                    ui.selectable_value(&mut self.state.language, Language::English, "English");
                    ui.selectable_value(&mut self.state.language, Language::Chinese, "简体中文");
                });
                ui.separator();
                let old = self.state.theme;
                ui.horizontal_wrapped(|ui| {
                    ui.label(self.t("Theme", "主题"));
                    let light = self.t("Light", "浅色");
                    let dark = self.t("Dark", "深色");
                    ui.selectable_value(&mut self.state.theme, Theme::Light, light);
                    ui.selectable_value(&mut self.state.theme, Theme::Dark, dark);
                });
                if old != self.state.theme {
                    ui.ctx().set_visuals(match self.state.theme {
                        Theme::Light => egui::Visuals::light(),
                        Theme::Dark => egui::Visuals::dark(),
                    });
                }
                ui.separator();
                let tv = self.t("TV layout preview", "电视布局预览");
                ui.checkbox(&mut self.state.television, tv);
                let update = self.t("Show sample update notice", "显示模拟更新提示");
                ui.checkbox(&mut self.state.update_available, update);
            });
        ui.add_space(16.0);
        ui.label(RichText::new(self.t("Weneed configuration", "Weneed 配置")).strong());
        Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(10)
            .inner_margin(12).show(ui, |ui| {
                for section in Section::ALL {
                    if ui.button(section.title(self.state.language)).clicked() {
                        self.settings_section = Some(section);
                    }
                }
            });
        ui.add_space(16.0);
        ui.label(RichText::new(self.t("About", "关于")).strong());
        ui.label("Embrace 0.1.0 · BSD-3-Clause");
        ui.label("Weneed Core · Native JSON v1.0");
        ui.label(RichText::new(self.t("Appearance settings are not persisted yet.", "外观设置尚未持久化。")).weak());
        self.draft_actions(ui);
    }

    fn config_section(&mut self, ui: &mut Ui, section: Section) {
        if ui.button(self.t("‹ Back", "‹ 返回")).clicked() {
            self.settings_section = None;
            return;
        }
        ui.heading(section.title(self.state.language));
        ui.label(RichText::new(self.t("Configuration fragment only; not applied to Weneed.", "仅配置草稿片段，未应用至 Weneed。")).weak());
        let lang = self.state.language;
        for &field in FIELDS.iter().filter(|field| field.section == section) {
            ui.push_id(field.path, |ui| {
                Frame::new().fill(ui.visuals().faint_bg_color).corner_radius(8)
                    .inner_margin(10).show(ui, |ui| {
                        ui.label(field.label(lang));
                        ui.label(RichText::new(field.path).small().weak());
                        let mut explicit = self.draft.general.get(field).is_some();
                        if ui.checkbox(&mut explicit, lang.text("Override default", "覆盖默认值")).changed() {
                            self.changed();
                            self.draft.general.set(field, explicit.then(|| field.default.to_owned()));
                        }
                        if let Some(raw) = self.draft.general.get(field) {
                            let mut value = raw.to_owned();
                            match field.kind {
                                Kind::Boolean => {
                                    let mut enabled = value == "true";
                                    if ui.checkbox(&mut enabled, lang.text("Enabled", "启用")).changed() {
                                        value = enabled.to_string();
                                    }
                                }
                                Kind::Choice(options) => {
                                    egui::ComboBox::from_id_salt("value").selected_text(&value)
                                        .show_ui(ui, |ui| {
                                            for &option in options {
                                                ui.selectable_value(&mut value, option.to_owned(), option);
                                            }
                                        });
                                }
                                Kind::Integer { .. } => {
                                    ui.text_edit_singleline(&mut value);
                                }
                            }
                            if self.draft.general.get(field) != Some(value.as_str()) {
                                self.changed();
                                self.draft.general.set(field, Some(value));
                            }
                        } else {
                            ui.label(RichText::new(format!("{}: {}", lang.text("Default", "默认"), field.default)).weak());
                        }
                    });
            });
        }
        ui.separator();
        ui.collapsing(lang.text("Import settings fragment", "导入设置片段"), |ui| {
            ui.label(lang.text("Replace connection, logging and statistics settings only. Outbounds and groups stay unchanged. Full Core files are not supported.", "仅替换连接、日志与统计设置，出站和策略组保持不变。不支持完整 Core 配置。"));
            ui.add(egui::TextEdit::multiline(&mut self.import).code_editor().desired_width(f32::INFINITY).char_limit(65536));
            if !self.import.trim().is_empty() {
                match Draft::from_fragment(&self.import) {
                    Ok(draft) => {
                        if ui.button(lang.text("Replace settings", "替换设置")).clicked() {
                            self.draft.general = draft;
                            self.import.clear();
                            self.changed();
                        }
                    }
                    Err(error) => { ui.colored_label(ui.visuals().error_fg_color, error); }
                }
            }
        });
        if ui
            .button(lang.text("Reset all general settings", "重置所有常规设置"))
            .clicked()
        {
            self.draft.general = Draft::default();
            self.changed();
        }
        ui.label(lang.text("Settings fragment", "设置片段"));
        match self.draft.general.json() {
            Ok(value) => {
                let json = format!("{value:#}");
                if ui
                    .button(lang.text("Copy settings only", "仅复制设置"))
                    .clicked()
                {
                    ui.ctx().copy_text(json.clone());
                }
                ui.monospace(json);
            }
            Err(error) => {
                ui.colored_label(ui.visuals().error_fg_color, error);
            }
        }
        ui.label(
            RichText::new(self.t(
                "Core validation is still required.",
                "仍须由 Core 进行完整校验。",
            ))
            .weak(),
        );
        self.draft_actions(ui);
    }

    fn policy_pending(&self) -> bool {
        self.policy_editor.as_ref().is_some_and(|(page, text)| {
            self.draft.policy_json(*page).ok().as_deref() != Some(text.as_str())
        })
    }

    fn policy_page(&mut self, ui: &mut Ui, section: PolicyPage) {
        let lang = self.state.language;
        let bundle = self.policy_editor.as_ref().is_some_and(|(page, _)| *page == PolicyPage::Bundle);
        let mut page = if bundle { PolicyPage::Bundle } else { section };
        let pending = self.policy_pending();
        ui.label(RichText::new(lang.text(
            "Native JSON draft editor. Only a small supported subset is accepted; no Core validation or network changes.",
            "原生 JSON 草稿编辑器。仅接受已支持的部分字段，不执行 Core 校验或网络变更。",
        )).weak());
        if self.policy_editor.as_ref().is_some_and(|(current, _)| *current != page) && pending {
            ui.label(lang.text(
                "Another policy section has uncommitted changes. Return to it or discard its edits.",
                "另一个策略编辑器有未提交的修改。请返回该编辑器，或放弃其中的修改。",
            ));
            if ui.button(lang.text("Discard previous editor and open this section", "放弃上个编辑器并打开此项")).clicked() {
                self.policy_editor = None;
                self.policy_message = None;
            }
            return;
        }
        let switch_label = if bundle {
            lang.text("Edit this section only", "仅编辑此部分")
        } else {
            lang.text("Edit DNS, routing and rule sets together", "一起编辑 DNS、路由和规则集")
        };
        if ui.add_enabled(!pending, egui::Button::new(switch_label)).clicked() {
            page = if bundle { section } else { PolicyPage::Bundle };
            self.policy_message = None;
        }
        ui.label(page.key());
        if page == PolicyPage::Bundle {
            ui.label(lang.text(
                "Replace all three policy sections together. Omitted sections are cleared; general settings, outbounds and groups stay unchanged.",
                "一次替换这三部分策略。省略的部分会清空；常规设置、出站和策略组不变。",
            ));
        }
        if self.policy_editor.as_ref().is_none_or(|(current, _)| *current != page) {
            match self.draft.policy_json(page) {
                Ok(json) => {
                    self.policy_editor = Some((page, json));
                }
                Err(error) => {
                    ui.colored_label(ui.visuals().error_fg_color, error);
                    return;
                }
            }
        }
        if let Some((_, text)) = &mut self.policy_editor {
            ui.horizontal_wrapped(|ui| {
                if ui.add_enabled(!pending, egui::Button::new(lang.text("Load example", "载入示例"))).clicked() {
                    *text = page.example().to_owned();
                    self.policy_message = None;
                }
                if ui.add_enabled(!pending, egui::Button::new(lang.text("Copy policy JSON", "复制策略 JSON"))).clicked() {
                    ui.ctx().copy_text(text.clone());
                }
                if ui.button(lang.text("Reset editor to draft", "从草稿重置编辑器")).clicked() {
                    match self.draft.policy_json(page) {
                        Ok(json) => {
                            *text = json;
                            self.policy_message = None;
                        }
                        Err(error) => self.policy_message = Some(error),
                    }
                }
            });
            // Keep one extra character so oversized ASCII pastes cannot be truncated into valid JSON.
            if ui.add(egui::TextEdit::multiline(text).font(egui::TextStyle::Monospace)
                .desired_rows(12).desired_width(f32::INFINITY).char_limit(page.max_bytes() + 1)).changed() {
                self.policy_message = None;
            }
            if ui.button(lang.text("Keep policy in draft", "加入配置草稿")).clicked() {
                match self.draft.replace_policy(page, text) {
                    Ok(()) => {
                        self.policy_message = Some(lang.text("Policy accepted into draft.", "已加入草稿。").to_owned());
                        match self.draft.policy_json(page) {
                            Ok(json) => *text = json,
                            Err(error) => self.policy_message = Some(error),
                        }
                        self.changed();
                    }
                    Err(error) => self.policy_message = Some(error),
                }
            }
        }
        if let Some(message) = &self.policy_message {
            ui.label(message);
        }
        self.draft_actions(ui);
    }

    fn content(&mut self, ui: &mut Ui) {
        ui.heading(self.state.page.title(Role::Client, self.state.language));
        ui.add_space(8.0);
        if let Some(page) = PolicyPage::for_page(self.state.page) {
            self.policy_page(ui, page);
            return;
        }
        match self.state.page {
            Page::Home => self.home(ui),
            Page::Nodes => self.nodes(ui),
            Page::Subscriptions => self.subscriptions_page(ui),
            Page::Settings => self.settings(ui),
            Page::Update => {
                ui.label(self.t("Sample notice; no update is downloaded.", "模拟更新提示，不会下载更新。"));
            }
            _ => {
                ui.label(self.t("Not connected to Weneed yet.", "尚未接入 Weneed。"));
            }
        }
    }
}

impl Embrace {
    fn render(&mut self, ui: &mut Ui) {
        self.restore_dialog(ui.ctx());
        self.rename_dialog(ui.ctx());
        self.share_dialog(ui.ctx());
        self.subscription_dialog(ui.ctx());
        let layout = Layout::for_width(ui.available_width(), self.state.television);
        let compact = layout == Layout::Compact;
        let tv = layout == Layout::Television;
        let style = ui.style_mut();
        style.spacing.item_spacing = egui::vec2(8.0, if tv { 12.0 } else { 8.0 });
        style.spacing.interact_size.y = if tv { 44.0 } else if compact { 36.0 } else { 28.0 };
        if tv {
            for font in style.text_styles.values_mut() {
                font.size *= 1.35;
            }
        }

        if compact {
            egui::Panel::bottom("navigation").show(ui, |ui| self.compact_nav(ui));
        } else {
            egui::Panel::left("sidebar").resizable(false)
                .exact_size(if tv { 216.0 } else { 164.0 })
                .show(ui, |ui| self.sidebar(ui));
        }
        egui::Panel::top("control-bar").show_separator_line(false)
            .show(ui, |ui| self.control_bar(ui, compact));
        if self.state.page.shows_logs() {
            egui::Panel::bottom("log-button").show_separator_line(false)
                .show(ui, |ui| self.log_button(ui));
            if self.state.logs_open {
                egui::Panel::bottom("log-drawer").resizable(true)
                    .default_size(150.0).min_size(64.0)
                    .show(ui, |ui| self.logs(ui));
            }
        }
        egui::CentralPanel::default().show(ui, |ui| {
            egui::ScrollArea::vertical().show(ui, |ui| self.content(ui));
        });
    }
}

impl eframe::App for Embrace {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
        self.render(ui);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_credentials_leave_no_undo_history() {
        let ctx = egui::Context::default();
        let mut value = String::from("test-secret");
        ctx.run_ui(Default::default(), |ui| {
            let id = credential_input(ui, &mut value, 4096);
            ui.memory_mut(|memory| memory.request_focus(id));
        }).textures_delta.clear();
        let input = egui::RawInput {
            events: vec![egui::Event::Text("!".into())],
            ..Default::default()
        };
        ctx.run_ui(input, |ui| {
            let id = credential_input(ui, &mut value, 4096);
            let state = egui::TextEdit::load_state(ui.ctx(), id).expect("editor state");
            let history = state.undoer();
            assert!(!history.has_undo(&Default::default()));
            assert!(!history.is_in_flux());
        }).textures_delta.clear();
        assert_eq!(value, "test-secret!");
    }

    #[test]
    fn render_desktop_compact_and_tv_without_a_window_or_storage() {
        let mut app = Embrace::default();
        let ctx = egui::Context::default();
        for (width, tv) in [(1000.0, false), (340.0, false), (1920.0, true)] {
            app.state.television = tv;
            for page in [Page::Home, Page::Nodes, Page::Dns, Page::Routing, Page::RuleSets, Page::Settings] {
                app.state.navigate(page);
                app.settings_section = (page == Page::Settings).then_some(Section::Statistics);
                let input = egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(width, 680.0),
                    )),
                    ..Default::default()
                };
                let mut output = ctx.run_ui(input, |ui| app.render(ui));
                output.textures_delta.clear(); // This test has no GPU texture consumer.
                assert!(!output.shapes.is_empty());
            }
        }
    }

    #[test]
    fn pending_policy_bundle_remains_open_across_policy_pages() -> Result<(), String> {
        let mut app = Embrace::default();
        let ctx = egui::Context::default();
        let example = PolicyPage::Bundle.example().to_owned();
        app.policy_editor = Some((PolicyPage::Bundle, example.clone()));
        assert!(app.policy_pending());
        for page in [Page::Dns, Page::Routing, Page::RuleSets] {
            app.state.navigate(page);
            let mut output = ctx.run_ui(egui::RawInput::default(), |ui| app.render(ui));
            output.textures_delta.clear();
            assert!(!output.shapes.is_empty());
            assert!(matches!(&app.policy_editor, Some((PolicyPage::Bundle, raw)) if raw == &example));
        }
        // After applying an accepted bundle its canonical representation is not a pending edit.
        app.draft.replace_policy(PolicyPage::Bundle, &example)?;
        app.policy_editor = Some((PolicyPage::Bundle, app.draft.policy_json(PolicyPage::Bundle)?));
        assert!(!app.policy_pending());
        Ok(())
    }
}
