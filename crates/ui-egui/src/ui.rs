use eframe::egui::{self, Align, Color32, Frame, RichText, Stroke, Ui};
use embrace_model::{CoreState, Language, Layout, Page, Preview, Role, SAMPLE_NODES, Theme};

#[derive(Default)]
pub struct Embrace {
    state: Preview,
}

impl Embrace {
    fn t(&self, en: &'static str, zh: &'static str) -> &'static str {
        self.state.language.text(en, zh)
    }

    fn navigate(&mut self, ui: &mut Ui, page: Page) {
        let title = page.title(Role::Client, self.state.language);
        if ui.selectable_label(self.state.page == page, title).clicked() {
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
        ui.label(RichText::new(self.t("Sample nodes · not real connections", "示例节点 · 非真实连接")).weak());
        ui.add_space(8.0);
        for node in SAMPLE_NODES {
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

    fn settings(&mut self, ui: &mut Ui) {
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
        ui.label(RichText::new(self.t("About", "关于")).strong());
        ui.label("Embrace 0.1.0 · BSD-3-Clause");
        ui.label("Weneed Core · Native JSON v1.0");
        ui.label(RichText::new(self.t("Preview settings are not persisted yet.", "预览设置尚未持久化。")).weak());
    }

    fn content(&mut self, ui: &mut Ui) {
        ui.heading(self.state.page.title(Role::Client, self.state.language));
        ui.add_space(8.0);
        match self.state.page {
            Page::Home => self.home(ui),
            Page::Nodes => self.nodes(ui),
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

impl eframe::App for Embrace {
    fn ui(&mut self, ui: &mut Ui, _frame: &mut eframe::Frame) {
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
