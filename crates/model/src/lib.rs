//! Renderer-independent UI state. This is a preview, not a network controller.
#![forbid(unsafe_code)]

pub mod config;
pub mod outbound;
pub mod endpoint;
pub mod credentials;
pub mod group;
pub mod policy;
pub mod workspace;
pub mod share;

use std::collections::VecDeque;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Language {
    #[default]
    English,
    Chinese,
}

impl Language {
    pub fn text(self, en: &'static str, zh: &'static str) -> &'static str {
        match self {
            Self::English => en,
            Self::Chinese => zh,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Role {
    #[default]
    Client,
    Server,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Page {
    #[default]
    Home,
    Nodes,
    Subscriptions,
    Inbounds,
    Users,
    Certificates,
    Routing,
    Dns,
    RuleSets,
    Connections,
    Update,
    Settings,
}

impl Page {
    pub const CLIENT: &'static [Self] = &[
        Self::Home, Self::Nodes, Self::Subscriptions, Self::Routing,
        Self::Dns, Self::RuleSets, Self::Connections,
    ];
    pub const SERVER: &'static [Self] = &[
        Self::Home, Self::Inbounds, Self::Nodes, Self::Users, Self::Certificates,
        Self::Routing, Self::Dns, Self::RuleSets, Self::Connections,
    ];

    pub fn navigation(role: Role) -> &'static [Self] {
        match role {
            Role::Client => Self::CLIENT,
            Role::Server => Self::SERVER,
        }
    }

    pub fn title(self, role: Role, lang: Language) -> &'static str {
        let (en, zh) = match self {
            Self::Home => ("Home", "主页"),
            Self::Nodes if role == Role::Server => ("Outbounds", "出站"),
            Self::Nodes => ("Nodes", "节点"),
            Self::Subscriptions => ("Subscriptions", "订阅"),
            Self::Inbounds => ("Inbounds", "入站"),
            Self::Users => ("Users", "用户"),
            Self::Certificates => ("Certificates", "证书"),
            Self::Routing => ("Routing", "路由"),
            Self::Dns => ("DNS", "DNS"),
            Self::RuleSets => ("Rule sets", "规则集"),
            Self::Connections => ("Connections", "连接"),
            Self::Update => ("Update available", "更新可用"),
            Self::Settings => ("Settings", "设置"),
        };
        lang.text(en, zh)
    }

    pub fn shows_logs(self) -> bool {
        !matches!(self, Self::Settings | Self::Update)
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Layout {
    Compact,
    Desktop,
    Television,
}

impl Layout {
    pub fn for_width(width: f32, television: bool) -> Self {
        if television {
            Self::Television
        } else if width < 600.0 {
            Self::Compact
        } else {
            Self::Desktop
        }
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum Theme {
    Light,
    #[default]
    Dark,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum CoreState {
    #[default]
    Stopped,
    Starting,
    Running,
    Stopping,
    Failed,
}

#[derive(Clone, Copy, Debug)]
pub struct Node {
    pub tag: &'static str,
    pub name: &'static str,
    pub protocol: &'static str,
    pub latency_ms: u32,
}

pub const SAMPLE_NODES: &[Node] = &[
    Node { tag: "tokyo", name: "Tokyo 01", protocol: "VLESS / REALITY", latency_ms: 24 },
    Node { tag: "hong-kong", name: "Hong Kong 01", protocol: "Hysteria 2", latency_ms: 38 },
    Node { tag: "singapore", name: "Singapore 01", protocol: "TUIC", latency_ms: 65 },
];

#[derive(Debug, Default)]
pub struct Preview {
    pub page: Page,
    pub language: Language,
    pub theme: Theme,
    pub core: CoreState,
    pub logs_open: bool,
    pub television: bool,
    pub update_available: bool,
    selected: usize,
    logs: VecDeque<&'static str>,
}

impl Preview {
    pub fn node(&self) -> Option<&'static Node> {
        SAMPLE_NODES.get(self.selected)
    }

    pub fn select(&mut self, tag: &str) -> bool {
        let Some(index) = SAMPLE_NODES.iter().position(|node| node.tag == tag) else {
            return false;
        };
        if self.selected != index {
            self.selected = index;
            self.log("[demo] Selected outbound changed");
        }
        true
    }

    pub fn navigate(&mut self, page: Page) {
        self.page = page;
        if !page.shows_logs() {
            self.logs_open = false;
        }
    }

    pub fn toggle_proxy(&mut self) {
        match self.core {
            CoreState::Stopped | CoreState::Failed => {
                self.core = CoreState::Running;
                self.log("[demo] Proxy started (no network changes)");
            }
            CoreState::Running => {
                self.core = CoreState::Stopped;
                self.log("[demo] Proxy stopped");
            }
            CoreState::Starting | CoreState::Stopping => {}
        }
    }

    pub fn logs(&self) -> impl Iterator<Item = &&'static str> {
        self.logs.iter()
    }

    fn log(&mut self, entry: &'static str) {
        if self.logs.len() >= 256 {
            self.logs.pop_front();
        }
        self.logs.push_back(entry);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn settings_close_logs() {
        let mut state = Preview { logs_open: true, ..Default::default() };
        state.navigate(Page::Settings);
        assert!(!state.logs_open);
        assert!(!state.page.shows_logs());
    }

    #[test]
    fn proxy_preview_and_selection() {
        let mut state = Preview::default();
        state.toggle_proxy();
        assert_eq!(state.core, CoreState::Running);
        assert!(state.select("singapore"));
        assert!(!state.select("unknown"));
        assert_eq!(state.node().map(|node| node.tag), Some("singapore"));
        state.toggle_proxy();
        assert_eq!(state.core, CoreState::Stopped);
    }

    #[test]
    fn bounded_logs_and_layout() {
        let mut state = Preview::default();
        for _ in 0..300 {
            state.toggle_proxy();
        }
        assert_eq!(state.logs().count(), 256);
        assert_eq!(Layout::for_width(599.0, false), Layout::Compact);
        assert_eq!(Layout::for_width(600.0, false), Layout::Desktop);
        assert_eq!(Layout::for_width(1920.0, true), Layout::Television);
        assert_eq!(Layout::for_width(1920.0, false), Layout::Desktop);
    }

    #[test]
    fn role_navigation_is_distinct() {
        assert!(Page::navigation(Role::Client).contains(&Page::Subscriptions));
        assert!(!Page::navigation(Role::Client).contains(&Page::Users));
        assert!(Page::navigation(Role::Server).contains(&Page::Users));
        assert!(!Page::navigation(Role::Server).contains(&Page::Subscriptions));
    }
}
