#![forbid(unsafe_code)]
//! Generate a static, offline preview for the shared Web renderer.
//! Host authentication and actual configuration writes are not implemented.

use embrace_model::config::{FIELDS, Kind, Section};
use embrace_model::outbound::Protocol;
use embrace_model::policy::PolicyPage;
use embrace_model::{Language, Page, Role, SAMPLE_NODES};
use std::fmt::Write;
use std::io::{self, Write as _};

fn escape(value: &str) -> String {
    value
        .replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render(role: Role, lang: Language) -> Result<String, std::fmt::Error> {
    let mut html = String::new();
    let language = if lang == Language::Chinese {
        "zh-CN"
    } else {
        "en"
    };
    write!(
        html,
        "<!doctype html><html lang='{language}'><meta charset='utf-8'><meta name='viewport' content='width=device-width,initial-scale=1'><title>Embrace</title><style>{}</style><body>",
        include_str!("style.css")
    )?;
    write!(html, "<aside><strong>Embrace</strong><nav>")?;
    let pages = Page::navigation(role);
    for &page in pages.iter().chain([Page::Settings].iter()) {
        write!(
            html,
            "<a href='#{page:?}'>{}</a>",
            escape(page.title(role, lang))
        )?;
    }
    write!(
        html,
        "</nav></aside><main><header><div class='capsule'><span class='dot'></span> Weneed · {}</div></header><p class='notice'>{}</p>",
        lang.text("Offline", "离线"),
        lang.text(
            "Offline UI preview. No network or settings changes.",
            "离线界面预览，不会修改网络或配置。"
        )
    )?;
    for &page in pages.iter().chain([Page::Settings].iter()) {
        write!(
            html,
            "<section id='{page:?}'><h1>{}</h1>",
            escape(page.title(role, lang))
        )?;
        if let Some(policy_page) = PolicyPage::for_page(page) {
            write!(html, "<p>{}</p><label for='policy-{}'>{}</label><textarea id='policy-{}' rows='12' spellcheck='false'>{}</textarea><small>{}</small>",
                lang.text("Native JSON example. Offline preview only.", "原生 JSON 示例，仅离线预览。"),
                policy_page.key(), policy_page.key(), policy_page.key(), escape(policy_page.example()),
                lang.text("Editing this example does not validate, save or apply the configuration.", "编辑示例不会校验、保存或应用配置。"))?;
            write!(html, "</section>")?;
            continue;
        }
        match page {
            Page::Home => {
                write!(html, "<div class='metrics'>")?;
                for label in [
                    lang.text("Download", "下载"),
                    lang.text("Upload", "上传"),
                    lang.text("Connections", "连接"),
                ] {
                    write!(html, "<article>{}<h2>—</h2></article>", escape(label))?;
                }
                write!(html, "</div>")?;
            }
            Page::Nodes => {
                write!(html, "<p>{}</p><ul>", lang.text("Supported draft profile types in the native editor (Web remains offline):", "原生编辑器支持的草稿协议类型（Web 仍为离线预览）："))?;
                for protocol in Protocol::ALL {
                    write!(html, "<li>{}</li>", escape(protocol.label()))?;
                }
                write!(html, "</ul>")?;
                if role != Role::Client {
                    write!(html, "</section>")?;
                    continue;
                }
                for node in SAMPLE_NODES {
                    write!(
                        html,
                        "<article>{} <small>{} · {} ms (demo)</small></article>",
                        escape(node.name),
                        escape(node.protocol),
                        node.latency_ms
                    )?;
                }
            }
            Page::Settings => {
                for section in Section::ALL {
                    write!(
                        html,
                        "<details><summary>{}</summary>",
                        escape(section.title(lang))
                    )?;
                    for &field in FIELDS.iter().filter(|field| field.section == section) {
                        write!(
                            html,
                            "<article><label for='{}'>{}</label><small>{}</small>",
                            escape(field.path),
                            escape(field.label(lang)),
                            escape(field.path)
                        )?;
                        match field.kind {
                            Kind::Boolean => {
                                write!(
                                    html,
                                    "<select data-kind='boolean' id='{}'><option value=''>{}: {}</option><option>true</option><option>false</option></select>",
                                    escape(field.path),
                                    lang.text("Default", "默认"),
                                    escape(field.default)
                                )?;
                            }
                            Kind::Choice(options) => {
                                write!(
                                    html,
                                    "<select data-kind='choice' id='{}'><option value=''>{}: {}</option>",
                                    escape(field.path),
                                    lang.text("Default", "默认"),
                                    escape(field.default)
                                )?;
                                for &option in options {
                                    write!(html, "<option>{}</option>", escape(option))?;
                                }
                                write!(html, "</select>")?;
                            }
                            Kind::Integer { min, max } => {
                                write!(
                                    html,
                                    "<input id='{}' data-kind='integer' data-min='{min}' data-max='{max}' inputmode='numeric' placeholder='{}: {}'>",
                                    escape(field.path),
                                    lang.text("Default", "默认"),
                                    escape(field.default)
                                )?;
                            }
                        }
                        write!(html, "</article>")?;
                    }
                    write!(html, "</details>")?;
                }
                write!(html, "<h2><label for='fragment'>{}</label></h2><small>{}</small>
                    <textarea id='fragment' rows='8' spellcheck='false' readonly></textarea>
                    <button type='button' id='copy'>{}</button> <button type='button' id='reset'>{}</button>
                    <output id='feedback' aria-live='polite'></output>",
                    lang.text("Native JSON fragment", "原生 JSON 片段"),
                    lang.text("Only overrides are included. Edits are temporary and not applied.", "只导出覆盖默认值的字段。编辑仅在当前页面有效，不会应用到 Core。"),
                    lang.text("Copy JSON", "复制 JSON"), lang.text("Reset all fields", "全部恢复默认"))?;
            }
            _ => write!(
                html,
                "<p>{}</p>",
                lang.text("Not connected to Weneed.", "尚未连接 Weneed。")
            )?,
        }
        write!(html, "</section>")?;
    }
    write!(
        html,
        "<footer><details id='logs'><summary>{}</summary><p>{}</p></details></footer></main><script>{}\n{}</script></body></html>",
        lang.text("Logs", "日志"),
        lang.text("No live logs.", "暂无实时日志。"),
        include_str!("navigation.js"),
        include_str!("draft.js")
    )?;
    Ok(html)
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let mut role = Role::Client;
    let mut lang = Language::English;
    for arg in std::env::args().skip(1) {
        match arg.as_str() {
            "--client" => role = Role::Client,
            "--server" => role = Role::Server,
            "--zh" => lang = Language::Chinese,
            "--en" => lang = Language::English,
            _ => return Err(format!("Unknown option: {arg}").into()),
        }
    }
    io::stdout()
        .lock()
        .write_all(render(role, lang)?.as_bytes())?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn html_escapes_attributes_and_text() {
        assert_eq!(escape("<&\"'>"), "&lt;&amp;&quot;&#39;&gt;");
    }

    #[test]
    fn both_roles_share_config_fields() -> Result<(), std::fmt::Error> {
        let client = render(Role::Client, Language::English)?;
        let server = render(Role::Server, Language::Chinese)?;
        assert!(client.contains("id='Subscriptions'"));
        assert!(!client.contains("id='Users'"));
        assert!(server.contains("id='Users'"));
        assert!(!server.contains("id='Subscriptions'"));
        for page in [&client, &server] {
            assert!(page.len() < 300 * 1024);
            assert_eq!(page.matches("data-kind='").count(), FIELDS.len());
            assert!(page.contains("id='fragment'"));
            for field in FIELDS {
                assert_eq!(page.matches(&format!("id='{}'", field.path)).count(), 1);
                if let Kind::Integer { min, max } = field.kind {
                    assert!(page.contains(&format!(
                        "id='{}' data-kind='integer' data-min='{min}' data-max='{max}'",
                        field.path
                    )));
                }
            }
        }
        Ok(())
    }
}
