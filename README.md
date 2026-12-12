# Embrace

A lightweight Rust control plane for Weneed Core only. BSD-3-Clause.

## First UI preview

```sh
cargo run -p embrace
cargo test -p embrace-model
```

Requires Rust 1.95 or later (and the platform's OpenGL/window-system development dependencies).
On Linux, install the X11/Wayland, EGL/GL and xkbcommon development libraries.
Chinese uses available system fonts; no CJK font is bundled.

The first prototype uses eframe/egui 0.38 with glow, native window decorations,
a compact top control capsule, responsive navigation, a bottom log drawer,
and a single settings page. The settings page has no log drawer. An optional
sample update notice appears above Settings. The proxy switch and node
selection are simulated; no Weneed process, network, or system proxy is changed.
Statistics intentionally show unavailable values.

## Architecture

Exactly two UI implementations at most:

| UI | Targets | Role |
| --- | --- | --- |
| egui native | Windows, macOS, Linux, FreeBSD, Android, iOS, TV | Client |
| Shared HTML/CSS/JS | OpenWrt / LuCI, Cockpit | Client |
| Same shared HTML/CSS/JS | Linux, FreeBSD standalone web panel | Server |

The renderer-independent `embrace-model` crate has no dependencies. It owns
shared page identifiers, role navigation, layout selection and preview state.
Future configuration descriptors and typed commands belong in shared Rust code.
Do not duplicate business logic, build a third UI, or introduce another core.

The Web renderer and its host bridges are intentionally not implemented yet.
OpenWrt must not require WASM, egui, a separate web daemon, or bundled fonts.
The standalone server must enforce authentication and authorization on the
backend. Client and server have distinct capabilities; UI hiding is not access control.

Future work: Weneed Native JSON v1.0 configuration model and validation,
redb storage, native API and lifecycle controller, subscription transactions,
shared lightweight Web UI, and platform packaging. Mobile/TV platform support,
remote focus navigation, FreeBSD builds and the exact Weneed API contract
still need verification. TV layout in this preview is only a desktop simulation.
