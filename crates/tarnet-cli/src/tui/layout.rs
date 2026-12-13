//! Drawing. Only the 16 basic terminal colours and no filled backgrounds
//! outside popups, so a redraw over a slow SSH link stays a few bytes per
//! changed cell.

use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, List, ListItem, ListState, Paragraph, Wrap};
use ratatui::Frame;
use tarnet_api::types::{IdentityScheme, LinkStatus, PrivacyLevel};

use super::{
    best_link, describe_privacy, preset_of, short_record, App, Field, IdentityForm, Input, DHT,
    IDENTITIES, LOOKUP, MAX_HOPS, MAX_INTRO_POINTS, NODE, PRESETS, ROUTING, SERVICES, TNS,
};

const ACCENT: Color = Color::Cyan;
const MUTED: Color = Color::Gray;
const FAINT: Color = Color::DarkGray;
const OK: Color = Color::Green;
const WARN: Color = Color::Yellow;
const BAD: Color = Color::Red;

/// Width of the key column in key/value rows.
const KEY_W: usize = 14;

const TABS: [(&str, &str); 7] = [
    ("Node", "Node"),
    ("Identities", "Ids"),
    ("Routing", "Route"),
    ("Services", "Svcs"),
    ("TNS", "TNS"),
    ("Lookup", "Find"),
    ("DHT", "DHT"),
];

fn muted() -> Style {
    Style::default().fg(MUTED)
}

fn faint() -> Style {
    Style::default().fg(FAINT)
}

fn bold() -> Style {
    Style::default().add_modifier(Modifier::BOLD)
}

fn fg(color: Color) -> Style {
    Style::default().fg(color)
}

pub(super) fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 30 || area.height < 8 {
        frame.render_widget(
            Paragraph::new(format!(
                "Terminal too small ({}x{}). Need 30x8; resize or press q to quit.",
                area.width, area.height
            ))
            .style(fg(WARN))
            .wrap(Wrap { trim: true }),
            area,
        );
        return;
    }
    let sections = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(2), Constraint::Min(3), Constraint::Length(2)])
        .split(area);
    render_header(frame, app, sections[0]);
    render_body(frame, app, sections[1]);
    render_footer(frame, app, sections[2]);
    if let Some(form) = &app.form {
        render_identity_form(frame, form);
    } else if let Some(input) = &app.input {
        render_input_popup(frame, input, app.detail_scroll);
    }
}

// ── Header and footer ──

fn render_header(frame: &mut Frame, app: &App, area: Rect) {
    let top = Rect { height: 1, ..area };
    let mut left = vec![
        Span::styled(" ◆ tarnet", fg(ACCENT).add_modifier(Modifier::BOLD)),
        Span::styled("   zone ", muted()),
        Span::styled(app.identity_name().to_string(), bold()),
    ];
    if let Some(identity) = app.identities.get(app.identity) {
        let (text, color) = privacy_badge(identity.privacy);
        left.push(Span::styled(format!(" {text}"), fg(color)));
    }
    frame.render_widget(Paragraph::new(Line::from(left)), top);
    if let Some(s) = &app.status {
        let (dot, color) = if s.peers.is_empty() { ("○", WARN) } else { ("●", OK) };
        let mut text = format!("{} peers · {} routes", s.peers.len(), s.routes.len());
        if area.width >= 80 {
            text.push_str(&format!(" · up {}", format_uptime(s.uptime_secs)));
        }
        if area.width >= 60 {
            frame.render_widget(
                Paragraph::new(Line::from(vec![
                    Span::styled(format!("{dot} "), fg(color)),
                    Span::styled(format!("{text} "), muted()),
                ]))
                .alignment(Alignment::Right),
                top,
            );
        }
    }

    // Tabs: full names, then short ones, then numbers with only the
    // active tab named.
    let width_of = |short: bool| -> usize {
        TABS.iter().map(|(f, s)| if short { s.len() } else { f.len() } + 4).sum::<usize>() + 1
    };
    let names = if width_of(false) <= area.width as usize {
        Some(false)
    } else if width_of(true) <= area.width as usize {
        Some(true)
    } else {
        None
    };
    let mut spans = vec![Span::raw(" ")];
    for (idx, (full, short)) in TABS.iter().enumerate() {
        let active = idx == app.tab;
        let number = Span::styled(format!("{}", idx + 1), if active { fg(ACCENT) } else { faint() });
        let name = match names {
            Some(false) => full,
            Some(true) => short,
            None if active => full,
            None => "",
        };
        spans.push(number);
        if !name.is_empty() {
            spans.push(Span::styled(
                format!(" {name}"),
                if active {
                    fg(ACCENT).add_modifier(Modifier::BOLD | Modifier::UNDERLINED)
                } else {
                    muted()
                },
            ));
        }
        spans.push(Span::raw("  "));
    }
    frame.render_widget(
        Paragraph::new(Line::from(spans)),
        Rect { y: area.y + 1, height: 1, ..area },
    );
}

fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let (icon, style, text) = if app.message.is_empty() {
        ("·", faint(), "Ready".to_string())
    } else if is_bad(&app.message) {
        ("✗", fg(BAD), app.message.clone())
    } else if app.message.ends_with('…') {
        ("…", fg(WARN), app.message.clone())
    } else {
        ("✓", fg(OK), app.message.clone())
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(format!(" {icon} "), style.add_modifier(Modifier::BOLD)),
            Span::styled(text, style),
        ])),
        Rect { height: 1, ..area },
    );

    let contextual: &[(&str, &str)] = match app.tab {
        NODE => &[("↑↓", "peer")],
        IDENTITIES => &[("n", "new"), ("e", "privacy"), ("x", "delete"), ("enter", "use as zone")],
        ROUTING => &[("↑↓", "route")],
        SERVICES => &[("enter", "check"), ("e", "edit"), ("R", "reload")],
        TNS => &[("a", "add"), ("d", "remove"), ("enter", "resolve")],
        DHT => &[("p", "put"), ("g", "get"), ("enter", "re-get")],
        _ => &[("/", "lookup")],
    };
    let global: &[(&str, &str)] = &[
        ("z", "zone"),
        ("/", "lookup"),
        ("r", "refresh"),
        ("1-7", "tabs"),
        ("PgUp/Dn", "scroll"),
        ("q", "quit"),
    ];
    let all: Vec<_> = contextual
        .iter()
        .chain(global.iter().filter(|g| !contextual.iter().any(|c| c.0 == g.0)))
        .copied()
        .collect();
    frame.render_widget(
        Paragraph::new(hint_line(&all, area.width)),
        Rect { y: area.y + 1, height: 1, ..area },
    );
}

fn is_bad(message: &str) -> bool {
    let m = message.to_ascii_lowercase();
    ["failed", "invalid", "not found", "not deleted", "can't", "cannot", "error"]
        .iter()
        .any(|w| m.contains(w))
}

/// Pack as many `key desc` hints as fit in `width` columns, keeping the
/// first ones.
fn hint_line(items: &[(&str, &str)], width: u16) -> Line<'static> {
    let mut spans = vec![Span::raw(" ")];
    let mut used = 1usize;
    for (key, desc) in items {
        let need = key.chars().count() + desc.chars().count() + 3;
        if used + need > width as usize {
            break;
        }
        used += need;
        spans.push(Span::styled(key.to_string(), fg(ACCENT).add_modifier(Modifier::BOLD)));
        spans.push(Span::styled(format!(" {desc}  "), muted()));
    }
    Line::from(spans)
}

// ── Body ──

fn render_body(frame: &mut Frame, app: &App, area: Rect) {
    let (left, right) = panel_areas(area);
    let count = app.item_count();
    let (list_title, detail_title) = match app.tab {
        NODE => (format!("Peers · {count}"), "Node".to_string()),
        IDENTITIES => (format!("Identities · {count}"), "Identity".to_string()),
        ROUTING => (
            format!("Routes · {count}"),
            format!("Route · updated {}s ago", app.last_refresh.elapsed().as_secs()),
        ),
        SERVICES => (format!("Service files · {count}"), "Deployment".to_string()),
        TNS => (format!("Labels in {} · {count}", app.identity_name()), "Record".to_string()),
        LOOKUP => ("Context".to_string(), "Resolution".to_string()),
        _ => (format!("DHT operations · {count}"), "Content".to_string()),
    };
    render_left(frame, app, left, &list_title);
    render_right(frame, app, right, &detail_title);
}

fn panel_areas(area: Rect) -> (Rect, Rect) {
    if area.width >= 88 {
        let left = (area.width * 2 / 5).clamp(34, 56);
        let parts = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Length(left), Constraint::Min(0)])
            .split(area);
        (parts[0], parts[1])
    } else {
        // Stacked: the list gets roughly a third of the height, but always
        // enough rows for a border pair plus a few entries.
        let top = (area.height / 3).clamp(4, 10).min(area.height.saturating_sub(4));
        let parts = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(top), Constraint::Min(0)])
            .split(area);
        (parts[0], parts[1])
    }
}

fn pane(title: &str, focused: bool) -> Block<'_> {
    Block::default()
        .title(Span::styled(
            format!(" {title} "),
            if focused { fg(ACCENT).add_modifier(Modifier::BOLD) } else { bold() },
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .border_style(if focused { fg(ACCENT) } else { faint() })
}

fn render_left(frame: &mut Frame, app: &App, area: Rect, title: &str) {
    if app.tab == LOOKUP {
        render_paragraph(frame, area, title, lookup_context(app), 0, false);
        return;
    }
    // Columns inside the border and the 2-char highlight symbol.
    let inner = (area.width as usize).saturating_sub(4);
    let items: Vec<ListItem> = match app.tab {
        NODE => peer_items(app, inner),
        IDENTITIES => identity_items(app, inner),
        ROUTING => route_items(app, inner),
        SERVICES => {
            let name_w = inner.saturating_sub(8).max(4);
            app.services
                .iter()
                .map(|file| {
                    let (badge, color) = match &file.config {
                        Err(_) => ("invalid", BAD),
                        Ok(c) if c.publish => ("public", OK),
                        Ok(_) => ("local", WARN),
                    };
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{:<name_w$} ", truncate(&file.name, name_w))),
                        Span::styled(badge, fg(color)),
                    ]))
                })
                .collect()
        }
        TNS => {
            let name_w = inner.saturating_sub(12).max(4);
            app.labels
                .iter()
                .map(|(name, records, public)| {
                    ListItem::new(Line::from(vec![
                        Span::raw(format!("{:<name_w$} ", truncate(name, name_w))),
                        Span::styled(
                            if *public { "public " } else { "private" },
                            fg(if *public { OK } else { WARN }),
                        ),
                        Span::styled(format!(" {}", records.len()), faint()),
                    ]))
                })
                .collect()
        }
        _ => app
            .dht_ops
            .iter()
            .map(|op| {
                let color = if op.ok { OK } else { BAD };
                let id = if op.handle.is_empty() {
                    "-".to_string()
                } else {
                    // The first half of a handle is the secret key; list the
                    // blob-hash half, which identifies the record.
                    let hash = &op.handle[64..];
                    format!("{}…", &hash[..hash.len().min(inner.saturating_sub(10)).min(12)])
                };
                ListItem::new(Line::from(vec![
                    Span::styled(if op.ok { "✓ " } else { "✗ " }, fg(color)),
                    Span::styled(format!("{} ", op.kind), bold()),
                    Span::styled(id, muted()),
                ]))
            })
            .collect(),
    };
    let empty = items.is_empty();
    let list = List::new(items)
        .block(pane(title, true))
        .highlight_symbol("▌ ")
        .highlight_style(fg(ACCENT).add_modifier(Modifier::BOLD));
    let mut state = ListState::default().with_selected(if empty { None } else { Some(app.selected) });
    frame.render_stateful_widget(list, area, &mut state);
    if empty && area.height > 2 {
        let hint = match app.tab {
            NODE => "No peers connected yet.",
            IDENTITIES => "No identities. Press n to create one.",
            TNS => "No labels. Press a to add one.",
            DHT => "Press p to put or g to get.",
            _ => "Nothing here yet.",
        };
        frame.render_widget(
            Paragraph::new(hint).style(muted()),
            Rect { x: area.x + 2, y: area.y + 1, width: area.width.saturating_sub(4), height: 1 },
        );
    }
}

fn render_right(frame: &mut Frame, app: &App, area: Rect, title: &str) {
    // Inside the border and the one-column padding each side.
    let width = (area.width as usize).saturating_sub(4);
    let mut lines = Vec::new();
    match app.tab {
        NODE => node_details(app, width, &mut lines),
        IDENTITIES => identity_details(app, &mut lines),
        ROUTING => routing_details(app, width, &mut lines),
        SERVICES => service_details(app, &mut lines),
        TNS => label_details(app, &mut lines),
        LOOKUP => lookup_details(app, &mut lines),
        _ => dht_details(app, &mut lines),
    }
    render_paragraph(frame, area, title, lines, app.detail_scroll, false);
}

fn render_paragraph(
    frame: &mut Frame,
    area: Rect,
    title: &str,
    lines: Vec<Line<'static>>,
    scroll: u16,
    focused: bool,
) {
    let lines_len = u16::try_from(lines.len()).unwrap_or(u16::MAX);
    frame.render_widget(
        Paragraph::new(lines)
            .block(pane(title, focused).padding(ratatui::widgets::Padding::horizontal(1)))
            .scroll((scroll.min(lines_len.saturating_sub(1)), 0))
            .wrap(Wrap { trim: false }),
        area,
    );
}

// ── Building blocks ──

fn kv(label: &str, value: impl Into<String>) -> Line<'static> {
    kv_styled(label, value, Style::default())
}

fn kv_styled(label: &str, value: impl Into<String>, style: Style) -> Line<'static> {
    Line::from(vec![
        Span::styled(format!("{label:<KEY_W$}"), muted()),
        Span::styled(value.into(), style),
    ])
}

fn section(label: &str) -> Line<'static> {
    Line::styled(label.to_uppercase(), fg(ACCENT).add_modifier(Modifier::BOLD))
}

fn note(text: impl Into<String>) -> Line<'static> {
    Line::styled(text.into(), muted())
}

fn blank() -> Line<'static> {
    Line::raw("")
}

/// Key hints inside a detail pane: `enter use as zone  e privacy`.
fn actions(items: &[(&str, &str)]) -> Line<'static> {
    let mut spans = Vec::new();
    for (key, desc) in items {
        spans.push(Span::styled(key.to_string(), fg(ACCENT).add_modifier(Modifier::BOLD)));
        spans.push(Span::styled(format!(" {desc}   "), muted()));
    }
    Line::from(spans)
}

/// Word-wrap `text` to `width` columns, every line indented by `indent`.
fn wrap_indented(text: &str, width: usize, indent: usize, style: Style) -> Vec<Line<'static>> {
    let room = width.saturating_sub(indent).max(10);
    let mut lines = Vec::new();
    let mut line = String::new();
    for word in text.split_whitespace() {
        if !line.is_empty() && line.chars().count() + 1 + word.chars().count() > room {
            lines.push(Line::from(vec![Span::raw(" ".repeat(indent)), Span::styled(std::mem::take(&mut line), style)]));
        }
        if !line.is_empty() {
            line.push(' ');
        }
        line.push_str(word);
    }
    if !line.is_empty() {
        lines.push(Line::from(vec![Span::raw(" ".repeat(indent)), Span::styled(line, style)]));
    }
    lines
}

/// A key/value row whose value is cut in the middle to fit `width`.
fn kv_fit(label: &str, value: &str, width: usize) -> Line<'static> {
    let room = width.saturating_sub(KEY_W).max(12);
    let n = value.chars().count();
    if n <= room {
        return kv(label, value);
    }
    let keep = room - 1;
    let head: String = value.chars().take(keep - keep / 2).collect();
    let tail: String = value.chars().skip(n - keep / 2).collect();
    kv(label, format!("{head}…{tail}"))
}

/// Shorten `s` to at most `max` characters, marking the cut with an ellipsis.
fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let mut out: String = s.chars().take(max.saturating_sub(1)).collect();
        out.push('…');
        out
    }
}

fn short_id(id: &impl std::fmt::Display, len: usize) -> String {
    id.to_string().chars().take(len).collect()
}

fn format_uptime(secs: u64) -> String {
    let (d, h, m, s) = (secs / 86400, secs / 3600 % 24, secs / 60 % 60, secs % 60);
    if d > 0 {
        format!("{d}d {h}h")
    } else if h > 0 {
        format!("{h}h {m}m")
    } else if m > 0 {
        format!("{m}m {s}s")
    } else {
        format!("{s}s")
    }
}

fn format_rtt(rtt_us: u64) -> String {
    match rtt_us {
        0 => "-".into(),
        us if us < 1_000 => format!("{us}µs"),
        us if us < 1_000_000 => format!("{:.1}ms", us as f64 / 1_000.0),
        us => format!("{:.1}s", us as f64 / 1_000_000.0),
    }
}

fn format_secs(secs: u64) -> String {
    match secs {
        s if s < 60 => format!("{s}s"),
        s if s < 3600 => format!("{}m{}s", s / 60, s % 60),
        s if s < 86400 => format!("{}h{}m", s / 3600, s / 60 % 60),
        s => format!("{}d{}h", s / 86400, s / 3600 % 24),
    }
}

fn format_bytes(n: u64) -> String {
    const UNITS: [&str; 5] = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut value = n as f64;
    let mut unit = 0;
    while value >= 1024.0 && unit < UNITS.len() - 1 {
        value /= 1024.0;
        unit += 1;
    }
    if unit == 0 {
        format!("{n} B")
    } else {
        format!("{value:.1} {}", UNITS[unit])
    }
}

/// A short privacy tag and its colour: green the more private.
fn privacy_badge(privacy: PrivacyLevel) -> (&'static str, Color) {
    match privacy {
        PrivacyLevel::Public => ("public", WARN),
        PrivacyLevel::Hidden { .. } => ("hidden", OK),
    }
}

// ── Node ──

fn peer_items(app: &App, inner: usize) -> Vec<ListItem<'static>> {
    let id_w = if inner >= 40 { 12 } else { 8 };
    let show_rtt = inner >= id_w + 13 + 9;
    let transport_w = inner.saturating_sub(id_w + if show_rtt { 13 } else { 5 });
    app.sorted_peers()
        .into_iter()
        .map(|peer| {
            let link = best_link(peer);
            let active = link.is_some_and(|l| l.state == "active");
            let mut spans = vec![
                Span::styled(if active { "● " } else { "○ " }, fg(if active { OK } else { FAINT })),
                Span::raw(format!("{} ", short_id(&peer.peer_id, id_w))),
            ];
            if show_rtt {
                spans.push(Span::styled(
                    format!("{:>8}", link.map_or("-".into(), |l| format_rtt(l.rtt_us))),
                    muted(),
                ));
            }
            if transport_w > 0 {
                if let Some(l) = link.filter(|l| l.state == "active") {
                    spans.push(Span::styled(
                        format!("  {}", truncate(&l.transport, transport_w)),
                        fg(ACCENT),
                    ));
                }
            }
            ListItem::new(Line::from(spans))
        })
        .collect()
}

fn node_details(app: &App, width: usize, lines: &mut Vec<Line<'static>>) {
    let Some(s) = &app.status else {
        lines.push(note("Waiting for daemon status…"));
        return;
    };
    if let Some(peer) = app.sorted_peers().get(app.selected) {
        lines.push(section("Selected peer"));
        lines.push(kv_fit("Peer ID", &peer.peer_id.to_string(), width));
        for (label, state) in [("Active", "active"), ("Standby", "standby")] {
            let mut transports: Vec<_> = peer
                .links
                .iter()
                .filter(|link| link.state == state)
                .map(|link| link.transport.as_str())
                .collect();
            transports.sort_unstable();
            transports.dedup();
            if transports.is_empty() {
                lines.push(kv(label, "None"));
            } else {
                for (index, transport) in transports.into_iter().enumerate() {
                    lines.push(kv_fit(if index == 0 { label } else { "" }, transport, width));
                }
            }
        }
        let mut links: Vec<_> = peer.links.iter().collect();
        links.sort_by_key(|link| (link.state != "active", link.transport.as_str(), link.link_id));
        link_table(&links, width, lines);
        lines.push(blank());
    }

    lines.push(section("This node"));
    lines.push(kv_fit("Peer ID", &s.peer_id.to_string(), width));
    lines.push(kv("Uptime", format_uptime(s.uptime_secs)));
    lines.push(kv("Network size", format!("~{} nodes", s.dht.nse)));
    lines.push(blank());

    lines.push(section("Relay role"));
    let c = &s.circuits;
    lines.push(kv("Forwarding", format!("{} circuits", c.relay_forwards)));
    lines.push(kv("Endpoint for", format!("{} circuits", c.relay_endpoints)));
    lines.push(kv("Intro point", format!("{} services", c.intro_points)));
    lines.push(kv("Rendezvous", format!("{} meetings", c.rendezvous_points)));
    lines.push(kv("Own circuits", c.outbound_circuits.to_string()));
    lines.push(blank());

    lines.push(section("Traffic (5 min · total)"));
    let t = &s.traffic;
    lines.push(kv("Sent", format!("{} · {}", format_bytes(t.bytes_up.last_5min), format_bytes(t.bytes_up.total))));
    lines.push(kv(
        "Received",
        format!("{} · {}", format_bytes(t.bytes_down.last_5min), format_bytes(t.bytes_down.total)),
    ));
    lines.push(kv("Cells relayed", format!("{} · {}", t.cells_relayed.last_5min, t.cells_relayed.total)));
    lines.push(blank());

    lines.push(section("DHT"));
    lines.push(kv("Records", format!("{} under {} keys", s.dht.stored_records, s.dht.stored_keys)));
    lines.push(kv("Watches", format!("{} local · {} remote", s.dht.local_watches, s.dht.remote_watches)));
}

// ── Identities ──

fn identity_items(app: &App, inner: usize) -> Vec<ListItem<'static>> {
    // marker(2) name badge(7) hops(4)
    let name_w = inner.saturating_sub(13).max(4);
    app.identities
        .iter()
        .enumerate()
        .map(|(i, identity)| {
            let active = i == app.identity;
            let (badge, color) = if identity.scheme == IdentityScheme::Throwaway {
                ("temp", FAINT)
            } else {
                privacy_badge(identity.privacy)
            };
            ListItem::new(Line::from(vec![
                Span::styled(if active { "◆ " } else { "  " }, fg(ACCENT)),
                Span::styled(format!("{:<name_w$} ", truncate(&identity.name, name_w)), bold()),
                Span::styled(format!("{badge:<7}"), fg(color)),
                Span::styled(format!("{}h", identity.hops), faint()),
            ]))
        })
        .collect()
}

fn identity_details(app: &App, lines: &mut Vec<Line<'static>>) {
    let Some(identity) = app.identities.get(app.selected) else {
        lines.push(note("No identity selected."));
        lines.push(blank());
        lines.push(actions(&[("n", "new identity")]));
        return;
    };
    lines.push(section("Identity"));
    let mut name = vec![
        Span::styled(format!("{:<KEY_W$}", "Name"), muted()),
        Span::styled(identity.name.clone(), bold()),
    ];
    if app.selected == app.identity {
        name.push(Span::styled("  ◆ active zone", fg(ACCENT)));
    }
    lines.push(Line::from(name));
    lines.push(kv("Service ID", identity.sid.to_string()));
    let keys = match identity.scheme {
        IdentityScheme::Rooted => "rooted · post-quantum (SLH-DSA + ML-DSA roots)",
        IdentityScheme::Throwaway => "throwaway · single P-521 key",
    };
    lines.push(kv("Keys", keys));
    let kem = identity
        .kem
        .iter()
        .map(|k| match k {
            tarnet_api::types::KemAlgo::MlKem1024P521 => "ML-KEM-1024 + P-521",
            tarnet_api::types::KemAlgo::Hqc256P521 => "HQC-256 + P-521",
        })
        .collect::<Vec<_>>()
        .join(", ");
    let signing = match identity.signing {
        tarnet_api::types::SigningAlgo::Rooted => "keys named by its certificate",
        tarnet_api::types::SigningAlgo::Direct => "P-521",
        tarnet_api::types::SigningAlgo::Machine => "machine keys",
    };
    lines.push(kv("Signing", signing));
    lines.push(kv("Encryption", kem));
    lines.push(blank());

    lines.push(section("Privacy"));
    let preset = preset_of(identity.privacy, identity.hops)
        .map_or("custom", |i| PRESETS[i].0);
    lines.push(kv_styled("Level", preset, bold()));
    let (badge, color) = privacy_badge(identity.privacy);
    let inbound = match identity.privacy {
        PrivacyLevel::Public => badge.to_string(),
        PrivacyLevel::Hidden { intro_points } => format!("{badge} · {intro_points} intro points"),
    };
    lines.push(kv_styled("Inbound", inbound, fg(color)));
    let outbound = match identity.hops {
        0 => "direct · no relays".to_string(),
        1 => "1 relay hop".to_string(),
        n => format!("{n} relay hops"),
    };
    lines.push(kv_styled("Outbound", outbound, fg(if identity.hops == 0 { WARN } else { OK })));
    lines.push(blank());
    for line in privacy_explanation(identity.privacy, identity.hops) {
        lines.push(note(line));
    }
    lines.push(blank());
    let mut keys = vec![("enter", "use as zone")];
    if identity.scheme != IdentityScheme::Throwaway {
        keys.push(("e", "privacy"));
    }
    if identity.name != "default" {
        keys.push(("x", "delete"));
    }
    keys.push(("n", "new"));
    lines.push(actions(&keys));
}

/// Plain-language consequences of a privacy setting.
fn privacy_explanation(privacy: PrivacyLevel, hops: u8) -> Vec<String> {
    let inbound = match privacy {
        PrivacyLevel::Public => "Inbound: the zone publishes this node's address. Anyone who resolves it can connect directly and learn where it runs.".to_string(),
        PrivacyLevel::Hidden { intro_points } => format!(
            "Inbound: reached only through {intro_points} introduction point{} and a rendezvous; this node's address is never published. More intro points keep it reachable, not more anonymous.",
            if intro_points == 1 { "" } else { "s" }
        ),
    };
    let outbound = match hops {
        0 => "Outbound: connections go straight to the destination, which sees this node's address.".to_string(),
        n => format!(
            "Outbound: connections pass {n} relay{} first. More hops hide you better but add latency.",
            if n == 1 { "" } else { "s" }
        ),
    };
    vec![inbound, outbound]
}

fn render_identity_form(frame: &mut Frame, form: &IdentityForm) {
    let screen = frame.area();
    let width = screen.width.saturating_sub(4).min(72);
    let inner_w = width.saturating_sub(4) as usize;
    let explanation = privacy_explanation(form.privacy(), form.hops);
    let reductions = form.reductions();
    let mut lines: Vec<Line<'static>> = Vec::new();

    let row = |field: Field, label: &str, value: String, selector: bool, style: Style| {
        let focused = form.field == field;
        let marker = Span::styled(if focused { "▌ " } else { "  " }, fg(ACCENT));
        let label = Span::styled(
            format!("{label:<15}"),
            if focused { fg(ACCENT).add_modifier(Modifier::BOLD) } else { muted() },
        );
        let value = if selector && focused {
            vec![
                Span::styled("‹ ", fg(ACCENT)),
                Span::styled(value, style.add_modifier(Modifier::BOLD)),
                Span::styled(" ›", fg(ACCENT)),
            ]
        } else {
            vec![Span::styled(value, style)]
        };
        let mut spans = vec![marker, label];
        spans.extend(value);
        Line::from(spans)
    };

    let mut cursor = None;
    lines.push(blank());
    if form.editing.is_none() {
        // A text field: its whole width is underlined so it reads as one.
        let field_w = 24.max(form.name.chars().count() + 1).min(inner_w.saturating_sub(17).max(8));
        let mut name = row(Field::Name, "Name", String::new(), false, Style::default());
        name.spans.pop();
        let (text, style) = if form.name.is_empty() {
            ("e.g. entry, blog, alice".to_string(), faint())
        } else {
            (form.name.clone(), bold())
        };
        name.spans.push(Span::styled(format!("{text:<field_w$}"), style.add_modifier(Modifier::UNDERLINED)));
        if form.field == Field::Name {
            cursor = Some((2 + 15 + form.name.chars().count()) as u16);
        }
        lines.push(name);
    }
    let preset = form.preset();
    let preset_text = preset.map_or("Custom".to_string(), |i| PRESETS[i].0.to_string());
    lines.push(row(Field::Preset, "Preset", preset_text, true, Style::default()));
    if let Some(i) = preset {
        lines.extend(wrap_indented(PRESETS[i].1, inner_w, 17, faint()));
    }
    let (badge, color) = privacy_badge(form.privacy());
    lines.push(row(Field::Inbound, "Inbound", badge.to_string(), true, fg(color)));
    if form.hidden {
        lines.push(row(
            Field::IntroPoints,
            "Intro points",
            format!("{} of {MAX_INTRO_POINTS}", form.intro_points),
            true,
            Style::default(),
        ));
    }
    let hops = match form.hops {
        0 => "0 · direct".to_string(),
        n => format!("{n} of {MAX_HOPS}"),
    };
    lines.push(row(Field::Hops, "Outbound hops", hops, true, fg(if form.hops == 0 { WARN } else { OK })));
    let mut explain: Vec<Line<'static>> = vec![blank()];
    explain.extend(explanation.iter().flat_map(|line| wrap_indented(line, inner_w, 2, muted())));
    if form.editing.is_none() {
        explain.extend(wrap_indented(
            "Keys: a rooted post-quantum identity. Generating them takes a few seconds.",
            inner_w,
            2,
            faint(),
        ));
    }
    // The fields, warnings and buttons come first: on a short screen the
    // explanation gives way.
    let warning_rows = if form.confirmed && !reductions.is_empty() { reductions.len() * 2 + 3 } else { 0 };
    let error_rows = if form.error.is_some() { 3 } else { 0 };
    let tail_rows = 6 + warning_rows + error_rows;
    if lines.len() + explain.len() + tail_rows <= screen.height as usize {
        lines.extend(explain);
    }
    if form.confirmed && !reductions.is_empty() {
        lines.push(blank());
        lines.push(Line::styled("  This reduces anonymity:", fg(WARN).add_modifier(Modifier::BOLD)));
        for r in &reductions {
            lines.extend(wrap_indented(&format!("• {r}"), inner_w, 3, fg(WARN)));
        }
        lines.push(Line::styled("  Press Enter again to apply, Esc to cancel.", fg(WARN)));
    }
    if let Some(e) = &form.error {
        lines.push(blank());
        lines.extend(wrap_indented(&format!("✗ {e}"), inner_w, 2, fg(BAD)));
    }
    lines.push(blank());
    let submit = match (&form.editing, form.confirmed && !reductions.is_empty()) {
        (None, _) => "[ Create identity ]",
        (Some(_), false) => "[ Apply ]",
        (Some(_), true) => "[ Apply anyway ]",
    };
    let focused = form.field == Field::Submit;
    lines.push(Line::from(vec![
        Span::styled(if focused { "▌ " } else { "  " }, fg(ACCENT)),
        Span::styled(
            submit,
            if focused { fg(ACCENT).add_modifier(Modifier::BOLD | Modifier::REVERSED) } else { fg(ACCENT) },
        ),
    ]));
    lines.push(blank());
    lines.push(Line::styled("  ↑↓ field   ←→ change   enter confirm   esc cancel", faint()));

    // Wrapped height of the content, plus the border.
    let height = lines
        .iter()
        .map(|l| (l.width().max(1) as usize).div_ceil(inner_w.max(1)) as u16)
        .sum::<u16>()
        + 2;
    let height = height.min(screen.height);
    let area = Rect::new(
        screen.x + (screen.width - width) / 2,
        screen.y + (screen.height - height) / 2,
        width,
        height,
    );
    let title = match &form.editing {
        None => " New identity ".to_string(),
        Some((name, ..)) => format!(" Privacy · {name} "),
    };
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .title(Span::styled(title, fg(ACCENT).add_modifier(Modifier::BOLD)))
        .border_type(BorderType::Rounded)
        .border_style(fg(ACCENT))
        .padding(ratatui::widgets::Padding::horizontal(1));
    let inner = block.inner(area);
    frame.render_widget(Paragraph::new(lines).block(block).wrap(Wrap { trim: false }), area);
    if let Some(col) = cursor {
        // The name row is the second line (after a blank).
        frame.set_cursor_position((inner.x + col.min(inner.width.saturating_sub(1)), inner.y + 1));
    }
}

// ── Routing ──

fn route_items(app: &App, inner: usize) -> Vec<ListItem<'static>> {
    let compact = inner < 30;
    let dest_w = if compact { 8 } else { 12 };
    let show_transport = inner >= 44;
    app.sorted_routes()
        .into_iter()
        .map(|(dest, next_hop, cost)| {
            let (via, via_color) = match (dest == next_hop, compact) {
                (true, _) => ("direct".to_string(), OK),
                (false, true) => ("relay".to_string(), WARN),
                (false, false) => (format!("via {}", short_id(next_hop, 8)), WARN),
            };
            let via_w = if compact { 6 } else { 12 };
            let mut spans = vec![
                Span::raw(format!("{} ", short_id(dest, dest_w))),
                Span::styled(format!("{via:<via_w$} "), fg(via_color)),
                Span::styled(format!("{cost:>3}"), muted()),
            ];
            if show_transport {
                let transport = app.link_to(next_hop).map(|l| l.transport.clone()).unwrap_or_else(|| "-".into());
                spans.push(Span::styled(
                    format!("  {}", truncate(&transport, inner.saturating_sub(34))),
                    fg(ACCENT),
                ));
            }
            ListItem::new(Line::from(spans))
        })
        .collect()
}

/// One row per link: `● TCP/IPv4  ->  12.3ms  2s  4m10s`. Idle and age
/// columns drop out when the pane is narrow.
fn link_table(links: &[&LinkStatus], width: usize, lines: &mut Vec<Line<'static>>) {
    const RTT_W: usize = 9;
    const LOSS_W: usize = 6;
    const TIME_W: usize = 8;
    let transport_w = links.iter().map(|l| l.transport.chars().count()).max().unwrap_or(0).clamp(9, 16);
    let base = 2 + transport_w + 1 + 4 + RTT_W;
    let show_loss = width >= base + LOSS_W;
    let show_idle = width >= base + LOSS_W + TIME_W;
    let show_age = width >= base + LOSS_W + 2 * TIME_W;
    let transport_w = if width < base { transport_w.saturating_sub(base - width).max(6) } else { transport_w };

    let head = |text: &str, w: usize| Span::styled(format!("{text:<w$}"), faint());
    let mut header = vec![head("", 2), head("TRANSPORT", transport_w + 1), head("DIR", 4), head("RTT", RTT_W)];
    if show_loss {
        header.push(head("LOSS", LOSS_W));
    }
    if show_idle {
        header.push(head("IDLE", TIME_W));
    }
    if show_age {
        header.push(head("AGE", TIME_W));
    }
    lines.push(Line::from(header));

    for link in links {
        let active = link.state == "active";
        let arrow = if link.direction == "outbound" { "→" } else { "←" };
        let mut row = vec![
            Span::styled(if active { "● " } else { "○ " }, fg(if active { OK } else { FAINT })),
            Span::styled(
                format!("{:<transport_w$} ", truncate(&link.transport, transport_w)),
                if active { fg(ACCENT) } else { muted() },
            ),
            Span::raw(format!("{arrow:<4}")),
            Span::raw(format!("{:<RTT_W$}", format_rtt(link.rtt_us))),
        ];
        if show_loss {
            let color = match link.loss_rate {
                0 => FAINT,
                1..=5 => WARN,
                _ => BAD,
            };
            row.push(Span::styled(format!("{:<LOSS_W$}", format!("{}%", link.loss_rate)), fg(color)));
        }
        if show_idle {
            row.push(Span::styled(format!("{:<TIME_W$}", format_secs(link.idle_secs)), muted()));
        }
        if show_age {
            row.push(Span::styled(format!("{:<TIME_W$}", format_secs(link.age_secs)), muted()));
        }
        lines.push(Line::from(row));
    }
    let standby = links.iter().filter(|l| l.state != "active").count();
    if standby > 0 {
        lines.push(note(format!("● active  ○ standby ({standby})")));
    }
}

fn routing_details(app: &App, width: usize, lines: &mut Vec<Line<'static>>) {
    let Some(status) = &app.status else {
        lines.push(note("Waiting for daemon status…"));
        return;
    };
    let routes = app.sorted_routes();
    if let Some((dest, next_hop, cost)) = routes.get(app.selected) {
        lines.push(section("Selected route"));
        lines.push(kv_fit("Destination", &dest.to_string(), width));
        if dest == next_hop {
            lines.push(kv_styled("Next hop", "direct neighbour", fg(OK)));
        } else {
            lines.push(kv_fit("Next hop", &next_hop.to_string(), width));
        }
        lines.push(kv("Cost", cost.to_string()));
        lines.push(blank());
        lines.push(section("First-hop transport"));
        match status.peers.iter().find(|p| p.peer_id == *next_hop) {
            Some(peer) => {
                let mut links: Vec<_> = peer.links.iter().collect();
                links.sort_by_key(|l| l.state != "active");
                link_table(&links, width, lines);
            }
            None => lines.push(Line::styled("Next hop is not a connected peer (route may be stale)", fg(WARN))),
        }
        lines.push(blank());
    } else {
        lines.push(note("No routes yet. Routes appear as the node learns of other peers."));
        lines.push(blank());
    }

    let direct = status.routes.iter().filter(|(d, n, _)| d == n).count();
    lines.push(section("Table"));
    lines.push(kv("Routes", status.routes.len().to_string()));
    lines.push(kv("Direct", direct.to_string()));
    lines.push(kv("Via relay", (status.routes.len() - direct).to_string()));
    lines.push(kv("Neighbours", status.peers.len().to_string()));
    let mut by_transport: std::collections::BTreeMap<&str, (usize, usize)> = Default::default();
    for link in status.peers.iter().flat_map(|p| &p.links) {
        let entry = by_transport.entry(link.transport.as_str()).or_default();
        if link.state == "active" {
            entry.0 += 1;
        } else {
            entry.1 += 1;
        }
    }
    if !by_transport.is_empty() {
        lines.push(blank());
        lines.push(section("Transports"));
        for (name, (active, standby)) in by_transport {
            lines.push(kv(name, format!("{active} active · {standby} standby")));
        }
    }
}

// ── Services, TNS, lookup ──

fn service_details(app: &App, lines: &mut Vec<Line<'static>>) {
    let Some(file) = app.services.get(app.selected) else {
        lines.push(note("No service files. Add one to the services directory, then press r."));
        lines.push(kv("Directory", app.services_dir.display().to_string()));
        return;
    };
    let c = match &file.config {
        Err(e) => {
            lines.push(kv("File", file.path.display().to_string()));
            lines.push(blank());
            lines.push(Line::styled(format!("Invalid TOML: {e}"), fg(BAD)));
            lines.push(blank());
            lines.push(actions(&[("e", "edit")]));
            return;
        }
        Ok(c) => c,
    };
    lines.push(section("Name & destination"));
    lines.push(kv("Identity", c.identity.as_deref().unwrap_or("default")));
    lines.push(kv("TNS label", c.subdomain.as_deref().unwrap_or("@ (apex)")));
    lines.push(kv(
        "Record",
        if c.subdomain.is_none() { "identity" } else { c.record.as_deref().unwrap_or("vhost") },
    ));
    lines.push(kv("Destination", c.target.as_deref().unwrap_or("own identity")));
    lines.push(kv_styled(
        "Published",
        if c.publish { "yes · in TNS" } else { "no · local only" },
        fg(if c.publish { OK } else { WARN }),
    ));
    if let Some(identity) = app.identities.iter().find(|i| i.name == c.identity.as_deref().unwrap_or("default")) {
        let (badge, color) = privacy_badge(identity.privacy);
        lines.push(kv_styled("Privacy", describe_privacy(identity.privacy, identity.hops), fg(color)));
        if badge == "public" && c.publish {
            lines.push(note("Its identity is public: resolving this service reveals the node's address."));
        }
    } else {
        lines.push(kv_styled("Privacy", "identity missing on this daemon", fg(BAD)));
    }
    lines.push(blank());
    lines.push(section("Exposure"));
    lines.push(kv("Local target", &c.local));
    lines.push(kv("Protocol", &c.protocol));
    lines.push(kv("Port", c.port.map(|p| p.to_string()).unwrap_or_else(|| "from local address".into())));
    if let Some(pool) = &c.pool {
        lines.push(kv("Pool", pool));
    }
    lines.push(blank());
    lines.push(kv("File", file.path.display().to_string()));
    lines.push(blank());
    lines.push(actions(&[("enter", "compare with live TNS"), ("e", "edit"), ("R", "reload daemon")]));
}

fn label_details(app: &App, lines: &mut Vec<Line<'static>>) {
    let Some((name, records, public)) = app.labels.get(app.selected) else {
        lines.push(note("Service publications can exist in the DHT without a local label here."));
        lines.push(blank());
        lines.push(actions(&[("a", "add a record"), ("z", "switch zone")]));
        return;
    };
    lines.push(section("Label"));
    lines.push(kv_styled("Name", name.clone(), bold()));
    lines.push(kv("Zone", app.identity_name()));
    lines.push(kv_styled(
        "Visibility",
        if *public { "public · published to the DHT" } else { "private · this node only" },
        fg(if *public { OK } else { WARN }),
    ));
    lines.push(blank());
    lines.push(section("Records"));
    for record in records {
        lines.push(Line::raw(short_record(record)));
    }
    lines.push(blank());
    lines.push(actions(&[("enter", "resolve"), ("d", "remove")]));
}

fn lookup_context(app: &App) -> Vec<Line<'static>> {
    let mut lines = vec![kv("Starting zone", app.identity_name())];
    if let Some(identity) = app.identities.get(app.identity) {
        lines.push(Line::styled(identity.sid.to_string(), faint()));
    }
    lines.push(blank());
    if let Some((name, _)) = &app.lookup {
        lines.push(kv("Queried", name.clone()));
        if let Some(root) = name.rsplit('.').next() {
            if let Some((_, records, public)) = app.labels.iter().find(|(n, _, _)| n == root) {
                lines.push(blank());
                lines.push(kv("Local root", root));
                lines.push(Line::styled(
                    if *public { "published" } else { "private" },
                    fg(if *public { OK } else { WARN }),
                ));
                for record in records {
                    lines.push(Line::raw(short_record(record)));
                }
            }
        }
    } else {
        lines.push(actions(&[("/", "enter a name")]));
    }
    lines
}

fn lookup_details(app: &App, lines: &mut Vec<Line<'static>>) {
    let Some((name, result)) = &app.lookup else {
        lines.push(note("No lookup yet. Press / and enter a TNS name."));
        return;
    };
    lines.push(kv_styled("Name", name.clone(), bold()));
    lines.push(blank());
    for line in result.lines() {
        let style = if line.starts_with("MATCH:") {
            fg(OK).add_modifier(Modifier::BOLD)
        } else if line.starts_with("MISMATCH:") || line.contains("Not found") || line.contains("failed") {
            fg(BAD)
        } else if line.starts_with("Expected:") || line.starts_with("Note:") {
            fg(WARN)
        } else if line.starts_with("Result:") || line.starts_with("Recursive") {
            fg(ACCENT).add_modifier(Modifier::BOLD)
        } else {
            Style::default()
        };
        lines.push(Line::styled(line.to_string(), style));
    }
}

// ── DHT ──

/// Render at most this many bytes of retrieved content.
const DHT_PREVIEW_BYTES: usize = 4096;

fn dht_details(app: &App, lines: &mut Vec<Line<'static>>) {
    let Some(op) = app.dht_ops.get(app.selected) else {
        lines.push(section("DHT playground"));
        lines.push(Line::raw("Store and fetch content-addressed records in the DHT."));
        lines.push(blank());
        lines.push(actions(&[("p", "put text, or @path for a file"), ("g", "get by handle")]));
        lines.push(blank());
        lines.push(note("A handle is the decryption key plus the blob hash: whoever holds it can read the content."));
        return;
    };
    lines.push(section(op.kind));
    lines.push(Line::styled(op.note.clone(), fg(if op.ok { OK } else { BAD })));
    if !op.handle.is_empty() {
        lines.push(blank());
        lines.push(note("Handle (select to copy):"));
        lines.push(Line::styled(op.handle.clone(), bold()));
        lines.push(blank());
        lines.push(actions(&[("enter", "fetch again from the network")]));
    }
    let Some(data) = &op.data else { return };
    lines.push(blank());
    lines.push(section("Content"));
    lines.push(kv("Size", format_bytes(data.len() as u64)));
    lines.push(blank());
    let shown = &data[..data.len().min(DHT_PREVIEW_BYTES)];
    let text_len = match std::str::from_utf8(shown) {
        Ok(_) => Some(shown.len()),
        // A preview cut inside a multi-byte char is still text.
        Err(e) if e.error_len().is_none() && e.valid_up_to() > 0 => Some(e.valid_up_to()),
        Err(_) => None,
    };
    match text_len {
        Some(n) => lines.extend(String::from_utf8_lossy(&shown[..n]).lines().map(|l| Line::raw(l.to_string()))),
        None => {
            lines.push(note("binary · hex dump"));
            for (i, chunk) in shown.chunks(16).enumerate() {
                let hex: Vec<String> = chunk.iter().map(|b| format!("{b:02x}")).collect();
                let ascii: String =
                    chunk.iter().map(|&b| if (0x20..0x7f).contains(&b) { b as char } else { '.' }).collect();
                lines.push(Line::from(vec![
                    Span::styled(format!("{:04x}  ", i * 16), faint()),
                    Span::raw(format!("{:<47}  ", hex.join(" "))),
                    Span::styled(ascii, muted()),
                ]));
            }
        }
    }
    if data.len() > shown.len() {
        lines.push(note(format!("… {} more bytes not shown", data.len() - shown.len())));
    }
}

// ── Text prompt ──

fn render_input_popup(frame: &mut Frame, input: &Input, help_scroll: u16) {
    let screen = frame.area();
    let width = screen.width.saturating_sub(4).min(80);
    let help = input.help();
    let help_width = width.saturating_sub(6).max(1) as usize;
    // Allow for word wrapping as well as explicit line breaks.
    let help_height = if help.is_empty() {
        0
    } else {
        help.lines().map(|line| line.chars().count() / help_width + 1).sum::<usize>() as u16 + 1
    };
    let height = screen.height.min(7 + help_height);
    let area = Rect::new(
        screen.x + (screen.width - width) / 2,
        screen.y + (screen.height - height) / 2,
        width,
        height,
    );
    let accent = if input.destructive() { BAD } else { ACCENT };
    frame.render_widget(Clear, area);
    let block = Block::bordered()
        .title(Span::styled(format!(" {} ", input.title()), fg(accent).add_modifier(Modifier::BOLD)))
        .border_type(BorderType::Rounded)
        .border_style(fg(accent))
        .padding(ratatui::widgets::Padding::horizontal(1));
    let content = block.inner(area);
    frame.render_widget(block, area);
    frame.render_widget(
        Paragraph::new(input.label()).style(bold()).wrap(Wrap { trim: false }),
        Rect { y: content.y + 1, height: 1, ..content },
    );
    let field = Rect::new(content.x, content.y + 2, content.width, 1);
    // Reserve a cell for the cursor and scroll long values by terminal columns.
    let text = super::input_text(input);
    let prompt = "› ";
    let room = field.width.saturating_sub(prompt.len() as u16 + 1) as usize;
    let mut start = text.len();
    let mut used = 0;
    for (index, ch) in text.char_indices().rev() {
        let width = Span::raw(ch.to_string()).width();
        if used + width > room {
            break;
        }
        start = index;
        used += width;
    }
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(prompt, fg(accent).add_modifier(Modifier::BOLD)),
            Span::raw(text[start..].to_string()),
        ])),
        field,
    );
    frame.set_cursor_position((field.x + 2 + used as u16, field.y));
    frame.render_widget(
        Paragraph::new(if help.is_empty() {
            "enter confirm   esc cancel"
        } else {
            "enter confirm   esc cancel   PgUp/Dn help"
        })
        .style(faint()),
        Rect::new(content.x, content.y + 4, content.width, 1),
    );
    if !help.is_empty() && content.height > 6 {
        frame.render_widget(
            Paragraph::new(help)
                .style(muted())
                .scroll((help_scroll.min(help_height.saturating_sub(2)), 0))
                .wrap(Wrap { trim: false }),
            Rect::new(content.x, content.y + 6, content.width, content.height.saturating_sub(6)),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ratatui::{backend::TestBackend, Terminal};

    fn rendered(terminal: &Terminal<TestBackend>) -> String {
        terminal.backend().buffer().content().iter().map(|cell| cell.symbol()).collect()
    }

    #[test]
    fn record_value_popup_shows_example_and_controls() {
        for kind in ["identity", "zone", "vhost", "alias", "text"] {
            let mut terminal = Terminal::new(TestBackend::new(80, 24)).unwrap();
            let input = Input::SetValue { name: "example".into(), kind: kind.into(), value: String::new() };
            terminal.draw(|frame| render_input_popup(frame, &input, 0)).unwrap();
            let rendered = rendered(&terminal);
            assert!(rendered.contains("Example:"), "{kind}: {rendered}");
            assert!(rendered.contains("Format:"), "{kind}: {rendered}");
            assert!(rendered.contains("enter confirm"), "{kind}: {rendered}");
        }
    }

    #[test]
    fn identity_form_renders_fields_and_warns_on_downgrade() {
        let mut form = IdentityForm::create();
        let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
        terminal.draw(|frame| render_identity_form(frame, &form)).unwrap();
        let text = rendered(&terminal);
        for want in ["New identity", "Name", "Preset", "Public · relayed", "Outbound hops", "Create identity"] {
            assert!(text.contains(want), "missing {want}: {text}");
        }
        assert!(!text.contains("Intro points"), "a public identity has no intro points");
        // The name field is underlined across its width, placeholder included.
        let underlined = terminal
            .backend()
            .buffer()
            .content()
            .iter()
            .filter(|cell| cell.modifier.contains(Modifier::UNDERLINED))
            .count();
        assert!(underlined >= 24, "name field not underlined ({underlined} cells)");

        form.editing = Some(("svc".into(), PrivacyLevel::Hidden { intro_points: 3 }, 3));
        form.hidden = false;
        form.confirmed = true;
        let mut terminal = Terminal::new(TestBackend::new(80, 30)).unwrap();
        terminal.draw(|frame| render_identity_form(frame, &form)).unwrap();
        let text = rendered(&terminal);
        assert!(text.contains("This reduces anonymity"), "{text}");
        assert!(text.contains("Apply anyway"), "{text}");
        assert!(!text.contains("Intro points"), "public identities have no intro points");
    }

    #[test]
    fn small_form_still_fits_the_screen() {
        let form = IdentityForm::create();
        let mut terminal = Terminal::new(TestBackend::new(40, 12)).unwrap();
        terminal.draw(|frame| render_identity_form(frame, &form)).unwrap();
    }

    #[test]
    fn panel_layout_uses_columns_when_wide_and_rows_when_narrow() {
        let (a, b) = panel_areas(Rect::new(0, 0, 100, 20));
        assert_eq!(a.y, b.y);
        assert!(a.x < b.x);
        let (a, b) = panel_areas(Rect::new(0, 0, 60, 20));
        assert_eq!(a.x, b.x);
        assert!(a.y < b.y);
    }

    #[test]
    fn byte_counts_read_naturally() {
        assert_eq!(format_bytes(512), "512 B");
        assert_eq!(format_bytes(1536), "1.5 KiB");
        assert_eq!(format_bytes(5 * 1024 * 1024), "5.0 MiB");
    }
}
