//! `algiz-tui` — terminal UI (ratatui + crossterm), styled after Forseti's
//! `forseti-tui`: dense pipe-separated status header, horizontal text nav
//! buttons (selected = bold cyan, focused = reverse-video yellow), bordered
//! panels with `> Title` focus markers, row idioms (`> ` focus prefix,
//! ` [selected]` / ` [disabled: reason]` suffixes, DIM muted rows, red
//! errors), a Tab/Enter focus contract, and a hints + notice footer.
//! See forseti's `src/tui/render.rs` and `src/tui/widgets.rs`.
//!
//! Wired to the live daemon: reads `stats` from the read-only stats socket
//! and sends owner-authorized mutations (`sandbox.set`, `sandbox.test`) to
//! the control socket — the same NDJSON protocol the CLI uses, so
//! getpeereid peer-uid authorization applies unchanged. Long actions run
//! on a worker thread so the UI keeps refreshing.

use std::io;
use std::process::ExitCode;
use std::sync::mpsc::{channel, Receiver, TryRecvError};
use std::thread;
use std::time::{Duration, Instant};

use algiz_core::client::call;
use algiz_core::paths;
use algiz_core::pfctl::collapse_rule_stats;
use algiz_core::protocol::Request;
use algiz_core::state::ProfileSummary;
use algiz_core::stats::{fetch_stats, read_tail, Stats, LOG_TAIL_LINES};
use crossterm::event::{self, Event, KeyCode, KeyEventKind, KeyModifiers};
use ratatui::layout::{Constraint, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Clear, Paragraph, Wrap};
use ratatui::{DefaultTerminal, Frame};

const PAGES: [&str; 4] = ["Profiles", "Sandboxes", "Activity", "Logs"];
const REFRESH_INTERVAL: Duration = Duration::from_secs(3);
const SET_TIMEOUT: Duration = Duration::from_secs(60);
const TEST_TIMEOUT: Duration = Duration::from_secs(150);

// ------------------------------------------------------------- focus ring

/// Focusable targets, in ring order (Forseti contracts Tab/Shift+Tab
/// through visible controls; Enter activates the focused one).
#[derive(Clone, Copy, PartialEq, Eq)]
enum Focus {
    Nav(usize),
    Profile(usize),
    Action(u8), // 0 = activate, 1 = deactivate, 2 = test
}

// ------------------------------------------------------------- app state

struct App {
    tab: usize,
    show_help: bool,
    selected: usize,
    focus: usize,
    no_color: bool,
    stats: Option<Stats>,
    stats_error: Option<String>,
    last_refresh: Instant,
    busy: Option<String>,
    action_rx: Option<Receiver<Result<(), String>>>,
    notice: Option<(String, bool)>,
    activity_lines: Vec<String>,
    activity_error: Option<String>,
    daemon_lines: Vec<String>,
    daemon_error: Option<String>,
}

impl App {
    fn new() -> Self {
        let mut app = App {
            tab: 0,
            show_help: false,
            selected: 0,
            focus: 0,
            no_color: std::env::var_os("NO_COLOR").is_some(),
            stats: None,
            stats_error: None,
            last_refresh: Instant::now() - REFRESH_INTERVAL,
            busy: None,
            action_rx: None,
            notice: None,
            activity_lines: Vec::new(),
            activity_error: None,
            daemon_lines: Vec::new(),
            daemon_error: None,
        };
        app.refresh();
        app
    }

    fn refresh(&mut self) {
        self.last_refresh = Instant::now();
        match fetch_stats() {
            Ok(s) => {
                if !s.profiles.is_empty() && self.selected >= s.profiles.len() {
                    self.selected = s.profiles.len() - 1;
                }
                self.stats = Some(s);
                self.stats_error = None;
            }
            Err(e) => self.stats_error = Some(e),
        }
        match read_tail(paths::AUDIT_LOG, LOG_TAIL_LINES) {
            Ok(lines) => {
                self.activity_lines = lines;
                self.activity_error = None;
            }
            Err(e) => self.activity_error = Some(e),
        }
        match read_tail(paths::DAEMON_LOG, LOG_TAIL_LINES) {
            Ok(lines) => {
                self.daemon_lines = lines;
                self.daemon_error = None;
            }
            Err(e) => self.daemon_error = Some(e),
        }
        self.clamp_focus();
    }

    /// The focus ring: nav pages first, then the current page's rows
    /// (Forseti cycles Tab through visible enabled controls).
    fn focus_ring(&self) -> Vec<Focus> {
        let mut ring: Vec<Focus> = (0..PAGES.len()).map(Focus::Nav).collect();
        if self.tab == 0 {
            if let Some(stats) = &self.stats {
                for i in 0..stats.profiles.len() {
                    ring.push(Focus::Profile(i));
                }
                ring.push(Focus::Action(0));
                ring.push(Focus::Action(1));
                ring.push(Focus::Action(2));
            }
        }
        ring
    }

    fn clamp_focus(&mut self) {
        let len = self.focus_ring().len();
        if len == 0 {
            self.focus = 0;
        } else if self.focus >= len {
            self.focus = len - 1;
        }
    }

    fn focused(&self) -> Option<Focus> {
        self.focus_ring().get(self.focus).copied()
    }

    fn focus_delta(&mut self, delta: i32) {
        let len = self.focus_ring().len() as i32;
        if len == 0 {
            return;
        }
        self.focus = (self.focus as i32 + delta).rem_euclid(len) as usize;
        // NOTE: focus ≠ selection (Forseti model) — Enter on a profile row
        // does the selecting (activate_focused), so tabbing past rows does
        // not silently change which profile actions apply to.
    }

    fn selected_profile(&self) -> Option<&ProfileSummary> {
        self.stats
            .as_ref()
            .and_then(|s| s.profiles.get(self.selected))
    }

    fn stats(&self) -> Option<&Stats> {
        self.stats.as_ref()
    }

    fn stats_error(&self) -> Option<&str> {
        self.stats_error.as_deref()
    }

    /// Activate the focused control (Forseti: Enter/Space activates).
    fn activate_focused(&mut self) {
        match self.focused() {
            Some(Focus::Nav(i)) => {
                self.tab = i;
                self.clamp_focus();
            }
            Some(Focus::Profile(i)) => self.selected = i,
            Some(Focus::Action(0)) => self.set_selected(true),
            Some(Focus::Action(1)) => self.set_selected(false),
            Some(Focus::Action(2)) => self.test_selected(),
            Some(Focus::Action(_)) => {}
            None => {}
        }
    }

    /// Start a control-socket mutation on a worker thread so the UI keeps
    /// drawing while it runs (the test probe takes ~5 s).
    fn start_action(&mut self, desc: String, req: Request, timeout: Duration) {
        let (tx, rx) = channel();
        thread::spawn(move || {
            let result = call(paths::CONTROL_SOCK, &req, timeout).map(|_| ());
            let _ = tx.send(result);
        });
        self.busy = Some(desc);
        self.action_rx = Some(rx);
        self.notice = None;
    }

    fn poll_action(&mut self) {
        let Some(rx) = &self.action_rx else { return };
        match rx.try_recv() {
            Ok(Ok(())) => {
                let desc = self.busy.take().unwrap_or_default();
                self.action_rx = None;
                self.notice = Some((format!("✓ {desc}"), false));
                self.refresh();
            }
            Ok(Err(e)) => {
                let desc = self.busy.take().unwrap_or_default();
                self.action_rx = None;
                self.notice = Some((format!("✗ {desc}: {e}"), true));
                self.refresh();
            }
            Err(TryRecvError::Empty) => {}
            Err(TryRecvError::Disconnected) => {
                self.busy = None;
                self.action_rx = None;
                self.notice = Some(("action worker disconnected".into(), true));
            }
        }
    }

    fn set_selected(&mut self, on: bool) {
        if self.busy.is_some() {
            return;
        }
        let Some(p) = self.selected_profile() else {
            self.notice = Some(("no profile selected (is the daemon running?)".into(), true));
            return;
        };
        if p.active == on {
            self.notice = Some((
                format!("{} is already {}", p.name, if on { "active" } else { "inactive" }),
                true,
            ));
            return;
        }
        let name = p.name.clone();
        let desc = format!("sandbox {name} {}", if on { "on" } else { "off" });
        self.start_action(desc, Request::SandboxSet { name, on }, SET_TIMEOUT);
    }

    fn test_selected(&mut self) {
        if self.busy.is_some() {
            return;
        }
        let Some(p) = self.selected_profile() else {
            self.notice = Some(("no profile selected (is the daemon running?)".into(), true));
            return;
        };
        if !p.active {
            self.notice = Some((format!("{} is not active — activate it first", p.name), true));
            return;
        }
        let name = p.name.clone();
        let desc = format!("sandbox test {name}");
        self.start_action(desc, Request::SandboxTest { name }, TEST_TIMEOUT);
    }
}

// ------------------------------------------------------------- main loop

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("algiz-tui: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> io::Result<()> {
    let mut terminal = ratatui::init();
    let result = run_app(&mut terminal);
    ratatui::restore();
    result
}

fn run_app(terminal: &mut DefaultTerminal) -> io::Result<()> {
    let mut app = App::new();
    loop {
        terminal.draw(|frame| view(frame, &app))?;
        app.poll_action();
        if app.action_rx.is_none() && app.last_refresh.elapsed() >= REFRESH_INTERVAL {
            app.refresh();
        }
        if !event::poll(Duration::from_millis(250))? {
            continue;
        }
        if let Event::Key(key) = event::read()? {
            if key.kind != KeyEventKind::Press {
                continue;
            }
            let shift = key.modifiers.contains(KeyModifiers::SHIFT);
            match key.code {
                KeyCode::Char('q') | KeyCode::Esc if !app.show_help => return Ok(()),
                KeyCode::Esc | KeyCode::Char('q') => app.show_help = false,
                KeyCode::F(1) | KeyCode::Char('?') => app.show_help = !app.show_help,
                KeyCode::Right | KeyCode::Char('l') => {
                    app.tab = (app.tab + 1) % PAGES.len();
                    app.focus = app.tab; // focus follows the page's nav button
                    app.clamp_focus();
                }
                KeyCode::Left | KeyCode::Char('h') => {
                    app.tab = (app.tab + PAGES.len() - 1) % PAGES.len();
                    app.focus = app.tab;
                    app.clamp_focus();
                }
                KeyCode::Tab | KeyCode::Down | KeyCode::Char('j') => app.focus_delta(1),
                KeyCode::BackTab | KeyCode::Up | KeyCode::Char('k') => {
                    let _ = shift;
                    app.focus_delta(-1)
                }
                KeyCode::Enter | KeyCode::Char(' ') => app.activate_focused(),
                KeyCode::Char('r') => app.refresh(),
                KeyCode::Char('o') => app.set_selected(true),
                KeyCode::Char('f') => app.set_selected(false),
                KeyCode::Char('t') => app.test_selected(),
                _ => {}
            }
        }
    }
}

// ------------------------------------------------------------- row idioms
// Ported from forseti's src/tui/widgets.rs (row_style, prefix/suffix text).

fn row_style(
    focused: bool,
    selected: bool,
    heading: bool,
    muted: bool,
    error: bool,
    disabled: bool,
    no_color: bool,
) -> Style {
    let mut style = Style::default();
    if heading {
        style = style.add_modifier(Modifier::BOLD);
        if !no_color {
            style = style.fg(Color::Cyan);
        }
    }
    if muted {
        style = style.add_modifier(Modifier::DIM);
    }
    if error {
        style = style.fg(if no_color { Color::Reset } else { Color::Red });
    }
    if disabled {
        style = style.add_modifier(Modifier::DIM);
    }
    if selected {
        style = style.add_modifier(Modifier::BOLD);
    }
    if focused {
        style = style.add_modifier(Modifier::REVERSED);
        if !no_color {
            style = style.fg(Color::Yellow).bg(Color::DarkGray);
        }
    }
    style
}

fn focus_prefix(focused: bool) -> &'static str {
    if focused { "> " } else { "  " }
}

fn selected_suffix(selected: bool) -> &'static str {
    if selected { " [selected]" } else { "" }
}

fn disabled_suffix(reason: Option<&str>) -> String {
    match reason {
        Some(r) => format!(" [disabled: {r}]"),
        None => String::new(),
    }
}

/// Bordered panel title; the panel containing focus gets the `> ` marker
/// (Forseti draw_panel idiom).
fn panel_block(title: &str, has_focus: bool) -> Block<'static> {
    let title = if has_focus {
        format!("> {title} ")
    } else {
        format!(" {title} ")
    };
    Block::default().borders(Borders::ALL).title(title)
}

// ------------------------------------------------------------- rendering

fn view(frame: &mut Frame, app: &App) {
    let area = frame.area();
    if area.width < 40 || area.height < 12 {
        // Forseti draw_frame: explicit too-small message.
        let msg = format!(
            "Terminal too small (need at least 40x12)\nCurrent size: {}x{}\nResize terminal or press q to quit",
            area.width, area.height
        );
        frame.render_widget(Paragraph::new(msg), area);
        return;
    }

    let header = header_lines(app, area.width as usize);
    let header_h = header.len().clamp(1, 3) as u16;
    let constraints = [
        Constraint::Length(header_h),
        Constraint::Length(1),
        Constraint::Min(3),
        Constraint::Length(2),
    ];
    let chunks = Layout::vertical(constraints).split(area);

    frame.render_widget(
        Paragraph::new(header).wrap(Wrap { trim: false }),
        chunks[0],
    );
    frame.render_widget(Paragraph::new(Line::from(nav_spans(app))), chunks[1]);
    render_body(frame, app, chunks[2]);
    render_footer(frame, app, chunks[3]);

    if app.show_help {
        render_help(frame, app);
    }
}

/// Dense pipe-separated status header (Forseti draw_frame idiom).
fn header_lines(app: &App, width: usize) -> Vec<Line<'static>> {
    let page = PAGES[app.tab];
    let text = match app.stats() {
        Some(s) => {
            let sel_txt = app
                .selected_profile()
                .map(|p| {
                    format!(
                        "{} ({})",
                        p.name,
                        if p.active { "active" } else { "inactive" }
                    )
                })
                .unwrap_or_else(|| "no selection".to_string());
            format!(
                "Algiz | pages: {} | {page} | algizd {} (up {}s) | pf {} | anchor {} | {} active | {}",
                PAGES.join(" "),
                s.version,
                s.uptime_secs,
                if s.pf_enabled { "on" } else { "off" },
                if s.anchor_loaded { "loaded" } else { "unloaded" },
                s.sandboxes.len(),
                sel_txt
            )
        }
        None => format!(
            "Algiz | pages: {} | {page} | daemon: {}",
            PAGES.join(" "),
            app.stats_error().unwrap_or("connecting…")
        ),
    };
    let is_error = app.stats.is_none();
    // Wrap by display width like forseti's wrap_display (log/header text is
    // ASCII per project rules, so char count == display width).
    let mut lines = Vec::new();
    let mut current = String::new();
    for word in text.split_inclusive(' ') {
        if current.len() + word.len() > width.max(1) && !current.is_empty() {
            lines.push(std::mem::take(&mut current));
        }
        current.push_str(word);
    }
    if !current.is_empty() {
        lines.push(current);
    }
    lines
        .into_iter()
        .map(|l| {
            if is_error {
                Line::from(Span::styled(
                    l,
                    row_style(false, false, false, false, true, false, app.no_color),
                ))
            } else {
                Line::from(l)
            }
        })
        .collect()
}


/// Horizontal text nav buttons (Forseti build_nav_lines idiom): selected
/// page is bold cyan; the focused nav button is reverse-video yellow.
fn nav_spans(app: &App) -> Vec<Span<'static>> {
    let focused = app.focused();
    let mut spans = Vec::new();
    for (i, page) in PAGES.iter().enumerate() {
        if i > 0 {
            spans.push(Span::raw(" "));
        }
        let is_focused = matches!(focused, Some(Focus::Nav(j)) if j == i);
        let label = format!("{}{}  ", focus_prefix(is_focused), page);
        let mut style = Style::default();
        if i == app.tab {
            style = style.add_modifier(Modifier::BOLD);
            if !app.no_color {
                style = style.fg(Color::Cyan);
            }
        }
        if is_focused {
            style = Style::default().add_modifier(Modifier::REVERSED);
            if !app.no_color {
                style = style.fg(Color::Yellow).bg(Color::DarkGray);
            }
        }
        spans.push(Span::styled(label, style));
    }
    spans
}

fn render_body(frame: &mut Frame, app: &App, area: Rect) {
    match app.tab {
        0 => {
            // Forseti two-panel split: 32% list / 68% inspector.
            let rects = Layout::horizontal([
                Constraint::Percentage(32),
                Constraint::Percentage(68),
            ])
            .split(area);
            render_profiles_list(frame, app, rects[0]);
            render_inspector(frame, app, rects[1]);
        }
        1 => render_sandboxes(frame, app, area),
        2 => render_log(frame, app, area, true),
        _ => render_log(frame, app, area, false),
    }
}

fn render_profiles_list(frame: &mut Frame, app: &App, area: Rect) {
    let focused = app.focused();
    let has_focus = matches!(focused, Some(Focus::Profile(_)));
    let block = panel_block("Profiles", has_focus);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line<'static>> = Vec::new();
    match app.stats() {
        Some(stats) if !stats.profiles.is_empty() => {
            for (i, p) in stats.profiles.iter().enumerate() {
                let is_focused = matches!(focused, Some(Focus::Profile(j)) if j == i);
                let is_selected = i == app.selected;
                let marker = if p.active { "●" } else { "○" };
                let mut marker_style = if p.active && !app.no_color {
                    Style::default().fg(Color::Cyan)
                } else {
                    Style::default().add_modifier(Modifier::DIM)
                };
                if is_focused {
                    marker_style = marker_style.add_modifier(Modifier::REVERSED);
                    if !app.no_color {
                        marker_style = marker_style.fg(Color::Yellow).bg(Color::DarkGray);
                    }
                }
                let style = row_style(
                    is_focused,
                    is_selected,
                    false,
                    false,
                    false,
                    false,
                    app.no_color,
                );
                lines.push(Line::from(vec![
                    Span::styled(format!("{}{} ", focus_prefix(is_focused), marker), marker_style),
                    Span::styled(
                        format!("{}{}", p.name, selected_suffix(is_selected)),
                        style,
                    ),
                ]));
            }
        }
        Some(_) => lines.push(Line::from(Span::styled(
            "  no profiles enacted",
            row_style(false, false, false, true, false, false, app.no_color),
        ))),
        None => lines.push(Line::from(Span::styled(
            "  connecting…",
            row_style(false, false, false, true, false, false, app.no_color),
        ))),
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        inner,
    );
}

fn render_inspector(frame: &mut Frame, app: &App, area: Rect) {
    let focused = app.focused();
    let has_focus = matches!(focused, Some(Focus::Action(_)));
    let block = panel_block("Inspector", has_focus);
    let inner = block.inner(area);
    frame.render_widget(block, area);

    let mut lines: Vec<Line<'static>> = Vec::new();
    let nc = app.no_color;
    match app.selected_profile() {
        None => {
            let msg = match app.stats_error() {
                Some(e) => format!("  error: {e}"),
                None => "  no profile selected".to_string(),
            };
            let is_err = app.stats_error().is_some();
            lines.push(Line::from(Span::styled(
                msg,
                row_style(false, false, false, false, is_err, false, nc),
            )));
            if app.stats_error().is_some() {
                lines.push(Line::from(Span::styled(
                    "  is algizd running? (sudo launchctl kickstart -k system/com.algiz.daemon)",
                    row_style(false, false, false, true, false, false, nc),
                )));
            }
        }
        Some(p) => {
            // Heading row (bold cyan), then muted detail rows.
            lines.push(Line::from(Span::styled(
                format!("  {}", p.name),
                row_style(false, false, true, false, false, false, nc),
            )));
            lines.push(Line::from(Span::styled(
                format!("  {}", p.description),
                Style::default(),
            )));
            let uid = p
                .uid
                .map(|u| u.to_string())
                .unwrap_or_else(|| "—".to_string());
            lines.push(Line::from(Span::styled(
                format!(
                    "  mode: {} · uid {} · {} egress rules · {}",
                    p.network_mode, uid, p.egress_rules,
                    if p.active { "active" } else { "inactive" }
                ),
                row_style(false, false, false, true, false, false, nc),
            )));
            lines.push(Line::from(Span::styled(
                format!("  {} · {}", p.service_user, p.binary),
                row_style(false, false, false, true, false, false, nc),
            )));
            lines.push(Line::from(""));
            // Action rows: focusable, Enter runs; disabled rows carry the
            // forseti "[disabled: reason]" suffix.
            let actions: [(u8, &str, bool, Option<&str>); 3] = [
                (0, "Activate", !p.active, (!p.active).then_some("already active")),
                (1, "Deactivate", p.active, (!p.active).then_some("not active")),
                (2, "Test", p.active, (!p.active).then_some("not active")),
            ];
            for (kind, label, enabled, reason) in actions {
                let is_focused = matches!(focused, Some(Focus::Action(k)) if k == kind);
                let busy = app.busy.is_some();
                let disabled = !enabled || busy;
                let reason = if busy {
                    Some("action in progress")
                } else {
                    reason
                };
                let text = format!(
                    "{}{}{}",
                    focus_prefix(is_focused),
                    label,
                    disabled_suffix(if disabled { reason } else { None })
                );
                lines.push(Line::from(Span::styled(
                    text,
                    row_style(is_focused, false, false, false, false, disabled, nc),
                )));
            }
        }
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        inner,
    );
}


fn render_sandboxes(frame: &mut Frame, app: &App, area: Rect) {
    let block = panel_block("Sandboxes", false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let nc = app.no_color;
    let mut lines: Vec<Line<'static>> = Vec::new();
    let heading = |text: String| {
        Line::from(Span::styled(
            format!("  {text}"),
            row_style(false, false, true, false, false, false, nc),
        ))
    };
    let note = |text: String| Line::from(Span::raw(format!("  {text}")));
    let muted = |text: String| {
        Line::from(Span::styled(
            format!("  {text}"),
            row_style(false, false, false, true, false, false, nc),
        ))
    };

    match app.stats() {
        None => {
            lines.push(Line::from(Span::styled(
                format!(
                    "  error: {}",
                    app.stats_error().unwrap_or("connecting…")
                ),
                row_style(false, false, false, false, true, false, nc),
            )));
        }
        Some(s) => {
            let yn = |b: bool| if b { "yes" } else { "no" };
            lines.push(heading("pf".into()));
            lines.push(note(format!(
                "enabled: {} · anchor loaded: {} · enabled by algiz: {}",
                yn(s.pf_enabled),
                yn(s.anchor_loaded),
                yn(s.pf_enabled_by_us)
            )));
            lines.push(muted(format!("anchor: {}", s.anchor)));
            lines.push(muted(format!(
                "algizd {} · up {}s · storage {:.1} MB · logs readable without sudo: {}",
                s.version,
                s.uptime_secs,
                s.storage_bytes as f64 / 1_000_000.0,
                yn(s.logs_readable)
            )));
            lines.push(Line::from(""));
            lines.push(heading("Active sandboxes".into()));
            if s.sandboxes.is_empty() {
                lines.push(muted("none — activate one from the Profiles page".into()));
            }
            for sb in &s.sandboxes {
                lines.push(Line::from(vec![
                    Span::styled(
                        "  ● ",
                        if nc {
                            Style::default()
                        } else {
                            Style::default().fg(Color::Cyan)
                        },
                    ),
                    Span::raw(format!(
                        "{} — {} (uid {}) — {} process(es)",
                        sb.name, sb.service_user, sb.uid, sb.processes
                    )),
                ]));
            }
            lines.push(Line::from(""));
            lines.push(heading("Rule counters (collapsed, blocks first)".into()));
            let collapsed = collapse_rule_stats(&s.rules);
            if collapsed.is_empty() {
                lines.push(muted("no anchor rules loaded".into()));
            }
            let mut blocks: Vec<_> = collapsed
                .iter()
                .filter(|r| r.rule.starts_with("block"))
                .collect();
            let mut passes: Vec<_> = collapsed
                .iter()
                .filter(|r| !r.rule.starts_with("block"))
                .collect();
            blocks.sort_by_key(|r| std::cmp::Reverse(r.packets));
            passes.sort_by_key(|r| std::cmp::Reverse(r.packets));
            for r in blocks.iter().chain(passes.iter()).take(14) {
                let is_block = r.rule.starts_with("block");
                lines.push(Line::from(Span::styled(
                    format!(
                        "  {:>8} packets {:>10} evals  {}",
                        r.packets, r.evaluations, r.rule
                    ),
                    if is_block {
                        row_style(false, false, false, false, true, false, nc)
                    } else {
                        row_style(false, false, false, true, false, false, nc)
                    },
                )));
            }
        }
    }
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        inner,
    );
}

fn render_log(frame: &mut Frame, app: &App, area: Rect, activity: bool) {
    let title = if activity { "Activity" } else { "Logs" };
    let block = panel_block(title, false);
    let inner = block.inner(area);
    frame.render_widget(block, area);
    let nc = app.no_color;
    let (lines, error) = if activity {
        (&app.activity_lines, &app.activity_error)
    } else {
        (&app.daemon_lines, &app.daemon_error)
    };

    let mut out: Vec<Line<'static>> = Vec::new();
    match error {
        Some(e) => {
            out.push(Line::from(Span::styled(
                format!("  error: {e}"),
                row_style(false, false, false, false, true, false, nc),
            )));
            out.push(Line::from(Span::styled(
                "  hint: log files are root-only while any sandbox is active (SECURITY.md)",
                row_style(false, false, false, true, false, false, nc),
            )));
        }
        None => {
            if lines.is_empty() {
                out.push(Line::from(Span::styled(
                    "  (empty)",
                    row_style(false, false, false, true, false, false, nc),
                )));
            } else {
                let start = lines.len().saturating_sub(inner.height as usize);
                for l in &lines[start..] {
                    out.push(Line::from(Span::styled(
                        format!("  {l}"),
                        row_style(false, false, false, true, false, false, nc),
                    )));
                }
            }
        }
    }
    frame.render_widget(
        Paragraph::new(out).wrap(Wrap { trim: false }),
        inner,
    );
}

/// Hints line + notice line (Forseti footer idiom: "Error: …" /
/// "Notice: …" / "Ready").
fn render_footer(frame: &mut Frame, app: &App, area: Rect) {
    let hints = "Tab/arrows: focus · Enter: activate · h/l: pages · o/f/t: on/off/test · r: refresh · F1/?: help · q: quit";
    let (notice, is_error, is_busy) = if let Some(busy) = &app.busy {
        (format!("Working: {busy} …"), false, true)
    } else if let Some((msg, err)) = &app.notice {
        (
            if *err {
                format!("Error: {msg}")
            } else {
                format!("Notice: {msg}")
            },
            *err,
            false,
        )
    } else if let Some(e) = app.stats_error() {
        (format!("Error: {e}"), true, false)
    } else {
        ("Ready".to_string(), false, false)
    };
    let notice_style = if is_error {
        row_style(false, false, false, false, true, false, app.no_color)
    } else if is_busy {
        let mut s = Style::default();
        if !app.no_color {
            s = s.fg(Color::Yellow);
        }
        s
    } else {
        row_style(false, false, false, true, false, false, app.no_color)
    };
    let lines = vec![
        Line::from(Span::styled(
            hints,
            row_style(false, false, false, true, false, false, app.no_color),
        )),
        Line::from(Span::styled(notice, notice_style)),
    ];
    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }),
        area,
    );
}

fn render_help(frame: &mut Frame, app: &App) {
    let nc = app.no_color;
    let heading = |t: &str| {
        Line::from(Span::styled(
            t.to_string(),
            row_style(false, false, true, false, false, false, nc),
        ))
    };
    let note = |t: &str| Line::from(Span::raw(format!("  {t}")));
    let lines = vec![
        heading("Algiz TUI — keybindings"),
        Line::from(""),
        heading("Focus and navigation".into()),
        note("Tab / Shift+Tab   next / previous control"),
        note("Up / Down         previous / next control (j / k alias)"),
        note("Left / Right      switch page (h / l alias)"),
        note("Enter / Space     activate focused control"),
        note("o / f / t         activate / deactivate / test selected profile"),
        note("r                 refresh now (auto every 3s)"),
        note("F1 / ?            toggle this help"),
        note("q / Esc           quit (Esc closes help first)"),
        Line::from(""),
        heading("About".into()),
        note("Actions go to the control socket as your uid; the daemon"),
        note("authorizes owner/root peers via getpeereid (same as the CLI)."),
        note("Styled after Forseti's forseti-tui (render.rs / widgets.rs)."),
    ];
    let block = panel_block("Help", true);
    let paragraph = Paragraph::new(lines)
        .block(block)
        .wrap(Wrap { trim: false });
    let area = centered_rect(64, 80, frame.area());
    frame.render_widget(Clear, area);
    frame.render_widget(paragraph, area);
}

fn centered_rect(percent_x: u16, percent_y: u16, area: Rect) -> Rect {
    let vertical = Layout::vertical([
        Constraint::Percentage((100 - percent_y) / 2),
        Constraint::Percentage(percent_y),
        Constraint::Percentage((100 - percent_y) / 2),
    ])
    .split(area);
    Layout::horizontal([
        Constraint::Percentage((100 - percent_x) / 2),
        Constraint::Percentage(percent_x),
        Constraint::Percentage((100 - percent_x) / 2),
    ])
    .split(vertical[1])[1]
}
