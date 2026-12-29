//! `algiz-gui` — desktop UI (iced 0.14), styled after Forseti's GUI:
//! the dark-studio design system in `style.rs` (ported from Forseti's
//! `src/ui/style.rs`) and the shell composition from `src/ui/mod.rs`
//! (app background, navigation sidebar, main panel region).
//!
//! Wired to the live daemon: refreshes `stats` + log tails from the
//! read-only stats socket every 3 s (blocking I/O on `spawn_blocking` so
//! the UI never freezes) and sends owner-authorized mutations
//! (`sandbox.set`, `sandbox.test`) to the control socket — the same NDJSON
//! protocol the CLI and TUI use, so getpeereid peer-uid authorization
//! applies unchanged.

mod style;

use std::time::Duration;

use algiz_core::client::call;
use algiz_core::paths;
use algiz_core::pfctl::collapse_rule_stats;
use algiz_core::protocol::Request;
use algiz_core::stats::{take_snapshot, Snapshot, Stats};
use iced::widget::{button, column, container, row, scrollable, text, Space};
use iced::{Alignment, Element, Length, Task};

use style as st;

const REFRESH_INTERVAL: Duration = Duration::from_secs(3);
const SET_TIMEOUT: Duration = Duration::from_secs(60);
const TEST_TIMEOUT: Duration = Duration::from_secs(150);

fn main() -> iced::Result {
    iced::application(Algiz::boot, update, view)
        .title("Algiz")
        .window(iced::window::Settings {
            size: iced::Size::new(1280.0, 800.0),
            min_size: Some(iced::Size::new(960.0, 600.0)),
            ..iced::window::Settings::default()
        })
        .subscription(subscription)
        .run()
}

// ------------------------------------------------------------- state

#[derive(Default)]
struct Algiz {
    section: SidebarSection,
    snapshot: Option<Snapshot>,
    selected: usize,
    busy: Option<String>,
    notice: Option<(String, bool)>,
    refreshing: bool,
}

impl Algiz {
    fn boot() -> (Self, Task<Message>) {
        (Self::default(), refresh_task())
    }

    fn stats(&self) -> Option<&Stats> {
        self.snapshot.as_ref().and_then(|s| s.stats.as_ref().ok())
    }

    fn stats_error(&self) -> Option<&str> {
        self.snapshot
            .as_ref()
            .and_then(|s| s.stats.as_ref().err().map(String::as_str))
    }
}

#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
enum SidebarSection {
    #[default]
    Profiles,
    Sandboxes,
    Activity,
    Logs,
}

impl SidebarSection {
    fn title(self) -> &'static str {
        match self {
            SidebarSection::Profiles => "Profiles",
            SidebarSection::Sandboxes => "Sandboxes",
            SidebarSection::Activity => "Activity",
            SidebarSection::Logs => "Logs",
        }
    }
}

#[derive(Debug, Clone)]
enum Message {
    Select(SidebarSection),
    SelectProfile(usize),
    Tick,
    Refresh,
    SnapshotReady(Snapshot),
    SetActive(bool),
    Test,
    ActionDone(Result<String, String>),
}

// ------------------------------------------------------------- tasks

/// Blocking daemon I/O must not run on the UI thread: spawn_blocking.
fn refresh_task() -> Task<Message> {
    Task::perform(
        async {
            tokio::task::spawn_blocking(take_snapshot)
                .await
                .unwrap_or_else(|e| Snapshot {
                    stats: Err(format!("refresh task failed: {e}")),
                    activity: Err(format!("refresh task failed: {e}")),
                    daemon_log: Err(format!("refresh task failed: {e}")),
                })
        },
        Message::SnapshotReady,
    )
}

fn action_task(desc: String, req: Request, timeout: Duration) -> Task<Message> {
    Task::perform(
        async move {
            tokio::task::spawn_blocking(move || {
                call(paths::CONTROL_SOCK, &req, timeout).map(|_| desc)
            })
            .await
            .unwrap_or_else(|e| Err(format!("action task failed: {e}")))
        },
        Message::ActionDone,
    )
}

fn subscription(_app: &Algiz) -> iced::Subscription<Message> {
    iced::time::every(REFRESH_INTERVAL).map(|_| Message::Tick)
}

// ------------------------------------------------------------- update

fn update(app: &mut Algiz, message: Message) -> Task<Message> {
    match message {
        Message::Select(section) => {
            app.section = section;
            Task::none()
        }
        Message::SelectProfile(i) => {
            app.selected = i;
            Task::none()
        }
        Message::Tick => {
            if app.busy.is_none() && !app.refreshing {
                app.refreshing = true;
                refresh_task()
            } else {
                Task::none()
            }
        }
        Message::Refresh => {
            if app.busy.is_none() {
                app.refreshing = true;
                refresh_task()
            } else {
                Task::none()
            }
        }
        Message::SnapshotReady(snapshot) => {
            app.refreshing = false;
            if let Ok(stats) = &snapshot.stats {
                if !stats.profiles.is_empty() && app.selected >= stats.profiles.len() {
                    app.selected = stats.profiles.len() - 1;
                }
            }
            app.snapshot = Some(snapshot);
            Task::none()
        }
        Message::SetActive(on) => {
            if app.busy.is_some() {
                return Task::none();
            }
            let Some(stats) = app.stats() else {
                app.notice = Some(("no daemon connection".into(), true));
                return Task::none();
            };
            let Some(p) = stats.profiles.get(app.selected) else {
                return Task::none();
            };
            if p.active == on {
                app.notice = Some((
                    format!("{} is already {}", p.name, if on { "active" } else { "inactive" }),
                    true,
                ));
                return Task::none();
            }
            let name = p.name.clone();
            let desc = format!("sandbox {name} {}", if on { "on" } else { "off" });
            app.busy = Some(desc.clone());
            app.notice = None;
            action_task(desc, Request::SandboxSet { name, on }, SET_TIMEOUT)
        }
        Message::Test => {
            if app.busy.is_some() {
                return Task::none();
            }
            let Some(stats) = app.stats() else {
                app.notice = Some(("no daemon connection".into(), true));
                return Task::none();
            };
            let Some(p) = stats.profiles.get(app.selected) else {
                return Task::none();
            };
            if !p.active {
                app.notice = Some((format!("{} is not active — activate it first", p.name), true));
                return Task::none();
            }
            let name = p.name.clone();
            let desc = format!("sandbox test {name}");
            app.busy = Some(desc.clone());
            app.notice = None;
            action_task(desc, Request::SandboxTest { name }, TEST_TIMEOUT)
        }
        Message::ActionDone(result) => {
            let desc = app.busy.take().unwrap_or_default();
            app.notice = Some(match result {
                Ok(done) => (format!("✓ {done}"), false),
                Err(e) => (format!("✗ {desc}: {e}"), true),
            });
            app.refreshing = true;
            refresh_task()
        }
    }
}

// ------------------------------------------------------------- view

fn view(app: &Algiz) -> Element<'_, Message> {
    // Forseti shell idiom (src/ui/mod.rs): app background wrapping
    // row![navigation sidebar, main panel region].
    let main_region = container(
        column![header(app), content(app), status_bar(app)]
            .spacing(st::PANEL_GAP)
            .padding(st::SHELL_PADDING)
            .height(Length::Fill),
    )
    .width(Length::Fill)
    .height(Length::Fill)
    .style(st::panel_style);

    container(row![sidebar(app), main_region].width(Length::Fill).height(Length::Fill))
        .width(Length::Fill)
        .height(Length::Fill)
        .style(st::app_background_style)
        .into()
}

fn sidebar(app: &Algiz) -> Element<'_, Message> {
    let title = container(
        text("Algiz")
            .size(22.0)
            .font(st::semibold())
            .color(st::TEXT),
    )
    .padding([st::SPACE_MD, st::SPACE_LG])
    .width(Length::Fill);

    // Section tabs: compact pills, selected reads pink (Forseti idiom).
    let tab = |label: &'static str, section: SidebarSection| {
        st::compact_pill(
            label,
            if app.section == section {
                st::selected_tab
            } else {
                st::ghost_button
            },
            Some(Message::Select(section)),
        )
    };
    let sections = column![
        row![
            tab("Profiles", SidebarSection::Profiles),
            tab("Sandboxes", SidebarSection::Sandboxes)
        ]
        .spacing(st::SPACE_XS),
        row![
            tab("Activity", SidebarSection::Activity),
            tab("Logs", SidebarSection::Logs)
        ]
        .spacing(st::SPACE_XS),
    ]
    .spacing(st::SPACE_XS);

    // Profile list, mirroring Forseti's "Open workflows" list: ghost rows,
    // selected row reads pink, active sandboxes carry a green dot.
    let mut list = column![].spacing(st::SPACE_XS).width(Length::Fill);
    match app.stats() {
        Some(stats) if !stats.profiles.is_empty() => {
            for (i, p) in stats.profiles.iter().enumerate() {
                let selected = i == app.selected;
                let name_color = if selected { st::PINK } else { st::TEXT };
                let dot_color = if p.active { st::SUCCESS } else { st::TEXT_DIM };
                let label = row![
                    text(p.name.clone())
                        .size(st::TEXT_BODY)
                        .color(name_color)
                        .width(Length::Fill),
                    st::dot(dot_color, 7.0),
                ]
                .spacing(st::SPACE_XS)
                .align_y(Alignment::Center);
                list = list.push(
                    button(label)
                        .padding(st::COMPACT_PADDING)
                        .width(Length::Fill)
                        .style(if selected {
                            st::selected_tab
                        } else {
                            st::ghost_button
                        })
                        .on_press(Message::SelectProfile(i)),
                );
            }
        }
        Some(_) => {
            list = list.push(st::mono("no profiles enacted"));
        }
        None => {
            list = list.push(st::mono("connecting…"));
        }
    }

    let list_label = container(st::field_label("Profiles")).padding(iced::Padding {
        top: st::SPACE_MD,
        right: st::SPACE_MD,
        bottom: 0.0,
        left: st::SPACE_MD,
    });

    let list_scroll = scrollable(list)
        .direction(st::scrollable_direction())
        .style(st::scrollable_style)
        .height(Length::Fill);

    // Connection status pinned to the sidebar bottom.
    let (dot_color, status_text) = match app.stats() {
        Some(s) => (
            st::SUCCESS,
            format!("algizd {} · up {}s", s.version, s.uptime_secs),
        ),
        None => match app.stats_error() {
            Some(_) => (st::ERROR, "daemon unreachable".to_string()),
            None => (st::WARNING, "connecting…".to_string()),
        },
    };
    let status = container(
        row![
            st::dot(dot_color, 8.0),
            text(status_text)
                .size(st::TEXT_OVERLINE)
                .color(st::TEXT_MUTED),
        ]
        .spacing(st::SPACE_SM)
        .align_y(Alignment::Center),
    )
    .padding([st::SPACE_SM, st::SPACE_MD])
    .width(Length::Fill);

    column![
        title,
        container(sections).padding([0.0, st::SPACE_MD]),
        list_label,
        list_scroll,
        status,
    ]
    .width(Length::Fixed(st::SIDEBAR_WIDTH))
    .height(Length::Fill)
    .into()
}

fn header(app: &Algiz) -> Element<'_, Message> {
    let mut badges = row![].spacing(st::SPACE_XS).align_y(Alignment::Center);
    if let Some(stats) = app.stats() {
        badges = badges
            .push(st::status_badge(
                if stats.pf_enabled { "pf on" } else { "pf off" },
                if stats.pf_enabled { st::SUCCESS } else { st::ERROR },
            ))
            .push(st::status_badge(
                if stats.anchor_loaded {
                    "anchor loaded"
                } else {
                    "anchor unloaded"
                },
                if stats.anchor_loaded { st::SUCCESS } else { st::WARNING },
            ));
    }
    row![
        text(app.section.title())
            .size(st::TEXT_TITLE)
            .font(st::semibold())
            .color(st::TEXT),
        Space::new().width(Length::Fill),
        badges,
        st::pill(
            "Refresh",
            st::secondary_button,
            (!app.busy.is_some()).then_some(Message::Refresh),
        ),
    ]
    .spacing(st::SPACE_MD)
    .align_y(Alignment::Center)
    .into()
}

fn content(app: &Algiz) -> Element<'_, Message> {
    match app.section {
        SidebarSection::Profiles => profiles_content(app),
        SidebarSection::Sandboxes => sandboxes_content(app),
        SidebarSection::Activity => log_content(app, true),
        SidebarSection::Logs => log_content(app, false),
    }
}

fn profiles_content(app: &Algiz) -> Element<'_, Message> {
    let Some(stats) = app.stats() else {
        return match app.stats_error() {
            Some(e) => column![
                st::error_callout(e),
                text("is algizd running? (sudo launchctl kickstart -k system/com.algiz.daemon)")
                    .size(st::TEXT_SECONDARY)
                    .color(st::TEXT_DIM),
            ]
            .spacing(st::SPACE_SM)
            .into(),
            None => text("connecting to algizd…")
                .color(st::TEXT_MUTED)
                .into(),
        };
    };
    if stats.profiles.is_empty() {
        return st::empty_state(
            "No profiles enacted",
            "Enact one with: algiz profiles put <file.toml>",
        );
    }
    let Some(p) = stats.profiles.get(app.selected) else {
        return st::empty_state("No profile selected", "Pick a profile in the sidebar.");
    };

    let busy = app.busy.is_some();
    let uid = p
        .uid
        .map(|u| u.to_string())
        .unwrap_or_else(|| "—".to_string());
    let inspector = container(
        column![
            row![
                text(p.name.clone())
                    .size(st::TEXT_PANEL_TITLE)
                    .font(st::semibold())
                    .color(st::TEXT),
                Space::new().width(Length::Fill),
                st::status_badge(
                    if p.active { "active" } else { "inactive" },
                    if p.active { st::SUCCESS } else { st::TEXT_DIM },
                ),
            ]
            .align_y(Alignment::Center),
            text(p.description.clone()).color(st::TEXT_MUTED),
            st::badge_row(vec![
                st::badge(p.network_mode.clone(), st::PRIMARY),
                st::badge(format!("uid {uid}"), st::NEUTRAL),
                st::badge(format!("{} egress", p.egress_rules), st::NEUTRAL),
                st::badge(p.service_user.clone(), st::PINK),
            ]),
            st::mono(p.binary.clone()),
            row![
                st::pill(
                    "Activate",
                    st::primary_button,
                    (!busy && !p.active).then_some(Message::SetActive(true)),
                ),
                st::pill(
                    "Deactivate",
                    st::secondary_button,
                    (!busy && p.active).then_some(Message::SetActive(false)),
                ),
                st::pill(
                    "Test",
                    st::secondary_button,
                    (!busy && p.active).then_some(Message::Test),
                ),
            ]
            .spacing(st::SPACE_SM),
        ]
        .spacing(st::SPACE_MD),
    )
    .padding(st::SPACE_LG)
    .width(Length::Fill)
    .style(st::card_style);

    scrollable(column![inspector].spacing(st::SPACE_MD)).into()
}

fn sandboxes_content(app: &Algiz) -> Element<'_, Message> {
    let Some(stats) = app.stats() else {
        return match app.stats_error() {
            Some(e) => st::error_callout(e),
            None => text("connecting to algizd…").color(st::TEXT_MUTED).into(),
        };
    };
    let yn = |b: bool| if b { "yes" } else { "no" };

    let status_card = container(
        column![
            st::badge_row(vec![
                st::status_badge(
                    if stats.pf_enabled { "pf enabled" } else { "pf disabled" },
                    if stats.pf_enabled { st::SUCCESS } else { st::ERROR },
                ),
                st::status_badge(
                    if stats.anchor_loaded {
                        "anchor loaded"
                    } else {
                        "anchor unloaded"
                    },
                    if stats.anchor_loaded { st::SUCCESS } else { st::WARNING },
                ),
                st::status_badge(
                    if stats.pf_enabled_by_us {
                        "enabled by algiz"
                    } else {
                        "not enabled by algiz"
                    },
                    st::NEUTRAL,
                ),
            ]),
            st::mono(format!("anchor: {}", stats.anchor)),
            st::mono(format!(
                "algizd {} · up {}s · storage {:.1} MB · logs readable without sudo: {}",
                stats.version,
                stats.uptime_secs,
                stats.storage_bytes as f64 / 1_000_000.0,
                yn(stats.logs_readable)
            )),
        ]
        .spacing(st::SPACE_SM),
    )
    .padding(st::SPACE_LG)
    .width(Length::Fill)
    .style(st::card_style);

    let mut body = column![status_card].spacing(st::SPACE_MD);

    // Active sandbox cards.
    if stats.sandboxes.is_empty() {
        body = body.push(st::empty_state(
            "No active sandboxes",
            "Activate one from the Profiles section.",
        ));
    } else {
        for sb in &stats.sandboxes {
            let card = container(
                column![
                    row![
                        st::dot(st::SUCCESS, 8.0),
                        text(sb.name.clone())
                            .size(st::TEXT_BODY)
                            .font(st::semibold())
                            .color(st::TEXT),
                        Space::new().width(Length::Fill),
                        st::status_badge("active", st::SUCCESS),
                    ]
                    .spacing(st::SPACE_SM)
                    .align_y(Alignment::Center),
                    st::mono(format!(
                        "{} · uid {}",
                        sb.service_user, sb.uid
                    )),
                    st::badge_row(vec![
                        st::count_badge(sb.processes),
                        st::badge("processes", st::NEUTRAL),
                    ]),
                ]
                .spacing(st::SPACE_SM),
            )
            .padding(st::SPACE_LG)
            .width(Length::Fill)
            .style(st::card_style);
            body = body.push(card);
        }
    }

    // Rule counters, blocks first, in a mono card.
    let collapsed = collapse_rule_stats(&stats.rules);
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

    let mut rules_col = column![st::section_title("Rule counters (collapsed, blocks first)")]
        .spacing(st::SPACE_XS);
    if collapsed.is_empty() {
        rules_col = rules_col.push(st::mono("no anchor rules loaded"));
    }
    for r in blocks.iter().chain(passes.iter()).take(14) {
        let color = if r.rule.starts_with("block") {
            st::ERROR
        } else {
            st::TEXT_MUTED
        };
        rules_col = rules_col.push(
            text(format!(
                "{:>8} packets {:>10} evals  {}",
                r.packets, r.evaluations, r.rule
            ))
            .size(st::TEXT_MONO)
            .font(st::monospace())
            .color(color),
        );
    }
    let rules_card = container(rules_col)
        .padding(st::SPACE_LG)
        .width(Length::Fill)
        .style(st::card_style);
    body = body.push(rules_card);

    scrollable(body).into()
}

fn log_content(app: &Algiz, activity: bool) -> Element<'_, Message> {
    let result = app.snapshot.as_ref().map(|s| {
        if activity {
            &s.activity
        } else {
            &s.daemon_log
        }
    });
    match result {
        None => text("connecting to algizd…").color(st::TEXT_MUTED).into(),
        Some(Err(e)) => column![
            st::error_callout(e),
            st::warning_callout(
                "Logs are root-only while a sandbox is active",
                "Deactivate all sandboxes or read them with sudo (see SECURITY.md).",
            ),
        ]
        .spacing(st::SPACE_SM)
        .into(),
        Some(Ok(lines)) => {
            if lines.is_empty() {
                return st::empty_state("Empty log", "Nothing written yet.");
            }
            let mut col = column![].spacing(2.0);
            for line in lines {
                col = col.push(st::mono(line.clone()));
            }
            container(
                scrollable(col)
                    .direction(st::scrollable_direction())
                    .style(st::scrollable_style)
                    .height(Length::Fill),
            )
            .padding(st::SPACE_LG)
            .width(Length::Fill)
            .height(Length::Fill)
            .style(st::card_style)
            .into()
        }
    }
}

fn status_bar(app: &Algiz) -> Element<'_, Message> {
    let (msg, color) = if let Some(busy) = &app.busy {
        (format!("working: {busy} …"), st::WARNING)
    } else if let Some((msg, is_error)) = &app.notice {
        (msg.clone(), if *is_error { st::ERROR } else { st::SUCCESS })
    } else if let Some(e) = app.stats_error() {
        (format!("daemon: {e}"), st::ERROR)
    } else if let Some(s) = app.stats() {
        (
            format!(
                "algizd {} · up {}s · auto-refresh {}s",
                s.version,
                s.uptime_secs,
                REFRESH_INTERVAL.as_secs()
            ),
            st::TEXT_MUTED,
        )
    } else {
        ("connecting to algizd…".to_string(), st::TEXT_MUTED)
    };
    container(
        row![st::dot(color, 8.0), text(msg).size(st::TEXT_SECONDARY).color(color)]
            .spacing(st::SPACE_SM)
            .align_y(Alignment::Center),
    )
    .padding([st::SPACE_XS, 0.0])
    .into()
}
