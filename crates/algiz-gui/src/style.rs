//! Dark-studio design system, ported from Forseti's `src/ui/style.rs` —
//! the single source of colors, spacing, and component styles shared by
//! every panel and surface in `algiz-gui`. Keep in sync with Forseti.
//!
//! The full palette and component set is ported even where algiz does not
//! use every piece yet, so the two design systems stay interchangeable.
#![allow(dead_code)]

use iced::{
    Alignment, Background, Border, Color, Element, Font, Length, Theme,
    font::Weight,
    widget::{button, column, container, row, scrollable, text},
};

use crate::Message;

// ---------------------------------------------------------------- palette ---

pub const APP_BG: Color = Color::from_rgb8(0x0F, 0x11, 0x15);
pub const PANEL: Color = Color::from_rgb8(0x17, 0x1B, 0x22);
pub const PANEL_RAISED: Color = Color::from_rgb8(0x1D, 0x23, 0x2D);
pub const PANEL_HOVER: Color = Color::from_rgb8(0x23, 0x2B, 0x38);
pub const FIELD_BG: Color = Color::from_rgb8(0x11, 0x16, 0x1D);
pub const BORDER: Color = Color::from_rgb8(0x2C, 0x35, 0x42);
pub const BORDER_STRONG: Color = Color::from_rgb8(0x3B, 0x47, 0x59);
pub const TEXT: Color = Color::from_rgb8(0xEE, 0xF2, 0xF7);
pub const TEXT_MUTED: Color = Color::from_rgb8(0x9A, 0xA8, 0xBC);
pub const TEXT_DIM: Color = Color::from_rgb8(0x85, 0x93, 0xA8);
pub const PRIMARY: Color = Color::from_rgb8(0x5A, 0xC8, 0xFA);
pub const PRIMARY_HOVER: Color = Color::from_rgb8(0x7D, 0xD3, 0xFC);
pub const PINK: Color = Color::from_rgb8(0xF4, 0x72, 0xB6);
pub const PINK_HOVER: Color = Color::from_rgb8(0xF9, 0xA8, 0xD4);
pub const SUCCESS: Color = Color::from_rgb8(0x34, 0xD3, 0x99);
pub const WARNING: Color = Color::from_rgb8(0xFB, 0xBF, 0x24);
pub const ERROR: Color = Color::from_rgb8(0xFB, 0x71, 0x85);
pub const NEUTRAL: Color = Color::from_rgb8(0x94, 0xA3, 0xB8);

/// Background of a disabled control.
pub const DISABLED_BG: Color = Color::from_rgb8(0x25, 0x30, 0x3C);
/// Text on a saturated primary background.
const ON_PRIMARY: Color = Color::from_rgb8(0x08, 0x10, 0x18);
/// Text on a saturated danger background.
const ON_DANGER: Color = Color::from_rgb8(0x21, 0x06, 0x0B);
const DANGER_HOVER: Color = Color::from_rgb8(0xFC, 0x92, 0xA2);

// ---------------------------------------------------------------- spacing ---

pub const SPACE_XS: f32 = 4.0;
pub const SPACE_SM: f32 = 8.0;
pub const SPACE_MD: f32 = 12.0;
pub const SPACE_LG: f32 = 16.0;
pub const SPACE_XL: f32 = 24.0;

/// Outer window padding.
pub const SHELL_PADDING: f32 = 16.0;
/// Gap between shell panels.
pub const PANEL_GAP: f32 = 12.0;
pub const SIDEBAR_WIDTH: f32 = 248.0;

// ------------------------------------------------------------- typography ---

pub const TEXT_BODY: f32 = 14.0;
pub const TEXT_SECONDARY: f32 = 13.0;
pub const TEXT_OVERLINE: f32 = 12.0;
pub const TEXT_PANEL_TITLE: f32 = 18.0;
pub const TEXT_TITLE: f32 = 20.0;
pub const TEXT_MONO: f32 = 13.0;

/// Comfortable pill button padding.
pub const BUTTON_PADDING: [f32; 2] = [9.0, 14.0];
/// Compact pill padding for inline row actions.
pub const COMPACT_PADDING: [f32; 2] = [6.0, 12.0];

/// A pill button in one of the shared button styles.
pub fn pill(
    label: impl Into<String>,
    button_style: fn(&Theme, button::Status) -> button::Style,
    on_press: Option<Message>,
) -> Element<'static, Message> {
    button(text(label.into()).size(TEXT_BODY))
        .padding(BUTTON_PADDING)
        .style(button_style)
        .on_press_maybe(on_press)
        .into()
}

/// A compact pill for inline rows and sidebar tabs.
pub fn compact_pill(
    label: impl Into<String>,
    button_style: fn(&Theme, button::Status) -> button::Style,
    on_press: Option<Message>,
) -> Element<'static, Message> {
    button(text(label.into()).size(TEXT_SECONDARY))
        .padding(COMPACT_PADDING)
        .style(button_style)
        .on_press_maybe(on_press)
        .into()
}

/// Semibold sans-serif, used for titles and emphasized labels.
pub fn semibold() -> Font {
    Font {
        weight: Weight::Semibold,
        ..Font::DEFAULT
    }
}

/// Monospace font for code, ids, and diagnostics.
pub fn monospace() -> Font {
    Font::MONOSPACE
}

fn tint(color: Color, alpha: f32) -> Color {
    Color { a: alpha, ..color }
}

/// Opaque blend of `accent` over `base`, for tinted surfaces that sit on panels.
fn blend(base: Color, accent: Color, factor: f32) -> Color {
    Color {
        r: base.r + (accent.r - base.r) * factor,
        g: base.g + (accent.g - base.g) * factor,
        b: base.b + (accent.b - base.b) * factor,
        a: 1.0,
    }
}

fn pill_style(background: Color, text_color: Color) -> button::Style {
    button::Style {
        background: Some(Background::Color(background)),
        text_color,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        shadow: iced::Shadow::default(),
        snap: true,
    }
}

fn disabled_button() -> button::Style {
    button::Style {
        background: Some(Background::Color(DISABLED_BG)),
        text_color: TEXT_DIM,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        shadow: iced::Shadow::default(),
        snap: true,
    }
}

// ---------------------------------------------------------------- buttons ---

pub fn primary_button(_: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Active | button::Status::Pressed => pill_style(PRIMARY, ON_PRIMARY),
        button::Status::Hovered => pill_style(PRIMARY_HOVER, ON_PRIMARY),
        button::Status::Disabled => disabled_button(),
    }
}

pub fn secondary_button(_: &Theme, status: button::Status) -> button::Style {
    let base = button::Style {
        background: Some(Background::Color(PANEL_RAISED)),
        text_color: TEXT,
        border: Border {
            color: BORDER,
            width: 1.0,
            radius: 999.0.into(),
        },
        shadow: iced::Shadow::default(),
        snap: true,
    };
    match status {
        button::Status::Active => base,
        button::Status::Hovered | button::Status::Pressed => button::Style {
            background: Some(Background::Color(PANEL_HOVER)),
            border: Border {
                color: BORDER_STRONG,
                ..base.border
            },
            ..base
        },
        button::Status::Disabled => disabled_button(),
    }
}

pub fn ghost_button(_: &Theme, status: button::Status) -> button::Style {
    let base = button::Style {
        background: None,
        text_color: TEXT_MUTED,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        shadow: iced::Shadow::default(),
        snap: true,
    };
    match status {
        button::Status::Active => base,
        button::Status::Hovered => button::Style {
            background: Some(Background::Color(PANEL_HOVER)),
            text_color: TEXT,
            ..base
        },
        button::Status::Pressed => button::Style {
            background: Some(Background::Color(PANEL_RAISED)),
            text_color: TEXT,
            ..base
        },
        button::Status::Disabled => button::Style {
            text_color: TEXT_DIM,
            ..base
        },
    }
}

pub fn danger_button(_: &Theme, status: button::Status) -> button::Style {
    match status {
        button::Status::Active | button::Status::Pressed => pill_style(ERROR, ON_DANGER),
        button::Status::Hovered => pill_style(DANGER_HOVER, ON_DANGER),
        button::Status::Disabled => disabled_button(),
    }
}

/// Ghost button that reads as selected: pink text on a raised surface.
pub fn selected_tab(_: &Theme, status: button::Status) -> button::Style {
    let base = button::Style {
        background: Some(Background::Color(PANEL_HOVER)),
        text_color: PINK,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: 999.0.into(),
        },
        shadow: iced::Shadow::default(),
        snap: true,
    };
    match status {
        button::Status::Active => base,
        button::Status::Hovered => button::Style {
            text_color: PINK_HOVER,
            ..base
        },
        button::Status::Pressed => button::Style {
            background: Some(Background::Color(PANEL_RAISED)),
            ..base
        },
        button::Status::Disabled => button::Style {
            text_color: TEXT_DIM,
            ..base
        },
    }
}

// --------------------------------------------------------------- surfaces ---

pub fn app_background_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(APP_BG)),
        ..container::Style::default()
    }
}

/// Sidebar-adjacent main panel.
pub fn panel_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(PANEL)),
        border: Border {
            color: BORDER,
            width: 1.0,
            radius: 14.0.into(),
        },
        ..container::Style::default()
    }
}

/// A raised card inside a panel.
pub fn card_style(_: &Theme) -> container::Style {
    container::Style {
        background: Some(Background::Color(PANEL_RAISED)),
        border: Border {
            color: BORDER,
            width: 1.0,
            radius: 12.0.into(),
        },
        ..container::Style::default()
    }
}

/// A slim, subtle scrollbar with a transparent track.
pub fn scrollable_style(_: &Theme, status: scrollable::Status) -> scrollable::Style {
    let scroller = match status {
        scrollable::Status::Active { .. } => blend(PANEL, TEXT_DIM, 0.45),
        scrollable::Status::Hovered { .. } => blend(PANEL, TEXT_MUTED, 0.75),
        scrollable::Status::Dragged { .. } => TEXT_MUTED,
    };
    let rail = scrollable::Rail {
        background: None,
        border: Border {
            color: Color::TRANSPARENT,
            width: 0.0,
            radius: SPACE_XS.into(),
        },
        scroller: scrollable::Scroller {
            background: Background::Color(scroller),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: SPACE_XS.into(),
            },
        },
    };
    scrollable::Style {
        container: container::Style::default(),
        vertical_rail: rail,
        horizontal_rail: rail,
        gap: None,
        auto_scroll: scrollable::AutoScroll {
            background: Background::Color(PANEL_RAISED),
            border: Border {
                color: BORDER,
                width: 1.0,
                radius: 999.0.into(),
            },
            shadow: iced::Shadow::default(),
            icon: TEXT_MUTED,
        },
    }
}

/// Vertical scrollbar geometry that matches [`scrollable_style`].
pub fn scrollable_direction() -> scrollable::Direction {
    scrollable::Direction::Vertical(
        scrollable::Scrollbar::default()
            .width(SPACE_SM)
            .scroller_width(SPACE_XS)
            .margin(2.0),
    )
}

// --------------------------------------------------------------- fragments ---

/// Uppercase 12 px section label.
pub fn section_title(label: &str) -> Element<'static, Message> {
    text(label.to_uppercase())
        .size(TEXT_OVERLINE)
        .font(semibold())
        .color(TEXT_DIM)
        .into()
}

/// A small rounded dot, used for status indicators.
pub fn dot(color: Color, size: f32) -> Element<'static, Message> {
    container(iced::widget::Space::new())
        .width(Length::Fixed(size))
        .height(Length::Fixed(size))
        .style(move |_theme| container::Style {
            background: Some(Background::Color(color)),
            border: Border {
                color: Color::TRANSPARENT,
                width: 0.0,
                radius: 999.0.into(),
            },
            ..container::Style::default()
        })
        .into()
}

/// Small rounded chip used for category and status badges.
fn chip(label: impl Into<String>, color: Color, size: f32) -> Element<'static, Message> {
    container(
        text(label.into())
            .size(size)
            .font(semibold())
            .color(color),
    )
    .padding([2.0, SPACE_SM])
    .style(move |_theme| container::Style {
        background: Some(Background::Color(blend(PANEL, color, 0.18))),
        border: Border {
            color: blend(PANEL, color, 0.45),
            width: 1.0,
            radius: 999.0.into(),
        },
        ..container::Style::default()
    })
    .into()
}

/// Neutral badge with a label and accent color.
pub fn badge(label: impl Into<String>, color: Color) -> Element<'static, Message> {
    chip(label, color, TEXT_OVERLINE)
}

/// Small neutral counter chip.
pub fn count_badge(count: usize) -> Element<'static, Message> {
    container(
        text(count.to_string())
            .size(TEXT_OVERLINE)
            .font(semibold())
            .color(TEXT_MUTED),
    )
    .padding([2.0, SPACE_SM])
    .style(|_theme| container::Style {
        background: Some(Background::Color(PANEL_HOVER)),
        border: Border {
            color: BORDER,
            width: 1.0,
            radius: 999.0.into(),
        },
        ..container::Style::default()
    })
    .into()
}

/// Status badge: colored dot plus label.
pub fn status_badge(label: impl Into<String>, color: Color) -> Element<'static, Message> {
    container(
        row![
            dot(color, 6.0),
            text(label.into()).size(TEXT_SECONDARY).color(color)
        ]
        .spacing(SPACE_XS + 2.0)
        .align_y(Alignment::Center),
    )
    .padding([3.0, SPACE_SM])
    .style(move |_theme| container::Style {
        background: Some(Background::Color(blend(PANEL, color, 0.14))),
        border: Border {
            color: blend(PANEL, color, 0.40),
            width: 1.0,
            radius: 999.0.into(),
        },
        ..container::Style::default()
    })
    .into()
}

/// Centered placeholder for an empty list or unselected panel.
pub fn empty_state(title: &'static str, body: &'static str) -> Element<'static, Message> {
    let content = column![
        text(title)
            .size(TEXT_BODY)
            .font(semibold())
            .color(TEXT_MUTED)
            .align_x(Alignment::Center)
            .width(Length::Fill),
        text(body)
            .size(TEXT_SECONDARY)
            .color(TEXT_DIM)
            .align_x(Alignment::Center)
            .width(Length::Fill),
    ]
    .spacing(SPACE_SM)
    .width(Length::Fill);
    container(content)
        .padding([SPACE_XL, SPACE_MD])
        .width(Length::Fill)
        .style(card_style)
        .into()
}

/// Tinted panel with a 4 px accent bar down its left edge.
fn edge_callout(
    accent: Color,
    padding: f32,
    content: Element<'_, Message>,
) -> Element<'_, Message> {
    container(
        container(content)
            .padding(padding)
            .width(Length::Fill)
            .style(move |_theme| container::Style {
                background: Some(Background::Color(blend(PANEL, accent, 0.10))),
                border: Border {
                    color: blend(PANEL, accent, 0.34),
                    width: 1.0,
                    radius: 9.0.into(),
                },
                ..container::Style::default()
            }),
    )
    .padding(iced::Padding {
        top: 1.0,
        right: 1.0,
        bottom: 1.0,
        left: SPACE_XS,
    })
    .width(Length::Fill)
    .style(move |_theme| container::Style {
        background: Some(Background::Color(accent)),
        border: Border {
            color: blend(PANEL, accent, 0.34),
            width: 1.0,
            radius: 10.0.into(),
        },
        ..container::Style::default()
    })
    .into()
}

/// Shared error surface: red accent bar + message.
pub fn error_callout<'a>(message: &'a str) -> Element<'a, Message> {
    edge_callout(
        ERROR,
        SPACE_MD,
        text(message)
            .size(TEXT_SECONDARY)
            .color(TEXT)
            .width(Length::Fill)
            .into(),
    )
}

/// Warning callout with a title and one line of body text.
pub fn warning_callout<'a>(title: &'a str, body: &'a str) -> Element<'a, Message> {
    edge_callout(
        WARNING,
        SPACE_MD,
        column![
            text(title)
                .size(TEXT_SECONDARY)
                .font(semibold())
                .color(WARNING),
            text(body).size(TEXT_SECONDARY).color(TEXT_MUTED),
        ]
        .spacing(SPACE_XS)
        .width(Length::Fill)
        .into(),
    )
}

/// Small muted caption above a field or list.
pub fn field_label(label: &str) -> Element<'static, Message> {
    text(label.to_owned())
        .size(TEXT_SECONDARY)
        .color(TEXT_MUTED)
        .into()
}

/// Monospace body text for logs, rules, and identifiers.
pub fn mono(label: impl Into<String>) -> Element<'static, Message> {
    text(label.into())
        .size(TEXT_MONO)
        .font(monospace())
        .color(TEXT_MUTED)
        .into()
}

/// Row of badges with consistent spacing.
pub fn badge_row(badges: Vec<Element<'static, Message>>) -> Element<'static, Message> {
    let mut r = row![].spacing(SPACE_XS).align_y(Alignment::Center);
    for b in badges {
        r = r.push(b);
    }
    r.into()
}

// Keep the tint helper referenced (used by field styles in Forseti; kept
// here so the port stays in sync).
#[allow(dead_code)]
fn _tint_used(color: Color) -> Color {
    tint(color, 0.35)
}
