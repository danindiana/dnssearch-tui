//! Cohesive dark neon-slate color palette for the Ratatui dashboard.

use ratatui::style::{Color, Modifier, Style};

pub const BG_BASE: Color = Color::Rgb(13, 17, 23);
pub const BG_PANEL: Color = Color::Rgb(20, 26, 35);
pub const BG_HIGHLIGHT: Color = Color::Rgb(30, 44, 62);
pub const BG_MODAL: Color = Color::Rgb(17, 23, 33);

pub const BORDER_DIM: Color = Color::Rgb(56, 68, 86);
pub const BORDER_FOCUS: Color = Color::Rgb(56, 189, 248);

pub const TEXT_PRIMARY: Color = Color::Rgb(230, 237, 243);
pub const TEXT_SECONDARY: Color = Color::Rgb(148, 163, 184);
pub const TEXT_MUTED: Color = Color::Rgb(100, 116, 139);

pub const ACCENT_CYAN: Color = Color::Rgb(56, 189, 248);
pub const ACCENT_EMERALD: Color = Color::Rgb(52, 211, 153);
pub const ACCENT_TEAL: Color = Color::Rgb(45, 212, 191);
pub const ACCENT_VIOLET: Color = Color::Rgb(192, 132, 252);
pub const ACCENT_AMBER: Color = Color::Rgb(251, 191, 36);
pub const ACCENT_BLUE: Color = Color::Rgb(96, 165, 250);
pub const ACCENT_ORANGE: Color = Color::Rgb(251, 146, 60);
pub const ACCENT_RED: Color = Color::Rgb(248, 113, 113);

pub const SPINNER_FRAMES: &[&str] = &["⠋", "⠙", "⠹", "⠸", "⠼", "⠴", "⠦", "⠧", "⠇", "⠏"];

pub fn record_color(label: &str) -> Color {
    match label {
        "A" => ACCENT_EMERALD,
        "AAAA" => ACCENT_TEAL,
        "CNAME" => ACCENT_VIOLET,
        "TXT" => ACCENT_AMBER,
        "MX" => ACCENT_BLUE,
        "NS" => ACCENT_ORANGE,
        _ => TEXT_SECONDARY,
    }
}

pub fn block_border_style(focused: bool) -> Style {
    if focused {
        Style::default().fg(BORDER_FOCUS)
    } else {
        Style::default().fg(BORDER_DIM)
    }
}

pub fn title_style(focused: bool) -> Style {
    if focused {
        Style::default()
            .fg(ACCENT_CYAN)
            .add_modifier(Modifier::BOLD)
    } else {
        Style::default()
            .fg(TEXT_PRIMARY)
            .add_modifier(Modifier::BOLD)
    }
}

pub fn keycap_style() -> Style {
    Style::default()
        .fg(BG_BASE)
        .bg(ACCENT_CYAN)
        .add_modifier(Modifier::BOLD)
}

pub fn label_style() -> Style {
    Style::default().fg(TEXT_SECONDARY)
}
