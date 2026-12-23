//! Colours and global style (light + dark) of both layouts, see `UiStyle`.

use eframe::egui::{self, Color32, CornerRadius, FontId, TextStyle, Theme, ThemePreference, Vec2, Visuals};
use swingproxy_core::ClientConfig;
use swingproxy_core::config::{Appearance, Tint, UiStyle};

#[derive(Clone, Copy)]
pub struct Pal {
    pub bg: Color32,
    pub card: Color32,
    pub field: Color32,
    pub text: Color32,
    pub weak: Color32,
    pub border: Color32,
    pub accent: Color32,
    /// Large coloured areas: buttons, switches. Same as `accent` except for
    /// the pastels, which are too light for text and lines on a light background.
    pub fill: Color32,
    /// Text on top of `fill`.
    pub on_accent: Color32,
    pub track_off: Color32,
    pub warn: Color32,
    pub err: Color32,
}

fn classic(dark: bool) -> Pal {
    if dark {
        Pal {
            bg: Color32::from_rgb(0x15, 0x16, 0x1a),
            card: Color32::from_rgb(0x1f, 0x21, 0x26),
            field: Color32::from_rgb(0x14, 0x15, 0x19),
            text: Color32::from_rgb(0xec, 0xed, 0xef),
            weak: Color32::from_rgb(0x9c, 0xa3, 0xaf),
            border: Color32::from_rgb(0x2c, 0x2f, 0x36),
            accent: Color32::from_rgb(0x63, 0x66, 0xf1),
            fill: Color32::from_rgb(0x63, 0x66, 0xf1),
            on_accent: Color32::WHITE,
            track_off: Color32::from_rgb(0x3a, 0x3d, 0x45),
            warn: Color32::from_rgb(0xf5, 0x9e, 0x0b),
            err: Color32::from_rgb(0xf8, 0x71, 0x71),
        }
    } else {
        Pal {
            bg: Color32::from_rgb(0xf3, 0xf4, 0xf7),
            card: Color32::WHITE,
            field: Color32::from_rgb(0xf7, 0xf8, 0xfa),
            text: Color32::from_rgb(0x1f, 0x23, 0x28),
            weak: Color32::from_rgb(0x6b, 0x72, 0x80),
            border: Color32::from_rgb(0xe5, 0xe7, 0xeb),
            accent: Color32::from_rgb(0x4f, 0x46, 0xe5),
            fill: Color32::from_rgb(0x4f, 0x46, 0xe5),
            on_accent: Color32::WHITE,
            track_off: Color32::from_rgb(0xd1, 0xd5, 0xdb),
            warn: Color32::from_rgb(0xd9, 0x77, 0x06),
            err: Color32::from_rgb(0xdc, 0x26, 0x26),
        }
    }
}

fn compact(dark: bool) -> Pal {
    if dark {
        Pal {
            bg: Color32::from_rgb(0x0d, 0x14, 0x13),
            card: Color32::from_rgb(0x16, 0x20, 0x1e),
            field: Color32::from_rgb(0x0f, 0x18, 0x16),
            text: Color32::from_rgb(0xe8, 0xf1, 0xee),
            weak: Color32::from_rgb(0x93, 0xa7, 0xa1),
            border: Color32::from_rgb(0x25, 0x34, 0x31),
            accent: Color32::from_rgb(0x2b, 0xc7, 0x9e),
            fill: Color32::from_rgb(0x2b, 0xc7, 0x9e),
            on_accent: Color32::from_rgb(0x06, 0x23, 0x1b),
            track_off: Color32::from_rgb(0x36, 0x47, 0x43),
            warn: Color32::from_rgb(0xf5, 0x9e, 0x0b),
            err: Color32::from_rgb(0xf8, 0x71, 0x71),
        }
    } else {
        Pal {
            bg: Color32::from_rgb(0xef, 0xf3, 0xf2),
            card: Color32::WHITE,
            field: Color32::from_rgb(0xf3, 0xf6, 0xf5),
            text: Color32::from_rgb(0x12, 0x21, 0x1e),
            weak: Color32::from_rgb(0x5a, 0x6d, 0x68),
            border: Color32::from_rgb(0xdb, 0xe4, 0xe1),
            accent: Color32::from_rgb(0x08, 0x7f, 0x66),
            fill: Color32::from_rgb(0x08, 0x7f, 0x66),
            on_accent: Color32::WHITE,
            track_off: Color32::from_rgb(0xc3, 0xcf, 0xcb),
            warn: Color32::from_rgb(0xb4, 0x5f, 0x06),
            err: Color32::from_rgb(0xdc, 0x26, 0x26),
        }
    }
}

/// (soft fill, deep shade for text on light backgrounds, text on the fill)
fn pastel(tint: Tint) -> Option<(Color32, Color32, Color32)> {
    let c = Color32::from_rgb;
    Some(match tint {
        Tint::Default => return None,
        Tint::Mint => (c(0x9e, 0xdb, 0xc1), c(0x1f, 0x73, 0x55), c(0x12, 0x3d, 0x2d)),
        Tint::Sky => (c(0xa3, 0xcf, 0xf2), c(0x24, 0x66, 0x9c), c(0x10, 0x34, 0x4f)),
        Tint::Lavender => (c(0xc7, 0xb5, 0xf0), c(0x6b, 0x4b, 0xb3), c(0x2f, 0x1d, 0x5c)),
        Tint::Rose => (c(0xf5, 0xb3, 0xc6), c(0xad, 0x38, 0x60), c(0x55, 0x13, 0x29)),
        Tint::Peach => (c(0xfa, 0xc5, 0xa2), c(0x9c, 0x4e, 0x1a), c(0x53, 0x27, 0x0a)),
    })
}

fn pal(style: UiStyle, tint: Tint, dark: bool) -> Pal {
    let base = match style {
        UiStyle::Classic => classic(dark),
        UiStyle::Compact => compact(dark),
    };
    let Some((fill, deep, on_accent)) = pastel(tint) else { return base };
    // Backgrounds carry a hint of the same colour.
    let mix = |grey: u8, amount: f32| Color32::from_gray(grey).lerp_to_gamma(fill, amount);
    if dark {
        Pal {
            bg: mix(0x12, 0.03),
            card: mix(0x1c, 0.05),
            field: mix(0x14, 0.04),
            text: mix(0xf2, 0.10),
            weak: mix(0xa0, 0.20),
            border: mix(0x2c, 0.09),
            track_off: mix(0x3c, 0.10),
            accent: fill,
            fill,
            on_accent,
            ..base
        }
    } else {
        Pal {
            bg: mix(0xff, 0.17),
            card: Color32::WHITE,
            field: mix(0xff, 0.09),
            text: Color32::from_gray(0x22),
            weak: Color32::from_gray(0x66),
            border: mix(0xff, 0.42),
            track_off: Color32::from_gray(0xd2),
            accent: deep,
            fill,
            on_accent,
            ..base
        }
    }
}

/// The colour shown for a choice in the settings.
pub fn swatch(ctx: &egui::Context, tint: Tint) -> Color32 {
    pal(look(ctx).0, tint, ctx.theme() == Theme::Dark).fill
}

/// The layout and colour in use, as set by `setup`.
fn look(ctx: &egui::Context) -> (UiStyle, Tint) {
    ctx.data(|d| d.get_temp(egui::Id::unique("swingpro-look"))).unwrap_or_default()
}

/// The layout in use: explanations are folded behind a "?" in the compact one.
pub fn is_compact(ctx: &egui::Context) -> bool {
    look(ctx).0 == UiStyle::Compact
}

pub fn current(ctx: &egui::Context) -> Pal {
    let (style, tint) = look(ctx);
    pal(style, tint, ctx.theme() == Theme::Dark)
}

/// Window size of each layout.
pub fn window_size(style: UiStyle) -> Vec2 {
    match style {
        UiStyle::Classic => Vec2::new(360.0, 600.0),
        UiStyle::Compact => Vec2::new(380.0, 640.0),
    }
}

/// Called at start and whenever the choice changes.
pub fn setup(ctx: &egui::Context, cfg: &ClientConfig) {
    let (style, tint) = (cfg.ui_style, cfg.tint);
    ctx.data_mut(|d| d.insert_temp(egui::Id::unique("swingpro-look"), (style, tint)));
    ctx.set_theme(match cfg.appearance {
        Appearance::System => ThemePreference::System,
        Appearance::Light => ThemePreference::Light,
        Appearance::Dark => ThemePreference::Dark,
    });
    for (theme, dark) in [(Theme::Light, false), (Theme::Dark, true)] {
        let p = pal(style, tint, dark);
        let mut v = if dark { Visuals::dark() } else { Visuals::light() };
        v.panel_fill = p.bg;
        v.window_fill = p.card;
        v.extreme_bg_color = p.field;
        v.hyperlink_color = p.accent;
        v.selection.bg_fill = p.accent.gamma_multiply(0.35);
        v.selection.stroke.color = p.accent;
        v.override_text_color = Some(p.text);
        for w in [&mut v.widgets.noninteractive, &mut v.widgets.inactive, &mut v.widgets.hovered, &mut v.widgets.active, &mut v.widgets.open] {
            w.corner_radius = CornerRadius::same(8);
        }
        v.widgets.noninteractive.bg_stroke.color = p.border;
        ctx.set_visuals_of(theme, v);
        ctx.style_mut_of(theme, |s| {
            s.spacing.item_spacing = Vec2::new(8.0, 6.0);
            s.spacing.button_padding = Vec2::new(12.0, 6.0);
            s.spacing.interact_size.y = 28.0;
            s.text_styles.insert(TextStyle::Body, FontId::proportional(14.0));
            s.text_styles.insert(TextStyle::Button, FontId::proportional(14.0));
            s.text_styles.insert(TextStyle::Small, FontId::proportional(11.5));
            s.text_styles.insert(TextStyle::Monospace, FontId::monospace(12.5));
        });
    }
}
