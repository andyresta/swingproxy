//! Colours and global style (light + dark, follows the OS theme).

use eframe::egui::{self, Color32, CornerRadius, FontId, TextStyle, Theme, Vec2, Visuals};

#[derive(Clone, Copy)]
pub struct Pal {
    pub bg: Color32,
    pub card: Color32,
    pub field: Color32,
    pub text: Color32,
    pub weak: Color32,
    pub border: Color32,
    pub accent: Color32,
    pub track_off: Color32,
    pub warn: Color32,
    pub err: Color32,
}

pub fn pal(dark: bool) -> Pal {
    if dark {
        Pal {
            bg: Color32::from_rgb(0x15, 0x16, 0x1a),
            card: Color32::from_rgb(0x1f, 0x21, 0x26),
            field: Color32::from_rgb(0x14, 0x15, 0x19),
            text: Color32::from_rgb(0xec, 0xed, 0xef),
            weak: Color32::from_rgb(0x9c, 0xa3, 0xaf),
            border: Color32::from_rgb(0x2c, 0x2f, 0x36),
            accent: Color32::from_rgb(0x63, 0x66, 0xf1),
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
            track_off: Color32::from_rgb(0xd1, 0xd5, 0xdb),
            warn: Color32::from_rgb(0xd9, 0x77, 0x06),
            err: Color32::from_rgb(0xdc, 0x26, 0x26),
        }
    }
}

pub fn current(ctx: &egui::Context) -> Pal {
    pal(ctx.theme() == Theme::Dark)
}

pub fn setup(ctx: &egui::Context) {
    for (theme, dark) in [(Theme::Light, false), (Theme::Dark, true)] {
        let p = pal(dark);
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
