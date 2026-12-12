use eframe::egui::{self, Color32, Stroke};

/// Colors for one theme. Light follows the "tiles" home design, dark the "scan console" design.
#[derive(Clone, Copy)]
pub struct Palette {
    pub dark: bool,
    pub bg: Color32,
    pub topbar: Color32,
    pub card: Color32,
    pub border: Color32,
    pub text: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub on_accent: Color32,
    pub track: Color32,
    pub ok_bg: Color32,
    pub ok_fg: Color32,
    pub warn_bg: Color32,
    pub warn_fg: Color32,
    pub bad_bg: Color32,
    pub bad_fg: Color32,
    pub neutral_bg: Color32,
    pub neutral_fg: Color32,
    /// (background, icon color) for the six home tiles
    pub tints: [(Color32, Color32); 6],
}

const fn c(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}

impl Palette {
    pub fn light() -> Self {
        Self {
            dark: false,
            bg: c(0xEE, 0xF0, 0xF3),
            topbar: c(0xFF, 0xFF, 0xFF),
            card: c(0xFF, 0xFF, 0xFF),
            border: c(0xDD, 0xE1, 0xE8),
            text: c(0x1A, 0x1F, 0x2B),
            muted: c(0x4A, 0x54, 0x68),
            accent: c(0x25, 0x63, 0xEB),
            on_accent: c(0xFF, 0xFF, 0xFF),
            track: c(0xDD, 0xE1, 0xE8),
            ok_bg: c(0xDD, 0xF3, 0xE6),
            ok_fg: c(0x0F, 0x5A, 0x33),
            warn_bg: c(0xFD, 0xEB, 0xC8),
            warn_fg: c(0x8A, 0x4B, 0x08),
            bad_bg: c(0xFD, 0xE0, 0xDC),
            bad_fg: c(0xB4, 0x23, 0x18),
            neutral_bg: c(0xE4, 0xE7, 0xEE),
            neutral_fg: c(0x33, 0x3B, 0x4D),
            tints: [
                (c(0xDC, 0xE7, 0xFF), c(0x1D, 0x4E, 0xD8)),
                (c(0xE5, 0xE1, 0xFF), c(0x43, 0x38, 0xCA)),
                (c(0xD5, 0xF0, 0xEE), c(0x0B, 0x6B, 0x68)),
                (c(0xFD, 0xEB, 0xC8), c(0x8A, 0x4B, 0x08)),
                (c(0xDD, 0xF3, 0xE6), c(0x0F, 0x5A, 0x33)),
                (c(0xE4, 0xE7, 0xEE), c(0x33, 0x3B, 0x4D)),
            ],
        }
    }

    pub fn dark() -> Self {
        Self {
            dark: true,
            bg: c(0x18, 0x17, 0x16),
            topbar: c(0x1D, 0x1C, 0x1A),
            card: c(0x20, 0x1F, 0x1D),
            border: c(0x34, 0x31, 0x2D),
            text: c(0xF2, 0xEE, 0xE8),
            muted: c(0xA3, 0x9D, 0x94),
            accent: c(0xF5, 0xA5, 0x24),
            on_accent: c(0x1A, 0x12, 0x03),
            track: c(0x2B, 0x29, 0x26),
            ok_bg: c(0x1B, 0x32, 0x25),
            ok_fg: c(0x7F, 0xE0, 0xA5),
            warn_bg: c(0x3A, 0x2D, 0x14),
            warn_fg: c(0xF5, 0xB8, 0x4A),
            bad_bg: c(0x3A, 0x1E, 0x1B),
            bad_fg: c(0xFF, 0x8A, 0x7E),
            neutral_bg: c(0x2E, 0x2C, 0x29),
            neutral_fg: c(0xCF, 0xC8, 0xBE),
            tints: [
                (c(0x1F, 0x2B, 0x4A), c(0x8F, 0xB0, 0xFF)),
                (c(0x2A, 0x26, 0x4A), c(0xB5, 0xAA, 0xFF)),
                (c(0x17, 0x38, 0x36), c(0x6F, 0xDD, 0xD6)),
                (c(0x3A, 0x2D, 0x14), c(0xF5, 0xB8, 0x4A)),
                (c(0x1B, 0x32, 0x25), c(0x7F, 0xE0, 0xA5)),
                (c(0x2E, 0x2C, 0x29), c(0xCF, 0xC8, 0xBE)),
            ],
        }
    }

    pub fn apply(&self, ctx: &egui::Context) {
        let mut v = if self.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
        v.panel_fill = self.bg;
        v.window_fill = self.card;
        v.extreme_bg_color = self.card;
        v.faint_bg_color = self.card;
        v.selection.bg_fill = self.accent;
        v.selection.stroke = Stroke::new(1.0_f32, self.on_accent);
        v.widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.inactive.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.hovered.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.active.fg_stroke = Stroke::new(1.0_f32, self.text);
        v.widgets.inactive.bg_stroke = Stroke::new(1.0_f32, self.border);
        v.widgets.inactive.weak_bg_fill = self.card;
        v.widgets.inactive.bg_fill = self.card;
        ctx.set_visuals(v);
        let mut style = (*ctx.style()).clone();
        style.spacing.item_spacing = egui::vec2(10.0, 10.0);
        style.spacing.button_padding = egui::vec2(14.0, 8.0);
        ctx.set_style(style);
    }
}
