//! Farbpalette (Dark Mode) und Glyphen aus "Segoe Fluent Icons" / "Segoe MDL2 Assets".

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// GDI COLORREF (0x00BBGGRR)
    pub const fn colorref(self) -> u32 {
        self.0 as u32 | ((self.1 as u32) << 8) | ((self.2 as u32) << 16)
    }
    /// GDI+ ARGB (0xAARRGGBB)
    pub const fn argb(self, alpha: u8) -> u32 {
        ((alpha as u32) << 24) | ((self.0 as u32) << 16) | ((self.1 as u32) << 8) | self.2 as u32
    }
    pub fn mix(self, other: Rgb, t: f32) -> Rgb {
        let m = |a: u8, b: u8| (a as f32 + (b as f32 - a as f32) * t).round().clamp(0.0, 255.0) as u8;
        Rgb(m(self.0, other.0), m(self.1, other.1), m(self.2, other.2))
    }
}

pub const BG: Rgb = Rgb(0x0D, 0x10, 0x15);
pub const HEADER: Rgb = Rgb(0x12, 0x16, 0x1D);
pub const CARD: Rgb = Rgb(0x17, 0x1B, 0x23);
pub const CARD_HI: Rgb = Rgb(0x20, 0x26, 0x31);
pub const BORDER: Rgb = Rgb(0x2A, 0x31, 0x3D);
pub const TEXT: Rgb = Rgb(0xE7, 0xEA, 0xF0);
pub const TEXT2: Rgb = Rgb(0xA3, 0xAC, 0xBA);
pub const TEXT3: Rgb = Rgb(0x6F, 0x79, 0x8A);
pub const WHITE: Rgb = Rgb(0xFF, 0xFF, 0xFF);
pub const BLACK: Rgb = Rgb(0x00, 0x00, 0x00);
pub const GREEN: Rgb = Rgb(0x22, 0xC5, 0x5E);
pub const RED: Rgb = Rgb(0xEF, 0x44, 0x44);
pub const RED_SOFT: Rgb = Rgb(0xFC, 0xA5, 0xA5);
pub const RED_DARK: Rgb = Rgb(0x2C, 0x12, 0x15);
pub const AMBER: Rgb = Rgb(0xF5, 0x9E, 0x0B);
pub const BLUE: Rgb = Rgb(0x3B, 0x82, 0xF6);
pub const CYAN: Rgb = Rgb(0x38, 0xBD, 0xF8);

// Glyphen (Segoe Fluent Icons / MDL2 Assets)
pub const GL_HOME: char = '\u{E80F}';
pub const GL_DOCUMENT: char = '\u{E8A5}';
pub const GL_HISTORY: char = '\u{E81C}';
pub const GL_WARNING: char = '\u{E7BA}';
pub const GL_CHECK: char = '\u{E73E}';
pub const GL_PAUSE: char = '\u{E769}';
pub const GL_PLAY: char = '\u{E768}';
pub const GL_LOCK: char = '\u{E72E}';
pub const GL_REFRESH: char = '\u{E72C}';
pub const GL_DELETE: char = '\u{E74D}';
pub const GL_ADD: char = '\u{E710}';
pub const GL_CANCEL: char = '\u{E711}';
pub const GL_INFO: char = '\u{E946}';
pub const GL_CARD: char = '\u{E8C7}';
pub const GL_STOP: char = '\u{E71A}';
pub const GL_TEST: char = '\u{E9D9}';
