//! Layout der Oberfläche (Kopfzeile, Tabs, Dashboard, Köder, Whitelist & Verlauf) als
//! Display-Liste plus Klickflächen. Wird nur bei WM_PAINT neu aufgebaut.

use std::rc::Rc;
use std::sync::OnceLock;

use windows_sys::Win32::Foundation::RECT;
use windows_sys::Win32::Graphics::Gdi::{
    DT_CALCRECT, DT_CENTER, DT_END_ELLIPSIS, DT_NOPREFIX, DT_PATH_ELLIPSIS, DT_SINGLELINE, DT_VCENTER, DT_WORDBREAK,
    DrawTextW, HDC, HGDIOBJ, SelectObject,
};

use super::gfx::{Corners, Font, Fonts, Layer, Shape, Text, text_width};
use super::theme::*;
use crate::engine::whitelist;
use crate::model::{BaitKind, FirewallState, Incident, IncidentStatus};
use crate::state::{AppState, BaitState};
use crate::util::{file_name_of, fmt_date, fmt_datetime, windows_dir};

pub const HEADER_H: f32 = 68.0;
pub const TABS_H: f32 = 46.0;
const PAD: f32 = 24.0;
const GAP: f32 = 16.0;
const HISTORY_ROWS: usize = 200;

const CONTENT: usize = 0;
const CHROME: usize = 1;
const OVERLAY: usize = 2;

const DT_LINE: u32 = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_END_ELLIPSIS;
const DT_PATH: u32 = DT_SINGLELINE | DT_VCENTER | DT_NOPREFIX | DT_PATH_ELLIPSIS;
const DT_WRAP: u32 = DT_WORDBREAK | DT_NOPREFIX;
const DT_MID: u32 = DT_SINGLELINE | DT_VCENTER | DT_CENTER | DT_NOPREFIX;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Action {
    Tab(u8),
    TogglePause,
    ToggleAutostart,
    SelfTest,
    Allow(u64),
    Whitelist(u64),
    Terminate(u64),
    Regenerate,
    RemoveBaits,
    WhitelistAdd,
    WhitelistRemove(u64),
    HistoryClear,
    RuleRemove(u64),
    DismissNotice,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Btn {
    Primary,
    Secondary,
    Danger,
    Ghost,
    DangerGhost,
}

/// Stabiler Schlüssel für Whitelist-Einträge (FNV-1a über den Pfad).
pub fn path_key(path: &str) -> u64 {
    path.to_lowercase().bytes().fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x0000_0100_0000_01B3))
}

pub struct Input {
    pub tab: u8,
    pub scroll: i32,
    pub width: i32,
    pub height: i32,
    pub data_dir: String,
    pub shield: Rc<Vec<u8>>,
    pub shield_px: i32,
}

pub struct View<'a> {
    s: f32,
    hdc: HDC,
    fonts: &'a Fonts,
    hover: Option<Action>,
    pressed: Option<Action>,
    pub hits: Vec<(RECT, Action)>,
    pub layers: Vec<Layer>,
    pub content_height: i32,
}

impl<'a> View<'a> {
    pub fn new(
        scale: f32,
        hdc: HDC,
        fonts: &'a Fonts,
        hover: Option<Action>,
        pressed: Option<Action>,
        width: i32,
        height: i32,
    ) -> View<'a> {
        let top = ((HEADER_H + TABS_H) * scale).round() as i32;
        View {
            s: scale,
            hdc,
            fonts,
            hover,
            pressed,
            hits: Vec::new(),
            layers: vec![
                Layer::new(RECT { left: 0, top, right: width, bottom: height }),
                Layer::new(RECT { left: 0, top: 0, right: width, bottom: top }),
                Layer::new(RECT { left: 0, top: 0, right: width, bottom: height }),
            ],
            content_height: 0,
        }
    }

    fn p(&self, v: f32) -> f32 {
        (v * self.s).round()
    }

    #[allow(clippy::too_many_arguments)]
    fn shape_rect(&mut self, l: usize, x: f32, y: f32, w: f32, h: f32, r: f32, fill: u32, stroke: u32, sw: f32, c: Corners) {
        self.layers[l].shapes.push(Shape::Rect { x, y, w, h, r, fill, stroke, stroke_w: sw, corners: c });
    }

    #[allow(clippy::too_many_arguments)]
    fn fill(&mut self, l: usize, x: f32, y: f32, w: f32, h: f32, r: f32, color: Rgb) {
        self.shape_rect(l, x, y, w, h, r, color.argb(255), 0, 0.0, Corners::All);
    }

    fn circle(&mut self, l: usize, cx: f32, cy: f32, r: f32, fill: u32) {
        self.layers[l].shapes.push(Shape::Circle { cx, cy, r, fill });
    }

    #[allow(clippy::too_many_arguments)]
    fn text(&mut self, l: usize, x: f32, y: f32, w: f32, h: f32, s: &str, font: Font, color: Rgb, flags: u32) {
        let rect = RECT {
            left: x.round() as i32,
            top: y.round() as i32,
            right: (x + w).round() as i32,
            bottom: (y + h).round() as i32,
        };
        self.layers[l].texts.push(Text { rect, text: s.encode_utf16().collect(), font, color: color.colorref(), flags });
    }

    #[allow(clippy::too_many_arguments)]
    fn glyph(&mut self, l: usize, x: f32, y: f32, w: f32, h: f32, g: char, font: Font, color: Rgb) {
        self.text(l, x, y, w, h, &g.to_string(), font, color, DT_MID);
    }

    fn tw(&self, font: Font, s: &str) -> f32 {
        text_width(self.hdc, self.fonts, font, s) as f32
    }

    fn text_height(&self, font: Font, s: &str, width: f32) -> f32 {
        let w: Vec<u16> = s.encode_utf16().collect();
        let mut r = RECT { left: 0, top: 0, right: width as i32, bottom: 0 };
        unsafe {
            let old = SelectObject(self.hdc, self.fonts.get(font) as HGDIOBJ);
            DrawTextW(self.hdc, w.as_ptr(), w.len() as i32, &mut r, DT_CALCRECT | DT_WORDBREAK | DT_NOPREFIX);
            SelectObject(self.hdc, old);
        }
        r.bottom as f32
    }

    fn hit(&mut self, x: f32, y: f32, w: f32, h: f32, a: Action) {
        let r = RECT { left: x as i32, top: y as i32, right: (x + w) as i32, bottom: (y + h) as i32 };
        self.hits.push((r, a));
    }

    fn is_hover(&self, a: Action) -> bool {
        self.hover == Some(a)
    }

    fn card(&mut self, x: f32, y: f32, w: f32, h: f32) {
        let r = self.p(12.0);
        self.shape_rect(CONTENT, x, y, w, h, r, CARD.argb(255), BORDER.argb(255), 1.0, Corners::All);
    }

    fn button_width(&self, label: &str, icon: Option<char>) -> f32 {
        let iw = if icon.is_some() { self.p(22.0) } else { 0.0 };
        self.tw(Font::BodyBold, label) + iw + self.p(28.0)
    }

    #[allow(clippy::too_many_arguments)]
    fn button(&mut self, l: usize, x: f32, y: f32, label: &str, icon: Option<char>, kind: Btn, action: Action) -> f32 {
        let w = self.button_width(label, icon);
        let h = self.p(34.0);
        let hover = self.is_hover(action);
        let pressed = self.pressed == Some(action) && hover;
        let (base, fg, stroke) = match kind {
            Btn::Primary => (Some(BLUE), WHITE, None),
            Btn::Danger => (Some(RED), WHITE, None),
            Btn::Secondary => (Some(CARD_HI), TEXT, Some(BORDER)),
            Btn::Ghost => (None, TEXT2, Some(BORDER)),
            Btn::DangerGhost => (None, RED_SOFT, Some(RED.mix(BG, 0.5))),
        };
        let fill = match base {
            Some(c) if pressed => c.mix(BLACK, 0.2).argb(255),
            Some(c) if hover => c.mix(WHITE, 0.1).argb(255),
            Some(c) => c.argb(255),
            None if pressed => WHITE.argb(18),
            None if hover => WHITE.argb(10),
            None => 0,
        };
        let r = self.p(7.0);
        self.shape_rect(l, x, y, w, h, r, fill, stroke.map(|c| c.argb(255)).unwrap_or(0), 1.0, Corners::All);
        let mut tx = x + self.p(14.0);
        if let Some(g) = icon {
            let gw = self.p(18.0);
            self.glyph(l, tx, y, gw, h, g, Font::IconSmall, fg);
            tx += self.p(22.0);
        }
        self.text(l, tx, y, w - (tx - x), h, label, Font::BodyBold, fg, DT_LINE);
        self.hit(x, y, w, h, action);
        w
    }

    fn chip(&mut self, l: usize, x: f32, y: f32, label: &str, color: Rgb, dot: bool) -> f32 {
        let h = self.p(24.0);
        let dw = if dot { self.p(14.0) } else { 0.0 };
        let w = self.tw(Font::Small, label) + self.p(20.0) + dw;
        self.shape_rect(l, x, y, w, h, h / 2.0, color.argb(34), color.argb(96), 1.0, Corners::All);
        if dot {
            let (cx, cy, r) = (x + self.p(12.0), y + h / 2.0, self.p(3.5));
            self.circle(l, cx, cy, r, color.argb(255));
        }
        self.text(l, x + self.p(10.0) + dw, y, w, h, label, Font::Small, color.mix(WHITE, 0.3), DT_LINE);
        w
    }

    fn chip_width(&self, label: &str, dot: bool) -> f32 {
        self.tw(Font::Small, label) + self.p(20.0) + if dot { self.p(14.0) } else { 0.0 }
    }

    fn toggle(&mut self, x: f32, y: f32, on: bool, busy: bool, action: Action) -> f32 {
        let (w, h) = (self.p(42.0), self.p(22.0));
        let mut track = if on { GREEN } else { CARD_HI.mix(WHITE, 0.06) };
        if busy {
            track = track.mix(BG, 0.5);
        } else if self.is_hover(action) {
            track = track.mix(WHITE, 0.1);
        }
        let border = if on { 0 } else { BORDER.argb(255) };
        self.shape_rect(CONTENT, x, y, w, h, h / 2.0, track.argb(255), border, 1.0, Corners::All);
        let knob = if on { x + w - h / 2.0 } else { x + h / 2.0 };
        let r = h / 2.0 - self.p(4.0);
        self.circle(CONTENT, knob, y + h / 2.0, r, WHITE.argb(255));
        self.hit(x, y, w, h, action);
        w
    }

    fn label(&mut self, x: f32, y: f32, h: f32, text: &str) {
        let w = self.p(140.0);
        self.text(CONTENT, x, y, w, h, text, Font::Small, TEXT3, DT_LINE);
    }
}

fn windows_prefix() -> &'static str {
    static W: OnceLock<String> = OnceLock::new();
    W.get_or_init(|| windows_dir().to_string_lossy().to_lowercase() + "\\")
}

// ======================================================================= Einstieg

pub fn build(v: &mut View, st: &AppState, inp: &Input) {
    let top = v.p(HEADER_H + TABS_H);
    let x0 = v.p(PAD);
    let w = inp.width as f32 - 2.0 * x0;
    let y0 = top + v.p(22.0) - inp.scroll as f32;
    let end = match inp.tab {
        0 => dashboard(v, st, x0, y0, w),
        1 => baits(v, st, x0, y0, w, inp),
        _ => lists(v, st, x0, y0, w),
    };
    v.content_height = (end - y0 + v.p(22.0) + v.p(PAD)) as i32;
    chrome(v, st, inp);
    scrollbar(v, inp);
}

fn chrome(v: &mut View, st: &AppState, inp: &Input) {
    let w = inp.width as f32;
    let hh = v.p(HEADER_H);
    let th = v.p(TABS_H);
    v.fill(CHROME, 0.0, 0.0, w, hh + th, 0.0, HEADER);
    v.fill(CHROME, 0.0, hh + th - 1.0, w, 1.0, 0.0, BORDER);

    let size = v.p(36.0);
    let icon = Shape::Image {
        x: v.p(PAD) as i32,
        y: ((hh - size) / 2.0) as i32,
        size: size as i32,
        src: inp.shield_px,
        pixels: inp.shield.clone(),
    };
    v.layers[CHROME].shapes.push(icon);
    let tx = v.p(PAD) + size + v.p(12.0);
    v.text(CHROME, tx, hh / 2.0 - v.p(23.0), v.p(360.0), v.p(28.0), "PC Guardian", Font::Title, TEXT, DT_LINE);
    v.text(CHROME, tx, hh / 2.0 + v.p(3.0), v.p(420.0), v.p(20.0), "Honeyfile-Schutz gegen Infostealer", Font::Small, TEXT2, DT_LINE);

    let active = st.active_count();
    let (label, color) = if active > 0 {
        (format!("ALARM – {active} Prozess{} eingefroren", if active == 1 { "" } else { "e" }), RED)
    } else if st.engine.paused {
        ("Schutz pausiert".to_string(), AMBER)
    } else if st.engine.total == 0 {
        ("Keine Köder ausgelegt".to_string(), AMBER)
    } else {
        ("Schutz aktiv".to_string(), GREEN)
    };
    let pw = v.tw(Font::BodyBold, &label) + v.p(42.0);
    let ph = v.p(32.0);
    let px = w - v.p(PAD) - pw;
    let py = (hh - ph) / 2.0;
    v.shape_rect(CHROME, px, py, pw, ph, ph / 2.0, color.argb(36), color.argb(110), 1.0, Corners::All);
    v.circle(CHROME, px + v.p(17.0), py + ph / 2.0, v.p(4.5), color.argb(255));
    v.text(CHROME, px + v.p(29.0), py, pw, ph, &label, Font::BodyBold, color.mix(WHITE, 0.3), DT_LINE);

    let tabs = [(GL_HOME, "Dashboard"), (GL_DOCUMENT, "Köder"), (GL_HISTORY, "Whitelist & Verlauf")];
    let mut x = v.p(PAD) - v.p(12.0);
    for (i, (glyph, label)) in tabs.iter().enumerate() {
        let a = Action::Tab(i as u8);
        let selected = inp.tab == i as u8;
        let badge = if i == 0 && active > 0 { v.p(26.0) } else { 0.0 };
        let tw = v.tw(Font::BodyBold, label) + v.p(48.0) + badge;
        let color = if selected {
            TEXT
        } else if v.is_hover(a) {
            TEXT.mix(TEXT2, 0.3)
        } else {
            TEXT2
        };
        if v.is_hover(a) && !selected {
            let (yy, hh2, r) = (hh + v.p(7.0), th - v.p(14.0), v.p(6.0));
            v.shape_rect(CHROME, x, yy, tw, hh2, r, WHITE.argb(9), 0, 0.0, Corners::All);
        }
        let gw = v.p(18.0);
        v.glyph(CHROME, x + v.p(12.0), hh, gw, th, *glyph, Font::IconSmall, color);
        let lw = v.tw(Font::BodyBold, label);
        v.text(CHROME, x + v.p(36.0), hh, lw + v.p(4.0), th, label, Font::BodyBold, color, DT_LINE);
        if badge > 0.0 {
            let (cx, cy, r) = (x + v.p(36.0) + lw + v.p(14.0), hh + th / 2.0, v.p(9.0));
            v.circle(CHROME, cx, cy, r, RED.argb(255));
            v.text(CHROME, cx - r, cy - r, r * 2.0, r * 2.0, &active.min(99).to_string(), Font::Label, WHITE, DT_MID);
        }
        if selected {
            let (ux, uy, uw, uh) = (x + v.p(10.0), hh + th - v.p(3.0), tw - v.p(20.0), v.p(3.0));
            let r = v.p(1.5);
            v.shape_rect(CHROME, ux, uy, uw, uh, r, BLUE.argb(255), 0, 0.0, Corners::Top);
        }
        v.hit(x, hh, tw, th, a);
        x += tw + v.p(4.0);
    }
}

fn scrollbar(v: &mut View, inp: &Input) {
    let top = v.p(HEADER_H + TABS_H);
    let view_h = inp.height as f32 - top;
    let content = v.content_height as f32;
    if content <= view_h + 1.0 || view_h <= 0.0 {
        return;
    }
    let track = view_h - v.p(8.0);
    let thumb = (view_h / content * track).max(v.p(32.0));
    let t = (inp.scroll as f32 / (content - view_h)).clamp(0.0, 1.0);
    let y = top + v.p(4.0) + t * (track - thumb);
    let (x, w, r) = (inp.width as f32 - v.p(9.0), v.p(5.0), v.p(2.5));
    v.shape_rect(OVERLAY, x, y, w, thumb, r, WHITE.argb(46), 0, 0.0, Corners::All);
}

// ======================================================================= Dashboard

fn notice(v: &mut View, x: f32, y: f32, w: f32, msg: &str, error: bool) -> f32 {
    let c = if error { AMBER } else { BLUE };
    let text_w = w - v.p(104.0);
    let h = (v.text_height(Font::Body, msg, text_w) + v.p(26.0)).max(v.p(46.0));
    let r = v.p(10.0);
    v.shape_rect(CONTENT, x, y, w, h, r, c.argb(30), c.argb(96), 1.0, Corners::All);
    let (gx, gw) = (x + v.p(14.0), v.p(20.0));
    v.glyph(CONTENT, gx, y, gw, h, GL_INFO, Font::Icon, c);
    v.text(CONTENT, x + v.p(46.0), y + v.p(13.0), text_w, h - v.p(20.0), msg, Font::Body, TEXT, DT_WRAP);
    let a = Action::DismissNotice;
    let (bx, bs) = (x + w - v.p(42.0), v.p(30.0));
    let by = y + (h - bs) / 2.0;
    if v.is_hover(a) {
        let r = v.p(6.0);
        v.shape_rect(CONTENT, bx, by, bs, bs, r, WHITE.argb(16), 0, 0.0, Corners::All);
    }
    v.glyph(CONTENT, bx, by, bs, bs, GL_CANCEL, Font::IconSmall, TEXT2);
    v.hit(bx, by, bs, bs, a);
    y + h
}

#[allow(clippy::too_many_arguments)]
fn stat_card(v: &mut View, x: f32, y: f32, w: f32, h: f32, label: &str, value: &str, color: Rgb, sub: &str) {
    v.card(x, y, w, h);
    let (ix, iw) = (x + v.p(18.0), w - v.p(36.0));
    v.text(CONTENT, ix, y + v.p(16.0), iw, v.p(18.0), label, Font::Label, TEXT3, DT_LINE);
    v.text(CONTENT, ix, y + v.p(40.0), iw, v.p(42.0), value, Font::Big, color, DT_LINE);
    v.text(CONTENT, ix, y + v.p(88.0), iw, v.p(20.0), sub, Font::Small, TEXT2, DT_LINE);
}

fn dashboard(v: &mut View, st: &AppState, x0: f32, mut y: f32, w: f32) -> f32 {
    let active: Vec<&Incident> =
        st.history.incidents.iter().rev().filter(|i| i.status == IncidentStatus::Active).collect();
    if let Some((msg, err)) = &st.notice {
        y = notice(v, x0, y, w, msg, *err) + v.p(GAP);
    }

    // ---- Kennzahlen
    let gap = v.p(GAP);
    let cw = ((w - 2.0 * gap) / 3.0).floor();
    let ch = v.p(122.0);
    let e = &st.engine;
    let (value, color) = if !e.running {
        ("Startet …", TEXT2)
    } else if e.paused {
        ("Pausiert", AMBER)
    } else if !active.is_empty() {
        ("Alarm", RED)
    } else if e.total == 0 {
        ("Inaktiv", AMBER)
    } else {
        ("Aktiv", GREEN)
    };
    let sub = if e.paused {
        "Köder sind entschärft".to_string()
    } else {
        format!("{} von {} Ködern scharf", e.armed, e.total)
    };
    stat_card(v, x0, y, cw, ch, "SCHUTZSTATUS", value, color, &sub);
    let (bl, bg, bk) = if e.paused {
        ("Fortsetzen", GL_PLAY, Btn::Primary)
    } else {
        ("Pausieren", GL_PAUSE, Btn::Secondary)
    };
    let bw = v.button_width(bl, Some(bg));
    v.button(CONTENT, x0 + cw - bw - v.p(16.0), y + v.p(14.0), bl, Some(bg), bk, Action::TogglePause);

    let armed = format!("{}/{}", e.armed, e.total);
    let armed_color = if e.total > 0 && e.armed == e.total { GREEN } else { AMBER };
    stat_card(v, x0 + cw + gap, y, cw, ch, "AKTIVE KÖDER", &armed, armed_color, "Oplock-Gate + Lesesperre je Datei");

    let terminated = st.history.incidents.iter().filter(|i| i.status == IncidentStatus::Terminated).count();
    let blocked = st.history.incidents.len().to_string();
    let sub3 = format!("{} offen · {} beendet", active.len(), terminated);
    let c3 = if active.is_empty() { TEXT } else { RED };
    stat_card(v, x0 + 2.0 * (cw + gap), y, cw, ch, "BLOCKIERTE ZUGRIFFE", &blocked, c3, &sub3);
    y += ch + gap;

    // ---- Engine-Karte
    let hint = if !e.etw_error.is_empty() && !e.paused {
        format!("ETW: {} – Zugriffe werden trotzdem im Gate angehalten und durch die Lesesperre geschützt.", e.etw_error)
    } else {
        "Jedes Öffnen eines Köders hält den Prozess im Kernel an, bis PC Guardian ihn identifiziert und eingefroren hat – erst dann geht es weiter.".to_string()
    };
    let hint_h = v.text_height(Font::Small, &hint, w - v.p(36.0));
    let eh = v.p(74.0) + hint_h;
    v.card(x0, y, w, eh);
    let cy = y + v.p(18.0);
    let mut cx = x0 + v.p(18.0);
    let gate_ok = e.total > 0 && !e.paused;
    let gate_label = if gate_ok {
        "Oplock-Gate aktiv"
    } else if e.paused {
        "Oplock-Gate pausiert"
    } else {
        "Oplock-Gate: keine Köder"
    };
    cx += v.chip(CONTENT, cx, cy, gate_label, if gate_ok { GREEN } else { AMBER }, true) + v.p(8.0);
    let (etw_label, etw_color) = if e.etw_active {
        ("ETW-Prozess-ID aktiv", GREEN)
    } else {
        ("ETW-Prozess-ID aus", AMBER)
    };
    cx += v.chip(CONTENT, cx, cy, etw_label, etw_color, true) + v.p(8.0);
    let (fw_label, fw_color) = if e.elevated {
        ("Firewall-Sperre bereit", GREEN)
    } else {
        ("Firewall: Adminrechte fehlen", AMBER)
    };
    v.chip(CONTENT, cx, cy, fw_label, fw_color, true);

    let test_label = if st.selftest_running { "Test läuft …" } else { "Selbsttest" };
    let bw = v.button_width(test_label, Some(GL_TEST));
    let bx = x0 + w - v.p(18.0) - bw;
    v.button(CONTENT, bx, cy - v.p(5.0), test_label, Some(GL_TEST), Btn::Secondary, Action::SelfTest);
    let tl = "Mit Windows starten";
    let tlw = v.tw(Font::Body, tl);
    let tx = bx - v.p(22.0) - tlw - v.p(52.0);
    v.toggle(tx, cy + v.p(1.0), st.settings.autostart, st.autostart_busy, Action::ToggleAutostart);
    v.text(CONTENT, tx + v.p(52.0), cy - v.p(3.0), tlw + v.p(4.0), v.p(28.0), tl, Font::Body, TEXT2, DT_LINE);
    v.text(CONTENT, x0 + v.p(18.0), cy + v.p(40.0), w - v.p(36.0), hint_h + v.p(4.0), &hint, Font::Small, TEXT3, DT_WRAP);
    y += eh + v.p(28.0);

    // ---- Aktive Alarme
    v.text(CONTENT, x0, y, v.p(300.0), v.p(28.0), "Aktive Alarme", Font::H1, TEXT, DT_LINE);
    if !active.is_empty() {
        let tw = v.tw(Font::H1, "Aktive Alarme");
        v.chip(CONTENT, x0 + tw + v.p(12.0), y + v.p(2.0), &active.len().to_string(), RED, false);
    }
    y += v.p(40.0);
    if active.is_empty() {
        let ph = v.p(84.0);
        v.card(x0, y, w, ph);
        v.circle(CONTENT, x0 + v.p(40.0), y + ph / 2.0, v.p(19.0), GREEN.argb(38));
        let gs = v.p(38.0);
        v.glyph(CONTENT, x0 + v.p(21.0), y + (ph - gs) / 2.0, gs, gs, GL_CHECK, Font::Icon, GREEN);
        let tw = w - v.p(92.0);
        v.text(CONTENT, x0 + v.p(74.0), y + v.p(17.0), tw, v.p(24.0), "Keine aktiven Alarme", Font::BodyBold, TEXT, DT_LINE);
        v.text(
            CONTENT,
            x0 + v.p(74.0),
            y + v.p(42.0),
            tw,
            v.p(22.0),
            "Alle Köder werden überwacht. Unbekannte Programme, die einen Köder öffnen, werden sofort eingefroren.",
            Font::Small,
            TEXT2,
            DT_LINE,
        );
        y += ph;
    } else {
        for inc in active {
            y = alarm_card(v, inc, x0, y, w) + v.p(GAP);
        }
    }
    y
}

fn firewall_chip(f: &FirewallState) -> (&'static str, Rgb) {
    match f {
        FirewallState::Blocked { .. } => ("Netz blockiert", RED),
        FirewallState::Pending => ("Firewall-Regel wird gesetzt …", TEXT2),
        FirewallState::Failed { .. } => ("Firewall-Sperre fehlgeschlagen", AMBER),
        FirewallState::NotApplied => ("Ohne Firewall-Sperre", AMBER),
        FirewallState::Removed => ("Firewall-Regel entfernt", TEXT2),
    }
}

/// Alarm-Detailansicht eines eingefrorenen Prozesses mit den drei Aktionen.
fn alarm_card(v: &mut View, inc: &Incident, x: f32, y: f32, w: f32) -> f32 {
    let head = v.p(50.0);
    let row = v.p(28.0);
    let lx = x + v.p(20.0);
    let vx = x + v.p(168.0);
    let vw = w - v.p(188.0);
    let system_binary = !inc.exe_path.is_empty() && inc.exe_path.to_lowercase().starts_with(windows_prefix());
    let mut extra: Vec<(&str, String)> = Vec::new();
    if !inc.note.is_empty() {
        extra.push(("Hinweis", inc.note.clone()));
    }
    if let FirewallState::Failed { error } = &inc.firewall {
        extra.push(("Firewall", error.clone()));
    }
    if system_binary {
        extra.push(("Achtung", "Windows-Systemprogramm – eine Firewall-Regel gilt für alle Instanzen dieses Programms.".into()));
    }
    let rows = 7.0 + extra.len() as f32;
    let h = head + v.p(14.0) + rows * row + v.p(18.0) + v.p(34.0) + v.p(22.0);
    let r = v.p(12.0);

    v.shape_rect(CONTENT, x, y, w, h, r, CARD.argb(255), 0, 0.0, Corners::All);
    v.shape_rect(CONTENT, x, y, w, head, r, RED_DARK.argb(255), 0, 0.0, Corners::Top);
    v.shape_rect(CONTENT, x, y, w, h, r, 0, RED.argb(210), 1.5, Corners::All);

    let gw = v.p(24.0);
    v.glyph(CONTENT, x + v.p(18.0), y, gw, head, GL_WARNING, Font::Icon, RED);
    v.text(CONTENT, x + v.p(50.0), y, v.p(320.0), head, "ZUGRIFF BLOCKIERT", Font::H2, RED_SOFT, DT_LINE);
    let time = fmt_datetime(inc.time);
    let tw = v.tw(Font::Small, &time);
    v.text(CONTENT, x + w - v.p(18.0) - tw, y, tw + v.p(2.0), head, &time, Font::Small, TEXT2, DT_LINE);
    let det = inc.detection.label();
    let dw = v.chip_width(det, false);
    v.chip(CONTENT, x + w - v.p(30.0) - tw - dw, y + (head - v.p(24.0)) / 2.0, det, CYAN, false);

    let mut ry = y + head + v.p(12.0);
    v.label(lx, ry, row, "Programm");
    let nw = v.tw(Font::BodyBold, &inc.name).min(vw * 0.7);
    v.text(CONTENT, vx, ry, nw + v.p(2.0), row, &inc.name, Font::BodyBold, TEXT, DT_LINE);
    v.text(CONTENT, vx + nw + v.p(12.0), ry, vw - nw, row, &format!("PID {}", inc.pid), Font::Body, TEXT2, DT_LINE);
    ry += row;

    let exe = if inc.exe_path.is_empty() { "(unbekannt)".to_string() } else { inc.exe_path.clone() };
    let sha = if !inc.sha256.is_empty() {
        inc.sha256.clone()
    } else if inc.hash_pending {
        "wird berechnet …".to_string()
    } else {
        "–".to_string()
    };
    let parent = if inc.parent_name.is_empty() {
        format!("PID {}", inc.parent_pid)
    } else {
        format!("{}  (PID {})", inc.parent_name, inc.parent_pid)
    };
    let fields: [(&str, String, Font, Rgb, u32); 5] = [
        (".exe-Pfad", exe, Font::Body, TEXT, DT_PATH),
        ("SHA-256", sha, Font::Mono, TEXT2, DT_LINE),
        ("Elternprozess", parent, Font::Body, TEXT, DT_LINE),
        ("Köder-Datei", inc.bait_path.clone(), Font::Body, AMBER.mix(WHITE, 0.35), DT_PATH),
        ("Uhrzeit", fmt_datetime(inc.time), Font::Body, TEXT, DT_LINE),
    ];
    for (label, value, font, color, flags) in fields {
        v.label(lx, ry, row, label);
        v.text(CONTENT, vx, ry, vw, row, &value, font, color, flags);
        ry += row;
    }

    v.label(lx, ry, row, "Status");
    let chip_y = ry + (row - v.p(24.0)) / 2.0;
    let (sl, sc) = if inc.suspended { ("Eingefroren", CYAN) } else { ("Nicht eingefroren", AMBER) };
    let sw = v.chip(CONTENT, vx, chip_y, sl, sc, true);
    let (fl, fc) = firewall_chip(&inc.firewall);
    v.chip(CONTENT, vx + sw + v.p(8.0), chip_y, fl, fc, true);
    ry += row;

    for (label, value) in &extra {
        v.label(lx, ry, row, label);
        v.text(CONTENT, vx, ry, vw, row, value, Font::Small, AMBER, DT_LINE);
        ry += row;
    }

    ry += v.p(14.0);
    let mut bx = lx;
    bx += v.button(CONTENT, bx, ry, "Nur dieses Mal erlauben", Some(GL_PLAY), Btn::Secondary, Action::Allow(inc.id)) + v.p(10.0);
    bx += v.button(CONTENT, bx, ry, "Auf Whitelist setzen", Some(GL_CHECK), Btn::Primary, Action::Whitelist(inc.id)) + v.p(10.0);
    v.button(CONTENT, bx, ry, "Gesperrt lassen & Beenden", Some(GL_STOP), Btn::Danger, Action::Terminate(inc.id));
    y + h
}

// ======================================================================= Köder

fn baits(v: &mut View, st: &AppState, x0: f32, mut y: f32, w: f32, inp: &Input) -> f32 {
    v.text(CONTENT, x0, y, w * 0.5, v.p(30.0), "Köder-Dateien (Honeyfiles)", Font::H1, TEXT, DT_LINE);
    let l2 = "Alle Köder entfernen";
    let l1 = "Neue Köder generieren";
    let b2 = v.button_width(l2, Some(GL_DELETE));
    let b1 = v.button_width(l1, Some(GL_REFRESH));
    v.button(CONTENT, x0 + w - b2, y - v.p(2.0), l2, Some(GL_DELETE), Btn::DangerGhost, Action::RemoveBaits);
    v.button(CONTENT, x0 + w - b2 - v.p(10.0) - b1, y - v.p(2.0), l1, Some(GL_REFRESH), Btn::Primary, Action::Regenerate);
    y += v.p(40.0);
    let intro = "Täuschend echte, aber wertlose Zugangsdaten in typischen Infostealer-Zielen. Öffnet ein unbekanntes Programm einen Köder, wird es im Kernel angehalten, eingefroren und ausgehend gesperrt – bevor es den Inhalt lesen kann.";
    let ih = v.text_height(Font::Small, intro, w);
    v.text(CONTENT, x0, y, w, ih + v.p(4.0), intro, Font::Small, TEXT2, DT_WRAP);
    y += ih + v.p(18.0);

    let list = &st.manifest.baits;
    if list.is_empty() {
        let h = v.p(92.0);
        v.card(x0, y, w, h);
        v.text(CONTENT, x0 + v.p(20.0), y + v.p(20.0), w - v.p(40.0), v.p(24.0), "Keine Köder ausgelegt", Font::BodyBold, TEXT, DT_LINE);
        v.text(
            CONTENT,
            x0 + v.p(20.0),
            y + v.p(46.0),
            w - v.p(40.0),
            v.p(24.0),
            "„Neue Köder generieren“ legt 6 Köder auf dem Desktop, in Dokumente und in AppData\\Roaming an.",
            Font::Small,
            TEXT2,
            DT_LINE,
        );
        y += h;
    } else {
        let row = v.p(64.0);
        let h = row * list.len() as f32;
        v.card(x0, y, w, h);
        for (i, b) in list.iter().enumerate() {
            let ry = y + row * i as f32;
            if i > 0 {
                v.fill(CONTENT, x0 + v.p(16.0), ry, w - v.p(32.0), 1.0, 0.0, BORDER);
            }
            let ib = v.p(38.0);
            let iy = ry + (row - ib) / 2.0;
            let r = v.p(8.0);
            v.fill(CONTENT, x0 + v.p(16.0), iy, ib, ib, r, CARD_HI);
            let glyph = match b.kind {
                BaitKind::SeedPhrase | BaitKind::MetaMaskVault | BaitKind::ExodusKeys => GL_CARD,
                _ => GL_LOCK,
            };
            v.glyph(CONTENT, x0 + v.p(16.0), iy, ib, ib, glyph, Font::Icon, TEXT2);

            let runtime = st.bait_runtime.get(&b.path.to_lowercase());
            let (label, color) = match runtime.map(|r| r.state) {
                Some(BaitState::Armed) => ("Scharf", GREEN),
                Some(BaitState::InUse) => ("In Benutzung", AMBER),
                Some(BaitState::Missing) => ("Fehlt", RED),
                Some(BaitState::Paused) => ("Pausiert", TEXT2),
                Some(BaitState::Pending) | None => ("Wird scharf geschaltet", AMBER),
            };
            let chip_w = v.chip_width(label, true);
            let chip_x = x0 + w - v.p(16.0) - chip_w;
            v.chip(CONTENT, chip_x, ry + (row - v.p(24.0)) / 2.0, label, color, true);
            let date = format!("seit {}", fmt_date(b.created));
            let dw = v.tw(Font::Small, &date);
            v.text(CONTENT, chip_x - v.p(16.0) - dw, ry, dw + v.p(2.0), row, &date, Font::Small, TEXT3, DT_LINE);

            let tx = x0 + v.p(68.0);
            let text_w = (chip_x - v.p(32.0) - dw - tx).max(v.p(60.0));
            let name = file_name_of(&b.path);
            let nw = v.tw(Font::BodyBold, &name).min(text_w);
            v.text(CONTENT, tx, ry + v.p(11.0), nw + v.p(2.0), v.p(22.0), &name, Font::BodyBold, TEXT, DT_LINE);
            v.text(
                CONTENT,
                tx + nw + v.p(10.0),
                ry + v.p(11.0),
                (text_w - nw - v.p(10.0)).max(0.0),
                v.p(22.0),
                b.kind.label(),
                Font::Small,
                TEXT3,
                DT_LINE,
            );
            let detail = runtime.map(|r| r.detail.as_str()).unwrap_or("");
            let second = if detail.is_empty() { b.path.clone() } else { format!("{}   ·   {detail}", b.path) };
            v.text(CONTENT, tx, ry + v.p(34.0), text_w, v.p(20.0), &second, Font::Small, TEXT2, DT_LINE);
        }
        y += h;
    }
    y += v.p(14.0);
    let info = if st.engine.elevated {
        format!("Manifest: {}\\manifest.json  ·  nur für Administratoren lesbar", inp.data_dir)
    } else {
        format!("Manifest: {}\\manifest.json  ·  ohne Adminrechte nicht vor anderen Prozessen geschützt", inp.data_dir)
    };
    v.text(CONTENT, x0, y, w, v.p(20.0), &info, Font::Small, TEXT3, DT_LINE);
    y + v.p(20.0)
}

// ======================================================================= Whitelist & Verlauf

fn status_chip(s: IncidentStatus) -> Rgb {
    match s {
        IncidentStatus::Active => RED,
        IncidentStatus::AllowedOnce => AMBER,
        IncidentStatus::Whitelisted => BLUE,
        IncidentStatus::Terminated => GREEN,
        IncidentStatus::ProcessExited => TEXT2,
        IncidentStatus::NotSuspendable => AMBER,
        IncidentStatus::Abandoned => TEXT3,
    }
}

fn lists(v: &mut View, st: &AppState, x0: f32, mut y: f32, w: f32) -> f32 {
    // ---- Whitelist
    v.text(CONTENT, x0, y, w * 0.5, v.p(30.0), "Whitelist", Font::H1, TEXT, DT_LINE);
    let add = "Programm hinzufügen …";
    let bw = v.button_width(add, Some(GL_ADD));
    v.button(CONTENT, x0 + w - bw, y - v.p(2.0), add, Some(GL_ADD), Btn::Primary, Action::WhitelistAdd);
    y += v.p(40.0);
    v.text(
        CONTENT,
        x0,
        y,
        w,
        v.p(20.0),
        "Diese Programme dürfen Köder lesen – nur wenn Pfad UND SHA-256 exakt übereinstimmen (ein Update erfordert eine neue Freigabe).",
        Font::Small,
        TEXT2,
        DT_LINE,
    );
    y += v.p(30.0);

    let entries = &st.whitelist.entries;
    if entries.is_empty() {
        let h = v.p(56.0);
        v.card(x0, y, w, h);
        v.text(CONTENT, x0 + v.p(20.0), y, w - v.p(40.0), h, "Noch keine eigenen Einträge.", Font::Body, TEXT2, DT_LINE);
        y += h;
    } else {
        let row = v.p(62.0);
        let h = row * entries.len() as f32;
        v.card(x0, y, w, h);
        for (i, e) in entries.iter().enumerate() {
            let ry = y + row * i as f32;
            if i > 0 {
                v.fill(CONTENT, x0 + v.p(16.0), ry, w - v.p(32.0), 1.0, 0.0, BORDER);
            }
            let rl = "Entfernen";
            let rbw = v.button_width(rl, Some(GL_DELETE));
            let rbx = x0 + w - v.p(16.0) - rbw;
            v.button(CONTENT, rbx, ry + (row - v.p(34.0)) / 2.0, rl, Some(GL_DELETE), Btn::DangerGhost, Action::WhitelistRemove(path_key(&e.path)));
            let tx = x0 + v.p(20.0);
            let tw = rbx - v.p(20.0) - tx;
            let meta = format!(
                "SHA-256 {}…{}  ·  seit {}",
                &e.sha256[..e.sha256.len().min(12)],
                &e.sha256[e.sha256.len().saturating_sub(8)..],
                fmt_date(e.added)
            );
            let nw = v.tw(Font::BodyBold, &e.name).min(tw * 0.45);
            v.text(CONTENT, tx, ry + v.p(10.0), nw + v.p(2.0), v.p(22.0), &e.name, Font::BodyBold, TEXT, DT_LINE);
            v.text(CONTENT, tx + nw + v.p(12.0), ry + v.p(10.0), tw - nw - v.p(12.0), v.p(22.0), &meta, Font::Small, TEXT3, DT_LINE);
            v.text(CONTENT, tx, ry + v.p(33.0), tw, v.p(20.0), &e.path, Font::Small, TEXT2, DT_PATH);
        }
        y += h;
    }
    y += v.p(GAP);

    let builtin = whitelist::builtin_summary().join("  ·  ");
    let bt_w = w - v.p(40.0);
    let bt_h = v.text_height(Font::Small, &builtin, bt_w);
    let h = v.p(48.0) + bt_h;
    v.card(x0, y, w, h);
    v.text(
        CONTENT,
        x0 + v.p(20.0),
        y + v.p(14.0),
        bt_w,
        v.p(20.0),
        "Integrierte System-Ausnahmen (pfadgebunden, nur in geschützten Windows-Verzeichnissen)",
        Font::BodyBold,
        TEXT2,
        DT_LINE,
    );
    v.text(CONTENT, x0 + v.p(20.0), y + v.p(38.0), bt_w, bt_h + v.p(4.0), &builtin, Font::Small, TEXT3, DT_WRAP);
    y += h + v.p(30.0);

    // ---- Verlauf
    v.text(CONTENT, x0, y, w * 0.5, v.p(30.0), "Verlauf", Font::H1, TEXT, DT_LINE);
    let cl = "Verlauf leeren";
    let cbw = v.button_width(cl, Some(GL_DELETE));
    v.button(CONTENT, x0 + w - cbw, y - v.p(2.0), cl, Some(GL_DELETE), Btn::Ghost, Action::HistoryClear);
    y += v.p(44.0);

    let items: Vec<&Incident> = st.history.incidents.iter().rev().take(HISTORY_ROWS).collect();
    if items.is_empty() {
        let h = v.p(56.0);
        v.card(x0, y, w, h);
        v.text(CONTENT, x0 + v.p(20.0), y, w - v.p(40.0), h, "Noch keine Vorfälle – gut so.", Font::Body, TEXT2, DT_LINE);
        return y + h;
    }
    let row = v.p(60.0);
    let h = row * items.len() as f32;
    v.card(x0, y, w, h);
    for (i, inc) in items.iter().enumerate() {
        let ry = y + row * i as f32;
        if i > 0 {
            v.fill(CONTENT, x0 + v.p(16.0), ry, w - v.p(32.0), 1.0, 0.0, BORDER);
        }
        let mut right = x0 + w - v.p(16.0);
        let chip_y = ry + (row - v.p(24.0)) / 2.0;
        if matches!(inc.firewall, FirewallState::Blocked { .. }) && inc.status != IncidentStatus::Active {
            let l = "Regel entfernen";
            let rbw = v.button_width(l, None);
            right -= rbw;
            v.button(CONTENT, right, ry + (row - v.p(34.0)) / 2.0, l, None, Btn::Ghost, Action::RuleRemove(inc.id));
            right -= v.p(10.0);
        }
        let (fl, fc) = firewall_chip(&inc.firewall);
        let fw = v.chip_width(fl, false);
        right -= fw;
        v.chip(CONTENT, right, chip_y, fl, fc, false);
        right -= v.p(8.0);
        let sl = inc.status.label();
        let sw = v.chip_width(sl, true);
        right -= sw;
        v.chip(CONTENT, right, chip_y, sl, status_chip(inc.status), true);

        let tx = x0 + v.p(20.0);
        let time_w = v.p(140.0);
        v.text(CONTENT, tx, ry, time_w, row, &fmt_datetime(inc.time), Font::Small, TEXT2, DT_LINE);
        let nx = tx + time_w;
        let nw = (right - v.p(16.0) - nx).max(v.p(40.0));
        v.text(CONTENT, nx, ry + v.p(10.0), nw, v.p(22.0), &format!("{}  (PID {})", inc.name, inc.pid), Font::BodyBold, TEXT, DT_LINE);
        let second = format!("→ {}  ·  {}", file_name_of(&inc.bait_path), inc.detection.label());
        v.text(CONTENT, nx, ry + v.p(32.0), nw, v.p(20.0), &second, Font::Small, TEXT3, DT_LINE);
    }
    y + h
}
