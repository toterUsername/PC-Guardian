//! Minimaler Renderer: Display-Liste aus Formen (GDI+, kantengeglättet) und Text (GDI,
//! ClearType) in einen Backbuffer. Gezeichnet wird nur bei WM_PAINT – kein Render-Loop,
//! keine GPU. Pro Ebene erst alle Formen, dann alle Texte (Text liegt immer oben).

use windows_sys::Win32::Foundation::{RECT, SIZE};
use windows_sys::Win32::Graphics::Gdi::{
    CLEARTYPE_QUALITY, CLIP_DEFAULT_PRECIS, CreateCompatibleBitmap, CreateCompatibleDC, CreateFontW, CreateRectRgn,
    CreateSolidBrush, DEFAULT_CHARSET, DEFAULT_PITCH, DeleteDC, DeleteObject, DrawTextW, FF_DONTCARE, FillRect,
    GetDC, GetTextExtentPoint32W, GetTextFaceW, HBITMAP, HDC, HFONT, HGDIOBJ, OUT_DEFAULT_PRECIS, ReleaseDC,
    SelectClipRgn, SelectObject, SetBkMode, SetTextColor, TRANSPARENT,
};
use windows_sys::Win32::Graphics::GdiPlus::{
    CombineModeReplace, FillModeAlternate, GdipAddPathArc, GdipAddPathLine, GdipClosePathFigure,
    GdipCreateBitmapFromScan0, GdipCreateFromHDC, GdipCreatePath, GdipCreatePen1, GdipCreateSolidFill, GdipDeleteBrush,
    GdipDeleteGraphics, GdipDeletePath, GdipDeletePen, GdipDisposeImage, GdipDrawImageRectI, GdipDrawPath,
    GdipFillEllipse, GdipFillPath, GdipSetClipRectI, GdipSetPixelOffsetMode, GdipSetSmoothingMode, GdiplusShutdown,
    GdiplusStartup, GdiplusStartupInput, GpBitmap, GpBrush, GpGraphics, GpImage, GpPath, GpPen, GpSolidFill,
    PixelOffsetModeHalf, SmoothingModeAntiAlias, UnitPixel,
};

use crate::util::wide;

const PIXEL_FORMAT_32BPP_ARGB: i32 = 0x0026_200A;

pub struct GdiPlus(usize);

impl GdiPlus {
    pub fn start() -> GdiPlus {
        let input = GdiplusStartupInput {
            GdiplusVersion: 1,
            DebugEventCallback: 0,
            SuppressBackgroundThread: 0,
            SuppressExternalCodecs: 1,
        };
        let mut token = 0usize;
        unsafe { GdiplusStartup(&mut token, &input, std::ptr::null_mut()) };
        GdiPlus(token)
    }
}

impl Drop for GdiPlus {
    fn drop(&mut self) {
        if self.0 != 0 {
            unsafe { GdiplusShutdown(self.0) };
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Font {
    Title = 0,
    H1,
    H2,
    Body,
    BodyBold,
    Small,
    Label,
    Mono,
    Icon,
    IconSmall,
    Big,
}

const FONT_COUNT: usize = 11;

pub struct Fonts {
    handles: [HFONT; FONT_COUNT],
}

/// "Segoe Fluent Icons" (Windows 11) mit Fallback auf "Segoe MDL2 Assets" (Windows 10).
fn icon_face() -> &'static str {
    unsafe {
        let probe = CreateFontW(
            -16, 0, 0, 0, 400, 0, 0, 0, DEFAULT_CHARSET as u32, OUT_DEFAULT_PRECIS as u32,
            CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32, (DEFAULT_PITCH | FF_DONTCARE) as u32,
            wide("Segoe Fluent Icons").as_ptr(),
        );
        let dc = GetDC(std::ptr::null_mut());
        let old = SelectObject(dc, probe as HGDIOBJ);
        let mut buf = [0u16; 64];
        let n = GetTextFaceW(dc, buf.len() as i32, buf.as_mut_ptr());
        SelectObject(dc, old);
        ReleaseDC(std::ptr::null_mut(), dc);
        DeleteObject(probe as HGDIOBJ);
        let face = String::from_utf16_lossy(&buf[..(n.max(1) as usize - 1).min(buf.len())]);
        if face.eq_ignore_ascii_case("Segoe Fluent Icons") { "Segoe Fluent Icons" } else { "Segoe MDL2 Assets" }
    }
}

impl Fonts {
    pub fn new(dpi: u32) -> Fonts {
        let icons = icon_face();
        let spec: [(f32, i32, &str); FONT_COUNT] = [
            (21.0, 700, "Segoe UI"),  // Title
            (17.0, 600, "Segoe UI"),  // H1
            (14.5, 600, "Segoe UI"),  // H2
            (13.5, 400, "Segoe UI"),  // Body
            (13.5, 600, "Segoe UI"),  // BodyBold
            (12.0, 400, "Segoe UI"),  // Small
            (11.0, 700, "Segoe UI"),  // Label
            (12.5, 400, "Consolas"),  // Mono
            (15.0, 400, icons),       // Icon
            (12.0, 400, icons),       // IconSmall
            (28.0, 700, "Segoe UI"),  // Big
        ];
        let mut handles: [HFONT; FONT_COUNT] = [std::ptr::null_mut(); FONT_COUNT];
        for (i, (size, weight, face)) in spec.iter().enumerate() {
            let px = -((size * dpi as f32 / 96.0).round() as i32);
            handles[i] = unsafe {
                CreateFontW(
                    px, 0, 0, 0, *weight, 0, 0, 0, DEFAULT_CHARSET as u32, OUT_DEFAULT_PRECIS as u32,
                    CLIP_DEFAULT_PRECIS as u32, CLEARTYPE_QUALITY as u32, (DEFAULT_PITCH | FF_DONTCARE) as u32,
                    wide(face).as_ptr(),
                )
            };
        }
        Fonts { handles }
    }

    pub fn get(&self, f: Font) -> HFONT {
        self.handles[f as usize]
    }
}

impl Drop for Fonts {
    fn drop(&mut self) {
        for h in self.handles {
            if !h.is_null() {
                unsafe { DeleteObject(h as HGDIOBJ) };
            }
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Corners {
    All,
    Top,
}

pub enum Shape {
    Rect { x: f32, y: f32, w: f32, h: f32, r: f32, fill: u32, stroke: u32, stroke_w: f32, corners: Corners },
    Circle { cx: f32, cy: f32, r: f32, fill: u32 },
    /// BGRA-Pixel (nicht vormultipliziert), quadratisch
    Image { x: i32, y: i32, size: i32, src: i32, pixels: std::rc::Rc<Vec<u8>> },
}

pub struct Text {
    pub rect: RECT,
    pub text: Vec<u16>,
    pub font: Font,
    pub color: u32,
    pub flags: u32,
}

pub struct Layer {
    pub clip: RECT,
    pub shapes: Vec<Shape>,
    pub texts: Vec<Text>,
}

impl Layer {
    pub fn new(clip: RECT) -> Layer {
        Layer { clip, shapes: Vec::new(), texts: Vec::new() }
    }
}

/// Backbuffer für flackerfreies Zeichnen; wird beim Verstecken des Fensters freigegeben.
pub struct Canvas {
    dc: HDC,
    bmp: HBITMAP,
    old: HGDIOBJ,
    w: i32,
    h: i32,
}

impl Canvas {
    pub fn new() -> Canvas {
        Canvas { dc: std::ptr::null_mut(), bmp: std::ptr::null_mut(), old: std::ptr::null_mut(), w: 0, h: 0 }
    }

    pub fn ensure(&mut self, reference: HDC, w: i32, h: i32) -> HDC {
        unsafe {
            if self.dc.is_null() {
                self.dc = CreateCompatibleDC(reference);
            }
            if self.bmp.is_null() || self.w != w || self.h != h {
                if !self.bmp.is_null() {
                    SelectObject(self.dc, self.old);
                    DeleteObject(self.bmp as HGDIOBJ);
                }
                self.bmp = CreateCompatibleBitmap(reference, w.max(1), h.max(1));
                self.old = SelectObject(self.dc, self.bmp as HGDIOBJ);
                self.w = w;
                self.h = h;
            }
        }
        self.dc
    }

    pub fn release(&mut self) {
        unsafe {
            if !self.bmp.is_null() {
                SelectObject(self.dc, self.old);
                DeleteObject(self.bmp as HGDIOBJ);
            }
            if !self.dc.is_null() {
                DeleteDC(self.dc);
            }
        }
        // Felder einzeln zurücksetzen – eine Zuweisung `*self = Canvas::new()` würde den
        // alten Wert droppen und damit `release()` rekursiv erneut aufrufen.
        self.dc = std::ptr::null_mut();
        self.bmp = std::ptr::null_mut();
        self.old = std::ptr::null_mut();
        self.w = 0;
        self.h = 0;
    }
}

impl Drop for Canvas {
    fn drop(&mut self) {
        self.release();
    }
}

pub fn text_width(hdc: HDC, fonts: &Fonts, font: Font, s: &str) -> i32 {
    let w: Vec<u16> = s.encode_utf16().collect();
    let mut size = SIZE { cx: 0, cy: 0 };
    unsafe {
        let old = SelectObject(hdc, fonts.get(font) as HGDIOBJ);
        GetTextExtentPoint32W(hdc, w.as_ptr(), w.len() as i32, &mut size);
        SelectObject(hdc, old);
    }
    size.cx
}

unsafe fn rounded_path(x: f32, y: f32, w: f32, h: f32, r: f32, corners: Corners) -> *mut GpPath {
    let mut p: *mut GpPath = std::ptr::null_mut();
    unsafe {
        GdipCreatePath(FillModeAlternate, &mut p);
        let d = (r * 2.0).min(w).min(h).max(0.0);
        let (top, bottom) = match corners {
            Corners::All => (true, true),
            Corners::Top => (true, false),
        };
        if top && d > 0.5 {
            GdipAddPathArc(p, x, y, d, d, 180.0, 90.0);
            GdipAddPathArc(p, x + w - d, y, d, d, 270.0, 90.0);
        } else {
            GdipAddPathLine(p, x, y, x + w, y);
        }
        if bottom && d > 0.5 {
            GdipAddPathArc(p, x + w - d, y + h - d, d, d, 0.0, 90.0);
            GdipAddPathArc(p, x, y + h - d, d, d, 90.0, 90.0);
        } else {
            GdipAddPathLine(p, x + w, y + h, x, y + h);
        }
        GdipClosePathFigure(p);
    }
    p
}

unsafe fn draw_shape(g: *mut GpGraphics, s: &Shape) {
    unsafe {
        match s {
            Shape::Rect { x, y, w, h, r, fill, stroke, stroke_w, corners } => {
                let path = rounded_path(*x, *y, *w, *h, *r, *corners);
                if fill >> 24 != 0 {
                    let mut brush: *mut GpSolidFill = std::ptr::null_mut();
                    GdipCreateSolidFill(*fill, &mut brush);
                    GdipFillPath(g, brush as *mut GpBrush, path);
                    GdipDeleteBrush(brush as *mut GpBrush);
                }
                if stroke >> 24 != 0 && *stroke_w > 0.0 {
                    let mut pen: *mut GpPen = std::ptr::null_mut();
                    GdipCreatePen1(*stroke, *stroke_w, UnitPixel, &mut pen);
                    GdipDrawPath(g, pen, path);
                    GdipDeletePen(pen);
                }
                GdipDeletePath(path);
            }
            Shape::Circle { cx, cy, r, fill } => {
                let mut brush: *mut GpSolidFill = std::ptr::null_mut();
                GdipCreateSolidFill(*fill, &mut brush);
                GdipFillEllipse(g, brush as *mut GpBrush, cx - r, cy - r, r * 2.0, r * 2.0);
                GdipDeleteBrush(brush as *mut GpBrush);
            }
            Shape::Image { x, y, size, src, pixels } => {
                let mut bmp: *mut GpBitmap = std::ptr::null_mut();
                if GdipCreateBitmapFromScan0(*src, *src, src * 4, PIXEL_FORMAT_32BPP_ARGB, pixels.as_ptr(), &mut bmp) == 0 {
                    GdipDrawImageRectI(g, bmp as *mut GpImage, *x, *y, *size, *size);
                    GdipDisposeImage(bmp as *mut GpImage);
                }
            }
        }
    }
}

pub fn render(hdc: HDC, width: i32, height: i32, background: u32, layers: &[Layer], fonts: &Fonts) {
    unsafe {
        let brush = CreateSolidBrush(background);
        FillRect(hdc, &RECT { left: 0, top: 0, right: width, bottom: height }, brush);
        DeleteObject(brush as HGDIOBJ);
        SetBkMode(hdc, TRANSPARENT as i32);
        for layer in layers {
            let c = layer.clip;
            let mut g: *mut GpGraphics = std::ptr::null_mut();
            if !layer.shapes.is_empty() && GdipCreateFromHDC(hdc, &mut g) == 0 {
                GdipSetSmoothingMode(g, SmoothingModeAntiAlias);
                GdipSetPixelOffsetMode(g, PixelOffsetModeHalf);
                GdipSetClipRectI(g, c.left, c.top, c.right - c.left, c.bottom - c.top, CombineModeReplace);
                for s in &layer.shapes {
                    draw_shape(g, s);
                }
                GdipDeleteGraphics(g);
            }
            let rgn = CreateRectRgn(c.left, c.top, c.right, c.bottom);
            SelectClipRgn(hdc, rgn);
            DeleteObject(rgn as HGDIOBJ);
            let mut current: Option<Font> = None;
            for t in &layer.texts {
                if current != Some(t.font) {
                    SelectObject(hdc, fonts.get(t.font) as HGDIOBJ);
                    current = Some(t.font);
                }
                SetTextColor(hdc, t.color);
                let mut r = t.rect;
                DrawTextW(hdc, t.text.as_ptr(), t.text.len() as i32, &mut r, t.flags);
            }
            SelectClipRgn(hdc, std::ptr::null_mut());
        }
    }
}

/// BGRA-Pixel für GDI+ aus RGBA.
pub fn rgba_to_bgra(rgba: &[u8]) -> Vec<u8> {
    let mut out = rgba.to_vec();
    for px in out.chunks_exact_mut(4) {
        px.swap(0, 2);
    }
    out
}

