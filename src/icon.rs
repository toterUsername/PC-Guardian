//! Schild-Symbol als reiner Rust-Rasterizer (keine Abhängigkeiten).
//!
//! Wird doppelt genutzt: von `build.rs` für das .exe-Icon und zur Laufzeit für
//! Tray-, Fenster- und Toast-Symbole (grün = aktiv, rot = Alarm, gelb = pausiert).
//! Dadurch liegt kein einziges Binär-Asset im Projekt.

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Glyph {
    Check,
    Alert,
    Pause,
}

#[derive(Clone, Copy, Debug)]
pub struct IconStyle {
    pub light: [u8; 3],
    pub dark: [u8; 3],
    pub glyph: Glyph,
}

pub const ACTIVE: IconStyle = IconStyle { light: [0x4A, 0xDE, 0x80], dark: [0x15, 0x80, 0x3D], glyph: Glyph::Check };
pub const ALERT: IconStyle = IconStyle { light: [0xFB, 0x71, 0x71], dark: [0xB9, 0x1C, 0x1C], glyph: Glyph::Alert };
pub const PAUSED: IconStyle = IconStyle { light: [0xFC, 0xC4, 0x3D], dark: [0xB4, 0x5A, 0x09], glyph: Glyph::Pause };

const HALF_W: f32 = 0.40;
const TOP: f32 = 0.06;
const SHOULDER: f32 = 0.50;
const TIP: f32 = 0.96;

/// Liegt (u, v) im Schild? `shrink` verkleinert die Form (für den Randstreifen).
fn shield_contains(u: f32, v: f32, shrink: f32) -> bool {
    let (cu, cv) = (0.5, 0.52);
    let k = 1.0 / (1.0 - shrink);
    let u = cu + (u - cu) * k;
    let v = cv + (v - cv) * k;
    let du = (u - 0.5).abs();
    if du > HALF_W {
        return false;
    }
    // leicht eingezogene Oberkante, Ecken als höchste Punkte
    let top = TOP + 0.055 * (1.0 - (du / HALF_W).powi(2));
    if v < top {
        return false;
    }
    if v <= SHOULDER {
        return true;
    }
    if v >= TIP {
        return false;
    }
    let t = (v - SHOULDER) / (TIP - SHOULDER);
    du <= HALF_W * (1.0 - t.powf(1.8)).max(0.0).sqrt()
}

fn seg_dist(px: f32, py: f32, ax: f32, ay: f32, bx: f32, by: f32) -> f32 {
    let (dx, dy) = (bx - ax, by - ay);
    let len2 = dx * dx + dy * dy;
    let t = if len2 > 0.0 { (((px - ax) * dx + (py - ay) * dy) / len2).clamp(0.0, 1.0) } else { 0.0 };
    let (qx, qy) = (ax + t * dx - px, ay + t * dy - py);
    (qx * qx + qy * qy).sqrt()
}

fn glyph_contains(g: Glyph, u: f32, v: f32, half: f32) -> bool {
    match g {
        Glyph::Check => {
            seg_dist(u, v, 0.31, 0.51, 0.45, 0.65) <= half || seg_dist(u, v, 0.45, 0.65, 0.70, 0.37) <= half
        }
        Glyph::Alert => {
            seg_dist(u, v, 0.5, 0.26, 0.5, 0.52) <= half * 1.1
                || ((u - 0.5).powi(2) + (v - 0.68).powi(2)).sqrt() <= half * 1.25
        }
        Glyph::Pause => {
            seg_dist(u, v, 0.41, 0.31, 0.41, 0.62) <= half || seg_dist(u, v, 0.59, 0.31, 0.59, 0.62) <= half
        }
    }
}

/// Rendert das Symbol als RGBA (nicht vormultipliziert, Zeilen von oben nach unten).
pub fn render_rgba(size: u32, style: &IconStyle) -> Vec<u8> {
    const SS: u32 = 4; // 4x4-Supersampling = Kantenglättung
    let sz = size.max(1);
    let mut out = vec![0u8; (sz * sz * 4) as usize];
    let half = 0.052f32.max(0.85 / sz as f32);
    let border = 0.045f32.max(1.0 / sz as f32);
    for y in 0..sz {
        for x in 0..sz {
            let (mut cover, mut r, mut g, mut b) = (0u32, 0f32, 0f32, 0f32);
            for sy in 0..SS {
                for sx in 0..SS {
                    let u = (x as f32 + (sx as f32 + 0.5) / SS as f32) / sz as f32;
                    let v = (y as f32 + (sy as f32 + 0.5) / SS as f32) / sz as f32;
                    if !shield_contains(u, v, 0.0) {
                        continue;
                    }
                    cover += 1;
                    let c = if glyph_contains(style.glyph, u, v, half) {
                        [255.0, 255.0, 255.0]
                    } else {
                        let t = ((v - TOP) / (TIP - TOP)).clamp(0.0, 1.0);
                        let mut k = if u > 0.5 { 0.86 } else { 1.0 };
                        if !shield_contains(u, v, border) {
                            k *= 0.72;
                        }
                        let mut c = [0f32; 3];
                        for i in 0..3 {
                            c[i] = (style.light[i] as f32 * (1.0 - t) + style.dark[i] as f32 * t) * k;
                        }
                        c
                    };
                    r += c[0];
                    g += c[1];
                    b += c[2];
                }
            }
            if cover == 0 {
                continue;
            }
            let i = ((y * sz + x) * 4) as usize;
            out[i] = (r / cover as f32).round().min(255.0) as u8;
            out[i + 1] = (g / cover as f32).round().min(255.0) as u8;
            out[i + 2] = (b / cover as f32).round().min(255.0) as u8;
            out[i + 3] = ((cover * 255 + SS * SS / 2) / (SS * SS)) as u8;
        }
    }
    out
}

/// .ico-Datei mit mehreren Größen (32-Bit-DIB-Einträge mit Alphakanal) – genutzt von build.rs.
#[allow(dead_code)]
pub fn build_ico(sizes: &[u32], style: &IconStyle) -> Vec<u8> {
    let images: Vec<Vec<u8>> = sizes.iter().map(|&s| dib_entry(s, &render_rgba(s, style))).collect();
    let mut out = Vec::new();
    out.extend_from_slice(&0u16.to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&(sizes.len() as u16).to_le_bytes());
    let mut offset = 6 + 16 * sizes.len();
    for (i, &s) in sizes.iter().enumerate() {
        let dim = if s >= 256 { 0 } else { s as u8 };
        out.push(dim);
        out.push(dim);
        out.push(0);
        out.push(0);
        out.extend_from_slice(&1u16.to_le_bytes());
        out.extend_from_slice(&32u16.to_le_bytes());
        out.extend_from_slice(&(images[i].len() as u32).to_le_bytes());
        out.extend_from_slice(&(offset as u32).to_le_bytes());
        offset += images[i].len();
    }
    for img in images {
        out.extend_from_slice(&img);
    }
    out
}

#[allow(dead_code)]
fn dib_entry(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    // BITMAPINFOHEADER (Höhe = 2 * size: Farbbild + AND-Maske)
    out.extend_from_slice(&40u32.to_le_bytes());
    out.extend_from_slice(&(size as i32).to_le_bytes());
    out.extend_from_slice(&((size * 2) as i32).to_le_bytes());
    out.extend_from_slice(&1u16.to_le_bytes());
    out.extend_from_slice(&32u16.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes());
    out.extend_from_slice(&(size * size * 4).to_le_bytes());
    out.extend_from_slice(&[0u8; 16]);
    for y in (0..size).rev() {
        for x in 0..size {
            let i = ((y * size + x) * 4) as usize;
            out.extend_from_slice(&[rgba[i + 2], rgba[i + 1], rgba[i], rgba[i + 3]]);
        }
    }
    let mask_row = size.div_ceil(32) * 4;
    out.extend(std::iter::repeat_n(0u8, (mask_row * size) as usize));
    out
}

fn crc32(data: &[u8]) -> u32 {
    let mut table = [0u32; 256];
    for (n, slot) in table.iter_mut().enumerate() {
        let mut c = n as u32;
        for _ in 0..8 {
            c = if c & 1 != 0 { 0xEDB8_8320 ^ (c >> 1) } else { c >> 1 };
        }
        *slot = c;
    }
    let mut crc = 0xFFFF_FFFFu32;
    for &b in data {
        crc = table[((crc ^ b as u32) & 0xFF) as usize] ^ (crc >> 8);
    }
    crc ^ 0xFFFF_FFFF
}

/// Minimaler PNG-Encoder (unkomprimierte Deflate-Blöcke) – für das Toast-Symbol.
pub fn encode_png(size: u32, rgba: &[u8]) -> Vec<u8> {
    let mut raw = Vec::with_capacity(((size * 4 + 1) * size) as usize);
    for y in 0..size as usize {
        raw.push(0);
        raw.extend_from_slice(&rgba[y * size as usize * 4..(y + 1) * size as usize * 4]);
    }
    let mut z = vec![0x78, 0x01];
    let chunks: Vec<&[u8]> = raw.chunks(65_535).collect();
    for (i, block) in chunks.iter().enumerate() {
        z.push(if i + 1 == chunks.len() { 1 } else { 0 });
        let len = block.len() as u16;
        z.extend_from_slice(&len.to_le_bytes());
        z.extend_from_slice(&(!len).to_le_bytes());
        z.extend_from_slice(block);
    }
    let (mut a, mut b) = (1u32, 0u32);
    for &x in &raw {
        a = (a + x as u32) % 65_521;
        b = (b + a) % 65_521;
    }
    z.extend_from_slice(&((b << 16) | a).to_be_bytes());

    let mut png = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
    let mut chunk = |kind: &[u8; 4], data: &[u8]| {
        png.extend_from_slice(&(data.len() as u32).to_be_bytes());
        let mut body = kind.to_vec();
        body.extend_from_slice(data);
        png.extend_from_slice(&body);
        png.extend_from_slice(&crc32(&body).to_be_bytes());
    };
    let mut ihdr = Vec::new();
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&size.to_be_bytes());
    ihdr.extend_from_slice(&[8, 6, 0, 0, 0]);
    chunk(b"IHDR", &ihdr);
    chunk(b"IDAT", &z);
    chunk(b"IEND", &[]);
    png
}
