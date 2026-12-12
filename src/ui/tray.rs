//! Tray-Symbol neben der Uhr (direkt über Shell_NotifyIconW – kein zusätzliches Fenster,
//! keine Abhängigkeit). Grün = Schutz aktiv, Rot = Alarm, Gelb = pausiert.

use std::ffi::c_void;

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::Graphics::Gdi::{
    BI_BITFIELDS, BITMAPINFO, BITMAPV5HEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS, DeleteObject, GetDC,
    HGDIOBJ, ReleaseDC,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetSystemMetricsForDpi};
use windows_sys::Win32::UI::Shell::{
    NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_SHOWTIP, NIF_TIP, NIIF_ERROR, NIIF_LARGE_ICON, NIM_ADD, NIM_DELETE,
    NIM_MODIFY, NIM_SETVERSION, NOTIFYICON_VERSION_4, NOTIFYICONDATAW, Shell_NotifyIconW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    CreateIconIndirect, DestroyIcon, HICON, ICONINFO, SM_CXICON, SM_CXSMICON,
};

use crate::icon::{self, IconStyle};
use crate::state::WM_APP_TRAY;
use crate::util::copy_wstr;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum TrayState {
    Active = 0,
    Alert = 1,
    Paused = 2,
}

pub fn make_icon(size: i32, style: &IconStyle) -> HICON {
    let rgba = icon::render_rgba(size as u32, style);
    unsafe {
        let mut bi: BITMAPV5HEADER = std::mem::zeroed();
        bi.bV5Size = std::mem::size_of::<BITMAPV5HEADER>() as u32;
        bi.bV5Width = size;
        bi.bV5Height = -size;
        bi.bV5Planes = 1;
        bi.bV5BitCount = 32;
        bi.bV5Compression = BI_BITFIELDS;
        bi.bV5RedMask = 0x00FF_0000;
        bi.bV5GreenMask = 0x0000_FF00;
        bi.bV5BlueMask = 0x0000_00FF;
        bi.bV5AlphaMask = 0xFF00_0000;
        let screen = GetDC(std::ptr::null_mut());
        let mut bits: *mut c_void = std::ptr::null_mut();
        let color = CreateDIBSection(
            screen,
            &bi as *const BITMAPV5HEADER as *const BITMAPINFO,
            DIB_RGB_COLORS,
            &mut bits,
            std::ptr::null_mut(),
            0,
        );
        ReleaseDC(std::ptr::null_mut(), screen);
        if color.is_null() || bits.is_null() {
            return std::ptr::null_mut();
        }
        let dst = std::slice::from_raw_parts_mut(bits as *mut u8, (size * size * 4) as usize);
        for (d, s) in dst.chunks_exact_mut(4).zip(rgba.chunks_exact(4)) {
            d[0] = s[2];
            d[1] = s[1];
            d[2] = s[0];
            d[3] = s[3];
        }
        let mask_bits = vec![0u8; (((size + 15) / 16) * 2 * size) as usize];
        let mask = CreateBitmap(size, size, 1, 1, mask_bits.as_ptr() as *const c_void);
        let info = ICONINFO { fIcon: 1, xHotspot: 0, yHotspot: 0, hbmMask: mask, hbmColor: color };
        let icon = CreateIconIndirect(&info);
        DeleteObject(color as HGDIOBJ);
        DeleteObject(mask as HGDIOBJ);
        icon
    }
}

pub fn small_icon_size() -> i32 {
    unsafe { GetSystemMetricsForDpi(SM_CXSMICON, GetDpiForSystem()) }
}

pub fn large_icon_size() -> i32 {
    unsafe { GetSystemMetricsForDpi(SM_CXICON, GetDpiForSystem()) }
}

pub struct Tray {
    hwnd: HWND,
    icons: [HICON; 3],
    state: TrayState,
    tip: String,
    added: bool,
}

impl Tray {
    pub fn new(hwnd: HWND) -> Tray {
        let size = small_icon_size();
        Tray {
            hwnd,
            icons: [
                make_icon(size, &icon::ACTIVE),
                make_icon(size, &icon::ALERT),
                make_icon(size, &icon::PAUSED),
            ],
            state: TrayState::Active,
            tip: "PC Guardian".into(),
            added: false,
        }
    }

    fn data(&self) -> NOTIFYICONDATAW {
        let mut d: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        d.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        d.hWnd = self.hwnd;
        d.uID = 1;
        d
    }

    /// Fügt das Symbol hinzu (auch nach einem Explorer-Neustart erneut aufrufen).
    pub fn add(&mut self) {
        let mut d = self.data();
        d.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.uCallbackMessage = WM_APP_TRAY;
        d.hIcon = self.icons[self.state as usize];
        copy_wstr(&mut d.szTip, &self.tip);
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &d);
            self.added = Shell_NotifyIconW(NIM_ADD, &d) != 0;
            d.Anonymous.uVersion = NOTIFYICON_VERSION_4;
            Shell_NotifyIconW(NIM_SETVERSION, &d);
        }
    }

    pub fn update(&mut self, state: TrayState, tip: &str) {
        if self.state == state && self.tip == tip && self.added {
            return;
        }
        self.state = state;
        self.tip = tip.to_string();
        if !self.added {
            self.add();
            return;
        }
        let mut d = self.data();
        d.uFlags = NIF_ICON | NIF_TIP | NIF_SHOWTIP;
        d.hIcon = self.icons[state as usize];
        copy_wstr(&mut d.szTip, tip);
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
    }

    /// Sprechblase – Windows 11 stellt sie als native Benachrichtigung dar (Fallback für Toasts).
    pub fn balloon(&self, title: &str, text: &str) {
        let mut d = self.data();
        d.uFlags = NIF_INFO;
        copy_wstr(&mut d.szInfoTitle, title);
        copy_wstr(&mut d.szInfo, text);
        d.dwInfoFlags = NIIF_ERROR | NIIF_LARGE_ICON;
        unsafe { Shell_NotifyIconW(NIM_MODIFY, &d) };
    }

    pub fn remove(&mut self) {
        if self.added {
            let d = self.data();
            unsafe { Shell_NotifyIconW(NIM_DELETE, &d) };
            self.added = false;
        }
    }
}

impl Drop for Tray {
    fn drop(&mut self) {
        self.remove();
        for i in self.icons {
            if !i.is_null() {
                unsafe { DestroyIcon(i) };
            }
        }
    }
}
