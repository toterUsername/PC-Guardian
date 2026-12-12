//! Hauptfenster (reines Win32): Nachrichtenschleife, Tray, Alarm-Handling, Aktionen.
//!
//! Ressourcen-Strategie: Es gibt keinen Render-Loop. Gezeichnet wird ausschließlich bei
//! WM_PAINT; ist das Fenster versteckt, wird der Backbuffer freigegeben und das Working
//! Set getrimmt. Im Tray wartet der UI-Thread blockierend in GetMessageW (0 % CPU, 0 % GPU).

mod gfx;
mod theme;
pub mod tray;
mod views;

use std::ffi::c_void;
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;

use windows_sys::Win32::Foundation::{HWND, LPARAM, LRESULT, POINT, RECT, WPARAM};
use windows_sys::Win32::Graphics::Dwm::DwmSetWindowAttribute;
use windows_sys::Win32::Graphics::Gdi::{BeginPaint, BitBlt, EndPaint, InvalidateRect, PAINTSTRUCT, SRCCOPY, ScreenToClient};
use windows_sys::Win32::System::LibraryLoader::GetModuleHandleW;
use windows_sys::Win32::System::Memory::SetProcessWorkingSetSizeEx;
use windows_sys::Win32::System::Threading::{AttachThreadInput, GetCurrentProcess, GetCurrentThreadId};
use windows_sys::Win32::UI::Controls::WM_MOUSELEAVE;
use windows_sys::Win32::UI::Controls::Dialogs::{
    GetOpenFileNameW, OFN_FILEMUSTEXIST, OFN_HIDEREADONLY, OFN_PATHMUSTEXIST, OPENFILENAMEW,
};
use windows_sys::Win32::UI::HiDpi::{GetDpiForSystem, GetDpiForWindow};
use windows_sys::Win32::UI::Input::KeyboardAndMouse::{
    ReleaseCapture, SetCapture, TME_LEAVE, TRACKMOUSEEVENT, TrackMouseEvent, VK_CONTROL, VK_ESCAPE, VK_F5, VK_TAB,
    GetKeyState,
};
use windows_sys::Win32::UI::WindowsAndMessaging::{
    AppendMenuW, BringWindowToTop, CREATESTRUCTW, ChangeWindowMessageFilterEx, CreatePopupMenu,
    CreateWindowExW, CW_USEDEFAULT, DefWindowProcW, DestroyMenu, DestroyWindow, DispatchMessageW, FLASHW_ALL,
    FLASHW_TIMERNOFG, FLASHWINFO, FlashWindowEx, GWLP_USERDATA, GetClientRect, GetCursorPos, GetForegroundWindow,
    GetMessageW, GetWindowLongPtrW, GetWindowThreadProcessId, HTCLIENT, HWND_NOTOPMOST, HWND_TOPMOST, ICON_BIG,
    ICON_SMALL, IDC_ARROW, IDC_HAND, IDNO, IDYES, IMAGE_ICON, IsIconic, IsWindowVisible, LR_DEFAULTCOLOR,
    LoadCursorW, LoadImageW, MB_ICONINFORMATION, MB_ICONQUESTION, MB_ICONWARNING, MB_OK, MB_YESNO, MB_YESNOCANCEL,
    MF_SEPARATOR, MF_STRING, MINMAXINFO, MSG, MSGFLT_ALLOW, PostMessageW, PostQuitMessage, RegisterClassExW,
    RegisterWindowMessageW, SC_MINIMIZE, SM_CXICON, SM_CXSMICON, SW_HIDE, SW_RESTORE, SW_SHOW, SWP_NOACTIVATE,
    SWP_NOMOVE, SWP_NOSIZE, SWP_NOZORDER, SendMessageW, SetCursor, SetForegroundWindow, SetMenuDefaultItem,
    SetWindowLongPtrW, SetWindowPos, ShowWindow, TPM_BOTTOMALIGN, TPM_RIGHTBUTTON, TrackPopupMenuEx,
    TranslateMessage, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY, WM_DPICHANGED, WM_ENDSESSION,
    WM_ERASEBKGND, WM_GETMINMAXINFO, WM_KEYDOWN, WM_LBUTTONDOWN, WM_LBUTTONUP, WM_MOUSEMOVE,
    WM_MOUSEWHEEL, WM_NCCREATE, WM_NULL, WM_PAINT, WM_QUERYENDSESSION, WM_SETCURSOR, WM_SETICON, WM_SIZE,
    WM_SYSCOMMAND, WNDCLASSEXW, WS_OVERLAPPEDWINDOW, GetSystemMetrics,
};
use windows_sys::Win32::UI::Shell::{NIN_BALLOONUSERCLICK, NIN_SELECT};

/// NIN_SELECT | NINF_KEY (Auswahl per Tastatur)
const NIN_KEYSELECT: u32 = NIN_SELECT | 0x1;

use self::gfx::{Canvas, Fonts, GdiPlus};
use self::tray::{Tray, TrayState};
use self::views::{Action, Input, View};
use crate::engine::{Command, Decision, Engine, ShutdownPolicy};
use crate::icon;
use crate::model::{FirewallState, IncidentStatus, WhitelistEntry};
use crate::notify;
use crate::state::{
    Shared, WM_APP_ALERT, WM_APP_REFRESH, WM_APP_SELFTEST_DONE, WM_APP_TOAST_CLICK, WM_APP_TRAY,
};
use crate::util::{file_name_of, from_wide, message_box, now_ft, sha256_file, wide};
use crate::{autostart, selftest};

pub const WINDOW_CLASS: &str = "PCGuardianMainWindow";
pub const SHOW_MESSAGE: &str = "PCGuardian.ShowWindow";

const IDM_OPEN: usize = 1001;
const IDM_PAUSE: usize = 1002;
const IDM_EXIT: usize = 1003;
const WHEEL_STEP: f32 = 64.0;

struct App {
    shared: Arc<Shared>,
    engine: Option<Engine>,
    hwnd: HWND,
    tray: Option<Tray>,
    fonts: Fonts,
    canvas: Canvas,
    dpi: u32,
    tab: u8,
    scroll: [i32; 3],
    content_h: [i32; 3],
    hits: Vec<(RECT, Action)>,
    hover: Option<Action>,
    pressed: Option<Action>,
    tracking: bool,
    shield: [(Rc<Vec<u8>>, i32); 3],
    toasts: Vec<windows::UI::Notifications::ToastNotification>,
    toast_icon: Option<PathBuf>,
    msg_show: u32,
    msg_taskbar: u32,
    exiting: bool,
    _gdiplus: GdiPlus,
}

fn loword(v: usize) -> u32 {
    (v & 0xFFFF) as u32
}

fn hiword(v: usize) -> u32 {
    ((v >> 16) & 0xFFFF) as u32
}

fn point_from_lparam(lp: LPARAM) -> POINT {
    POINT { x: (lp & 0xFFFF) as i16 as i32, y: ((lp >> 16) & 0xFFFF) as i16 as i32 }
}

fn shield_pixels(px: i32, style: &icon::IconStyle) -> (Rc<Vec<u8>>, i32) {
    (Rc::new(gfx::rgba_to_bgra(&icon::render_rgba(px as u32, style))), px)
}

/// Erstellt Fenster, Tray und Engine und läuft bis zum Beenden über das Tray-Menü.
pub fn run(shared: Arc<Shared>, start_hidden: bool, first_run: bool) -> i32 {
    unsafe {
        let hinstance = GetModuleHandleW(std::ptr::null());
        let class = wide(WINDOW_CLASS);
        let big = LoadImageW(hinstance, 1 as _, IMAGE_ICON, GetSystemMetrics(SM_CXICON), GetSystemMetrics(SM_CXICON), LR_DEFAULTCOLOR);
        let small = LoadImageW(hinstance, 1 as _, IMAGE_ICON, GetSystemMetrics(SM_CXSMICON), GetSystemMetrics(SM_CXSMICON), LR_DEFAULTCOLOR);
        let wc = WNDCLASSEXW {
            cbSize: std::mem::size_of::<WNDCLASSEXW>() as u32,
            style: 0,
            lpfnWndProc: Some(wndproc),
            cbClsExtra: 0,
            cbWndExtra: 0,
            hInstance: hinstance,
            hIcon: big as _,
            hCursor: LoadCursorW(std::ptr::null_mut(), IDC_ARROW),
            hbrBackground: std::ptr::null_mut(),
            lpszMenuName: std::ptr::null(),
            lpszClassName: class.as_ptr(),
            hIconSm: small as _,
        };
        RegisterClassExW(&wc);

        let dpi = GetDpiForSystem();
        let scale = dpi as f32 / 96.0;
        let shield_px = (36.0 * scale).round() as i32;
        let app = Box::new(App {
            shared: shared.clone(),
            engine: None,
            hwnd: std::ptr::null_mut(),
            tray: None,
            fonts: Fonts::new(dpi),
            canvas: Canvas::new(),
            dpi,
            tab: 0,
            scroll: [0; 3],
            content_h: [0; 3],
            hits: Vec::new(),
            hover: None,
            pressed: None,
            tracking: false,
            shield: [
                shield_pixels(shield_px, &icon::ACTIVE),
                shield_pixels(shield_px, &icon::ALERT),
                shield_pixels(shield_px, &icon::PAUSED),
            ],
            toasts: Vec::new(),
            toast_icon: None,
            msg_show: RegisterWindowMessageW(wide(SHOW_MESSAGE).as_ptr()),
            msg_taskbar: RegisterWindowMessageW(wide("TaskbarCreated").as_ptr()),
            exiting: false,
            _gdiplus: GdiPlus::start(),
        });
        let app_ptr = Box::into_raw(app);
        let title = wide("PC Guardian");
        let hwnd = CreateWindowExW(
            0,
            class.as_ptr(),
            title.as_ptr(),
            WS_OVERLAPPEDWINDOW,
            CW_USEDEFAULT,
            CW_USEDEFAULT,
            (1100.0 * scale) as i32,
            (800.0 * scale) as i32,
            std::ptr::null_mut(),
            std::ptr::null_mut(),
            hinstance,
            app_ptr as *const c_void,
        );
        if hwnd.is_null() {
            drop(Box::from_raw(app_ptr));
            return 1;
        }
        let app = &mut *app_ptr;
        app.init(hwnd, first_run);
        if !start_hidden {
            app.show_window(false);
        }

        let mut msg: MSG = std::mem::zeroed();
        while GetMessageW(&mut msg, std::ptr::null_mut(), 0, 0) > 0 {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
        drop(Box::from_raw(app_ptr));
        0
    }
}

unsafe extern "system" fn wndproc(hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
    unsafe {
        if msg == WM_NCCREATE {
            let cs = lparam as *const CREATESTRUCTW;
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, (*cs).lpCreateParams as isize);
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        let app = GetWindowLongPtrW(hwnd, GWLP_USERDATA) as *mut App;
        if app.is_null() {
            return DefWindowProcW(hwnd, msg, wparam, lparam);
        }
        (*app).handle(hwnd, msg, wparam, lparam)
    }
}

impl App {
    fn init(&mut self, hwnd: HWND, first_run: bool) {
        self.hwnd = hwnd;
        self.shared.set_hwnd(hwnd);
        unsafe {
            self.dpi = GetDpiForWindow(hwnd).max(96);
            self.fonts = Fonts::new(self.dpi);
            // Windows-11-Titelleiste im Dark Mode, Farbe passend zur Kopfzeile, runde Ecken
            let dark: i32 = 1;
            DwmSetWindowAttribute(hwnd, 20, &dark as *const i32 as *const c_void, 4);
            let caption: u32 = theme::HEADER.colorref();
            DwmSetWindowAttribute(hwnd, 35, &caption as *const u32 as *const c_void, 4);
            let border: u32 = theme::HEADER.colorref();
            DwmSetWindowAttribute(hwnd, 34, &border as *const u32 as *const c_void, 4);
            let round: i32 = 2;
            DwmSetWindowAttribute(hwnd, 33, &round as *const i32 as *const c_void, 4);
            // Zweitstart (auch ohne Adminrechte) darf das Fenster nach vorne holen
            ChangeWindowMessageFilterEx(hwnd, self.msg_show, MSGFLT_ALLOW, std::ptr::null_mut());
            ChangeWindowMessageFilterEx(hwnd, self.msg_taskbar, MSGFLT_ALLOW, std::ptr::null_mut());
            let small = tray::make_icon(tray::small_icon_size(), &icon::ACTIVE);
            let big = tray::make_icon(tray::large_icon_size(), &icon::ACTIVE);
            SendMessageW(hwnd, WM_SETICON, ICON_SMALL as usize, small as isize);
            SendMessageW(hwnd, WM_SETICON, ICON_BIG as usize, big as isize);
        }

        // Toast-Symbol (für die Shell lesbar, nicht sensibel) + AUMID-Registrierung
        let icon_path = crate::util::user_dir().join("alert.png");
        let png = icon::encode_png(64, &icon::render_rgba(64, &icon::ALERT));
        if std::fs::write(&icon_path, png).is_ok() {
            notify::register(&icon_path);
            self.toast_icon = Some(icon_path);
        }

        let mut tray = Tray::new(hwnd);
        tray.add();
        self.tray = Some(tray);

        if first_run {
            self.set_autostart(true);
            let mut st = self.shared.lock();
            st.settings.first_run_done = true;
            self.shared.save_settings(&st);
        } else if self.shared.lock().settings.autostart {
            // Pfad der Aufgabe aktuell halten (falls die .exe verschoben wurde)
            self.set_autostart(true);
        }
        self.engine = Some(Engine::start(self.shared.clone(), first_run));
        self.refresh_tray();
    }

    fn handle(&mut self, hwnd: HWND, msg: u32, wparam: WPARAM, lparam: LPARAM) -> LRESULT {
        match msg {
            WM_PAINT => {
                self.paint();
                0
            }
            WM_ERASEBKGND => 1,
            WM_SIZE => {
                self.clamp_scroll();
                unsafe { InvalidateRect(hwnd, std::ptr::null(), 0) };
                0
            }
            WM_GETMINMAXINFO => {
                let s = self.dpi as f32 / 96.0;
                let mmi = lparam as *mut MINMAXINFO;
                unsafe {
                    (*mmi).ptMinTrackSize = POINT { x: (900.0 * s) as i32, y: (620.0 * s) as i32 };
                }
                0
            }
            WM_DPICHANGED => {
                self.dpi = hiword(wparam).max(96);
                self.fonts = Fonts::new(self.dpi);
                let px = (36.0 * self.dpi as f32 / 96.0).round() as i32;
                self.shield = [
                    shield_pixels(px, &icon::ACTIVE),
                    shield_pixels(px, &icon::ALERT),
                    shield_pixels(px, &icon::PAUSED),
                ];
                let r = unsafe { &*(lparam as *const RECT) };
                unsafe {
                    SetWindowPos(hwnd, std::ptr::null_mut(), r.left, r.top, r.right - r.left, r.bottom - r.top, SWP_NOZORDER | SWP_NOACTIVATE);
                    InvalidateRect(hwnd, std::ptr::null(), 0);
                }
                0
            }
            WM_MOUSEMOVE => {
                if !self.tracking {
                    let mut tme = TRACKMOUSEEVENT {
                        cbSize: std::mem::size_of::<TRACKMOUSEEVENT>() as u32,
                        dwFlags: TME_LEAVE,
                        hwndTrack: hwnd,
                        dwHoverTime: 0,
                    };
                    unsafe { TrackMouseEvent(&mut tme) };
                    self.tracking = true;
                }
                let hit = self.hit_test(point_from_lparam(lparam));
                if hit != self.hover {
                    self.hover = hit;
                    self.invalidate();
                }
                0
            }
            WM_MOUSELEAVE => {
                self.tracking = false;
                if self.hover.is_some() {
                    self.hover = None;
                    self.invalidate();
                }
                0
            }
            WM_LBUTTONDOWN => {
                self.pressed = self.hit_test(point_from_lparam(lparam));
                unsafe { SetCapture(hwnd) };
                self.invalidate();
                0
            }
            WM_LBUTTONUP => {
                unsafe { ReleaseCapture() };
                let hit = self.hit_test(point_from_lparam(lparam));
                let pressed = self.pressed.take();
                self.invalidate();
                if let (Some(a), Some(b)) = (hit, pressed) {
                    if a == b {
                        self.perform(a);
                    }
                }
                0
            }
            WM_MOUSEWHEEL => {
                let delta = hiword(wparam) as u16 as i16 as f32;
                let step = WHEEL_STEP * self.dpi as f32 / 96.0;
                let t = self.tab as usize;
                self.scroll[t] -= (delta / 120.0 * step) as i32;
                self.clamp_scroll();
                // Hover-Ziel unter dem Mauszeiger neu bestimmen
                let mut pt = POINT { x: 0, y: 0 };
                unsafe {
                    GetCursorPos(&mut pt);
                    ScreenToClient(hwnd, &mut pt);
                }
                self.invalidate();
                self.paint_now();
                self.hover = self.hit_test(pt);
                0
            }
            WM_SETCURSOR => {
                if loword(lparam as usize) == HTCLIENT && self.hover.is_some() {
                    unsafe { SetCursor(LoadCursorW(std::ptr::null_mut(), IDC_HAND)) };
                    return 1;
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_KEYDOWN => {
                let ctrl = unsafe { GetKeyState(VK_CONTROL as i32) } < 0;
                match wparam as u16 {
                    k if k == VK_TAB && ctrl => self.set_tab((self.tab + 1) % 3),
                    k if k == VK_F5 => self.invalidate(),
                    k if k == VK_ESCAPE => self.hide_window(),
                    k if (b'1' as u16..=b'3' as u16).contains(&k) && ctrl => self.set_tab((k - b'1' as u16) as u8),
                    _ => {}
                }
                0
            }
            WM_SYSCOMMAND => {
                if (wparam & 0xFFF0) as u32 == SC_MINIMIZE {
                    // Minimieren = in den Tray (kein Taskleisten-Eintrag, Speicher freigeben)
                    self.hide_window();
                    return 0;
                }
                unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
            }
            WM_CLOSE => {
                // X schließt nicht, sondern minimiert in den Tray
                self.hide_window();
                0
            }
            WM_DESTROY => {
                unsafe { PostQuitMessage(0) };
                0
            }
            WM_QUERYENDSESSION => 1,
            WM_ENDSESSION => {
                if wparam != 0 {
                    self.shutdown(ShutdownPolicy::LeaveFrozen);
                }
                0
            }
            WM_COMMAND => {
                match loword(wparam) as usize {
                    IDM_OPEN => self.show_window(true),
                    IDM_PAUSE => self.toggle_pause(),
                    IDM_EXIT => self.request_exit(),
                    _ => {}
                }
                0
            }
            WM_APP_TRAY => {
                match loword(lparam as usize) {
                    NIN_SELECT | NIN_KEYSELECT | NIN_BALLOONUSERCLICK => {
                        if self.shared.lock().active_count() > 0 {
                            self.set_tab(0);
                        }
                        self.show_window(true);
                    }
                    WM_CONTEXTMENU => self.tray_menu(),
                    _ => {}
                }
                0
            }
            WM_APP_REFRESH => {
                self.refresh_tray();
                self.invalidate();
                0
            }
            WM_APP_ALERT => {
                self.on_alert(wparam as u64);
                0
            }
            WM_APP_TOAST_CLICK => {
                self.set_tab(0);
                self.show_window(true);
                0
            }
            WM_APP_SELFTEST_DONE => {
                let report = self.shared.lock().selftest_report.take();
                self.invalidate();
                if let Some(text) = report {
                    let passed = text.contains("BESTANDEN");
                    let icon = if passed { MB_ICONINFORMATION } else { MB_ICONWARNING };
                    message_box(hwnd, &text, "PC Guardian – Selbsttest", MB_OK | icon);
                }
                0
            }
            m if m == self.msg_show && m != 0 => {
                self.show_window(true);
                0
            }
            m if m == self.msg_taskbar && m != 0 => {
                if let Some(t) = self.tray.as_mut() {
                    t.add();
                }
                self.refresh_tray();
                0
            }
            _ => unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) },
        }
    }

    // ------------------------------------------------------------------ Zeichnen

    fn invalidate(&self) {
        if unsafe { IsWindowVisible(self.hwnd) } != 0 {
            unsafe { InvalidateRect(self.hwnd, std::ptr::null(), 0) };
        }
    }

    fn paint_now(&mut self) {
        unsafe { windows_sys::Win32::Graphics::Gdi::UpdateWindow(self.hwnd) };
    }

    fn client_size(&self) -> (i32, i32) {
        let mut rc = RECT { left: 0, top: 0, right: 0, bottom: 0 };
        unsafe { GetClientRect(self.hwnd, &mut rc) };
        (rc.right - rc.left, rc.bottom - rc.top)
    }

    fn viewport_height(&self) -> i32 {
        let (_, h) = self.client_size();
        h - ((views::HEADER_H + views::TABS_H) * self.dpi as f32 / 96.0).round() as i32
    }

    fn clamp_scroll(&mut self) {
        let t = self.tab as usize;
        let max = (self.content_h[t] - self.viewport_height()).max(0);
        self.scroll[t] = self.scroll[t].clamp(0, max);
    }

    fn paint(&mut self) {
        let mut ps: PAINTSTRUCT = unsafe { std::mem::zeroed() };
        let hdc = unsafe { BeginPaint(self.hwnd, &mut ps) };
        let (w, h) = self.client_size();
        if w > 0 && h > 0 {
            let mem = self.canvas.ensure(hdc, w, h);
            let state_icon = {
                let st = self.shared.lock();
                if st.active_count() > 0 {
                    2
                } else if st.engine.paused {
                    3
                } else {
                    1
                }
            };
            let (shield, shield_px) = self.shield[state_icon - 1].clone();
            let input = Input {
                tab: self.tab,
                scroll: self.scroll[self.tab as usize],
                width: w,
                height: h,
                data_dir: self.shared.store.dir.display().to_string(),
                shield,
                shield_px,
            };
            let scale = self.dpi as f32 / 96.0;
            let mut view = View::new(scale, mem, &self.fonts, self.hover, self.pressed, w, h);
            {
                let st = self.shared.lock();
                views::build(&mut view, &st, &input);
            }
            gfx::render(mem, w, h, theme::BG.colorref(), &view.layers, &self.fonts);
            unsafe { BitBlt(hdc, 0, 0, w, h, mem, 0, 0, SRCCOPY) };
            let t = self.tab as usize;
            self.content_h[t] = view.content_height;
            self.hits = std::mem::take(&mut view.hits);
            let before = self.scroll[t];
            self.clamp_scroll();
            if self.scroll[t] != before {
                self.invalidate();
            }
        }
        unsafe { EndPaint(self.hwnd, &ps) };
    }

    fn hit_test(&self, pt: POINT) -> Option<Action> {
        self.hits
            .iter()
            .rev()
            .find(|(r, _)| pt.x >= r.left && pt.x < r.right && pt.y >= r.top && pt.y < r.bottom)
            .map(|(_, a)| *a)
    }

    // ------------------------------------------------------------------ Fenster & Tray

    fn set_tab(&mut self, tab: u8) {
        if self.tab != tab {
            self.tab = tab;
            self.hover = None;
            self.invalidate();
        }
    }

    fn show_window(&mut self, force_foreground: bool) {
        unsafe {
            let hwnd = self.hwnd;
            if IsIconic(hwnd) != 0 {
                ShowWindow(hwnd, SW_RESTORE);
            } else {
                ShowWindow(hwnd, SW_SHOW);
            }
            if force_foreground {
                // Fokus-Sperre umgehen: kurz an den Eingabe-Thread des Vordergrundfensters koppeln
                let fg = GetForegroundWindow();
                let fg_thread = GetWindowThreadProcessId(fg, std::ptr::null_mut());
                let me = GetCurrentThreadId();
                let attached = fg_thread != 0 && fg_thread != me && AttachThreadInput(me, fg_thread, 1) != 0;
                SetWindowPos(hwnd, HWND_TOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                SetWindowPos(hwnd, HWND_NOTOPMOST, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE);
                BringWindowToTop(hwnd);
                SetForegroundWindow(hwnd);
                if attached {
                    AttachThreadInput(me, fg_thread, 0);
                }
            } else {
                SetForegroundWindow(hwnd);
            }
            InvalidateRect(hwnd, std::ptr::null(), 0);
        }
    }

    fn hide_window(&mut self) {
        unsafe { ShowWindow(self.hwnd, SW_HIDE) };
        self.hover = None;
        self.pressed = None;
        self.canvas.release();
        // Speicher zurückgeben: Working Set trimmen (Seiten werden bei Bedarf wieder eingelagert)
        unsafe { SetProcessWorkingSetSizeEx(GetCurrentProcess(), usize::MAX, usize::MAX, 0) };
    }

    fn refresh_tray(&mut self) {
        let (state, tip) = {
            let st = self.shared.lock();
            let active = st.active_count();
            if active > 0 {
                (TrayState::Alert, format!("PC Guardian – ALARM: {active} Prozess(e) eingefroren"))
            } else if st.engine.paused {
                (TrayState::Paused, "PC Guardian – Schutz pausiert".to_string())
            } else {
                (TrayState::Active, format!("PC Guardian – Schutz aktiv ({}/{} Köder scharf)", st.engine.armed, st.engine.total))
            }
        };
        if let Some(t) = self.tray.as_mut() {
            t.update(state, &tip);
        }
    }

    fn tray_menu(&mut self) {
        let paused = self.shared.lock().engine.paused;
        unsafe {
            let menu = CreatePopupMenu();
            AppendMenuW(menu, MF_STRING, IDM_OPEN, wide("PC Guardian öffnen").as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            let label = if paused { "Schutz fortsetzen" } else { "Schutz pausieren" };
            AppendMenuW(menu, MF_STRING, IDM_PAUSE, wide(label).as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, std::ptr::null());
            AppendMenuW(menu, MF_STRING, IDM_EXIT, wide("Beenden").as_ptr());
            SetMenuDefaultItem(menu, IDM_OPEN as u32, 0);
            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(self.hwnd);
            TrackPopupMenuEx(menu, TPM_RIGHTBUTTON | TPM_BOTTOMALIGN, pt.x, pt.y, self.hwnd, std::ptr::null());
            PostMessageW(self.hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
        }
    }

    // ------------------------------------------------------------------ Alarm

    fn on_alert(&mut self, id: u64) {
        let incident = self.shared.lock().history.find(id).cloned();
        let Some(inc) = incident else { return };
        self.refresh_tray();
        let title = "PC Guardian: Zugriff blockiert!";
        let line1 = format!("{} (PID {}) wollte {} lesen.", inc.name, inc.pid, file_name_of(&inc.bait_path));
        let line2 = if inc.status == IncidentStatus::Active {
            if inc.firewall == FirewallState::NotApplied {
                "Prozess eingefroren – Entscheidung erforderlich.".to_string()
            } else {
                "Prozess eingefroren · Netzwerk wird blockiert – Entscheidung erforderlich.".to_string()
            }
        } else {
            format!("{} – {}", inc.status.label(), inc.note)
        };
        match notify::show_alert(self.hwnd, id, title, &line1, &line2, self.toast_icon.as_deref()) {
            Ok(toast) => {
                self.toasts.push(toast);
                if self.toasts.len() > 8 {
                    self.toasts.remove(0);
                }
            }
            Err(_) => {
                if let Some(t) = &self.tray {
                    t.balloon(title, &format!("{line1}\n{line2}"));
                }
            }
        }
        // Fenster öffnen und direkt die Alarm-Detailansicht zeigen
        self.tab = 0;
        self.scroll[0] = 0;
        self.show_window(true);
        unsafe {
            let fi = FLASHWINFO {
                cbSize: std::mem::size_of::<FLASHWINFO>() as u32,
                hwnd: self.hwnd,
                dwFlags: FLASHW_ALL | FLASHW_TIMERNOFG,
                uCount: 3,
                dwTimeout: 0,
            };
            FlashWindowEx(&fi);
        }
    }

    // ------------------------------------------------------------------ Aktionen

    fn send(&self, cmd: Command) {
        if let Some(e) = &self.engine {
            e.send(cmd);
        }
    }

    fn toggle_pause(&mut self) {
        let paused = self.shared.lock().engine.paused;
        self.send(if paused { Command::Resume } else { Command::Pause });
    }

    fn set_autostart(&mut self, on: bool) {
        {
            let mut st = self.shared.lock();
            if st.autostart_busy {
                return;
            }
            st.autostart_busy = true;
        }
        let shared = self.shared.clone();
        std::thread::spawn(move || {
            let exe = std::env::current_exe().unwrap_or_default();
            let result = if on { autostart::enable(&exe) } else { autostart::disable() };
            let enabled = if result.is_ok() { on } else { autostart::is_enabled() };
            {
                let mut st = shared.lock();
                st.autostart_busy = false;
                st.settings.autostart = enabled;
                shared.save_settings(&st);
            }
            if let Err(e) = result {
                shared.notice(format!("Autostart konnte nicht geändert werden: {e}"), true);
            }
            shared.refresh();
        });
        self.invalidate();
    }

    fn perform(&mut self, action: Action) {
        let hwnd = self.hwnd;
        match action {
            Action::Tab(t) => self.set_tab(t),
            Action::TogglePause => self.toggle_pause(),
            Action::ToggleAutostart => {
                let on = !self.shared.lock().settings.autostart;
                self.set_autostart(on);
            }
            Action::SelfTest => {
                {
                    let mut st = self.shared.lock();
                    if st.selftest_running {
                        return;
                    }
                    st.selftest_running = true;
                }
                let shared = self.shared.clone();
                std::thread::spawn(move || {
                    let report = selftest::run();
                    {
                        let mut st = shared.lock();
                        st.selftest_running = false;
                        st.selftest_report = Some(report.text);
                    }
                    shared.post(WM_APP_SELFTEST_DONE, report.passed as usize);
                });
                self.invalidate();
            }
            Action::Allow(id) => self.send(Command::Decide(id, Decision::AllowOnce)),
            Action::Whitelist(id) => self.send(Command::Decide(id, Decision::Whitelist)),
            Action::Terminate(id) => self.send(Command::Decide(id, Decision::Terminate)),
            Action::Regenerate => {
                let q = "Alle bisherigen (unveränderten) Köder werden gelöscht und durch neue ersetzt.\n\nFortfahren?";
                if message_box(hwnd, q, "Neue Köder generieren", MB_YESNO | MB_ICONQUESTION) == IDYES {
                    self.send(Command::Regenerate);
                }
            }
            Action::RemoveBaits => {
                let q = "Alle Köder-Dateien entfernen?\n\nDanach ist der Honeyfile-Schutz inaktiv, bis neue Köder generiert werden.";
                if message_box(hwnd, q, "Alle Köder entfernen", MB_YESNO | MB_ICONWARNING) == IDYES {
                    self.send(Command::RemoveAll);
                }
            }
            Action::WhitelistAdd => self.whitelist_add(),
            Action::WhitelistRemove(key) => {
                let mut st = self.shared.lock();
                st.whitelist.entries.retain(|e| views::path_key(&e.path) != key);
                self.shared.save_whitelist(&st);
                drop(st);
                self.invalidate();
            }
            Action::HistoryClear => {
                let q = "Alle abgeschlossenen Vorfälle aus dem Verlauf löschen?\n(Offene Alarme bleiben erhalten.)";
                if message_box(hwnd, q, "Verlauf leeren", MB_YESNO | MB_ICONQUESTION) == IDYES {
                    let mut st = self.shared.lock();
                    st.history.incidents.retain(|i| i.status == IncidentStatus::Active);
                    self.shared.save_history(&st);
                    drop(st);
                    self.invalidate();
                }
            }
            Action::RuleRemove(id) => {
                {
                    let mut st = self.shared.lock();
                    if let Some(inc) = st.history.find_mut(id) {
                        inc.firewall = FirewallState::Pending;
                    }
                }
                self.send(Command::RemoveRule(id));
                self.invalidate();
            }
            Action::DismissNotice => {
                self.shared.lock().notice = None;
                self.invalidate();
            }
        }
    }

    fn whitelist_add(&mut self) {
        let mut file = vec![0u16; 1024];
        let filter: Vec<u16> = "Programme (*.exe)\0*.exe\0Alle Dateien (*.*)\0*.*\0\0".encode_utf16().collect();
        let title = wide("Programm zur Whitelist hinzufügen");
        let mut ofn: OPENFILENAMEW = unsafe { std::mem::zeroed() };
        ofn.lStructSize = std::mem::size_of::<OPENFILENAMEW>() as u32;
        ofn.hwndOwner = self.hwnd;
        ofn.lpstrFilter = filter.as_ptr();
        ofn.lpstrFile = file.as_mut_ptr();
        ofn.nMaxFile = file.len() as u32;
        ofn.lpstrTitle = title.as_ptr();
        ofn.Flags = OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_HIDEREADONLY;
        if unsafe { GetOpenFileNameW(&mut ofn) } == 0 {
            return;
        }
        let path = from_wide(&file);
        let Some(sha) = sha256_file(std::path::Path::new(&path)) else {
            message_box(self.hwnd, "Die Datei konnte nicht gelesen werden.", "PC Guardian", MB_OK | MB_ICONWARNING);
            return;
        };
        {
            let mut st = self.shared.lock();
            st.whitelist.entries.retain(|e| !crate::util::same_path(&e.path, &path));
            st.whitelist.entries.push(WhitelistEntry {
                name: file_name_of(&path),
                path: path.clone(),
                sha256: sha,
                added: now_ft(),
                source: "Manuell hinzugefügt".into(),
            });
            self.shared.save_whitelist(&st);
        }
        self.invalidate();
    }

    // ------------------------------------------------------------------ Beenden

    fn request_exit(&mut self) {
        let active = self.shared.lock().active_count();
        let policy = if active > 0 {
            let text = format!(
                "Es {} noch {active} Prozess{} eingefroren.\n\nJa = eingefrorene Prozesse beenden und PC Guardian schließen\nNein = PC Guardian schließen, Prozesse bleiben eingefroren (werden beim nächsten Start wieder übernommen)\nAbbrechen = weiter überwachen",
                if active == 1 { "ist" } else { "sind" },
                if active == 1 { "" } else { "e" }
            );
            match message_box(self.hwnd, &text, "PC Guardian beenden", MB_YESNOCANCEL | MB_ICONWARNING) {
                IDYES => ShutdownPolicy::TerminateActive,
                IDNO => ShutdownPolicy::LeaveFrozen,
                _ => return,
            }
        } else {
            ShutdownPolicy::LeaveFrozen
        };
        self.shutdown(policy);
        unsafe { DestroyWindow(self.hwnd) };
    }

    fn shutdown(&mut self, policy: ShutdownPolicy) {
        if self.exiting {
            return;
        }
        self.exiting = true;
        if let Some(mut e) = self.engine.take() {
            e.shutdown(policy);
        }
        if let Some(mut t) = self.tray.take() {
            t.remove();
        }
        self.shared.set_hwnd(std::ptr::null_mut());
    }
}

impl Drop for App {
    fn drop(&mut self) {
        self.shutdown(ShutdownPolicy::LeaveFrozen);
    }
}
