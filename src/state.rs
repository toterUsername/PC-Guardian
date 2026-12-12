//! Gemeinsamer Zustand zwischen UI-Thread und Überwachungs-Engine.
//!
//! Die Engine schreibt (Köder-Status, Vorfälle), die UI liest beim Zeichnen einen
//! kurzen Moment unter dem Mutex. Benachrichtigt wird per `PostMessageW` – die UI
//! zeichnet also nur, wenn sich wirklich etwas geändert hat (kein Render-Loop).

use std::collections::HashMap;
use std::sync::atomic::{AtomicIsize, Ordering};
use std::sync::{Mutex, MutexGuard};

use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::UI::WindowsAndMessaging::{PostMessageW, WM_APP};

use crate::model::{
    HISTORY_FILE, History, IncidentStatus, MANIFEST_FILE, Manifest, SETTINGS_FILE, Settings, Store, WHITELIST_FILE,
    Whitelist,
};

pub const WM_APP_REFRESH: u32 = WM_APP + 1;
pub const WM_APP_ALERT: u32 = WM_APP + 2;
pub const WM_APP_TRAY: u32 = WM_APP + 3;
pub const WM_APP_SELFTEST_DONE: u32 = WM_APP + 4;
pub const WM_APP_TOAST_CLICK: u32 = WM_APP + 5;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum BaitState {
    /// Wird gerade (wieder) scharf geschaltet.
    Pending,
    /// Oplock-Gate aktiv + Lesesperre gesetzt.
    Armed,
    /// Ein anderer Prozess hält die Datei offen – Gate wartet.
    InUse,
    Missing,
    Paused,
}

#[derive(Clone, Debug)]
pub struct BaitRuntime {
    pub state: BaitState,
    pub detail: String,
}

#[derive(Clone, Debug, Default)]
pub struct EngineInfo {
    pub running: bool,
    pub paused: bool,
    pub elevated: bool,
    pub etw_active: bool,
    pub etw_error: String,
    pub armed: usize,
    pub total: usize,
}

pub struct AppState {
    pub settings: Settings,
    pub manifest: Manifest,
    pub whitelist: Whitelist,
    pub history: History,
    /// Schlüssel: Köder-Pfad in Kleinbuchstaben
    pub bait_runtime: HashMap<String, BaitRuntime>,
    pub engine: EngineInfo,
    pub autostart_busy: bool,
    pub selftest_running: bool,
    pub selftest_report: Option<String>,
    /// Kurzer Hinweis-Banner im Dashboard (Text, ist_Fehler)
    pub notice: Option<(String, bool)>,
}

impl AppState {
    pub fn active_count(&self) -> usize {
        self.history.incidents.iter().filter(|i| i.status == IncidentStatus::Active).count()
    }
}

pub const LOG_FILE: &str = "engine.log";
const LOG_MAX_BYTES: u64 = 512 * 1024;

pub struct Shared {
    pub store: Store,
    state: Mutex<AppState>,
    hwnd: AtomicIsize,
    log_lock: Mutex<()>,
}

impl Shared {
    /// Hängt eine Zeile an `engine.log` an (rotiert ab 512 KB nach `engine.log.1`).
    /// Nie zwischen Oplock-Bruch und Quittung aufrufen – dort ist keine Datei-I/O erlaubt.
    pub fn log(&self, message: &str) {
        use std::io::Write;
        let _guard = self.log_lock.lock().unwrap_or_else(|e| e.into_inner());
        let path = self.store.path(LOG_FILE);
        if std::fs::metadata(&path).map(|m| m.len() > LOG_MAX_BYTES).unwrap_or(false) {
            let _ = std::fs::rename(&path, self.store.path("engine.log.1"));
        }
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(&path) {
            let _ = writeln!(f, "{}  {message}", crate::util::fmt_stamp(crate::util::now_ft()));
        }
    }

    pub fn load(store: Store) -> Shared {
        let state = AppState {
            settings: store.load(SETTINGS_FILE),
            manifest: store.load(MANIFEST_FILE),
            whitelist: store.load(WHITELIST_FILE),
            history: store.load(HISTORY_FILE),
            bait_runtime: HashMap::new(),
            engine: EngineInfo::default(),
            autostart_busy: false,
            selftest_running: false,
            selftest_report: None,
            notice: None,
        };
        Shared { store, state: Mutex::new(state), hwnd: AtomicIsize::new(0), log_lock: Mutex::new(()) }
    }

    pub fn lock(&self) -> MutexGuard<'_, AppState> {
        // Ein Panic führt ohnehin zum Abbruch (panic = "abort"); Poisoning tolerieren.
        self.state.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn set_hwnd(&self, hwnd: HWND) {
        self.hwnd.store(hwnd as isize, Ordering::SeqCst);
    }

    pub fn post(&self, msg: u32, wparam: usize) {
        let h = self.hwnd.load(Ordering::SeqCst);
        if h != 0 {
            unsafe { PostMessageW(h as HWND, msg, wparam, 0) };
        }
    }

    pub fn refresh(&self) {
        self.post(WM_APP_REFRESH, 0);
    }

    fn check_save(&self, file: &str, result: Result<(), String>) {
        if let Err(e) = result {
            self.log(&format!("FEHLER: {file} konnte nicht gespeichert werden: {e}"));
        }
    }
    pub fn save_settings(&self, st: &AppState) {
        self.check_save(SETTINGS_FILE, self.store.save(SETTINGS_FILE, &st.settings));
    }
    pub fn save_manifest(&self, st: &AppState) {
        self.check_save(MANIFEST_FILE, self.store.save(MANIFEST_FILE, &st.manifest));
    }
    pub fn save_whitelist(&self, st: &AppState) {
        self.check_save(WHITELIST_FILE, self.store.save(WHITELIST_FILE, &st.whitelist));
    }
    pub fn save_history(&self, st: &AppState) {
        self.check_save(HISTORY_FILE, self.store.save(HISTORY_FILE, &st.history));
    }

    pub fn notice(&self, text: impl Into<String>, error: bool) {
        self.lock().notice = Some((text.into(), error));
        self.refresh();
    }
}
