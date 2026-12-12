//! PC Guardian – Honeyfile-basierter Infostealer-Schutz für Windows 11.
//!
//! Aufruf:
//!   PCGuardian.exe              Fenster öffnen (bzw. laufende Instanz nach vorne holen)
//!   PCGuardian.exe --tray       direkt im Infobereich starten (Autostart)
//!   PCGuardian.exe --selftest   Abfangkette prüfen und Ergebnis anzeigen

#![windows_subsystem = "windows"]

use std::sync::Arc;

use pc_guardian::util::wide;
use pc_guardian::{model, notify, selftest, state, ui, util};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, GENERIC_READ, GENERIC_WRITE, GetLastError, INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    CreateFileW, FILE_SHARE_WRITE, FILE_TYPE_UNKNOWN, GetFileType, OPEN_EXISTING, WriteFile,
};
use windows_sys::Win32::System::Com::{COINIT_APARTMENTTHREADED, CoInitializeEx};
use windows_sys::Win32::System::Console::{
    ATTACH_PARENT_PROCESS, AttachConsole, GetStdHandle, STD_OUTPUT_HANDLE, WriteConsoleW,
};
use windows_sys::Win32::System::Threading::CreateMutexW;
use windows_sys::Win32::UI::Shell::SetCurrentProcessExplicitAppUserModelID;
use windows_sys::Win32::UI::WindowsAndMessaging::{
    FindWindowW, MB_ICONINFORMATION, MB_ICONWARNING, MB_OK, PostMessageW, RegisterWindowMessageW,
};

/// Gibt Text auf umgeleitetem stdout oder der aufrufenden Konsole aus (GUI-Subsystem-Exe).
fn print_to_console(text: &str) -> bool {
    unsafe {
        let out = GetStdHandle(STD_OUTPUT_HANDLE);
        if !out.is_null() && out != INVALID_HANDLE_VALUE && GetFileType(out) != FILE_TYPE_UNKNOWN {
            let bytes = format!("{text}\r\n").into_bytes();
            let mut written = 0u32;
            return WriteFile(out, bytes.as_ptr(), bytes.len() as u32, &mut written, std::ptr::null_mut()) != 0;
        }
        if AttachConsole(ATTACH_PARENT_PROCESS) == 0 {
            return false;
        }
        let con = CreateFileW(
            wide("CONOUT$").as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            FILE_SHARE_WRITE,
            std::ptr::null(),
            OPEN_EXISTING,
            0,
            std::ptr::null_mut(),
        );
        if con == INVALID_HANDLE_VALUE {
            return false;
        }
        let w: Vec<u16> = format!("\r\n{text}\r\n").encode_utf16().collect();
        let mut written = 0u32;
        let ok = WriteConsoleW(con, w.as_ptr() as *const _, w.len() as u32, &mut written, std::ptr::null()) != 0;
        CloseHandle(con);
        ok
    }
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let has = |flag: &str| args.iter().any(|a| a.eq_ignore_ascii_case(flag));

    if has("--selftest") {
        let report = selftest::run();
        if !print_to_console(&report.text) {
            let icon = if report.passed { MB_ICONINFORMATION } else { MB_ICONWARNING };
            util::message_box(std::ptr::null_mut(), &report.text, "PC Guardian – Selbsttest", MB_OK | icon);
        }
        std::process::exit(if report.passed { 0 } else { 1 });
    }

    unsafe {
        // Nur eine Instanz: ein Zweitstart holt das vorhandene Fenster nach vorne.
        let mutex = CreateMutexW(std::ptr::null(), 1, wide("Local\\PCGuardian.SingleInstance").as_ptr());
        if GetLastError() == ERROR_ALREADY_EXISTS {
            let msg = RegisterWindowMessageW(wide(ui::SHOW_MESSAGE).as_ptr());
            let hwnd = FindWindowW(wide(ui::WINDOW_CLASS).as_ptr(), std::ptr::null());
            if !hwnd.is_null() {
                PostMessageW(hwnd, msg, 0, 0);
            }
            return;
        }

        CoInitializeEx(std::ptr::null(), COINIT_APARTMENTTHREADED as _);
        SetCurrentProcessExplicitAppUserModelID(wide(notify::AUMID).as_ptr());

        let elevated = util::is_elevated();
        let store = model::Store::new(util::data_dir(elevated));
        // Erststart = es gibt noch keine settings.json (nicht: "Datei unlesbar").
        let first_run = !store.exists(model::SETTINGS_FILE);
        let shared = Arc::new(state::Shared::load(store));

        let code = ui::run(shared, has("--tray"), first_run);
        if !mutex.is_null() {
            CloseHandle(mutex);
        }
        std::process::exit(code);
    }
}
