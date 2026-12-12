//! Native Windows-11-Toast-Benachrichtigung (WinRT `ToastNotificationManager`).
//!
//! Für unverpackte Desktop-Apps wird die AppUserModelID in
//! `HKCU\Software\Classes\AppUserModelId\<AUMID>` registriert (Anzeigename + Symbol).
//! Schlägt der Toast fehl (Benachrichtigungen deaktiviert o. Ä.), zeigt der Aufrufer
//! stattdessen eine Tray-Sprechblase – die Windows 11 ebenfalls als Toast darstellt.

use std::path::Path;

use windows::Data::Xml::Dom::XmlDocument;
use windows::Foundation::TypedEventHandler;
use windows::UI::Notifications::{ToastNotification, ToastNotificationManager};
use windows::core::HSTRING;
use windows_sys::Win32::Foundation::HWND;
use windows_sys::Win32::System::Registry::{
    HKEY, HKEY_CURRENT_USER, KEY_WRITE, REG_OPTION_NON_VOLATILE, REG_SZ, RegCloseKey, RegCreateKeyExW, RegSetValueExW,
};
use windows_sys::Win32::UI::WindowsAndMessaging::PostMessageW;

use crate::state::WM_APP_TOAST_CLICK;
use crate::util::{wide, xml_escape};

pub const AUMID: &str = "PCGuardian.Desktop";

unsafe fn set_sz(key: HKEY, name: &str, value: &str) {
    let v = wide(value);
    unsafe {
        RegSetValueExW(key, wide(name).as_ptr(), 0, REG_SZ, v.as_ptr() as *const u8, (v.len() * 2) as u32);
    }
}

/// Registriert Anzeigename und Symbol der App für das Benachrichtigungssystem.
pub fn register(icon_png: &Path) {
    let subkey = wide(&format!("Software\\Classes\\AppUserModelId\\{AUMID}"));
    unsafe {
        let mut key: HKEY = std::ptr::null_mut();
        if RegCreateKeyExW(
            HKEY_CURRENT_USER,
            subkey.as_ptr(),
            0,
            std::ptr::null(),
            REG_OPTION_NON_VOLATILE,
            KEY_WRITE,
            std::ptr::null(),
            &mut key,
            std::ptr::null_mut(),
        ) != 0
        {
            return;
        }
        set_sz(key, "DisplayName", "PC Guardian");
        set_sz(key, "IconUri", &icon_png.to_string_lossy());
        RegCloseKey(key);
    }
}

fn file_uri(p: &Path) -> String {
    format!("file:///{}", p.to_string_lossy().replace('\\', "/").replace(' ', "%20"))
}

/// Zeigt den Alarm-Toast. Klick auf Toast oder Button holt das Fenster auf die Alarmansicht.
pub fn show_alert(
    hwnd: HWND,
    incident: u64,
    title: &str,
    line1: &str,
    line2: &str,
    image: Option<&Path>,
) -> Result<ToastNotification, String> {
    let image = image
        .map(|p| format!(r#"<image placement="appLogoOverride" hint-crop="none" src="{}"/>"#, xml_escape(&file_uri(p))))
        .unwrap_or_default();
    let xml = format!(
        r#"<toast scenario="urgent" duration="long" launch="incident={incident}"><visual><binding template="ToastGeneric"><text>{}</text><text>{}</text><text>{}</text>{image}</binding></visual><actions><action content="Alarm anzeigen" arguments="show" activationType="foreground"/></actions><audio src="ms-winsoundevent:Notification.Reminder"/></toast>"#,
        xml_escape(title),
        xml_escape(line1),
        xml_escape(line2),
    );
    let err = |e: windows::core::Error| e.message().to_string();
    let doc = XmlDocument::new().map_err(err)?;
    doc.LoadXml(&HSTRING::from(xml)).map_err(err)?;
    let toast = ToastNotification::CreateToastNotification(&doc).map_err(err)?;
    let target = hwnd as isize;
    toast
        .Activated(&TypedEventHandler::new(move |_, _| {
            unsafe { PostMessageW(target as HWND, WM_APP_TOAST_CLICK, incident as usize, 0) };
            Ok(())
        }))
        .map_err(err)?;
    let notifier = ToastNotificationManager::CreateToastNotifierWithId(&HSTRING::from(AUMID)).map_err(err)?;
    notifier.Show(&toast).map_err(err)?;
    Ok(toast)
}
