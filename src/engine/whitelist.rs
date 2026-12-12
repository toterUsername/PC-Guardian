//! Integrierte System-Ausnahmen.
//!
//! Bewusst *pfadgebunden* statt namensbasiert: Eine Malware namens `explorer.exe` in
//! `%TEMP%` fällt nicht darunter. Alle Pfade liegen in Verzeichnissen, in die nur
//! TrustedInstaller/SYSTEM/Administratoren schreiben dürfen.

use std::path::PathBuf;
use std::sync::OnceLock;

use windows_sys::Win32::UI::Shell::{FOLDERID_ProgramData, FOLDERID_ProgramFiles};

use crate::util::{known_folder, system32, windows_dir};

struct Rules {
    exact: Vec<(String, &'static str)>,
    defender_platform: String,
}

const SYSTEM32_TRUSTED: &[(&str, &str)] = &[
    ("SearchIndexer.exe", "Windows Search (Indexer)"),
    ("SearchProtocolHost.exe", "Windows Search (Protokoll-Host)"),
    ("SearchFilterHost.exe", "Windows Search (Filter-Host)"),
    ("dllhost.exe", "COM-Surrogat (Explorer-Vorschaubilder)"),
    ("prevhost.exe", "Explorer-Vorschaufenster"),
    ("svchost.exe", "Windows-Dienste (svchost)"),
    ("MRT.exe", "Microsoft Malicious Software Removal Tool"),
    ("FileHistory.exe", "Windows-Dateiversionsverlauf"),
    ("wbengine.exe", "Windows-Sicherung"),
];

const DEFENDER_BINARIES: &[&str] = &["msmpeng.exe", "mpdefendercoreservice.exe", "nissrv.exe", "mpcmdrun.exe"];

fn rules() -> &'static Rules {
    static R: OnceLock<Rules> = OnceLock::new();
    R.get_or_init(|| {
        let lower = |p: PathBuf| p.to_string_lossy().to_lowercase();
        let win = windows_dir();
        let sys = system32();
        let pf = known_folder(&FOLDERID_ProgramFiles).unwrap_or_else(|| PathBuf::from(r"C:\Program Files"));
        let pd = known_folder(&FOLDERID_ProgramData).unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"));
        let mut exact: Vec<(String, &'static str)> = vec![(lower(win.join("explorer.exe")), "Windows Explorer")];
        for (exe, label) in SYSTEM32_TRUSTED {
            exact.push((lower(sys.join(exe)), label));
        }
        for exe in ["MsMpEng.exe", "NisSrv.exe", "MpCmdRun.exe"] {
            exact.push((lower(pf.join("Windows Defender").join(exe)), "Microsoft Defender"));
        }
        exact.push((lower(pf.join("Microsoft OneDrive").join("OneDrive.exe")), "OneDrive (systemweite Installation)"));
        Rules {
            exact,
            defender_platform: lower(pd.join("Microsoft").join("Windows Defender").join("Platform")) + "\\",
        }
    })
}

/// Liefert eine Beschreibung, falls der Pfad eine integrierte System-Ausnahme ist.
pub fn builtin_match(path: &str) -> Option<&'static str> {
    let p = path.to_lowercase();
    let r = rules();
    if let Some((_, label)) = r.exact.iter().find(|(e, _)| *e == p) {
        return Some(label);
    }
    if let Some(rest) = p.strip_prefix(&r.defender_platform) {
        // ...\Platform\<Version>\MsMpEng.exe
        let mut parts = rest.split('\\');
        if let (Some(_version), Some(file), None) = (parts.next(), parts.next(), parts.next()) {
            if DEFENDER_BINARIES.contains(&file) {
                return Some("Microsoft Defender");
            }
        }
    }
    None
}

/// Für die Anzeige im Whitelist-Tab.
pub fn builtin_summary() -> Vec<&'static str> {
    vec![
        "System (PID 4)",
        "explorer.exe",
        "SearchIndexer / SearchProtocolHost / SearchFilterHost",
        "dllhost.exe (Vorschaubilder)",
        "prevhost.exe (Vorschaufenster)",
        "svchost.exe",
        "Microsoft Defender (MsMpEng, MpDefenderCoreService, NisSrv, MpCmdRun)",
        "MRT.exe",
        "Dateiversionsverlauf / Windows-Sicherung",
        "OneDrive (nur systemweite Installation)",
    ]
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_binaries_are_trusted_by_full_path_only() {
        let win = windows_dir().to_string_lossy().into_owned();
        assert!(builtin_match(&format!(r"{win}\explorer.exe")).is_some());
        assert!(builtin_match(&format!(r"{win}\EXPLORER.EXE")).is_some());
        assert!(builtin_match(&format!(r"{win}\System32\SearchProtocolHost.exe")).is_some());
        // gleicher Name, falscher Ort → kein Vertrauen
        assert!(builtin_match(r"C:\Users\x\AppData\Local\Temp\explorer.exe").is_none());
        assert!(builtin_match(&format!(r"{win}\Temp\svchost.exe")).is_none());
        assert!(builtin_match(&format!(r"{win}\System32\WindowsPowerShell\v1.0\powershell.exe")).is_none());
    }

    #[test]
    fn defender_platform_versions_are_trusted() {
        let pd = known_folder(&FOLDERID_ProgramData).unwrap().to_string_lossy().into_owned();
        let base = format!(r"{pd}\Microsoft\Windows Defender\Platform");
        assert!(builtin_match(&format!(r"{base}\4.18.25110.5-0\MsMpEng.exe")).is_some());
        assert!(builtin_match(&format!(r"{base}\4.18.25110.5-0\evil.exe")).is_none());
        assert!(builtin_match(&format!(r"{base}\4.18.25110.5-0\sub\MsMpEng.exe")).is_none());
    }
}