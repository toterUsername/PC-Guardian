//! Persistente Datenmodelle (JSON) und atomares Speichern.

use std::path::{Path, PathBuf};

use serde::de::DeserializeOwned;
use serde::{Deserialize, Serialize};

pub const MANIFEST_FILE: &str = "manifest.json";
pub const WHITELIST_FILE: &str = "whitelist.json";
pub const HISTORY_FILE: &str = "history.json";
pub const SETTINGS_FILE: &str = "settings.json";

/// Maximale Anzahl archivierter Vorfälle im Verlauf.
pub const HISTORY_LIMIT: usize = 1000;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum BaitKind {
    Passwords,
    Logins,
    GoogleBackupCodes,
    SeedPhrase,
    MetaMaskVault,
    ExodusKeys,
}

impl BaitKind {
    pub fn label(self) -> &'static str {
        match self {
            BaitKind::Passwords => "Passwortliste",
            BaitKind::Logins => "Browser-Login-Export (CSV)",
            BaitKind::GoogleBackupCodes => "Google-Backup-Codes",
            BaitKind::SeedPhrase => "Krypto-Seed-Phrase (BIP39)",
            BaitKind::MetaMaskVault => "MetaMask-Vault-Backup",
            BaitKind::ExodusKeys => "Exodus-Wallet-Schlüssel",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct BaitRecord {
    pub id: String,
    pub kind: BaitKind,
    pub path: String,
    /// FILETIME der Erzeugung
    pub created: u64,
    /// SHA-256 des Inhalts: nur unveränderte Köder werden später automatisch gelöscht.
    pub content_sha256: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Manifest {
    pub version: u32,
    pub generated: u64,
    pub baits: Vec<BaitRecord>,
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct WhitelistEntry {
    pub name: String,
    pub path: String,
    pub sha256: String,
    pub added: u64,
    #[serde(default)]
    pub source: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Whitelist {
    pub version: u32,
    pub entries: Vec<WhitelistEntry>,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum Detection {
    /// Synchron: Öffner hing im Oplock-Gate fest, PID per ETW ermittelt.
    OplockGate,
    /// Asynchron: ETW-Ereignis während der Köder kurz nicht scharf war.
    EtwAsync,
    /// Fallback ohne ETW: Handle-Inhaber nach der Freigabe ermittelt.
    HandleScan,
}

impl Detection {
    pub fn label(self) -> &'static str {
        match self {
            Detection::OplockGate => "Oplock-Gate (synchron)",
            Detection::EtwAsync => "ETW (asynchron)",
            Detection::HandleScan => "Handle-Scan",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug)]
pub enum FirewallState {
    NotApplied,
    Pending,
    Blocked { rule: String },
    Failed { error: String },
    Removed,
}

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug)]
pub enum IncidentStatus {
    /// Prozess ist eingefroren und wartet auf eine Entscheidung.
    Active,
    AllowedOnce,
    Whitelisted,
    Terminated,
    /// Prozess wurde extern beendet, während er eingefroren war.
    ProcessExited,
    /// Zugriff erkannt, aber Prozess konnte nicht eingefroren werden.
    NotSuspendable,
    /// Offener Vorfall aus einer früheren Sitzung, Prozess existiert nicht mehr.
    Abandoned,
}

impl IncidentStatus {
    pub fn label(self) -> &'static str {
        match self {
            IncidentStatus::Active => "Eingefroren – Entscheidung offen",
            IncidentStatus::AllowedOnce => "Einmalig erlaubt",
            IncidentStatus::Whitelisted => "Auf Whitelist gesetzt",
            IncidentStatus::Terminated => "Beendet",
            IncidentStatus::ProcessExited => "Prozess beendet (extern)",
            IncidentStatus::NotSuspendable => "Nicht einfrierbar",
            IncidentStatus::Abandoned => "Sitzung beendet",
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug)]
pub struct Incident {
    pub id: u64,
    /// FILETIME des Zugriffs
    pub time: u64,
    pub pid: u32,
    /// FILETIME der Prozesserstellung (schützt vor PID-Wiederverwendung)
    pub process_created: u64,
    pub name: String,
    pub exe_path: String,
    pub sha256: String,
    /// SHA-256 wird noch im Hintergrund berechnet (Alarm erscheint sofort).
    #[serde(default)]
    pub hash_pending: bool,
    pub parent_pid: u32,
    pub parent_name: String,
    pub bait_path: String,
    pub detection: Detection,
    pub suspended: bool,
    pub firewall: FirewallState,
    pub status: IncidentStatus,
    pub decided: Option<u64>,
    #[serde(default)]
    pub note: String,
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct History {
    pub version: u32,
    pub incidents: Vec<Incident>,
}

impl History {
    pub fn find_mut(&mut self, id: u64) -> Option<&mut Incident> {
        self.incidents.iter_mut().find(|i| i.id == id)
    }
    pub fn find(&self, id: u64) -> Option<&Incident> {
        self.incidents.iter().find(|i| i.id == id)
    }
    /// Kürzt den Verlauf (älteste, bereits entschiedene Einträge zuerst).
    pub fn trim(&mut self) {
        while self.incidents.len() > HISTORY_LIMIT {
            match self.incidents.iter().position(|i| i.status != IncidentStatus::Active) {
                Some(pos) => {
                    self.incidents.remove(pos);
                }
                None => break,
            }
        }
    }
}

#[derive(Serialize, Deserialize, Clone, Debug, Default)]
pub struct Settings {
    pub first_run_done: bool,
    pub autostart: bool,
    pub next_incident_id: u64,
}

/// Lädt/speichert JSON-Dateien im Datenordner. Schreiben erfolgt atomar
/// (temporäre Datei + Rename), damit ein Absturz nie halbe Dateien hinterlässt.
pub struct Store {
    pub dir: PathBuf,
}

impl Store {
    pub fn new(dir: PathBuf) -> Store {
        Store { dir }
    }

    pub fn path(&self, file: &str) -> PathBuf {
        self.dir.join(file)
    }

    pub fn exists(&self, file: &str) -> bool {
        self.path(file).is_file()
    }

    /// Lädt eine JSON-Datei (UTF-8 mit oder ohne BOM). Eine beschädigte Datei wird nicht
    /// stillschweigend überschrieben, sondern als `*.json.defekt-<Zeit>` gesichert.
    pub fn load<T: DeserializeOwned + Default>(&self, file: &str) -> T {
        let path = self.path(file);
        let Ok(bytes) = std::fs::read(&path) else { return T::default() };
        let data = bytes.strip_prefix(b"\xEF\xBB\xBF").unwrap_or(&bytes);
        match serde_json::from_slice(data) {
            Ok(value) => value,
            Err(_) => {
                let backup = path.with_extension(format!("json.defekt-{}", crate::util::now_ft()));
                let _ = std::fs::rename(&path, &backup);
                T::default()
            }
        }
    }

    pub fn save<T: Serialize>(&self, file: &str, value: &T) -> Result<(), String> {
        let json = serde_json::to_vec_pretty(value).map_err(|e| e.to_string())?;
        write_atomic(&self.path(file), &json)
    }
}

fn write_atomic(path: &Path, data: &[u8]) -> Result<(), String> {
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, data).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, path).map_err(|e| format!("{}: {e}", path.display()))
}
