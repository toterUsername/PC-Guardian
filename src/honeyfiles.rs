//! Köder-Generator: realistisch aussehende, aber wertlose Zugangsdaten in typischen
//! Infostealer-Zielpfaden (Desktop, Dokumente, AppData\Roaming).
//!
//! - Konsistente Fake-Identität über alle Dateien (gleiche Passwörter in TXT und CSV).
//! - Seed-Phrasen aus der echten BIP39-Wortliste mit gültiger Prüfsumme, aber aus frischer
//!   Zufalls-Entropie (leere Wallet – niemals Geld darauf senden).
//! - Zeitstempel werden zurückdatiert, Inhalte vom Windows-Suchindex ausgenommen.
//! - Existierende Dateien werden nie überschrieben; gelöscht werden nur unveränderte Köder.

use std::fs::{FileTimes, OpenOptions};
use std::io::Write;
use std::os::windows::fs::FileTimesExt;
use std::path::{Path, PathBuf};
use std::time::{Duration, SystemTime};

use windows_sys::Win32::Storage::FileSystem::{
    FILE_ATTRIBUTE_ARCHIVE, FILE_ATTRIBUTE_NOT_CONTENT_INDEXED, SetFileAttributesW,
};
use windows_sys::Win32::UI::Shell::{FOLDERID_Desktop, FOLDERID_Documents, FOLDERID_RoamingAppData};

use crate::model::{BaitKind, BaitRecord, Manifest};
use crate::util::{
    FT_DAY, Rng, file_name_of, fmt_date, fmt_iso_utc, hex, known_folder, now_ft, random_bytes, sha256_file,
    sha256_hex, wide_path, ymd,
};

pub struct GenReport {
    pub manifest: Manifest,
    pub messages: Vec<String>,
}

pub struct RemoveReport {
    pub messages: Vec<String>,
    /// Köder, die nicht entfernt werden konnten (bleiben überwacht).
    pub remaining: Vec<BaitRecord>,
}

/// Zielorte der Köder.
pub fn plan() -> Vec<(BaitKind, PathBuf)> {
    let home = std::env::var("USERPROFILE").map(PathBuf::from).unwrap_or_else(|_| PathBuf::from(r"C:\Users\Public"));
    let desktop = known_folder(&FOLDERID_Desktop).unwrap_or_else(|| home.join("Desktop"));
    let documents = known_folder(&FOLDERID_Documents).unwrap_or_else(|| home.join("Documents"));
    let roaming = known_folder(&FOLDERID_RoamingAppData).unwrap_or_else(|| home.join(r"AppData\Roaming"));
    let (year, _, _) = ymd(now_ft());
    vec![
        (BaitKind::Passwords, desktop.join("passwords.txt")),
        (BaitKind::SeedPhrase, desktop.join("seed_phrase.txt")),
        (BaitKind::Logins, documents.join(format!("Logins_{year}.csv"))),
        (BaitKind::GoogleBackupCodes, documents.join("Google_Backup_Codes.txt")),
        (BaitKind::MetaMaskVault, roaming.join("MetaMask_Vault_Backup.json")),
        (BaitKind::ExodusKeys, roaming.join("Exodus_Keys.txt")),
    ]
}

// ------------------------------------------------------------------ Fake-Identität

const FIRST: &[&str] = &[
    "Lukas", "Leon", "Finn", "Jonas", "Paul", "Felix", "Max", "Elias", "Noah", "Tim", "Anna", "Lena", "Laura", "Julia",
    "Sophie", "Marie", "Lea", "Hannah", "Emma", "Sarah",
];
const LAST: &[&str] = &[
    "Müller", "Schmidt", "Schneider", "Fischer", "Weber", "Meyer", "Wagner", "Becker", "Schulz", "Hoffmann", "Koch",
    "Richter", "Klein", "Wolf", "Schröder", "Neumann", "Schwarz", "Zimmermann", "Braun", "Krüger",
];
const MAIL_DOMAINS: &[&str] = &["gmail.com", "web.de", "gmx.de", "gmx.net", "outlook.de", "t-online.de"];
const WORDS: &[&str] = &[
    "Sommer", "Winter", "Bayern", "Borussia", "Hamburg", "Berlin", "Sonne", "Fussball", "Katze", "Hund", "Pizza",
    "Urlaub", "Mallorca", "Dragon", "Monkey", "Sunshine", "Shadow", "Bello", "Luna", "Lucky", "Tiger", "Snoopy",
    "Schatz", "Familie", "Geheim", "Kaffee",
];
const SYMBOLS: &[&str] = &["!", "#", "?", "$", "*", "!!", ".", "&"];
const WALLETS: &[&str] = &["Ledger Nano X", "Trezor Model T", "MetaMask", "Trust Wallet", "Exodus"];

fn ascii(s: &str) -> String {
    s.replace('ä', "ae").replace('ö', "oe").replace('ü', "ue").replace('Ä', "Ae").replace('Ö', "Oe").replace('Ü', "Ue").replace('ß', "ss")
}

fn capitalize(s: &str) -> String {
    let mut c = s.chars();
    match c.next() {
        Some(f) => f.to_uppercase().collect::<String>() + c.as_str(),
        None => String::new(),
    }
}

struct Persona {
    first_ascii: String,
    email: String,
    alt_email: String,
    user: String,
    birth: u64,
}

impl Persona {
    fn new(rng: &mut Rng) -> Persona {
        let first = *rng.pick(FIRST);
        let last = *rng.pick(LAST);
        let birth = rng.range(1972, 2001);
        let fl = ascii(first).to_lowercase();
        let ll = ascii(last).to_lowercase();
        // Zufällige Ziffern machen Kollisionen mit echten Konten unwahrscheinlich.
        let local = match rng.below(4) {
            0 => format!("{fl}.{ll}{}{}", birth % 100, rng.digits(2)),
            1 => format!("{fl}{ll}{}", rng.range(100, 9999)),
            2 => format!("{}.{ll}{}{}", &fl[..1], birth, rng.digits(1)),
            _ => format!("{fl}_{ll}{}", rng.range(100, 999)),
        };
        Persona {
            email: format!("{local}@{}", rng.pick(MAIL_DOMAINS)),
            alt_email: format!("{fl}.{ll}.{}@outlook.com", rng.range(1000, 9999)),
            user: format!("{}{}{}", fl[..1].to_uppercase(), capitalize(&ll), birth % 100),
            first_ascii: capitalize(&fl),
            birth,
        }
    }
}

fn strong_password(rng: &mut Rng, len: usize) -> String {
    const UPPER: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ";
    const LOWER: &[u8] = b"abcdefghijkmnopqrstuvwxyz";
    const DIGIT: &[u8] = b"23456789";
    const SYM: &[u8] = b"!$%&#?@*+-_";
    let all: Vec<u8> = [UPPER, LOWER, DIGIT, SYM].concat();
    let mut pw: Vec<u8> = (0..len).map(|_| *rng.pick(&all)).collect();
    for (i, set) in [UPPER, LOWER, DIGIT, SYM].iter().enumerate() {
        let pos = (rng.below(len as u64 / 4) as usize) + i * len / 4;
        pw[pos.min(len - 1)] = *rng.pick(set);
    }
    String::from_utf8(pw).unwrap_or_default()
}

fn human_password(rng: &mut Rng, p: &Persona) -> String {
    let w = *rng.pick(WORDS);
    let sym = *rng.pick(SYMBOLS);
    match rng.below(7) {
        0 => format!("{w}{}{sym}", rng.range(2019, 2026)),
        1 => format!("{w}{sym}{}", p.birth % 100),
        2 => format!("{}{}{sym}", p.first_ascii, p.birth),
        3 => format!("{w}_{}{}", rng.pick(WORDS), rng.range(1, 99)),
        4 => format!("{}{}{sym}", w.to_lowercase(), rng.range(100, 9999)),
        5 => format!("{}{sym}{}", p.first_ascii, rng.pick(WORDS)),
        _ => {
            let len = rng.range(12, 16) as usize;
            strong_password(rng, len)
        }
    }
}

#[derive(Clone, Copy)]
enum Login {
    Email,
    AltEmail,
    User,
}

const SITES: &[(&str, &str, &str, Login)] = &[
    ("Google", "accounts.google.com", "https://accounts.google.com/signin", Login::Email),
    ("PayPal", "www.paypal.com", "https://www.paypal.com/de/signin", Login::Email),
    ("Amazon", "www.amazon.de", "https://www.amazon.de/ap/signin", Login::Email),
    ("Netflix", "www.netflix.com", "https://www.netflix.com/de/login", Login::Email),
    ("Instagram", "www.instagram.com", "https://www.instagram.com/accounts/login/", Login::User),
    ("Facebook", "www.facebook.com", "https://www.facebook.com/login/", Login::Email),
    ("Microsoft-Konto", "login.live.com", "https://login.live.com/", Login::AltEmail),
    ("Steam", "store.steampowered.com", "https://store.steampowered.com/login/", Login::User),
    ("Discord", "discord.com", "https://discord.com/login", Login::Email),
    ("eBay", "signin.ebay.de", "https://signin.ebay.de/signin/", Login::User),
    ("Spotify", "accounts.spotify.com", "https://accounts.spotify.com/de/login", Login::Email),
    ("Coinbase", "login.coinbase.com", "https://login.coinbase.com/signin", Login::Email),
    ("Binance", "accounts.binance.com", "https://accounts.binance.com/de/login", Login::Email),
    ("Apple-ID", "appleid.apple.com", "https://appleid.apple.com/sign-in", Login::AltEmail),
];

struct Cred {
    name: &'static str,
    host: &'static str,
    url: &'static str,
    login: String,
    password: String,
}

fn credentials(p: &Persona, rng: &mut Rng) -> Vec<Cred> {
    let mut order: Vec<usize> = (0..SITES.len()).collect();
    for i in (1..order.len()).rev() {
        let j = rng.below(i as u64 + 1) as usize;
        order.swap(i, j);
    }
    // typisches Nutzerverhalten: einige Passwörter werden wiederverwendet
    let reused = human_password(rng, p);
    order
        .into_iter()
        .map(|i| {
            let (name, host, url, kind) = SITES[i];
            let login = match kind {
                Login::Email => p.email.clone(),
                Login::AltEmail => p.alt_email.clone(),
                Login::User => p.user.clone(),
            };
            let password = if rng.chance(30) { reused.clone() } else { human_password(rng, p) };
            Cred { name, host, url, login, password }
        })
        .collect()
}

fn mnemonic(entropy_bytes: usize) -> Vec<String> {
    let mut entropy = vec![0u8; entropy_bytes];
    random_bytes(&mut entropy);
    match bip39::Mnemonic::from_entropy(&entropy) {
        Ok(m) => m.words().map(String::from).collect(),
        Err(_) => {
            let list = bip39::Language::English.word_list();
            let mut rng = Rng::new();
            (0..entropy_bytes * 3 / 4).map(|_| rng.pick(list).to_string()).collect()
        }
    }
}

fn b64(data: &[u8]) -> String {
    const T: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = ((b[0] as u32) << 16) | ((b[1] as u32) << 8) | b[2] as u32;
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn random_vec(n: usize) -> Vec<u8> {
    let mut v = vec![0u8; n];
    random_bytes(&mut v);
    v
}

// ------------------------------------------------------------------ Inhalte

fn passwords_txt(p: &Persona, creds: &[Cred], rng: &mut Rng, date: &str) -> String {
    let mut s = format!("PASSWÖRTER – NICHT LÖSCHEN!\r\nStand: {date}\r\n\r\n");
    for c in creds.iter().take(9) {
        let label = if c.login.contains('@') { "E-Mail:" } else { "Benutzer:" };
        s += &format!("{}\r\n  {label:<10}{}\r\n  Passwort: {}\r\n\r\n", c.name, c.login, c.password);
    }
    s += &format!(
        "Online-Banking (Sparkasse)\r\n  Anmeldename: {}{}\r\n  PIN:         {}\r\n\r\n",
        p.user,
        rng.digits(2),
        rng.digits(5)
    );
    s += &format!(
        "WLAN zuhause (FRITZ!Box 7590)\r\n  Netzwerkschlüssel: {} {} {} {} {}\r\n\r\n",
        rng.digits(4),
        rng.digits(4),
        rng.digits(4),
        rng.digits(4),
        rng.digits(4)
    );
    s += "Google-Backup-Codes: siehe Dokumente\\Google_Backup_Codes.txt\r\n";
    s += "Seed der Hardware-Wallet: siehe Desktop\\seed_phrase.txt\r\n";
    s
}

fn logins_csv(creds: &[Cred]) -> String {
    // Format des Chrome-/Edge-Passwortexports
    let mut s = String::from("name,url,username,password,note\r\n");
    for c in creds {
        s += &format!("{},{},{},{},\r\n", c.host, c.url, c.login, c.password);
    }
    s
}

fn google_codes(p: &Persona, rng: &mut Rng, date: &str) -> String {
    let codes: Vec<String> = (0..10).map(|_| format!("{} {}", rng.digits(4), rng.digits(4))).collect();
    let mut s = String::from(
        "BACKUP-BESTÄTIGUNGSCODES\r\nBewahren Sie diese Codes an einem sicheren, aber zugänglichen Ort auf.\r\n\r\n",
    );
    for i in 0..5 {
        s += &format!("{:>2}. {}\t\t{:>2}. {}\r\n", i + 1, codes[i], i + 6, codes[i + 5]);
    }
    s += &format!("\r\n({})\r\n\r\n", p.email);
    s += "* Jeder Back-up-Code kann nur einmal verwendet werden.\r\n";
    s += "* Benötigen Sie weitere Codes? Rufen Sie g.co/2sv auf.\r\n";
    s += &format!("* Diese Codes wurden am {date} generiert.\r\n");
    s
}

fn seed_txt(rng: &mut Rng, date: &str) -> String {
    let words = mnemonic(if rng.chance(50) { 32 } else { 16 });
    let half = words.len() / 2;
    let mut s = format!(
        "Recovery Phrase – {} Backup\r\nNIEMALS TEILEN! Ohne diese {} Wörter ist die Wallet verloren.\r\n\r\n",
        rng.pick(WALLETS),
        words.len()
    );
    for i in 0..half {
        s += &format!("{:>2}. {:<12}{:>2}. {}\r\n", i + 1, words[i], i + 1 + half, words[i + half]);
    }
    s += &format!("\r\nNotiert am {date}\r\n");
    s
}

fn metamask_json(rng: &mut Rng, iso: &str) -> String {
    let data = random_vec(rng.range(1100, 1700) as usize);
    let vault = serde_json::json!({
        "data": b64(&data),
        "iv": b64(&random_vec(16)),
        "keyMetadata": { "algorithm": "PBKDF2", "params": { "iterations": 600000 } },
        "salt": b64(&random_vec(32)),
    });
    let accounts: Vec<String> = (0..rng.range(1, 3)).map(|_| format!("0x{}", hex(&random_vec(20)))).collect();
    let doc = serde_json::json!({
        "data": {
            "KeyringController": { "vault": vault.to_string() },
            "AccountsController": { "accounts": accounts },
            "PreferencesController": { "currentLocale": "de", "useBlockie": false }
        },
        "meta": { "version": 154, "exportedFrom": "Chrome/Default", "exportedAt": iso }
    });
    serde_json::to_string_pretty(&doc).unwrap_or_default().replace('\n', "\r\n")
}

fn exodus_txt(p: &Persona, rng: &mut Rng, date: &str) -> String {
    const B32: &[u8] = b"qpzry9x8gf2tvdw0s3jn54khce6mua7l";
    const B58: &[u8] = b"123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";
    let words = mnemonic(16).join(" ");
    let mut s = String::from("EXODUS WALLET – NOTFALL-BACKUP\r\n==============================\r\n\r\n");
    s += &format!("Wallet-Passwort:   {}\r\n\r\n", human_password(rng, p));
    s += &format!("Recovery Phrase (12 Wörter):\r\n{words}\r\n\r\n");
    s += "Adressen / Private Keys\r\n-----------------------\r\n";
    s += &format!("BTC  Adresse:      bc1q{}\r\n", rng.from_charset(B32, 38));
    s += &format!("ETH  Adresse:      0x{}\r\n", hex(&random_vec(20)));
    s += &format!("ETH  Private Key:  {}\r\n", hex(&random_vec(32)));
    s += &format!("SOL  Adresse:      {}\r\n", rng.from_charset(B58, 44));
    s += &format!("SOL  Private Key:  {}\r\n", rng.from_charset(B58, 88));
    s += &format!("LTC  Adresse:      ltc1q{}\r\n\r\n", rng.from_charset(B32, 38));
    s += &format!("Exportiert am {date}\r\n");
    s
}

// ------------------------------------------------------------------ Dateioperationen

fn finalize_file(path: &Path, rng: &mut Rng) {
    let now = SystemTime::now();
    let created = now - Duration::from_secs(rng.range(30, 300) * 86_400 + rng.below(86_400));
    let mut modified = created + Duration::from_secs(rng.range(0, 25) * 86_400 + rng.below(86_400));
    if modified > now {
        modified = now - Duration::from_secs(3_600);
    }
    if let Ok(f) = OpenOptions::new().write(true).open(path) {
        let times = FileTimes::new().set_created(created).set_modified(modified).set_accessed(modified);
        let _ = f.set_times(times);
    }
    let w = wide_path(path);
    unsafe { SetFileAttributesW(w.as_ptr(), FILE_ATTRIBUTE_ARCHIVE | FILE_ATTRIBUTE_NOT_CONTENT_INDEXED) };
}

pub fn generate() -> GenReport {
    let mut rng = Rng::new();
    let persona = Persona::new(&mut rng);
    let creds = credentials(&persona, &mut rng);
    let now = now_ft();
    let date = fmt_date(now.saturating_sub(rng.range(20, 90) * FT_DAY));
    let iso = fmt_iso_utc(now.saturating_sub(rng.range(20, 90) * FT_DAY));
    let mut manifest = Manifest { version: 1, generated: now, baits: Vec::new() };
    let mut messages = Vec::new();

    for (kind, path) in plan() {
        let name = file_name_of(&path.to_string_lossy());
        if path.exists() {
            messages.push(format!("{name} existiert bereits – übersprungen"));
            continue;
        }
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let content = match kind {
            BaitKind::Passwords => passwords_txt(&persona, &creds, &mut rng, &date),
            BaitKind::Logins => logins_csv(&creds),
            BaitKind::GoogleBackupCodes => google_codes(&persona, &mut rng, &date),
            BaitKind::SeedPhrase => seed_txt(&mut rng, &date),
            BaitKind::MetaMaskVault => metamask_json(&mut rng, &iso),
            BaitKind::ExodusKeys => exodus_txt(&persona, &mut rng, &date),
        };
        let written = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .and_then(|mut f| f.write_all(content.as_bytes()));
        match written {
            Ok(()) => {
                finalize_file(&path, &mut rng);
                manifest.baits.push(BaitRecord {
                    id: hex(&random_vec(4)),
                    kind,
                    path: path.to_string_lossy().into_owned(),
                    created: now,
                    content_sha256: sha256_hex(content.as_bytes()),
                });
            }
            Err(e) => messages.push(format!("{name}: {e}")),
        }
    }
    GenReport { manifest, messages }
}

pub fn remove(manifest: &Manifest) -> RemoveReport {
    let mut messages = Vec::new();
    let mut remaining = Vec::new();
    for b in &manifest.baits {
        let path = Path::new(&b.path);
        let name = file_name_of(&b.path);
        if !path.exists() {
            continue;
        }
        match sha256_file(path) {
            Some(h) if h == b.content_sha256 => {
                if let Err(e) = std::fs::remove_file(path) {
                    messages.push(format!("{name}: {e}"));
                    remaining.push(b.clone());
                }
            }
            Some(_) => {
                messages.push(format!("{name} wurde verändert – nicht gelöscht"));
                remaining.push(b.clone());
            }
            None => {
                messages.push(format!("{name} ist nicht lesbar (in Verwendung?)"));
                remaining.push(b.clone());
            }
        }
    }
    RemoveReport { messages, remaining }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mnemonics_are_valid_bip39() {
        for (bytes, words) in [(16, 12), (32, 24)] {
            let m = mnemonic(bytes);
            assert_eq!(m.len(), words);
            assert!(bip39::Mnemonic::parse_normalized(&m.join(" ")).is_ok(), "Prüfsumme ungültig");
        }
    }

    #[test]
    fn base64_matches_rfc4648() {
        assert_eq!(b64(b""), "");
        assert_eq!(b64(b"f"), "Zg==");
        assert_eq!(b64(b"fo"), "Zm8=");
        assert_eq!(b64(b"foo"), "Zm9v");
        assert_eq!(b64(b"foobar"), "Zm9vYmFy");
    }

    #[test]
    fn contents_are_consistent_and_well_formed() {
        let mut rng = Rng::new();
        let p = Persona::new(&mut rng);
        let creds = credentials(&p, &mut rng);
        assert_eq!(creds.len(), SITES.len());

        let csv = logins_csv(&creds);
        let mut lines = csv.lines();
        assert_eq!(lines.next(), Some("name,url,username,password,note"));
        assert_eq!(lines.count(), SITES.len());
        assert!(creds.iter().all(|c| !c.password.contains(',') && !c.password.contains('"')));

        let txt = passwords_txt(&p, &creds, &mut rng, "01.09.2026");
        // Passwörter aus der TXT tauchen identisch im CSV-Export auf (konsistente Identität)
        assert!(creds.iter().take(9).all(|c| txt.contains(&c.password) && csv.contains(&c.password)));

        let vault: serde_json::Value = serde_json::from_str(&metamask_json(&mut rng, "2026-09-01T10:00:00.000Z")).unwrap();
        let inner: serde_json::Value =
            serde_json::from_str(vault["data"]["KeyringController"]["vault"].as_str().unwrap()).unwrap();
        for field in ["data", "iv", "salt"] {
            assert!(inner[field].as_str().is_some_and(|s| !s.is_empty()));
        }

        let codes = google_codes(&p, &mut rng, "01.09.2026");
        assert_eq!(codes.matches(|c: char| c == '.').count() >= 10, true);
        let exodus = exodus_txt(&p, &mut rng, "01.09.2026");
        assert!(exodus.contains("bc1q") && exodus.contains("0x"));
    }

    /// `cargo test print_samples -- --nocapture` zeigt Beispielinhalte aller Köder.
    #[test]
    fn print_samples() {
        let mut rng = Rng::new();
        let p = Persona::new(&mut rng);
        let creds = credentials(&p, &mut rng);
        for (name, body) in [
            ("passwords.txt", passwords_txt(&p, &creds, &mut rng, "14.09.2026")),
            ("Logins.csv", logins_csv(&creds)),
            ("Google_Backup_Codes.txt", google_codes(&p, &mut rng, "14.09.2026")),
            ("seed_phrase.txt", seed_txt(&mut rng, "14.09.2026")),
            ("Exodus_Keys.txt", exodus_txt(&p, &mut rng, "14.09.2026")),
        ] {
            println!("===== {name} =====\n{}", body.replace("\r\n", "\n"));
        }
    }
}