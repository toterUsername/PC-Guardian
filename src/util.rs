//! Kleine Helfer: UTF-16, Zeit, Pfade, Rechte, Zufall, Hashes, Prozessaufrufe.

use std::ffi::{OsStr, c_void};
use std::os::windows::ffi::OsStrExt;
use std::os::windows::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ALREADY_EXISTS, FILETIME, GetLastError, HANDLE, HLOCAL, HWND, LocalFree, SYSTEMTIME,
};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1, SE_FILE_OBJECT, SetNamedSecurityInfoW,
};
use windows_sys::Win32::Security::Cryptography::{BCRYPT_USE_SYSTEM_PREFERRED_RNG, BCryptGenRandom};
use windows_sys::Win32::Security::{
    ACL, DACL_SECURITY_INFORMATION, GetSecurityDescriptorDacl, GetTokenInformation, PROTECTED_DACL_SECURITY_INFORMATION,
    PSECURITY_DESCRIPTOR, SECURITY_ATTRIBUTES, TOKEN_ELEVATION, TOKEN_QUERY, TokenElevation,
};
use windows_sys::Win32::Storage::FileSystem::CreateDirectoryW;
use windows_sys::Win32::System::Com::CoTaskMemFree;
use windows_sys::Win32::System::SystemInformation::GetSystemTimePreciseAsFileTime;
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, GetCurrentProcess, OpenProcessToken};
use windows_sys::Win32::System::Time::{FileTimeToSystemTime, SystemTimeToTzSpecificLocalTime};
use windows_sys::Win32::UI::Shell::{
    FOLDERID_LocalAppData, FOLDERID_ProgramData, FOLDERID_System, FOLDERID_Windows, SHGetKnownFolderPath,
};
use windows_sys::Win32::UI::WindowsAndMessaging::MessageBoxW;
use windows_sys::core::{GUID, PWSTR};

pub const FT_MS: u64 = 10_000;
pub const FT_SECOND: u64 = 10_000_000;
pub const FT_DAY: u64 = 86_400 * FT_SECOND;

/// Nullterminierter UTF-16-String.
pub fn wide(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(std::iter::once(0)).collect()
}

pub fn wide_path(p: &Path) -> Vec<u16> {
    p.as_os_str().encode_wide().chain(std::iter::once(0)).collect()
}

pub fn from_wide(buf: &[u16]) -> String {
    let end = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
    String::from_utf16_lossy(&buf[..end])
}

/// # Safety
/// `p` muss null oder ein gültiger, nullterminierter UTF-16-Zeiger sein.
pub unsafe fn from_pwstr(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut n = 0usize;
    unsafe {
        while *p.add(n) != 0 {
            n += 1;
        }
        String::from_utf16_lossy(std::slice::from_raw_parts(p, n))
    }
}

/// Kopiert `s` gekürzt und nullterminiert in ein festes UTF-16-Feld.
pub fn copy_wstr(dst: &mut [u16], s: &str) {
    let w: Vec<u16> = s.encode_utf16().collect();
    let n = w.len().min(dst.len().saturating_sub(1));
    dst[..n].copy_from_slice(&w[..n]);
    dst[n] = 0;
}

// ---------------------------------------------------------------- Zeit

pub fn ft_u64(ft: &FILETIME) -> u64 {
    ((ft.dwHighDateTime as u64) << 32) | ft.dwLowDateTime as u64
}

pub fn u64_ft(v: u64) -> FILETIME {
    FILETIME { dwLowDateTime: v as u32, dwHighDateTime: (v >> 32) as u32 }
}

/// Aktuelle Systemzeit als FILETIME (100-ns-Ticks seit 1601, UTC).
pub fn now_ft() -> u64 {
    let mut ft = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    unsafe { GetSystemTimePreciseAsFileTime(&mut ft) };
    ft_u64(&ft)
}

fn local_time(ft: u64) -> SYSTEMTIME {
    unsafe {
        let mut utc: SYSTEMTIME = std::mem::zeroed();
        let mut local: SYSTEMTIME = std::mem::zeroed();
        FileTimeToSystemTime(&u64_ft(ft), &mut utc);
        if SystemTimeToTzSpecificLocalTime(std::ptr::null(), &utc, &mut local) == 0 {
            return utc;
        }
        local
    }
}

pub fn fmt_datetime(ft: u64) -> String {
    let t = local_time(ft);
    format!("{:02}.{:02}.{} {:02}:{:02}:{:02}", t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute, t.wSecond)
}

/// Zeitstempel fürs Engine-Log, z. B. `11.12.2026 00:00:10.412`.
pub fn fmt_stamp(ft: u64) -> String {
    let t = local_time(ft);
    format!(
        "{:02}.{:02}.{} {:02}:{:02}:{:02}.{:03}",
        t.wDay, t.wMonth, t.wYear, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

pub fn fmt_date(ft: u64) -> String {
    let t = local_time(ft);
    format!("{:02}.{:02}.{}", t.wDay, t.wMonth, t.wYear)
}

/// ISO-8601 in UTC, z. B. `2026-08-11T19:22:41.000Z`.
pub fn fmt_iso_utc(ft: u64) -> String {
    let mut t: SYSTEMTIME = unsafe { std::mem::zeroed() };
    unsafe { FileTimeToSystemTime(&u64_ft(ft), &mut t) };
    format!(
        "{:04}-{:02}-{:02}T{:02}:{:02}:{:02}.{:03}Z",
        t.wYear, t.wMonth, t.wDay, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds
    )
}

/// (Jahr, Monat, Tag) der lokalen Zeit.
pub fn ymd(ft: u64) -> (u16, u16, u16) {
    let t = local_time(ft);
    (t.wYear, t.wMonth, t.wDay)
}

// ---------------------------------------------------------------- Rechte & Pfade

pub fn is_elevated() -> bool {
    unsafe {
        let mut token: HANDLE = std::ptr::null_mut();
        if OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) == 0 {
            return false;
        }
        let mut elevation = TOKEN_ELEVATION { TokenIsElevated: 0 };
        let mut len = 0u32;
        let ok = GetTokenInformation(
            token,
            TokenElevation,
            &mut elevation as *mut _ as *mut c_void,
            std::mem::size_of::<TOKEN_ELEVATION>() as u32,
            &mut len,
        );
        CloseHandle(token);
        ok != 0 && elevation.TokenIsElevated != 0
    }
}

pub fn known_folder(id: &GUID) -> Option<PathBuf> {
    unsafe {
        let mut p: PWSTR = std::ptr::null_mut();
        let hr = SHGetKnownFolderPath(id, 0, std::ptr::null_mut(), &mut p);
        let result = if hr >= 0 && !p.is_null() { Some(PathBuf::from(from_pwstr(p))) } else { None };
        if !p.is_null() {
            CoTaskMemFree(p as *const c_void);
        }
        result
    }
}

pub fn windows_dir() -> PathBuf {
    known_folder(&FOLDERID_Windows).unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

pub fn system32() -> PathBuf {
    known_folder(&FOLDERID_System).unwrap_or_else(|| windows_dir().join("System32"))
}

/// Nicht-sensibler Benutzerordner (Toast-Symbol etc.), für die Windows-Shell lesbar.
pub fn user_dir() -> PathBuf {
    let base = known_folder(&FOLDERID_LocalAppData).unwrap_or_else(std::env::temp_dir);
    let dir = base.join("PCGuardian");
    let _ = std::fs::create_dir_all(&dir);
    dir
}

/// Datenordner für manifest.json / whitelist.json / history.json.
///
/// Mit Adminrechten: `%ProgramData%\PCGuardian` mit geschützter DACL (nur SYSTEM und
/// Administratoren). Malware mit normalen Benutzerrechten kann so weder das Köder-Manifest
/// lesen (welche Dateien sind Fallen?) noch sich selbst auf die Whitelist schreiben.
pub fn data_dir(elevated: bool) -> PathBuf {
    if elevated {
        if let Some(pd) = known_folder(&FOLDERID_ProgramData) {
            let dir = pd.join("PCGuardian");
            if create_protected_dir(&dir) {
                return dir;
            }
        }
    }
    user_dir()
}

fn create_protected_dir(dir: &Path) -> bool {
    let sddl = wide("D:PAI(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)");
    unsafe {
        let mut sd: PSECURITY_DESCRIPTOR = std::ptr::null_mut();
        if ConvertStringSecurityDescriptorToSecurityDescriptorW(
            sddl.as_ptr(),
            SDDL_REVISION_1,
            &mut sd,
            std::ptr::null_mut(),
        ) == 0
        {
            return false;
        }
        let sa = SECURITY_ATTRIBUTES {
            nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
            lpSecurityDescriptor: sd,
            bInheritHandle: 0,
        };
        let wdir = wide_path(dir);
        if CreateDirectoryW(wdir.as_ptr(), &sa) == 0 && GetLastError() == ERROR_ALREADY_EXISTS {
            // Ordner existiert bereits (evtl. vorab angelegt): Schutz-DACL erneut erzwingen.
            let mut dacl: *mut ACL = std::ptr::null_mut();
            let (mut present, mut defaulted) = (0, 0);
            if GetSecurityDescriptorDacl(sd, &mut present, &mut dacl, &mut defaulted) != 0 {
                SetNamedSecurityInfoW(
                    wdir.as_ptr(),
                    SE_FILE_OBJECT,
                    DACL_SECURITY_INFORMATION | PROTECTED_DACL_SECURITY_INFORMATION,
                    std::ptr::null_mut(),
                    std::ptr::null_mut(),
                    dacl,
                    std::ptr::null(),
                );
            }
        }
        LocalFree(sd as HLOCAL);
    }
    dir.is_dir()
}

pub fn file_name_of(path: &str) -> String {
    path.rsplit(['\\', '/']).next().unwrap_or(path).to_string()
}

pub fn same_path(a: &str, b: &str) -> bool {
    a.to_lowercase() == b.to_lowercase()
}

// ---------------------------------------------------------------- Zufall & Hashes

pub fn random_bytes(buf: &mut [u8]) {
    unsafe {
        BCryptGenRandom(std::ptr::null_mut(), buf.as_mut_ptr(), buf.len() as u32, BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    }
}

/// SplitMix64, aus dem System-RNG geseedet – nur für Köder-Inhalte.
pub struct Rng(u64);

impl Default for Rng {
    fn default() -> Self {
        Rng::new()
    }
}

impl Rng {
    pub fn new() -> Rng {
        let mut b = [0u8; 8];
        random_bytes(&mut b);
        Rng(u64::from_le_bytes(b) ^ now_ft())
    }
    pub fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }
    pub fn below(&mut self, n: u64) -> u64 {
        self.next_u64() % n.max(1)
    }
    /// Gleichverteilte Zahl in [lo, hi].
    pub fn range(&mut self, lo: u64, hi: u64) -> u64 {
        lo + self.below(hi.saturating_sub(lo) + 1)
    }
    pub fn pick<'a, T>(&mut self, items: &'a [T]) -> &'a T {
        &items[self.below(items.len() as u64) as usize]
    }
    pub fn chance(&mut self, percent: u64) -> bool {
        self.below(100) < percent
    }
    pub fn digits(&mut self, n: usize) -> String {
        (0..n).map(|_| char::from(b'0' + self.below(10) as u8)).collect()
    }
    pub fn from_charset(&mut self, charset: &[u8], n: usize) -> String {
        (0..n).map(|_| *self.pick(charset) as char).collect()
    }
}

pub fn hex(bytes: &[u8]) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn sha256_hex(data: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    hex(&Sha256::digest(data))
}

pub fn sha256_file(path: &Path) -> Option<String> {
    use sha2::{Digest, Sha256};
    use std::io::Read;
    let mut f = std::fs::File::open(path).ok()?;
    let mut hasher = Sha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = f.read(&mut buf).ok()?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Some(hex(&hasher.finalize()))
}

// ---------------------------------------------------------------- Prozesse & Dialoge

/// Startet ein Systemprogramm ohne Konsolenfenster. `args` wird unverändert übergeben
/// (netsh/schtasks erwarten eigene Quoting-Regeln wie `program="C:\a b\x.exe"`).
pub fn run_hidden(program: &Path, args: &str) -> std::io::Result<(i32, String)> {
    let out = Command::new(program)
        .raw_arg(args)
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .output()?;
    let mut text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.push_str(&String::from_utf8_lossy(&out.stderr));
    Ok((out.status.code().unwrap_or(-1), text.trim().to_string()))
}

/// `hwnd` ist ein Fenster-Handle (wird nicht dereferenziert).
#[allow(clippy::not_unsafe_ptr_arg_deref)]
pub fn message_box(hwnd: HWND, text: &str, caption: &str, style: u32) -> i32 {
    let t = wide(text);
    let c = wide(caption);
    unsafe { MessageBoxW(hwnd, t.as_ptr(), c.as_ptr(), style) }
}

pub fn xml_escape(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&apos;")
}
