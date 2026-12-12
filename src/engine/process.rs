//! Prozess-Informationen und -Kontrolle: Pfad, Eltern, Hash, Einfrieren, Beenden.

use std::collections::HashMap;
use std::ffi::c_void;
use std::path::Path;
use std::sync::OnceLock;

use windows_sys::Wdk::System::Threading::{NtQueryInformationProcess, ProcessBasicInformation};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_ACCESS_DENIED, FILETIME, GetLastError, HANDLE, INVALID_HANDLE_VALUE, NTSTATUS, WAIT_OBJECT_0,
};
use windows_sys::Win32::System::Diagnostics::ToolHelp::{
    CreateToolhelp32Snapshot, PROCESSENTRY32W, Process32FirstW, Process32NextW, TH32CS_SNAPPROCESS, TH32CS_SNAPTHREAD,
    THREADENTRY32, Thread32First, Thread32Next,
};
use windows_sys::Win32::Storage::FileSystem::SYNCHRONIZE;
use windows_sys::Win32::System::LibraryLoader::{GetModuleHandleW, GetProcAddress};
use windows_sys::Win32::System::Threading::{
    GetProcessTimes, IsProcessCritical, OpenProcess, OpenThread, PROCESS_BASIC_INFORMATION, PROCESS_NAME_WIN32,
    PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SUSPEND_RESUME, PROCESS_TERMINATE, QueryFullProcessImageNameW,
    ResumeThread, SuspendThread, THREAD_SUSPEND_RESUME, TerminateProcess, WaitForSingleObject,
};

use crate::util::{file_name_of, from_wide, ft_u64, sha256_file, wide};

/// Besitzendes Kernel-Handle.
pub struct Handle(HANDLE);

unsafe impl Send for Handle {}

impl Handle {
    pub fn raw(&self) -> HANDLE {
        self.0
    }
}

impl Drop for Handle {
    fn drop(&mut self) {
        if !self.0.is_null() && self.0 != INVALID_HANDLE_VALUE {
            unsafe { CloseHandle(self.0) };
        }
    }
}

#[derive(Clone, Debug, Default)]
pub struct ProcInfo {
    pub pid: u32,
    pub name: String,
    pub path: Option<String>,
    pub create_time: u64,
    pub parent_pid: u32,
    pub parent_name: String,
    pub note: String,
}

pub enum QueryError {
    Gone,
    Denied,
}

fn open(pid: u32, access: u32) -> Option<Handle> {
    let h = unsafe { OpenProcess(access, 0, pid) };
    if h.is_null() { None } else { Some(Handle(h)) }
}

fn image_path(h: &Handle) -> Option<String> {
    let mut buf = vec![0u16; 32_768];
    let mut len = buf.len() as u32;
    let ok = unsafe { QueryFullProcessImageNameW(h.raw(), PROCESS_NAME_WIN32, buf.as_mut_ptr(), &mut len) };
    if ok == 0 { None } else { Some(String::from_utf16_lossy(&buf[..len as usize])) }
}

fn create_time(h: &Handle) -> u64 {
    let z = FILETIME { dwLowDateTime: 0, dwHighDateTime: 0 };
    let (mut c, mut e, mut k, mut u) = (z, z, z, z);
    if unsafe { GetProcessTimes(h.raw(), &mut c, &mut e, &mut k, &mut u) } == 0 {
        return 0;
    }
    ft_u64(&c)
}

fn parent_pid(h: &Handle) -> Option<u32> {
    let mut pbi: PROCESS_BASIC_INFORMATION = unsafe { std::mem::zeroed() };
    let mut len = 0u32;
    let status = unsafe {
        NtQueryInformationProcess(
            h.raw(),
            ProcessBasicInformation,
            &mut pbi as *mut _ as *mut c_void,
            std::mem::size_of::<PROCESS_BASIC_INFORMATION>() as u32,
            &mut len,
        )
    };
    if status < 0 { None } else { Some(pbi.InheritedFromUniqueProcessId as u32) }
}

/// Prozessname aus einem Toolhelp-Snapshot (wenn der Pfad nicht abfragbar ist).
pub fn snapshot_name(pid: u32) -> Option<String> {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
        if snap == INVALID_HANDLE_VALUE {
            return None;
        }
        let snap = Handle(snap);
        let mut e: PROCESSENTRY32W = std::mem::zeroed();
        e.dwSize = std::mem::size_of::<PROCESSENTRY32W>() as u32;
        let mut ok = Process32FirstW(snap.raw(), &mut e);
        while ok != 0 {
            if e.th32ProcessID == pid {
                return Some(from_wide(&e.szExeFile));
            }
            ok = Process32NextW(snap.raw(), &mut e);
        }
        None
    }
}

/// Sammelt alles, was der Alarm anzeigen soll (ohne Hash – der kommt nach dem Einfrieren).
pub fn query(pid: u32) -> Result<ProcInfo, QueryError> {
    let h = match open(pid, PROCESS_QUERY_LIMITED_INFORMATION) {
        Some(h) => h,
        None => {
            return Err(if unsafe { GetLastError() } == ERROR_ACCESS_DENIED { QueryError::Denied } else { QueryError::Gone });
        }
    };
    if has_exited(&h) {
        return Err(QueryError::Gone);
    }
    let path = image_path(&h);
    let created = create_time(&h);
    let name = path.as_deref().map(file_name_of).or_else(|| snapshot_name(pid)).unwrap_or_else(|| format!("PID {pid}"));
    let mut info = ProcInfo { pid, name, path, create_time: created, ..Default::default() };
    if let Some(ppid) = parent_pid(&h) {
        info.parent_pid = ppid;
        info.parent_name = match open(ppid, PROCESS_QUERY_LIMITED_INFORMATION) {
            // Eltern-PID kann wiederverwendet sein: nur gültig, wenn der Elternprozess älter ist.
            Some(ph) if create_time(&ph) <= created => {
                image_path(&ph).as_deref().map(file_name_of).or_else(|| snapshot_name(ppid)).unwrap_or_default()
            }
            Some(_) => "(beendet)".to_string(),
            None => snapshot_name(ppid).unwrap_or_else(|| "(beendet)".to_string()),
        };
    }
    Ok(info)
}

/// Handle mit allen Rechten für Einfrieren, Auftauen, Beenden und Exit-Überwachung.
pub fn open_control(pid: u32) -> Option<Handle> {
    open(pid, PROCESS_SUSPEND_RESUME | PROCESS_TERMINATE | PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE)
}

pub fn process_create_time(h: &Handle) -> u64 {
    create_time(h)
}

pub fn has_exited(h: &Handle) -> bool {
    unsafe { WaitForSingleObject(h.raw(), 0) == WAIT_OBJECT_0 }
}

pub fn is_critical(h: &Handle) -> bool {
    let mut critical = 0;
    unsafe { IsProcessCritical(h.raw(), &mut critical) != 0 && critical != 0 }
}

type NtProcFn = unsafe extern "system" fn(HANDLE) -> NTSTATUS;

fn ntdll_fn(name: &str) -> Option<NtProcFn> {
    unsafe {
        let module = GetModuleHandleW(wide("ntdll.dll").as_ptr());
        if module.is_null() {
            return None;
        }
        let cname: Vec<u8> = name.bytes().chain(std::iter::once(0)).collect();
        GetProcAddress(module, cname.as_ptr()).map(|f| std::mem::transmute::<_, NtProcFn>(f))
    }
}

fn nt_suspend() -> Option<NtProcFn> {
    static F: OnceLock<Option<NtProcFn>> = OnceLock::new();
    *F.get_or_init(|| ntdll_fn("NtSuspendProcess"))
}

fn nt_resume() -> Option<NtProcFn> {
    static F: OnceLock<Option<NtProcFn>> = OnceLock::new();
    *F.get_or_init(|| ntdll_fn("NtResumeProcess"))
}

/// Fallback: alle Threads einzeln anhalten/fortsetzen.
fn for_each_thread(pid: u32, suspend: bool) -> bool {
    unsafe {
        let snap = CreateToolhelp32Snapshot(TH32CS_SNAPTHREAD, 0);
        if snap == INVALID_HANDLE_VALUE {
            return false;
        }
        let snap = Handle(snap);
        let mut te: THREADENTRY32 = std::mem::zeroed();
        te.dwSize = std::mem::size_of::<THREADENTRY32>() as u32;
        let mut any = false;
        let mut ok = Thread32First(snap.raw(), &mut te);
        while ok != 0 {
            if te.th32OwnerProcessID == pid {
                let th = OpenThread(THREAD_SUSPEND_RESUME, 0, te.th32ThreadID);
                if !th.is_null() {
                    let r = if suspend { SuspendThread(th) } else { ResumeThread(th) };
                    any |= r != u32::MAX;
                    CloseHandle(th);
                }
            }
            ok = Thread32Next(snap.raw(), &mut te);
        }
        any
    }
}

/// Friert alle Threads des Prozesses ein (NtSuspendProcess). Ein Thread, der gerade im
/// Oplock-Gate in `NtCreateFile` hängt, wird spätestens beim Rücksprung in den User-Mode
/// angehalten – er kann also kein `ReadFile` mehr ausführen.
pub fn suspend(h: &Handle, pid: u32) -> bool {
    match nt_suspend() {
        Some(f) if unsafe { f(h.raw()) } >= 0 => true,
        _ => for_each_thread(pid, true),
    }
}

pub fn resume(h: &Handle, pid: u32) -> bool {
    match nt_resume() {
        Some(f) if unsafe { f(h.raw()) } >= 0 => true,
        _ => for_each_thread(pid, false),
    }
}

pub fn terminate(h: &Handle) -> bool {
    unsafe { TerminateProcess(h.raw(), 0xC0DE_0BAD) != 0 }
}

/// SHA-256-Cache: (Pfad) -> (Größe, Änderungszeit, Hash). Große .exe-Dateien werden so nur
/// einmal gehasht, bis sie sich ändern.
#[derive(Default)]
pub struct HashCache {
    map: HashMap<String, (u64, u64, String)>,
}

impl HashCache {
    pub fn sha256(&mut self, path: &str) -> Option<String> {
        let meta = std::fs::metadata(path).ok()?;
        let size = meta.len();
        let mtime = meta
            .modified()
            .ok()
            .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
            .map(|d| d.as_nanos() as u64)
            .unwrap_or(0);
        let key = path.to_lowercase();
        if let Some((s, m, h)) = self.map.get(&key) {
            if *s == size && *m == mtime {
                return Some(h.clone());
            }
        }
        let hash = sha256_file(Path::new(path))?;
        if self.map.len() > 256 {
            self.map.clear();
        }
        self.map.insert(key, (size, mtime, hash.clone()));
        Some(hash)
    }
}
