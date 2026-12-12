//! Oplock-Gate: synchroner Abfangpunkt für Dateizugriffe – komplett im User-Mode.
//!
//! Wir halten auf jedem Köder ein exklusives Win7-Oplock (Read|Write|Handle-Caching).
//! Öffnet ein anderer Prozess die Datei mit Datenzugriff, muss NTFS das Oplock brechen
//! und blockiert dessen `NtCreateFile` im Kernel, bis wir den Bruch quittieren.
//! In diesem Fenster identifizieren und frieren wir den Prozess ein – erst danach
//! wird quittiert. Reine Attribut-Abfragen (Explorer, `GetFileAttributes`) brechen
//! das Oplock nicht und erzeugen daher keine Fehlalarme.
//!
//! Zusätzlich hält das Handle eine exklusive Byte-Range-Sperre über die ganze Datei:
//! Selbst wenn etwas schiefgeht, liefert `ReadFile` eines Fremdprozesses nur
//! `ERROR_LOCK_VIOLATION` – der Inhalt bleibt geschützt (Defense in Depth).

use std::ffi::c_void;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use windows_sys::Wdk::Storage::FileSystem::{FileProcessIdsUsingFileInformation, NtQueryInformationFile};
use windows_sys::Win32::Foundation::{
    CloseHandle, ERROR_FILE_NOT_FOUND, ERROR_IO_PENDING, ERROR_PATH_NOT_FOUND, GENERIC_READ, GetLastError, HANDLE,
    INVALID_HANDLE_VALUE,
};
use windows_sys::Win32::Storage::FileSystem::{
    BY_HANDLE_FILE_INFORMATION, CreateFileW, FILE_FLAG_OVERLAPPED, FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE,
    FILE_SHARE_READ, FILE_SHARE_WRITE, FILE_STANDARD_INFO, FileStandardInfo, GetFileInformationByHandle,
    GetFileInformationByHandleEx, LOCKFILE_EXCLUSIVE_LOCK, LOCKFILE_FAIL_IMMEDIATELY, LockFileEx, OPEN_EXISTING,
    SetFileCompletionNotificationModes, UnlockFileEx,
};
use windows_sys::Win32::System::IO::{CancelIoEx, DeviceIoControl, GetOverlappedResult, IO_STATUS_BLOCK, OVERLAPPED};
use windows_sys::Win32::System::Ioctl::{
    FSCTL_REQUEST_OPLOCK, OPLOCK_LEVEL_CACHE_HANDLE, OPLOCK_LEVEL_CACHE_READ, OPLOCK_LEVEL_CACHE_WRITE,
    REQUEST_OPLOCK_CURRENT_VERSION, REQUEST_OPLOCK_INPUT_BUFFER, REQUEST_OPLOCK_INPUT_FLAG_ACK,
    REQUEST_OPLOCK_INPUT_FLAG_REQUEST, REQUEST_OPLOCK_OUTPUT_BUFFER, REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED,
};
use windows_sys::Win32::System::Threading::{CreateEventW, ResetEvent};

use crate::util::wide_path;

const FILE_SKIP_COMPLETION_PORT_ON_SUCCESS: u8 = 0x1;
const FILE_SKIP_SET_EVENT_ON_HANDLE: u8 = 0x2;

pub enum ArmResult {
    Armed,
    /// Ein anderes Handle ist offen – exklusives Oplock (noch) nicht möglich.
    NotGranted,
    Missing,
    Error,
}

#[derive(PartialEq, Eq)]
pub enum PathState {
    Same,
    Missing,
    Replaced,
}

pub struct Gate {
    path: PathBuf,
    handle: HANDLE,
    /// Manual-Reset-Event, wird beim Oplock-Bruch signalisiert.
    event: HANDLE,
    /// Hilfs-Event für synchrone Operationen (Quittung, Sperre).
    aux_event: HANDLE,
    ov: Box<OVERLAPPED>,
    input: Box<REQUEST_OPLOCK_INPUT_BUFFER>,
    output: Box<REQUEST_OPLOCK_OUTPUT_BUFFER>,
    pending: bool,
    locked: bool,
    ack_required: bool,
}

// Die Handles gehören exklusiv diesem Objekt; Kernel-Handles sind threadsicher.
unsafe impl Send for Gate {}

fn oplock_input(level: u32, flags: u32) -> REQUEST_OPLOCK_INPUT_BUFFER {
    REQUEST_OPLOCK_INPUT_BUFFER {
        StructureVersion: REQUEST_OPLOCK_CURRENT_VERSION as u16,
        StructureLength: std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u16,
        RequestedOplockLevel: level,
        Flags: flags,
    }
}

fn oplock_output() -> REQUEST_OPLOCK_OUTPUT_BUFFER {
    let mut out: REQUEST_OPLOCK_OUTPUT_BUFFER = unsafe { std::mem::zeroed() };
    out.StructureVersion = REQUEST_OPLOCK_CURRENT_VERSION as u16;
    out.StructureLength = std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u16;
    out
}

impl Gate {
    pub fn new(path: &Path) -> Gate {
        let (event, aux_event) = unsafe {
            (
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
                CreateEventW(std::ptr::null(), 1, 0, std::ptr::null()),
            )
        };
        Gate {
            path: path.to_path_buf(),
            handle: INVALID_HANDLE_VALUE,
            event,
            aux_event,
            ov: Box::new(unsafe { std::mem::zeroed() }),
            input: Box::new(oplock_input(0, 0)),
            output: Box::new(oplock_output()),
            pending: false,
            locked: false,
            ack_required: false,
        }
    }

    pub fn event(&self) -> HANDLE {
        self.event
    }
    pub fn is_open(&self) -> bool {
        self.handle != INVALID_HANDLE_VALUE
    }
    pub fn is_locked(&self) -> bool {
        self.locked
    }

    fn open(&mut self) -> Result<(), u32> {
        if self.is_open() {
            return Ok(());
        }
        let w = wide_path(&self.path);
        let h = unsafe {
            CreateFileW(
                w.as_ptr(),
                GENERIC_READ,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                FILE_FLAG_OVERLAPPED,
                std::ptr::null_mut(),
            )
        };
        if h == INVALID_HANDLE_VALUE {
            return Err(unsafe { GetLastError() });
        }
        unsafe { SetFileCompletionNotificationModes(h, FILE_SKIP_COMPLETION_PORT_ON_SUCCESS | FILE_SKIP_SET_EVENT_ON_HANDLE) };
        self.handle = h;
        self.locked = false;
        Ok(())
    }

    /// Schließt das Handle (gibt Oplock und Sperre frei). Laufende Oplock-Anfragen werden
    /// vorher abgebrochen und abgewartet, damit der Kernel nie in freigegebenen Speicher schreibt.
    pub fn close(&mut self) {
        if !self.is_open() {
            return;
        }
        unsafe {
            if self.pending {
                CancelIoEx(self.handle, &*self.ov);
                let mut n = 0u32;
                GetOverlappedResult(self.handle, &*self.ov, &mut n, 1);
                self.pending = false;
            }
            CloseHandle(self.handle);
            ResetEvent(self.event);
        }
        self.handle = INVALID_HANDLE_VALUE;
        self.locked = false;
        self.ack_required = false;
    }

    /// Prüft, ob unter dem Pfad noch dieselbe Datei liegt wie hinter unserem Handle.
    pub fn path_state(&self) -> PathState {
        let w = wide_path(&self.path);
        unsafe {
            let probe = CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if probe == INVALID_HANDLE_VALUE {
                return PathState::Missing;
            }
            let mut a: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            let ok_a = GetFileInformationByHandle(probe, &mut a);
            CloseHandle(probe);
            if !self.is_open() {
                return PathState::Same;
            }
            let mut std_info: FILE_STANDARD_INFO = std::mem::zeroed();
            if GetFileInformationByHandleEx(
                self.handle,
                FileStandardInfo,
                &mut std_info as *mut _ as *mut c_void,
                std::mem::size_of::<FILE_STANDARD_INFO>() as u32,
            ) != 0
                && std_info.DeletePending != 0
            {
                return PathState::Replaced;
            }
            let mut b: BY_HANDLE_FILE_INFORMATION = std::mem::zeroed();
            if ok_a == 0 || GetFileInformationByHandle(self.handle, &mut b) == 0 {
                return PathState::Same;
            }
            if a.dwVolumeSerialNumber == b.dwVolumeSerialNumber
                && a.nFileIndexHigh == b.nFileIndexHigh
                && a.nFileIndexLow == b.nFileIndexLow
                && b.nNumberOfLinks > 0
            {
                PathState::Same
            } else {
                PathState::Replaced
            }
        }
    }

    /// Schaltet das Gate scharf: exklusives RWH-Oplock (asynchron) + Lesesperre.
    pub fn arm(&mut self) -> ArmResult {
        if self.pending {
            return ArmResult::Armed;
        }
        if self.is_open() {
            match self.path_state() {
                PathState::Same => {}
                PathState::Missing => {
                    self.close();
                    return ArmResult::Missing;
                }
                PathState::Replaced => self.close(),
            }
        }
        if let Err(code) = self.open() {
            return if code == ERROR_FILE_NOT_FOUND || code == ERROR_PATH_NOT_FOUND {
                ArmResult::Missing
            } else {
                ArmResult::Error
            };
        }
        unsafe {
            ResetEvent(self.event);
            *self.ov = std::mem::zeroed();
            self.ov.hEvent = self.event;
            *self.input = oplock_input(
                OPLOCK_LEVEL_CACHE_READ | OPLOCK_LEVEL_CACHE_WRITE | OPLOCK_LEVEL_CACHE_HANDLE,
                REQUEST_OPLOCK_INPUT_FLAG_REQUEST,
            );
            *self.output = oplock_output();
            let mut returned = 0u32;
            let ok = DeviceIoControl(
                self.handle,
                FSCTL_REQUEST_OPLOCK,
                &*self.input as *const _ as *const c_void,
                std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                &mut *self.output as *mut _ as *mut c_void,
                std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                &mut returned,
                &mut *self.ov,
            );
            let err = if ok != 0 { 0 } else { GetLastError() };
            if err == ERROR_IO_PENDING {
                self.pending = true;
                self.lock();
                ArmResult::Armed
            } else if ok != 0 {
                // Sofort abgeschlossen = sofort gebrochen; wie ein normaler Bruch behandeln lassen.
                self.pending = true;
                ArmResult::Armed
            } else {
                ArmResult::NotGranted
            }
        }
    }

    /// Liest das Ergebnis eines signalisierten Oplock-Bruchs.
    pub fn take_break(&mut self) -> Result<(), u32> {
        if !self.pending {
            return Err(0);
        }
        let mut n = 0u32;
        let ok = unsafe { GetOverlappedResult(self.handle, &*self.ov, &mut n, 0) };
        self.pending = false;
        unsafe { ResetEvent(self.event) };
        if ok == 0 {
            self.ack_required = false;
            return Err(unsafe { GetLastError() });
        }
        self.ack_required = self.output.Flags & REQUEST_OPLOCK_OUTPUT_FLAG_ACK_REQUIRED != 0;
        Ok(())
    }

    /// Quittiert den Bruch vollständig (Level 0) – erst jetzt läuft das `CreateFile` des Öffners weiter.
    pub fn ack(&mut self) {
        if !self.ack_required || !self.is_open() {
            return;
        }
        self.ack_required = false;
        let input = oplock_input(0, REQUEST_OPLOCK_INPUT_FLAG_ACK);
        let mut output = oplock_output();
        let ok = unsafe {
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ResetEvent(self.aux_event);
            ov.hEvent = self.aux_event;
            let mut returned = 0u32;
            let mut ok = DeviceIoControl(
                self.handle,
                FSCTL_REQUEST_OPLOCK,
                &input as *const _ as *const c_void,
                std::mem::size_of::<REQUEST_OPLOCK_INPUT_BUFFER>() as u32,
                &mut output as *mut _ as *mut c_void,
                std::mem::size_of::<REQUEST_OPLOCK_OUTPUT_BUFFER>() as u32,
                &mut returned,
                &mut ov,
            );
            if ok == 0 && GetLastError() == ERROR_IO_PENDING {
                ok = GetOverlappedResult(self.handle, &ov, &mut returned, 1);
            }
            ok != 0
        };
        if !ok {
            // Notfall: Handle schließen gibt das Oplock garantiert frei; Sperre neu setzen.
            let relock = self.locked;
            self.close();
            if relock && self.open().is_ok() {
                self.lock();
            }
        }
    }

    /// Exklusive Byte-Range-Sperre über die gesamte Datei.
    pub fn lock(&mut self) -> bool {
        if self.locked || !self.is_open() {
            return self.locked;
        }
        let ok = unsafe {
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ResetEvent(self.aux_event);
            ov.hEvent = self.aux_event;
            let mut ok = LockFileEx(
                self.handle,
                LOCKFILE_EXCLUSIVE_LOCK | LOCKFILE_FAIL_IMMEDIATELY,
                0,
                u32::MAX,
                u32::MAX,
                &mut ov,
            );
            if ok == 0 && GetLastError() == ERROR_IO_PENDING {
                let mut n = 0u32;
                ok = GetOverlappedResult(self.handle, &ov, &mut n, 1);
            }
            ok != 0
        };
        self.locked = ok;
        ok
    }

    pub fn unlock(&mut self) {
        if !self.locked || !self.is_open() {
            self.locked = false;
            return;
        }
        unsafe {
            let mut ov: OVERLAPPED = std::mem::zeroed();
            ResetEvent(self.aux_event);
            ov.hEvent = self.aux_event;
            if UnlockFileEx(self.handle, 0, u32::MAX, u32::MAX, &mut ov) == 0 && GetLastError() == ERROR_IO_PENDING {
                let mut n = 0u32;
                GetOverlappedResult(self.handle, &ov, &mut n, 1);
            }
        }
        self.locked = false;
    }

    /// Fallback ohne ETW: PIDs aller Prozesse mit offenem Handle auf die Datei.
    /// (Funktioniert nur über ein synchrones Handle – deshalb ein eigenes Attribut-Handle,
    /// das kein Oplock bricht.)
    pub fn handle_holders(&self) -> Vec<u32> {
        let w = wide_path(&self.path);
        let mut result = Vec::new();
        unsafe {
            let h = CreateFileW(
                w.as_ptr(),
                FILE_READ_ATTRIBUTES,
                FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                std::ptr::null(),
                OPEN_EXISTING,
                0,
                std::ptr::null_mut(),
            );
            if h == INVALID_HANDLE_VALUE {
                return result;
            }
            let mut buf = vec![0usize; 1024];
            let mut iosb: IO_STATUS_BLOCK = std::mem::zeroed();
            let status = NtQueryInformationFile(
                h,
                &mut iosb,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * std::mem::size_of::<usize>()) as u32,
                FileProcessIdsUsingFileInformation,
            );
            CloseHandle(h);
            if status >= 0 {
                let n = (buf[0] as u32 as usize).min(buf.len() - 1);
                result.extend(buf[1..=n].iter().map(|&p| p as u32));
            }
        }
        result
    }

    /// Sucht nach der Freigabe kurz aktiv nach fremden Handle-Inhabern.
    pub fn scan_holders(&self, window: Duration, ignore_pid: u32) -> Vec<u32> {
        let deadline = Instant::now() + window;
        let mut found: Vec<u32> = Vec::new();
        while Instant::now() < deadline {
            for pid in self.handle_holders() {
                if pid != ignore_pid && !found.contains(&pid) {
                    found.push(pid);
                }
            }
            if !found.is_empty() {
                break;
            }
            std::thread::yield_now();
        }
        found
    }
}

impl Drop for Gate {
    fn drop(&mut self) {
        self.close();
        unsafe {
            CloseHandle(self.event);
            CloseHandle(self.aux_event);
        }
    }
}
