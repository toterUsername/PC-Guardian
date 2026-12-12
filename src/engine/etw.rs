//! ETW-Echtzeit-Session auf `Microsoft-Windows-Kernel-File` (Event 12 = Create).
//!
//! Liefert für jedes Öffnen einer Köder-Datei die PID/TID des Aufrufers. Das Create-Event
//! wird beim Absetzen des IRP geloggt – also *bevor* NTFS am Oplock-Gate blockiert. Während
//! der Öffner im Gate festhängt, erzwingen wir per `EVENT_TRACE_CONTROL_FLUSH` die Zustellung
//! und kennen so den Prozess, ohne dass er auch nur ein Byte lesen konnte.
//!
//! Der Callback läuft für *jedes* Datei-Öffnen im System und ist daher bewusst
//! allokationsfrei: nur der letzte Pfadbestandteil wird ASCII-case-insensitiv mit den
//! (wenigen) Köder-Namen verglichen.

use std::collections::VecDeque;
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{ERROR_ALREADY_EXISTS, HANDLE};
use windows_sys::Win32::System::Diagnostics::Etw::{
    CONTROLTRACE_HANDLE, CloseTrace, ControlTraceW, EVENT_CONTROL_CODE_ENABLE_PROVIDER, EVENT_HEADER_FLAG_32_BIT_HEADER,
    EVENT_RECORD, EVENT_TRACE_CONTROL_FLUSH, EVENT_TRACE_CONTROL_STOP, EVENT_TRACE_LOGFILEW, EVENT_TRACE_PROPERTIES,
    EVENT_TRACE_REAL_TIME_MODE, EnableTraceEx2, OpenTraceW, PROCESS_TRACE_MODE_EVENT_RECORD,
    PROCESS_TRACE_MODE_REAL_TIME, PROCESSTRACE_HANDLE, ProcessTrace, StartTraceW, WNODE_FLAG_TRACED_GUID,
};
use windows_sys::Win32::System::Threading::SetEvent;
use windows_sys::core::GUID;

use crate::util::{FT_MS, wide};

/// Microsoft-Windows-Kernel-File {EDD08927-9CC4-4E65-B970-C2560FB5C289}
pub const KERNEL_FILE_GUID: GUID = GUID {
    data1: 0xEDD0_8927,
    data2: 0x9CC4,
    data3: 0x4E65,
    data4: [0xB9, 0x70, 0xC2, 0x56, 0x0F, 0xB5, 0xC2, 0x89],
};
const KEYWORD_CREATE: u64 = 0x80;
const EVENT_ID_CREATE: u16 = 12;
const TRACE_LEVEL_VERBOSE: u8 = 5;
const INVALID_PROCESSTRACE_HANDLE: u64 = u64::MAX;
const RING_CAPACITY: usize = 512;

/// Ein zu überwachender Köder (Kleinbuchstaben, UTF-16).
pub struct Matcher {
    pub key: Arc<str>,
    name: Vec<u16>,
    suffix: Vec<u16>,
}

impl Matcher {
    /// `path` = DOS-Pfad wie `C:\Users\x\Desktop\passwords.txt`.
    pub fn new(key: Arc<str>, path: &str) -> Matcher {
        let lower: Vec<u16> = path.to_lowercase().encode_utf16().collect();
        // Laufwerksbuchstaben abschneiden: ETW liefert \Device\HarddiskVolumeN\...
        let suffix = if lower.len() > 2 && lower[1] == b':' as u16 { lower[2..].to_vec() } else { lower.clone() };
        let name_start = lower.iter().rposition(|&c| c == b'\\' as u16).map(|p| p + 1).unwrap_or(0);
        Matcher { key, name: lower[name_start..].to_vec(), suffix }
    }
}

#[derive(Clone, Debug)]
pub struct Hit {
    pub key: Arc<str>,
    /// true = kompletter Pfad stimmt; false = nur der Dateiname (z. B. relativer Open)
    pub exact: bool,
    pub pid: u32,
    /// FILETIME (UTC)
    pub ts: u64,
    consumed: bool,
}

pub struct EtwShared {
    matchers: RwLock<Vec<Matcher>>,
    ring: Mutex<VecDeque<Hit>>,
    cv: Condvar,
    signal: usize,
    self_pid: u32,
    pub events_seen: AtomicU64,
    pub hits_seen: AtomicU64,
}

impl EtwShared {
    /// `signal`: Auto-Reset-Event, das bei jedem Treffer gesetzt wird (weckt den Monitor).
    pub fn new(signal: HANDLE) -> Arc<EtwShared> {
        Arc::new(EtwShared {
            matchers: RwLock::new(Vec::new()),
            ring: Mutex::new(VecDeque::with_capacity(RING_CAPACITY)),
            cv: Condvar::new(),
            signal: signal as usize,
            self_pid: std::process::id(),
            events_seen: AtomicU64::new(0),
            hits_seen: AtomicU64::new(0),
        })
    }

    pub fn set_matchers(&self, m: Vec<Matcher>) {
        *self.matchers.write().unwrap_or_else(|e| e.into_inner()) = m;
        self.ring.lock().unwrap_or_else(|e| e.into_inner()).clear();
    }

    fn push(&self, hit: Hit) {
        {
            let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
            if ring.len() >= RING_CAPACITY {
                ring.pop_front();
            }
            ring.push_back(hit);
        }
        self.hits_seen.fetch_add(1, Ordering::Relaxed);
        self.cv.notify_all();
        unsafe { SetEvent(self.signal as HANDLE) };
    }

    /// Wartet auf Treffer für `key` im Zeitfenster [from, to] (FILETIME) und markiert sie als verbraucht.
    pub fn take_hits_for(&self, key: &str, from: u64, to: u64, timeout: Duration) -> Vec<Hit> {
        let deadline = Instant::now() + timeout;
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            let mut found = Vec::new();
            for h in ring.iter_mut() {
                if !h.consumed && &*h.key == key && h.ts >= from && h.ts <= to {
                    h.consumed = true;
                    found.push(h.clone());
                }
            }
            if !found.is_empty() {
                return found;
            }
            let now = Instant::now();
            if now >= deadline {
                return found;
            }
            ring = self.cv.wait_timeout(ring, deadline - now).unwrap_or_else(|e| e.into_inner()).0;
        }
    }

    /// Alle noch nicht verbrauchten Treffer mit Zeitstempel <= cutoff (für den asynchronen Pfad).
    pub fn take_ready(&self, cutoff: u64) -> Vec<Hit> {
        let mut ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        let mut out = Vec::new();
        for h in ring.iter_mut() {
            if !h.consumed && h.ts <= cutoff {
                h.consumed = true;
                out.push(h.clone());
            }
        }
        let horizon = cutoff.saturating_sub(10_000 * FT_MS);
        ring.retain(|h| !(h.consumed && h.ts < horizon));
        out
    }

    pub fn oldest_pending(&self) -> Option<u64> {
        let ring = self.ring.lock().unwrap_or_else(|e| e.into_inner());
        ring.iter().filter(|h| !h.consumed).map(|h| h.ts).min()
    }

    /// Hot Path: läuft für jedes Datei-Create im System.
    fn on_create(&self, pid: u32, ts: u64, name: &[u8]) {
        let len = name.len() / 2;
        let at = |i: usize| u16::from_le_bytes([name[2 * i], name[2 * i + 1]]);
        let mut end = 0;
        while end < len && at(end) != 0 {
            end += 1;
        }
        if end == 0 {
            return;
        }
        let mut start = end;
        while start > 0 && at(start - 1) != b'\\' as u16 {
            start -= 1;
        }
        let file_len = end - start;
        let fold = |c: u16| -> u16 {
            match c {
                0x41..=0x5A => c + 0x20,
                0xC0..=0xDE if c != 0xD7 => c + 0x20,
                _ => c,
            }
        };
        let matchers = self.matchers.read().unwrap_or_else(|e| e.into_inner());
        for m in matchers.iter() {
            if m.name.len() != file_len || !(0..file_len).all(|i| fold(at(start + i)) == m.name[i]) {
                continue;
            }
            let exact = end >= m.suffix.len() && {
                let off = end - m.suffix.len();
                (0..m.suffix.len()).all(|i| fold(at(off + i)) == m.suffix[i])
            };
            let key = m.key.clone();
            drop(matchers);
            self.push(Hit { key, exact, pid, ts, consumed: false });
            return;
        }
    }
}

unsafe extern "system" fn event_callback(record: *mut EVENT_RECORD) {
    unsafe {
        let rec = &*record;
        if rec.UserContext.is_null() {
            return;
        }
        let shared = &*(rec.UserContext as *const EtwShared);
        let hdr = &rec.EventHeader;
        if hdr.EventDescriptor.Id != EVENT_ID_CREATE || !guid_eq(&hdr.ProviderId, &KERNEL_FILE_GUID) {
            return;
        }
        shared.events_seen.fetch_add(1, Ordering::Relaxed);
        if hdr.ProcessId == shared.self_pid || rec.UserData.is_null() {
            return;
        }
        let data = std::slice::from_raw_parts(rec.UserData as *const u8, rec.UserDataLength as usize);
        let ptr = if hdr.Flags as u32 & EVENT_HEADER_FLAG_32_BIT_HEADER != 0 { 4 } else { 8 };
        if let Some(name) = create_event_filename(hdr.EventDescriptor.Version, ptr, data) {
            shared.on_create(hdr.ProcessId, hdr.TimeStamp as u64, name);
        }
    }
}

/// FileName-Feld (UTF-16LE, nullterminiert) aus den Nutzdaten des Kernel-File-Create-Events.
/// v0: Irp, ThreadId(ptr), FileObject, CreateOptions, CreateAttributes, ShareAccess, FileName
/// v1: Irp, FileObject, IssuingThreadId(u32), CreateOptions, CreateAttributes, ShareAccess, FileName
fn create_event_filename(version: u8, ptr_size: usize, data: &[u8]) -> Option<&[u8]> {
    let fixed = if version == 0 { 3 * ptr_size + 12 } else { 2 * ptr_size + 16 };
    if data.len() <= fixed + 2 { None } else { Some(&data[fixed..]) }
}

fn guid_eq(a: &GUID, b: &GUID) -> bool {
    a.data1 == b.data1 && a.data2 == b.data2 && a.data3 == b.data3 && a.data4 == b.data4
}

/// Puffer für EVENT_TRACE_PROPERTIES + Session-Name (8-Byte-ausgerichtet).
struct Props {
    buf: Vec<u64>,
}

impl Props {
    fn new(session: &[u16]) -> Props {
        let base = std::mem::size_of::<EVENT_TRACE_PROPERTIES>();
        let bytes = base + session.len() * 2 + 64;
        let mut p = Props { buf: vec![0u64; bytes.div_ceil(8)] };
        let props = p.get();
        props.Wnode.BufferSize = bytes as u32;
        props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
        props.Wnode.ClientContext = 1; // QPC-Zeitstempel, werden beim Konsum in FILETIME umgerechnet
        props.LoggerNameOffset = base as u32;
        p
    }
    fn get(&mut self) -> &mut EVENT_TRACE_PROPERTIES {
        unsafe { &mut *(self.buf.as_mut_ptr() as *mut EVENT_TRACE_PROPERTIES) }
    }
}

pub struct EtwSession {
    name: Vec<u16>,
    control: CONTROLTRACE_HANDLE,
    trace: PROCESSTRACE_HANDLE,
    thread: Option<JoinHandle<()>>,
    _shared: Arc<EtwShared>,
}

unsafe impl Send for EtwSession {}

impl EtwSession {
    pub fn start(session_name: &str, shared: Arc<EtwShared>) -> Result<EtwSession, String> {
        let name = wide(session_name);
        let mut control = CONTROLTRACE_HANDLE { Value: 0 };
        unsafe {
            let mut status = 0u32;
            for attempt in 0..2 {
                let mut props = Props::new(&name);
                let p = props.get();
                p.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
                p.BufferSize = 64; // KB
                p.MinimumBuffers = 4;
                p.MaximumBuffers = 32;
                p.FlushTimer = 1; // Sekunde – plus gezieltes Flush beim Oplock-Bruch
                status = StartTraceW(&mut control, name.as_ptr(), p);
                if status == ERROR_ALREADY_EXISTS && attempt == 0 {
                    // verwaiste Session (z. B. nach Absturz) beenden und neu starten
                    let mut stop = Props::new(&name);
                    ControlTraceW(CONTROLTRACE_HANDLE { Value: 0 }, name.as_ptr(), stop.get(), EVENT_TRACE_CONTROL_STOP);
                    continue;
                }
                break;
            }
            if status != 0 {
                return Err(match status {
                    5 => "Zugriff verweigert – Administratorrechte erforderlich".to_string(),
                    s => format!("StartTrace fehlgeschlagen (Fehler {s})"),
                });
            }

            let status = EnableTraceEx2(
                control,
                &KERNEL_FILE_GUID,
                EVENT_CONTROL_CODE_ENABLE_PROVIDER,
                TRACE_LEVEL_VERBOSE,
                KEYWORD_CREATE,
                0,
                0,
                std::ptr::null(),
            );
            if status != 0 {
                let mut stop = Props::new(&name);
                ControlTraceW(control, std::ptr::null(), stop.get(), EVENT_TRACE_CONTROL_STOP);
                return Err(match status {
                    5 => "Kernel-Provider verweigert – Administratorrechte erforderlich".to_string(),
                    s => format!("EnableTraceEx2 fehlgeschlagen (Fehler {s})"),
                });
            }

            let mut logfile: EVENT_TRACE_LOGFILEW = std::mem::zeroed();
            let mut name_buf = name.clone();
            logfile.LoggerName = name_buf.as_mut_ptr();
            logfile.Anonymous1.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
            logfile.Anonymous2.EventRecordCallback = Some(event_callback);
            logfile.Context = Arc::as_ptr(&shared) as *mut c_void;
            let trace = OpenTraceW(&mut logfile);
            if trace.Value == INVALID_PROCESSTRACE_HANDLE {
                let mut stop = Props::new(&name);
                ControlTraceW(control, std::ptr::null(), stop.get(), EVENT_TRACE_CONTROL_STOP);
                return Err("OpenTrace fehlgeschlagen".to_string());
            }

            let thread_trace = trace;
            let thread = std::thread::Builder::new()
                .name("etw-consumer".into())
                .stack_size(256 * 1024)
                .spawn(move || {
                    let handles = [thread_trace];
                    ProcessTrace(handles.as_ptr(), 1, std::ptr::null(), std::ptr::null());
                })
                .map_err(|e| e.to_string())?;

            Ok(EtwSession { name, control, trace, thread: Some(thread), _shared: shared })
        }
    }

    /// Erzwingt die sofortige Zustellung gepufferter Events an den Echtzeit-Consumer.
    ///
    /// Gemessen (Windows 11): Ein einzelnes `EVENT_TRACE_CONTROL_FLUSH` versiegelt nur die
    /// aktuellen Puffer – zugestellt wird erst mit dem nächsten Sekundentakt (~1 s Latenz).
    /// Ein zweiter Flush direkt danach stellt sie sofort zu (~0 ms).
    pub fn flush(&self) {
        for _ in 0..2 {
            let mut props = Props::new(&self.name);
            unsafe {
                ControlTraceW(self.control, std::ptr::null(), props.get(), EVENT_TRACE_CONTROL_FLUSH);
            }
        }
    }

    fn stop_inner(&mut self) {
        if let Some(t) = self.thread.take() {
            let mut props = Props::new(&self.name);
            unsafe {
                ControlTraceW(self.control, std::ptr::null(), props.get(), EVENT_TRACE_CONTROL_STOP);
                CloseTrace(self.trace);
            }
            let _ = t.join();
        }
    }
}

impl Drop for EtwSession {
    fn drop(&mut self) {
        self.stop_inner();
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const BAIT: &str = r"C:\Users\x\Desktop\passwords.txt";

    /// Nutzdaten exakt wie Event 12 v1 auf x64 (Irp, FileObject, IssuingThreadId, 3x u32, FileName).
    fn payload_v1(name: &str) -> Vec<u8> {
        let mut d = vec![0u8; 8 + 8 + 4 + 4 + 4 + 4];
        d.extend(name.encode_utf16().flat_map(|c| c.to_le_bytes()));
        d.extend([0, 0]);
        d
    }

    fn payload_v0(name: &str) -> Vec<u8> {
        let mut d = vec![0u8; 8 + 8 + 8 + 4 + 4 + 4];
        d.extend(name.encode_utf16().flat_map(|c| c.to_le_bytes()));
        d.extend([0, 0]);
        d
    }

    fn shared() -> Arc<EtwShared> {
        let s = EtwShared::new(std::ptr::null_mut());
        s.set_matchers(vec![Matcher::new(Arc::from(BAIT.to_lowercase()), BAIT)]);
        s
    }

    fn feed(s: &EtwShared, version: u8, data: &[u8], pid: u32) {
        let name = create_event_filename(version, 8, data).expect("Dateiname");
        s.on_create(pid, 1_000, name);
    }

    #[test]
    fn nt_device_path_matches_case_insensitive() {
        let s = shared();
        feed(&s, 1, &payload_v1(r"\Device\HarddiskVolume3\Users\X\DESKTOP\Passwords.TXT"), 4242);
        let hits = s.take_ready(u64::MAX);
        assert_eq!(hits.len(), 1);
        assert!(hits[0].exact);
        assert_eq!(hits[0].pid, 4242);
    }

    #[test]
    fn version0_layout_is_parsed() {
        let s = shared();
        feed(&s, 0, &payload_v0(r"\Device\HarddiskVolume3\Users\x\Desktop\passwords.txt"), 7);
        assert_eq!(s.take_ready(u64::MAX).len(), 1);
    }

    #[test]
    fn same_name_elsewhere_is_only_a_weak_hit() {
        let s = shared();
        feed(&s, 1, &payload_v1(r"\Device\HarddiskVolume3\Users\x\Documents\passwords.txt"), 1);
        feed(&s, 1, &payload_v1("passwords.txt"), 2);
        let hits = s.take_ready(u64::MAX);
        assert_eq!(hits.len(), 2);
        assert!(hits.iter().all(|h| !h.exact));
    }

    #[test]
    fn unrelated_files_are_ignored() {
        let s = shared();
        for name in [
            r"\Device\HarddiskVolume3\Users\x\Desktop\passwords.txt.bak",
            r"\Device\HarddiskVolume3\Users\x\Desktop\old_passwords.txt",
            r"\Device\HarddiskVolume3\Windows\System32\kernel32.dll",
            "",
        ] {
            let data = payload_v1(name);
            if let Some(n) = create_event_filename(1, 8, &data) {
                s.on_create(1, 1_000, n);
            }
        }
        assert!(s.take_ready(u64::MAX).is_empty());
    }

    #[test]
    fn gate_window_lookup_consumes_hits() {
        let s = shared();
        feed(&s, 1, &payload_v1(r"\Device\HarddiskVolume3\Users\x\Desktop\passwords.txt"), 99);
        let key = BAIT.to_lowercase();
        let hits = s.take_hits_for(&key, 0, 2_000, Duration::from_millis(10));
        assert_eq!(hits.iter().map(|h| h.pid).collect::<Vec<_>>(), vec![99]);
        assert!(s.take_hits_for(&key, 0, 2_000, Duration::from_millis(10)).is_empty());
        assert!(s.take_ready(u64::MAX).is_empty());
    }
}