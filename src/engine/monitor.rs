//! Monitor-Thread: verbindet Oplock-Gates, ETW, Prozesskontrolle und Firewall.
//!
//! Ablauf bei einem Zugriff auf einen scharfen Köder:
//!  1. Fremdprozess ruft `CreateFile` → NTFS bricht unser RWH-Oplock und *blockiert* ihn.
//!  2. Phase 1 (Öffner hängt im Kernel): ETW-Flush → PID → Schnellprüfung ohne Datei-I/O
//!     (System-Ausnahme, Sitzungsfreigabe) → alles andere wird sofort eingefroren.
//!  3. Phase 2: Oplock-Bruch quittieren – verdächtige Prozesse sind bereits eingefroren,
//!     die Lesesperre bleibt aktiv.
//!  4. Phase 3 (ohne Zeitdruck): Whitelist mit SHA-256 prüfen → freigeben oder Vorfall melden
//!     (Alarm, Firewall-Regel, SHA-256 im Hintergrund).
//!
//! Zwischen Bruch und Quittung findet bewusst keinerlei Datei-I/O statt (kein Hashing,
//! kein JSON, kein Log): Nichts darf den Öffner länger als nötig im Kernel festhalten.

use std::collections::{HashSet, VecDeque};
use std::path::Path;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, TryRecvError, channel};
use std::thread::JoinHandle;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_FAILED, WAIT_OBJECT_0, WAIT_TIMEOUT};
use windows_sys::Win32::System::Threading::{CreateEventW, INFINITE, WaitForMultipleObjects};

use super::etw::{EtwSession, EtwShared, Matcher};
use super::gate::{ArmResult, Gate};
use super::process::{self, Handle, HashCache, ProcInfo, QueryError};
use super::whitelist;
use super::{Command, Decision, ShutdownPolicy};
use crate::firewall::{self, FwOp};
use crate::honeyfiles;
use crate::model::{Detection, FirewallState, Incident, IncidentStatus, WhitelistEntry};
use crate::state::{BaitRuntime, BaitState, Shared, WM_APP_ALERT};
use crate::util::{self, FT_MS, FT_SECOND, file_name_of, now_ft};

const ETW_SESSION: &str = "PCGuardian-KernelFile";
const RETRY_MIN: Duration = Duration::from_millis(40);
const RETRY_MAX: Duration = Duration::from_secs(5);
/// Maximale Wartezeit auf das ETW-Create-Event, während der Öffner im Gate hängt.
const ETW_WAIT: Duration = Duration::from_millis(1500);
/// Karenzzeit, bevor ein ETW-Treffer asynchron (ohne Gate) bewertet wird.
const ASYNC_GRACE: u64 = 300 * FT_MS;
const MAX_WAIT_HANDLES: usize = 64;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum SlotState {
    Idle,
    Armed,
    Cooldown,
    Missing,
}

struct Slot {
    key: Arc<str>,
    path: String,
    gate: Gate,
    state: SlotState,
    retry_at: Instant,
    retry_delay: Duration,
    retries: u32,
    /// Seit wann der Köder nicht scharf ist (für den asynchronen ETW-Pfad).
    unarmed_since: Option<u64>,
    unarmed_log: VecDeque<(u64, u64)>,
    published: Option<BaitState>,
}

impl Slot {
    fn new(path: &str) -> Slot {
        Slot {
            key: Arc::from(path.to_lowercase()),
            path: path.to_string(),
            gate: Gate::new(Path::new(path)),
            state: SlotState::Cooldown,
            retry_at: Instant::now(),
            retry_delay: RETRY_MIN,
            retries: 0,
            unarmed_since: Some(now_ft()),
            unarmed_log: VecDeque::new(),
            published: None,
        }
    }

    fn mark_armed(&mut self, now: u64) {
        if let Some(start) = self.unarmed_since.take() {
            self.unarmed_log.push_back((start, now));
            if self.unarmed_log.len() > 32 {
                self.unarmed_log.pop_front();
            }
        }
    }

    fn mark_unarmed(&mut self, now: u64) {
        if self.unarmed_since.is_none() {
            self.unarmed_since = Some(now);
        }
    }

    fn was_unarmed_at(&self, ts: u64) -> bool {
        self.unarmed_since.is_some_and(|s| ts >= s) || self.unarmed_log.iter().any(|&(a, b)| ts >= a && ts <= b)
    }

    fn cooldown(&mut self, fast: bool) {
        self.state = SlotState::Cooldown;
        if fast {
            self.retry_delay = RETRY_MIN;
            self.retries = 0;
        }
        self.retry_at = Instant::now() + self.retry_delay;
    }
}

struct ActiveIncident {
    id: u64,
    pid: u32,
    created: u64,
    handle: Handle,
    slot_key: Arc<str>,
    exe_path: String,
    name: String,
    /// Wie oft wir eingefroren haben (bei übernommenen Vorfällen 2) – so oft wird aufgetaut.
    suspends: u32,
}

/// Ergebnis der Schnellprüfung in Phase 1 (ohne Datei-I/O).
enum Pre {
    Trusted,
    Gone,
    /// Bereits eingefroren (laufender Vorfall).
    Known,
    /// Nicht vorab vertrauenswürdig → einfrieren, danach genau prüfen.
    Check(ProcInfo),
}

/// Ein in Phase 1 eingefrorener (oder nicht einfrierbarer) Prozess.
struct Frozen {
    info: ProcInfo,
    handle: Option<Handle>,
    suspended: bool,
}

enum Target {
    Wake,
    Slot(usize),
    Etw,
    Process(u64),
}

/// Berechnet SHA-256 der .exe im Hintergrund und trägt ihn im Vorfall nach – so erscheint der
/// Alarm sofort, auch wenn der Virenscanner eine unbekannte Datei beim Lesen länger prüft.
fn spawn_hash_worker(shared: Arc<Shared>) -> (Sender<(u64, String)>, JoinHandle<()>) {
    let (tx, rx) = channel::<(u64, String)>();
    let handle = std::thread::Builder::new()
        .name("hash".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            for (id, path) in rx {
                let t0 = Instant::now();
                let hash = util::sha256_file(Path::new(&path));
                {
                    let mut st = shared.lock();
                    if let Some(inc) = st.history.find_mut(id) {
                        inc.hash_pending = false;
                        if let Some(h) = &hash {
                            inc.sha256 = h.clone();
                        }
                    }
                    shared.save_history(&st);
                }
                match hash {
                    Some(_) => shared.log(&format!("Vorfall #{id}: SHA-256 nach {} ms berechnet", t0.elapsed().as_millis())),
                    None => shared.log(&format!("Vorfall #{id}: SHA-256 von {path} nicht berechenbar")),
                }
                shared.refresh();
            }
        })
        .expect("Hash-Thread konnte nicht gestartet werden");
    (tx, handle)
}

pub struct Monitor {
    shared: Arc<Shared>,
    rx: Receiver<Command>,
    wake: HANDLE,
    etw_signal: HANDLE,
    etw_shared: Arc<EtwShared>,
    etw: Option<EtwSession>,
    etw_error: String,
    fw: Option<Sender<FwOp>>,
    fw_thread: Option<JoinHandle<()>>,
    hash_tx: Option<Sender<(u64, String)>>,
    hash_thread: Option<JoinHandle<()>>,
    slots: Vec<Slot>,
    active: Vec<ActiveIncident>,
    session_allowed: HashSet<(u32, u64)>,
    hashes: HashCache,
    paused: bool,
    elevated: bool,
    self_pid: u32,
}

impl Monitor {
    pub fn new(shared: Arc<Shared>, rx: Receiver<Command>, wake: HANDLE) -> Monitor {
        let etw_signal = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
        let (fw, fw_thread) = firewall::spawn_worker(shared.clone());
        let (hash_tx, hash_thread) = spawn_hash_worker(shared.clone());
        // Regeltabelle der System-Ausnahmen jetzt aufbauen – nicht erst im Gate-Fenster.
        let _ = whitelist::builtin_match("");
        Monitor {
            etw_shared: EtwShared::new(etw_signal),
            shared,
            rx,
            wake,
            etw_signal,
            etw: None,
            etw_error: String::new(),
            fw: Some(fw),
            fw_thread: Some(fw_thread),
            hash_tx: Some(hash_tx),
            hash_thread: Some(hash_thread),
            slots: Vec::new(),
            active: Vec::new(),
            session_allowed: HashSet::new(),
            hashes: HashCache::default(),
            paused: false,
            elevated: util::is_elevated(),
            self_pid: std::process::id(),
        }
    }

    pub fn run(mut self, generate_initial_baits: bool) {
        self.bootstrap(generate_initial_baits);
        loop {
            let mut handles: Vec<HANDLE> = Vec::with_capacity(MAX_WAIT_HANDLES);
            let mut targets: Vec<Target> = Vec::with_capacity(MAX_WAIT_HANDLES);
            handles.push(self.wake);
            targets.push(Target::Wake);
            for (i, s) in self.slots.iter().enumerate() {
                if s.state == SlotState::Armed && handles.len() < MAX_WAIT_HANDLES - 1 {
                    handles.push(s.gate.event());
                    targets.push(Target::Slot(i));
                }
            }
            if self.etw.is_some() {
                handles.push(self.etw_signal);
                targets.push(Target::Etw);
            }
            for a in &self.active {
                if handles.len() < MAX_WAIT_HANDLES {
                    handles.push(a.handle.raw());
                    targets.push(Target::Process(a.id));
                }
            }
            let timeout = self.next_timeout();
            let r = unsafe { WaitForMultipleObjects(handles.len() as u32, handles.as_ptr(), 0, timeout) };
            if r == WAIT_FAILED {
                std::thread::sleep(Duration::from_millis(50));
            } else if r != WAIT_TIMEOUT {
                match targets.get(r.wrapping_sub(WAIT_OBJECT_0) as usize) {
                    Some(Target::Wake) => {
                        if !self.drain_commands() {
                            return;
                        }
                    }
                    Some(Target::Slot(i)) => {
                        let i = *i;
                        self.on_break(i);
                    }
                    Some(Target::Process(id)) => {
                        let id = *id;
                        self.on_process_exit(id);
                    }
                    Some(Target::Etw) | None => {}
                }
            }
            self.service_slots();
            self.process_async_hits();
        }
    }

    // ------------------------------------------------------------------ Lebenszyklus

    fn bootstrap(&mut self, generate_initial_baits: bool) {
        {
            let mut st = self.shared.lock();
            st.engine.running = true;
            st.engine.elevated = self.elevated;
        }
        self.recover_incidents();
        if generate_initial_baits && self.shared.lock().manifest.baits.is_empty() {
            let report = honeyfiles::generate();
            let count = report.manifest.baits.len();
            {
                let mut st = self.shared.lock();
                st.manifest = report.manifest;
                self.shared.save_manifest(&st);
            }
            self.shared.log(&format!("Erster Start: {count} Köder angelegt"));
            self.shared.notice(format!("Erster Start: {count} Köder-Dateien ausgelegt und scharf geschaltet."), false);
        }
        self.rebuild_slots();
        self.start_etw();
        self.shared.log(&format!(
            "Engine gestartet – Adminrechte: {}, ETW: {}, Köder: {}",
            if self.elevated { "ja" } else { "nein" },
            if self.etw.is_some() { "aktiv".to_string() } else { format!("aus ({})", self.etw_error) },
            self.slots.len()
        ));
        self.publish(true);
    }

    /// Übernimmt eingefrorene Prozesse aus einer früheren Sitzung (z. B. nach "Beenden" mit
    /// "Prozesse eingefroren lassen") – geprüft über PID *und* Erstellungszeit.
    fn recover_incidents(&mut self) {
        let open: Vec<Incident> = {
            let st = self.shared.lock();
            st.history.incidents.iter().filter(|i| i.status == IncidentStatus::Active).cloned().collect()
        };
        for inc in open {
            let adopted = match process::open_control(inc.pid) {
                Some(h) if process::process_create_time(&h) == inc.process_created && !process::has_exited(&h) => {
                    process::suspend(&h, inc.pid);
                    self.active.push(ActiveIncident {
                        id: inc.id,
                        pid: inc.pid,
                        created: inc.process_created,
                        handle: h,
                        slot_key: Arc::from(inc.bait_path.to_lowercase()),
                        exe_path: inc.exe_path.clone(),
                        name: inc.name.clone(),
                        suspends: 2,
                    });
                    self.shared.log(&format!("Vorfall #{} übernommen: {} (PID {}) bleibt eingefroren", inc.id, inc.name, inc.pid));
                    true
                }
                _ => false,
            };
            if !adopted {
                self.finish_incident(inc.id, IncidentStatus::Abandoned);
            }
        }
    }

    fn start_etw(&mut self) {
        if self.etw.is_some() {
            return;
        }
        match EtwSession::start(ETW_SESSION, self.etw_shared.clone()) {
            Ok(session) => {
                self.etw = Some(session);
                self.etw_error.clear();
            }
            Err(e) => self.etw_error = e,
        }
    }

    fn stop_etw(&mut self) {
        self.etw = None;
    }

    fn rebuild_slots(&mut self) {
        for s in &mut self.slots {
            s.gate.close();
        }
        self.slots.clear();
        let paths: Vec<String> = self.shared.lock().manifest.baits.iter().map(|b| b.path.clone()).collect();
        let mut matchers = Vec::with_capacity(paths.len());
        for p in &paths {
            let slot = Slot::new(p);
            matchers.push(Matcher::new(slot.key.clone(), p));
            self.slots.push(slot);
        }
        self.etw_shared.set_matchers(matchers);
        if self.paused {
            for s in &mut self.slots {
                s.state = SlotState::Idle;
            }
        }
        self.publish(true);
    }

    fn shutdown(&mut self, policy: ShutdownPolicy) {
        for s in &mut self.slots {
            s.gate.close();
        }
        let active = std::mem::take(&mut self.active);
        for a in active {
            if policy == ShutdownPolicy::TerminateActive {
                process::terminate(&a.handle);
                self.finish_incident(a.id, IncidentStatus::Terminated);
            }
        }
        self.stop_etw();
        self.fw = None;
        self.hash_tx = None;
        if let Some(t) = self.fw_thread.take() {
            let _ = t.join();
        }
        if let Some(t) = self.hash_thread.take() {
            let _ = t.join();
        }
        self.shared.lock().engine.running = false;
        self.shared.log("Engine beendet");
    }

    fn drain_commands(&mut self) -> bool {
        loop {
            match self.rx.try_recv() {
                Ok(Command::Pause) => self.pause(),
                Ok(Command::Resume) => self.resume(),
                Ok(Command::Regenerate) => self.regenerate(),
                Ok(Command::RemoveAll) => self.remove_all(),
                Ok(Command::Decide(id, d)) => self.decide(id, d),
                Ok(Command::RemoveRule(id)) => self.remove_rule(id),
                Ok(Command::Shutdown(policy)) => {
                    self.shutdown(policy);
                    return false;
                }
                Err(TryRecvError::Empty) => return true,
                Err(TryRecvError::Disconnected) => {
                    self.shutdown(ShutdownPolicy::LeaveFrozen);
                    return false;
                }
            }
        }
    }

    fn next_timeout(&self) -> u32 {
        let mut ms: Option<u64> = None;
        let mut consider = |d: u64| ms = Some(ms.map_or(d, |m: u64| m.min(d)));
        let now = Instant::now();
        if !self.paused {
            for s in &self.slots {
                if s.state == SlotState::Cooldown {
                    consider(s.retry_at.saturating_duration_since(now).as_millis() as u64);
                }
            }
        }
        if self.etw.is_some() {
            if let Some(oldest) = self.etw_shared.oldest_pending() {
                let due = oldest + ASYNC_GRACE;
                let now_ft = now_ft();
                consider(if due > now_ft { (due - now_ft) / FT_MS + 1 } else { 0 });
            }
        }
        match ms {
            Some(v) => v.min(60_000) as u32,
            None => INFINITE,
        }
    }

    // ------------------------------------------------------------------ Köder scharf schalten

    fn service_slots(&mut self) {
        if self.paused {
            return;
        }
        let now = Instant::now();
        let mut changed = false;
        for s in &mut self.slots {
            if s.state != SlotState::Cooldown || s.retry_at > now {
                continue;
            }
            changed = true;
            match s.gate.arm() {
                ArmResult::Armed => {
                    s.state = SlotState::Armed;
                    s.retry_delay = RETRY_MIN;
                    s.retries = 0;
                    s.mark_armed(now_ft());
                }
                ArmResult::NotGranted => {
                    s.retries += 1;
                    s.retry_delay = (s.retry_delay * 2).min(RETRY_MAX);
                    s.retry_at = now + s.retry_delay;
                }
                ArmResult::Missing => {
                    s.gate.close();
                    s.state = SlotState::Missing;
                }
                ArmResult::Error => {
                    s.retries += 1;
                    s.retry_delay = RETRY_MAX;
                    s.retry_at = now + s.retry_delay;
                }
            }
        }
        if changed {
            self.publish(false);
        }
    }

    fn slot_view(&self, s: &Slot) -> (BaitState, &'static str) {
        if self.paused {
            return (BaitState::Paused, "Schutz pausiert");
        }
        match s.state {
            SlotState::Armed => (BaitState::Armed, "Oplock-Gate + Lesesperre aktiv"),
            SlotState::Missing => (BaitState::Missing, "Datei fehlt – bitte neu generieren"),
            SlotState::Cooldown if self.active.iter().any(|a| a.slot_key == s.key) => {
                (BaitState::InUse, "Von eingefrorenem Prozess geöffnet")
            }
            SlotState::Cooldown if s.retries >= 3 => (BaitState::InUse, "Ein anderer Prozess hält die Datei geöffnet"),
            _ => (BaitState::Pending, "Wird scharf geschaltet …"),
        }
    }

    /// Spiegelt den Köder-Status in den gemeinsamen Zustand (nur bei Änderungen).
    fn publish(&mut self, force: bool) {
        let views: Vec<(BaitState, &'static str)> = self.slots.iter().map(|s| self.slot_view(s)).collect();
        let mut changed = force;
        for (s, (state, _)) in self.slots.iter_mut().zip(views.iter()) {
            if s.published != Some(*state) {
                s.published = Some(*state);
                changed = true;
            }
        }
        if !changed {
            return;
        }
        let armed = views.iter().filter(|(s, _)| *s == BaitState::Armed).count();
        {
            let mut st = self.shared.lock();
            st.bait_runtime.clear();
            for (s, (state, detail)) in self.slots.iter().zip(views) {
                st.bait_runtime.insert(s.key.to_string(), BaitRuntime { state, detail: detail.to_string() });
            }
            st.engine.armed = armed;
            st.engine.total = self.slots.len();
            st.engine.paused = self.paused;
            st.engine.etw_active = self.etw.is_some();
            st.engine.etw_error = self.etw_error.clone();
        }
        self.shared.refresh();
    }

    // ------------------------------------------------------------------ Erkennung

    fn on_break(&mut self, i: usize) {
        let t0 = Instant::now();
        let t_break = now_ft();
        let result = self.slots[i].gate.take_break();
        self.slots[i].mark_unarmed(t_break);
        if result.is_err() {
            self.slots[i].cooldown(true);
            self.publish(false);
            return;
        }
        if self.paused {
            let s = &mut self.slots[i];
            s.gate.unlock();
            s.gate.ack();
            s.state = SlotState::Idle;
            return;
        }
        let key = self.slots[i].key.clone();
        let bait_path = self.slots[i].path.clone();

        // Phase 1 – der Öffner hängt in NtCreateFile: identifizieren und einfrieren.
        // Keine Datei-I/O in diesem Fenster (kein Hash, kein JSON, kein Log).
        let mut pids: Vec<(u32, u64)> = Vec::new();
        if let Some(etw) = &self.etw {
            // Doppel-Flush stellt das Create-Event sofort zu; zur Sicherheit alle 100 ms wiederholen.
            let deadline = Instant::now() + ETW_WAIT;
            let mut hits = Vec::new();
            while hits.is_empty() && Instant::now() < deadline {
                etw.flush();
                hits = self.etw_shared.take_hits_for(
                    &key,
                    t_break.saturating_sub(2 * FT_SECOND),
                    t_break + 2 * FT_SECOND,
                    Duration::from_millis(100),
                );
            }
            for h in hits {
                if h.pid != self.self_pid && !pids.iter().any(|(p, _)| *p == h.pid) {
                    pids.push((h.pid, h.ts));
                }
            }
        }
        let t_identified = t0.elapsed();
        let mut frozen: Vec<Frozen> = Vec::new();
        let mut known = false;
        for &(pid, ts) in &pids {
            match self.pre_evaluate(pid, ts) {
                Pre::Check(info) => frozen.push(self.freeze(info)),
                Pre::Known => known = true,
                Pre::Trusted | Pre::Gone => {}
            }
        }
        let t_frozen = t0.elapsed();

        if !pids.is_empty() {
            // Phase 2 – quittieren; Verdächtige sind eingefroren, die Lesesperre bleibt dann aktiv.
            let shield = known || !frozen.is_empty() || self.active.iter().any(|a| a.slot_key == key);
            if !shield {
                self.slots[i].gate.unlock();
            }
            self.slots[i].gate.ack();
            let t_acked = t0.elapsed();
            self.shared.log(&format!(
                "Gate {}: PID {:?} nach {} ms identifiziert, {} eingefroren nach {} ms, quittiert nach {} ms",
                file_name_of(&bait_path),
                pids.iter().map(|(p, _)| *p).collect::<Vec<_>>(),
                t_identified.as_millis(),
                frozen.iter().filter(|f| f.suspended).count(),
                t_frozen.as_millis(),
                t_acked.as_millis()
            ));
            // Phase 3 – ohne Zeitdruck: Whitelist (Pfad + SHA-256) prüfen, Vorfall melden.
            self.settle(frozen, &key, &bait_path, Detection::OplockGate);
        } else {
            // Keine ETW-Zuordnung: Inhalt bleibt gesperrt, Öffner freigeben und unter den
            // Handle-Inhabern suchen.
            self.slots[i].gate.ack();
            let holders = self.slots[i].gate.scan_holders(Duration::from_millis(250), self.self_pid);
            let now = now_ft();
            let mut frozen: Vec<Frozen> = Vec::new();
            let mut known = false;
            for &pid in &holders {
                match self.pre_evaluate(pid, now) {
                    Pre::Check(info) => frozen.push(self.freeze(info)),
                    Pre::Known => known = true,
                    Pre::Trusted | Pre::Gone => {}
                }
            }
            self.shared.log(&format!(
                "Gate {}: keine ETW-Zuordnung, Handle-Inhaber {:?}",
                file_name_of(&bait_path),
                holders
            ));
            if holders.is_empty() {
                self.shared.notice(
                    format!(
                        "Zugriff auf {} ohne Prozess-Zuordnung – Inhalt blieb durch die Lesesperre geschützt.",
                        file_name_of(&bait_path)
                    ),
                    true,
                );
            } else if frozen.is_empty() && !known && !self.active.iter().any(|a| a.slot_key == key) {
                self.slots[i].gate.unlock();
            }
            self.settle(frozen, &key, &bait_path, Detection::HandleScan);
        }
        self.slots[i].cooldown(true);
        self.publish(false);
    }

    /// Asynchroner Pfad: ETW-Treffer aus Zeitfenstern, in denen der Köder nicht scharf war.
    fn process_async_hits(&mut self) {
        if self.etw.is_none() {
            return;
        }
        let ready = self.etw_shared.take_ready(now_ft().saturating_sub(ASYNC_GRACE));
        if ready.is_empty() || self.paused {
            return;
        }
        for hit in ready {
            if !hit.exact || hit.pid == self.self_pid {
                continue;
            }
            let Some(i) = self.slots.iter().position(|s| s.key == hit.key) else { continue };
            if !self.slots[i].was_unarmed_at(hit.ts) {
                continue; // war scharf → Gate hat es behandelt (oder reiner Attribut-Zugriff)
            }
            if let Pre::Check(info) = self.pre_evaluate(hit.pid, hit.ts) {
                let frozen = self.freeze(info);
                let key = self.slots[i].key.clone();
                let path = self.slots[i].path.clone();
                self.slots[i].gate.lock();
                self.settle(vec![frozen], &key, &path, Detection::EtwAsync);
            }
        }
        self.publish(false);
    }

    /// Schnellprüfung für Phase 1 – nur Kernel-/Prozessobjekt-Abfragen, keine Datei-I/O.
    fn pre_evaluate(&self, pid: u32, ts: u64) -> Pre {
        if pid == self.self_pid || pid <= 4 {
            return Pre::Trusted; // Idle / System
        }
        let info = match process::query(pid) {
            Ok(info) => info,
            Err(QueryError::Gone) => return Pre::Gone,
            Err(QueryError::Denied) if self.elevated => return Pre::Trusted, // geschützter Systemprozess
            Err(QueryError::Denied) => ProcInfo {
                pid,
                name: process::snapshot_name(pid).unwrap_or_else(|| format!("PID {pid}")),
                note: "Kein Zugriff auf den Prozess – Administratorrechte fehlen".into(),
                ..Default::default()
            },
        };
        if info.create_time != 0 && info.create_time > ts.saturating_add(FT_SECOND) {
            return Pre::Gone; // PID wurde nach dem Zugriff neu vergeben
        }
        if self.session_allowed.contains(&(pid, info.create_time)) {
            return Pre::Trusted;
        }
        if self.active.iter().any(|a| a.pid == pid && a.created == info.create_time) {
            return Pre::Known;
        }
        if info.path.as_deref().is_some_and(|p| whitelist::builtin_match(p).is_some()) {
            return Pre::Trusted;
        }
        Pre::Check(info)
    }

    /// Friert den Prozess ein (kritische Systemprozesse ausgenommen).
    fn freeze(&self, mut info: ProcInfo) -> Frozen {
        let handle = process::open_control(info.pid);
        let mut suspended = false;
        match &handle {
            Some(h) if process::is_critical(h) => info.note = "Kritischer Systemprozess – wird nicht eingefroren".into(),
            Some(h) => {
                if process::suspend(h, info.pid) {
                    suspended = true;
                } else {
                    info.note = "Einfrieren fehlgeschlagen".into();
                }
            }
            None if info.note.is_empty() => info.note = "Prozess konnte nicht geöffnet werden".into(),
            None => {}
        }
        Frozen { info, handle, suspended }
    }

    /// Steht das Programm mit exakt diesem Pfad *und* SHA-256 auf der Whitelist?
    fn whitelisted(&mut self, info: &mut ProcInfo) -> bool {
        let Some(path) = info.path.clone() else { return false };
        let expected = {
            let st = self.shared.lock();
            st.whitelist.entries.iter().find(|e| util::same_path(&e.path, &path)).map(|e| e.sha256.clone())
        };
        let Some(expected) = expected else { return false };
        match self.hashes.sha256(&path) {
            Some(actual) if actual.eq_ignore_ascii_case(&expected) => true,
            Some(_) => {
                info.note = "Whitelist-Eintrag vorhanden, aber SHA-256 weicht ab – Datei wurde verändert!".into();
                false
            }
            None => {
                info.note = "Whitelist-Eintrag vorhanden, SHA-256 nicht berechenbar".into();
                false
            }
        }
    }

    /// Phase 3: eingefrorene Prozesse genau prüfen – Whitelist freigeben, Rest melden.
    fn settle(&mut self, frozen: Vec<Frozen>, key: &Arc<str>, bait_path: &str, detection: Detection) {
        let mut release: Vec<Frozen> = Vec::new();
        for mut f in frozen {
            if self.whitelisted(&mut f.info) {
                release.push(f);
            } else {
                self.raise_incident(f, key, bait_path, detection);
            }
        }
        if release.is_empty() {
            return;
        }
        // Erst Lesesperre lösen (sofern kein Verdächtiger mehr an diesem Köder hängt), dann auftauen.
        if !self.active.iter().any(|a| a.slot_key == *key) {
            if let Some(s) = self.slots.iter_mut().find(|s| s.key == *key) {
                s.gate.unlock();
            }
        }
        for f in release {
            if let (true, Some(h)) = (f.suspended, &f.handle) {
                process::resume(h, f.info.pid);
            }
            self.shared.log(&format!("{} (PID {}) steht auf der Whitelist – freigegeben", f.info.name, f.info.pid));
        }
    }

    fn raise_incident(&mut self, frozen: Frozen, key: &Arc<str>, bait_path: &str, detection: Detection) {
        let Frozen { info, handle, suspended } = frozen;
        let status = if suspended { IncidentStatus::Active } else { IncidentStatus::NotSuspendable };
        let exe_path = info.path.clone().unwrap_or_default();
        let firewall = if !exe_path.is_empty() && self.elevated && self.fw.is_some() {
            FirewallState::Pending
        } else {
            FirewallState::NotApplied
        };
        let hash_pending = !exe_path.is_empty() && self.hash_tx.is_some();
        let id = {
            let mut st = self.shared.lock();
            st.settings.next_incident_id += 1;
            let id = st.settings.next_incident_id;
            st.history.incidents.push(Incident {
                id,
                time: now_ft(),
                pid: info.pid,
                process_created: info.create_time,
                name: info.name.clone(),
                exe_path: exe_path.clone(),
                sha256: String::new(),
                hash_pending,
                parent_pid: info.parent_pid,
                parent_name: info.parent_name.clone(),
                bait_path: bait_path.to_string(),
                detection,
                suspended,
                firewall: firewall.clone(),
                status,
                decided: if status == IncidentStatus::Active { None } else { Some(now_ft()) },
                note: info.note.clone(),
            });
            st.history.trim();
            self.shared.save_settings(&st);
            self.shared.save_history(&st);
            id
        };
        if firewall == FirewallState::Pending {
            if let Some(fw) = &self.fw {
                let _ = fw.send(FwOp::Block { incident: id, exe: exe_path.clone() });
            }
        }
        if hash_pending {
            if let Some(tx) = &self.hash_tx {
                let _ = tx.send((id, exe_path.clone()));
            }
        }
        self.shared.log(&format!(
            "Vorfall #{id}: {} (PID {}) → {} – {} – {}",
            info.name,
            info.pid,
            file_name_of(bait_path),
            detection.label(),
            status.label()
        ));
        if let (IncidentStatus::Active, Some(h)) = (status, handle) {
            self.active.push(ActiveIncident {
                id,
                pid: info.pid,
                created: info.create_time,
                handle: h,
                slot_key: key.clone(),
                exe_path,
                name: info.name,
                suspends: 1,
            });
        }
        self.shared.post(WM_APP_ALERT, id as usize);
    }

    fn finish_incident(&self, id: u64, status: IncidentStatus) {
        {
            let mut st = self.shared.lock();
            if let Some(inc) = st.history.find_mut(id) {
                inc.status = status;
                inc.decided = Some(now_ft());
            }
            self.shared.save_history(&st);
        }
        self.shared.refresh();
    }

    fn on_process_exit(&mut self, id: u64) {
        if let Some(pos) = self.active.iter().position(|a| a.id == id) {
            let a = self.active.remove(pos);
            self.finish_incident(id, IncidentStatus::ProcessExited);
            self.shared.log(&format!("Vorfall #{id}: {} (PID {}) wurde extern beendet", a.name, a.pid));
            if let Some(s) = self.slots.iter_mut().find(|s| s.key == a.slot_key) {
                if s.state == SlotState::Cooldown {
                    s.cooldown(true);
                }
            }
            self.publish(false);
        }
    }

    // ------------------------------------------------------------------ Benutzerentscheidungen

    fn decide(&mut self, id: u64, decision: Decision) {
        let Some(pos) = self.active.iter().position(|a| a.id == id) else { return };
        let a = self.active.remove(pos);
        match decision {
            Decision::AllowOnce | Decision::Whitelist => {
                // Lesesperre lösen (sofern kein anderer eingefrorener Prozess an diesem Köder hängt),
                // *dann* auftauen – sonst scheitert das ReadFile des erlaubten Programms.
                if !self.active.iter().any(|x| x.slot_key == a.slot_key) {
                    if let Some(s) = self.slots.iter_mut().find(|s| s.key == a.slot_key) {
                        s.gate.unlock();
                    }
                }
                self.session_allowed.insert((a.pid, a.created));
                let mut whitelisted = false;
                if decision == Decision::Whitelist && !a.exe_path.is_empty() {
                    let known = self
                        .shared
                        .lock()
                        .history
                        .find(id)
                        .map(|i| i.sha256.clone())
                        .filter(|s| !s.is_empty());
                    let sha = known.or_else(|| self.hashes.sha256(&a.exe_path)).unwrap_or_default();
                    if !sha.is_empty() {
                        let mut st = self.shared.lock();
                        st.whitelist.entries.retain(|e| !util::same_path(&e.path, &a.exe_path));
                        st.whitelist.entries.push(WhitelistEntry {
                            name: a.name.clone(),
                            path: a.exe_path.clone(),
                            sha256: sha,
                            added: now_ft(),
                            source: format!("Vorfall #{id}"),
                        });
                        self.shared.save_whitelist(&st);
                        whitelisted = true;
                    }
                }
                for _ in 0..a.suspends {
                    process::resume(&a.handle, a.pid);
                }
                if !a.exe_path.is_empty() && self.elevated {
                    if let Some(fw) = &self.fw {
                        let _ = fw.send(FwOp::Unblock { incident: id, exe: a.exe_path.clone() });
                    }
                }
                let status = if whitelisted { IncidentStatus::Whitelisted } else { IncidentStatus::AllowedOnce };
                self.finish_incident(id, status);
                self.shared.log(&format!("Vorfall #{id}: {} (PID {}) – {}", a.name, a.pid, status.label()));
            }
            Decision::Terminate => {
                process::terminate(&a.handle);
                self.finish_incident(id, IncidentStatus::Terminated);
                self.shared.log(&format!("Vorfall #{id}: {} (PID {}) beendet, Firewall-Sperre bleibt", a.name, a.pid));
            }
        }
        if let Some(s) = self.slots.iter_mut().find(|s| s.key == a.slot_key) {
            if s.state == SlotState::Cooldown {
                s.cooldown(true);
            }
        }
        self.publish(false);
    }

    fn remove_rule(&mut self, id: u64) {
        let exe = self.shared.lock().history.find(id).map(|i| i.exe_path.clone()).unwrap_or_default();
        if !exe.is_empty() {
            if let Some(fw) = &self.fw {
                let _ = fw.send(FwOp::Unblock { incident: id, exe });
            }
        }
    }

    fn pause(&mut self) {
        if self.paused {
            return;
        }
        self.paused = true;
        let now = now_ft();
        for s in &mut self.slots {
            s.gate.close();
            s.state = SlotState::Idle;
            s.mark_unarmed(now);
        }
        self.stop_etw();
        self.shared.log("Schutz pausiert");
        self.publish(true);
    }

    fn resume(&mut self) {
        if !self.paused {
            return;
        }
        self.paused = false;
        self.start_etw();
        for s in &mut self.slots {
            s.cooldown(true);
        }
        self.shared.log("Schutz fortgesetzt");
        self.publish(true);
    }

    fn regenerate(&mut self) {
        for s in &mut self.slots {
            s.gate.close();
        }
        let old = self.shared.lock().manifest.clone();
        let removed = honeyfiles::remove(&old);
        let report = honeyfiles::generate();
        let count = report.manifest.baits.len();
        let mut messages = removed.messages;
        messages.extend(report.messages);
        {
            let mut st = self.shared.lock();
            let mut manifest = report.manifest;
            // nicht löschbare alte Köder bleiben überwacht
            for r in removed.remaining {
                if !manifest.baits.iter().any(|b| util::same_path(&b.path, &r.path)) {
                    manifest.baits.push(r);
                }
            }
            st.manifest = manifest;
            self.shared.save_manifest(&st);
        }
        self.rebuild_slots();
        self.shared.log(&format!("Köder neu generiert: {count} neu, Hinweise: {}", messages.len()));
        let text = if messages.is_empty() {
            format!("{count} neue Köder-Dateien ausgelegt und scharf geschaltet.")
        } else {
            format!("{count} neue Köder ausgelegt. {}", messages.join(" · "))
        };
        self.shared.notice(text, count == 0);
    }

    fn remove_all(&mut self) {
        for s in &mut self.slots {
            s.gate.close();
        }
        let old = self.shared.lock().manifest.clone();
        let removed = honeyfiles::remove(&old);
        let gone = old.baits.len() - removed.remaining.len();
        {
            let mut st = self.shared.lock();
            st.manifest.baits = removed.remaining;
            self.shared.save_manifest(&st);
        }
        self.rebuild_slots();
        self.shared.log(&format!("{gone} Köder entfernt"));
        let text = if removed.messages.is_empty() {
            format!("{gone} Köder-Dateien entfernt.")
        } else {
            format!("{gone} Köder entfernt. {}", removed.messages.join(" · "))
        };
        self.shared.notice(text, !removed.messages.is_empty());
    }
}

impl Drop for Monitor {
    fn drop(&mut self) {
        for s in &mut self.slots {
            s.gate.close();
        }
        self.etw = None;
        unsafe { CloseHandle(self.etw_signal) };
    }
}
