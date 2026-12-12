//! Selbsttest der kompletten Abfangkette mit einer Test-Köderdatei in %TEMP%:
//! Oplock-Gate → Leser hängt in CreateFile → ETW liefert PID → Einfrieren → Quittung →
//! Prozess bleibt eingefroren → Inhalt wurde nie gelesen.
//! Läuft völlig unabhängig von der laufenden Überwachung (eigenes Gate, eigene ETW-Session).

use std::os::windows::process::CommandExt;
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::time::{Duration, Instant};

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE, WAIT_OBJECT_0};
use windows_sys::Win32::System::Threading::{CREATE_NO_WINDOW, CreateEventW, WaitForSingleObject};

use crate::engine::etw::{EtwSession, EtwShared, Matcher};
use crate::engine::gate::{ArmResult, Gate};
use crate::engine::process;
use crate::util::{self, FT_SECOND, now_ft};

pub struct Report {
    pub passed: bool,
    pub text: String,
}

struct Log {
    lines: Vec<String>,
    passed: bool,
}

impl Log {
    fn check(&mut self, ok: bool, good: impl Into<String>, bad: impl Into<String>) -> bool {
        if ok {
            self.lines.push(format!("✔  {}", good.into()));
        } else {
            self.passed = false;
            self.lines.push(format!("✘  {}", bad.into()));
        }
        ok
    }
    fn info(&mut self, s: impl Into<String>) {
        self.lines.push(format!("•  {}", s.into()));
    }
}

struct Cleanup {
    dir: std::path::PathBuf,
    signal: HANDLE,
}

impl Drop for Cleanup {
    fn drop(&mut self) {
        unsafe { CloseHandle(self.signal) };
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

pub fn run() -> Report {
    let mut log = Log { lines: Vec::new(), passed: true };
    run_steps(&mut log);
    let mut text = String::from("PC Guardian – Selbsttest der Abfangkette\n\n");
    text += &log.lines.join("\n");
    text += if log.passed { "\n\nErgebnis: BESTANDEN" } else { "\n\nErgebnis: FEHLGESCHLAGEN" };
    Report { passed: log.passed, text }
}

fn run_steps(log: &mut Log) {
    let elevated = util::is_elevated();
    let mut tag = [0u8; 6];
    util::random_bytes(&mut tag);
    let dir = std::env::temp_dir().join(format!("PCGuardian-Selbsttest-{}", util::hex(&tag)));
    let file = dir.join("selftest_passwords.txt");
    let secret = format!("PCG-SELFTEST-SECRET-{}", util::hex(&tag));
    let file_str = file.to_string_lossy().into_owned();
    let signal = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) };
    let _cleanup = Cleanup { dir: dir.clone(), signal };

    let prepared = std::fs::create_dir_all(&dir).is_ok() && std::fs::write(&file, &secret).is_ok();
    if !log.check(prepared, format!("Test-Köder angelegt: {file_str}"), format!("Test-Köder nicht anlegbar: {file_str}")) {
        return;
    }

    // ETW (nur mit Adminrechten möglich)
    let key: Arc<str> = Arc::from(file_str.to_lowercase());
    let etw_shared = EtwShared::new(signal);
    etw_shared.set_matchers(vec![Matcher::new(key.clone(), &file_str)]);
    let session = if elevated {
        match EtwSession::start("PCGuardian-SelfTest", etw_shared.clone()) {
            Ok(s) => {
                log.check(true, "ETW-Session (Microsoft-Windows-Kernel-File) gestartet", "");
                Some(s)
            }
            Err(e) => {
                log.check(false, "", format!("ETW-Session nicht startbar: {e}"));
                None
            }
        }
    } else {
        log.info("ETW übersprungen – ohne Administratorrechte keine Prozess-ID im Gate");
        None
    };

    // Gate scharf schalten
    let mut gate = Gate::new(Path::new(&file));
    let armed = matches!(gate.arm(), ArmResult::Armed);
    if !log.check(
        armed && gate.is_locked(),
        "Oplock-Gate scharf (RWH-Oplock + exklusive Lesesperre)",
        "Oplock-Gate konnte nicht scharf geschaltet werden",
    ) {
        return;
    }

    // Test-Leser: cmd.exe /c type <Datei>
    let child = Command::new(util::system32().join("cmd.exe"))
        .args(["/d", "/c", "type", &file_str])
        .creation_flags(CREATE_NO_WINDOW)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn();
    let mut child = match child {
        Ok(c) => c,
        Err(e) => {
            log.check(false, "", format!("Test-Leser nicht startbar: {e}"));
            return;
        }
    };
    let pid = child.id();
    log.info(format!("Test-Leser gestartet: cmd.exe /c type … (PID {pid})"));

    let t0 = Instant::now();
    let broke = unsafe { WaitForSingleObject(gate.event(), 5000) } == WAIT_OBJECT_0;
    let latency = t0.elapsed();
    let _ = gate.take_break();
    log.check(
        broke,
        format!("Zugriff abgefangen nach {} ms – Leser hängt im Kernel in CreateFile fest", latency.as_millis()),
        "Kein Oplock-Bruch innerhalb von 5 s",
    );

    if let Some(s) = &session {
        let t_etw = Instant::now();
        let now = now_ft();
        let mut hits = Vec::new();
        while hits.is_empty() && t_etw.elapsed() < Duration::from_secs(2) {
            s.flush();
            hits = etw_shared.take_hits_for(
                &key,
                now.saturating_sub(10 * FT_SECOND),
                now + 5 * FT_SECOND,
                Duration::from_millis(100),
            );
        }
        log.check(
            hits.iter().any(|h| h.pid == pid),
            format!(
                "ETW-Identifikation korrekt: PID {pid} (cmd.exe) nach {} ms – bevor ein Byte gelesen wurde",
                t_etw.elapsed().as_millis()
            ),
            format!("ETW lieferte nicht die PID des Lesers (Treffer: {:?})", hits.iter().map(|h| h.pid).collect::<Vec<_>>()),
        );
    }

    let handle = process::open_control(pid);
    let frozen = handle.as_ref().is_some_and(|h| process::suspend(h, pid));
    log.check(frozen, "Prozess eingefroren (NtSuspendProcess)", "Einfrieren fehlgeschlagen");

    gate.ack();
    std::thread::sleep(Duration::from_millis(500));
    log.check(
        matches!(child.try_wait(), Ok(None)),
        "Gate quittiert – Prozess bleibt eingefroren, kein ReadFile möglich",
        "Prozess lief nach der Quittung weiter",
    );

    match &handle {
        Some(h) => {
            process::terminate(h);
        }
        None => {
            let _ = child.kill();
        }
    }
    let output = child.wait_with_output().map(|o| o.stdout).unwrap_or_default();
    log.check(
        !String::from_utf8_lossy(&output).contains(&secret),
        "Inhalt geschützt: Test-Leser hat keine Daten erhalten",
        "Inhalt ist abgeflossen!",
    );
    drop(gate);
    drop(session);
}
