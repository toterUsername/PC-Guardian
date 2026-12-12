//! Ausgehende Firewall-Sperre per `netsh advfirewall`.
//!
//! Alle Firewall-Operationen laufen seriell in einem eigenen Worker-Thread: So kann eine
//! schnelle Benutzerentscheidung ("Erlauben") nie *vor* dem Anlegen der Regel ausgeführt
//! werden, und der Überwachungs-Thread wartet nie auf netsh.

use std::path::PathBuf;
use std::sync::Arc;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::thread::JoinHandle;

use crate::model::FirewallState;
use crate::state::Shared;
use crate::util::{file_name_of, run_hidden, sha256_hex, system32};

fn netsh() -> PathBuf {
    system32().join("netsh.exe")
}

/// Deterministischer Regelname pro .exe-Pfad.
pub fn rule_name(exe_path: &str) -> String {
    let tag = sha256_hex(exe_path.to_lowercase().as_bytes());
    format!("PC Guardian - Block {} [{}]", file_name_of(exe_path).replace('"', ""), &tag[..10])
}

pub fn block(exe_path: &str) -> Result<String, String> {
    let rule = rule_name(exe_path);
    // Duplikate vermeiden: alte Regel gleichen Namens zuerst löschen (Fehler egal).
    let _ = run_hidden(&netsh(), &format!("advfirewall firewall delete rule name=\"{rule}\""));
    let args = format!(
        "advfirewall firewall add rule name=\"{rule}\" dir=out action=block program=\"{exe_path}\" enable=yes profile=any description=\"PC Guardian: Zugriff auf Koeder-Datei\""
    );
    match run_hidden(&netsh(), &args) {
        Ok((0, _)) => Ok(rule),
        Ok((code, out)) => Err(format!("netsh Exit-Code {code}: {}", out.lines().next().unwrap_or(""))),
        Err(e) => Err(format!("netsh nicht startbar: {e}")),
    }
}

pub fn unblock(exe_path: &str) -> Result<(), String> {
    let rule = rule_name(exe_path);
    match run_hidden(&netsh(), &format!("advfirewall firewall delete rule name=\"{rule}\"")) {
        // Exit-Code 1 = keine passende Regel → Ziel erreicht
        Ok((0, _)) | Ok((1, _)) => Ok(()),
        Ok((code, out)) => Err(format!("netsh Exit-Code {code}: {}", out.lines().next().unwrap_or(""))),
        Err(e) => Err(format!("netsh nicht startbar: {e}")),
    }
}

pub enum FwOp {
    Block { incident: u64, exe: String },
    Unblock { incident: u64, exe: String },
}

pub fn spawn_worker(shared: Arc<Shared>) -> (Sender<FwOp>, JoinHandle<()>) {
    let (tx, rx): (Sender<FwOp>, Receiver<FwOp>) = channel();
    let handle = std::thread::Builder::new()
        .name("firewall".into())
        .stack_size(256 * 1024)
        .spawn(move || {
            for op in rx {
                let (incident, state) = match op {
                    FwOp::Block { incident, exe } => (
                        incident,
                        match block(&exe) {
                            Ok(rule) => FirewallState::Blocked { rule },
                            Err(error) => FirewallState::Failed { error },
                        },
                    ),
                    FwOp::Unblock { incident, exe } => (
                        incident,
                        match unblock(&exe) {
                            Ok(()) => FirewallState::Removed,
                            Err(error) => FirewallState::Failed { error },
                        },
                    ),
                };
                shared.log(&format!("Firewall, Vorfall #{incident}: {state:?}"));
                let mut st = shared.lock();
                if let Some(inc) = st.history.find_mut(incident) {
                    inc.firewall = state;
                }
                shared.save_history(&st);
                drop(st);
                shared.refresh();
            }
        })
        .expect("Firewall-Thread konnte nicht gestartet werden");
    (tx, handle)
}
