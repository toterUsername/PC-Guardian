//! Überwachungs-Engine: ein einziger Monitor-Thread, der ausschließlich auf Kernel-Objekte
//! wartet (`WaitForMultipleObjects`) – kein Polling, ~0 % CPU im Leerlauf.

pub mod etw;
pub mod gate;
pub mod monitor;
pub mod process;
pub mod whitelist;

use std::sync::Arc;
use std::sync::mpsc::{Sender, channel};
use std::thread::JoinHandle;

use windows_sys::Win32::Foundation::{CloseHandle, HANDLE};
use windows_sys::Win32::System::Threading::{CreateEventW, SetEvent};

use crate::state::Shared;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Decision {
    /// Nur diese PID für ihre Lebensdauer auftauen, Firewall-Regel aufheben.
    AllowOnce,
    /// Auftauen, Regel entfernen, Pfad + SHA-256 dauerhaft erlauben.
    Whitelist,
    /// Prozess beenden, Firewall-Sperre bleibt.
    Terminate,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum ShutdownPolicy {
    TerminateActive,
    /// Eingefrorene Prozesse bleiben eingefroren und werden beim nächsten Start übernommen.
    LeaveFrozen,
}

pub enum Command {
    Pause,
    Resume,
    Regenerate,
    RemoveAll,
    Decide(u64, Decision),
    RemoveRule(u64),
    Shutdown(ShutdownPolicy),
}

pub struct Engine {
    tx: Sender<Command>,
    wake: usize,
    thread: Option<JoinHandle<()>>,
}

impl Engine {
    pub fn start(shared: Arc<Shared>, generate_initial_baits: bool) -> Engine {
        let wake = unsafe { CreateEventW(std::ptr::null(), 0, 0, std::ptr::null()) } as usize;
        let (tx, rx) = channel();
        let thread = std::thread::Builder::new()
            .name("monitor".into())
            .stack_size(512 * 1024)
            .spawn(move || {
                monitor::Monitor::new(shared, rx, wake as HANDLE).run(generate_initial_baits);
            })
            .expect("Monitor-Thread konnte nicht gestartet werden");
        Engine { tx, wake, thread: Some(thread) }
    }

    pub fn send(&self, cmd: Command) {
        let _ = self.tx.send(cmd);
        unsafe { SetEvent(self.wake as HANDLE) };
    }

    pub fn shutdown(&mut self, policy: ShutdownPolicy) {
        if let Some(t) = self.thread.take() {
            self.send(Command::Shutdown(policy));
            let _ = t.join();
            unsafe { CloseHandle(self.wake as HANDLE) };
        }
    }
}
