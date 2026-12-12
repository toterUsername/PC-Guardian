//! PC Guardian – Honeyfile-basierter Infostealer-Schutz für Windows 11.
//!
//! Die gesamte Logik lebt in dieser Bibliothek; `main.rs` ist nur der Einstiegspunkt.
//! So laufen die Unit-Tests (`cargo test`) ohne das requireAdministrator-Manifest der .exe.

pub mod autostart;
pub mod engine;
pub mod firewall;
pub mod honeyfiles;
pub mod icon;
pub mod model;
pub mod notify;
pub mod selftest;
pub mod state;
pub mod ui;
pub mod util;
