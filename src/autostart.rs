//! Autostart über die Aufgabenplanung.
//!
//! Ein `Run`-Registry-Eintrag funktioniert nicht: Windows startet Programme mit
//! `requireAdministrator` beim Anmelden nicht über `Run`. Stattdessen eine Anmelde-Aufgabe
//! mit "Mit höchsten Privilegien ausführen" – ohne UAC-Abfrage beim Login. Erstellt wird
//! sie per XML, weil `schtasks /SC ONLOGON` standardmäßig ein 72-h-Zeitlimit setzt und
//! auf Akku nicht startet.

use std::path::{Path, PathBuf};

use crate::util::{run_hidden, system32, xml_escape};

pub const TASK_NAME: &str = "PC Guardian";

fn schtasks() -> PathBuf {
    system32().join("schtasks.exe")
}

pub fn is_enabled() -> bool {
    matches!(run_hidden(&schtasks(), &format!("/Query /TN \"{TASK_NAME}\"")), Ok((0, _)))
}

pub fn enable(exe: &Path) -> Result<(), String> {
    let domain = std::env::var("USERDOMAIN").unwrap_or_default();
    let user = std::env::var("USERNAME").unwrap_or_default();
    if user.is_empty() {
        return Err("Benutzername nicht ermittelbar".into());
    }
    let user_id = if domain.is_empty() { user } else { format!("{domain}\\{user}") };
    let xml = format!(
        r#"<?xml version="1.0" encoding="UTF-16"?>
<Task version="1.2" xmlns="http://schemas.microsoft.com/windows/2004/02/mit/task">
  <RegistrationInfo>
    <Description>PC Guardian – Honeyfile-Schutz gegen Infostealer (startet im Infobereich)</Description>
  </RegistrationInfo>
  <Triggers>
    <LogonTrigger>
      <Enabled>true</Enabled>
      <UserId>{user}</UserId>
      <Delay>PT5S</Delay>
    </LogonTrigger>
  </Triggers>
  <Principals>
    <Principal id="Author">
      <UserId>{user}</UserId>
      <LogonType>InteractiveToken</LogonType>
      <RunLevel>HighestAvailable</RunLevel>
    </Principal>
  </Principals>
  <Settings>
    <MultipleInstancesPolicy>IgnoreNew</MultipleInstancesPolicy>
    <DisallowStartIfOnBatteries>false</DisallowStartIfOnBatteries>
    <StopIfGoingOnBatteries>false</StopIfGoingOnBatteries>
    <AllowHardTerminate>true</AllowHardTerminate>
    <StartWhenAvailable>false</StartWhenAvailable>
    <RunOnlyIfNetworkAvailable>false</RunOnlyIfNetworkAvailable>
    <IdleSettings>
      <StopOnIdleEnd>false</StopOnIdleEnd>
      <RestartOnIdle>false</RestartOnIdle>
    </IdleSettings>
    <AllowStartOnDemand>true</AllowStartOnDemand>
    <Enabled>true</Enabled>
    <Hidden>false</Hidden>
    <RunOnlyIfIdle>false</RunOnlyIfIdle>
    <WakeToRun>false</WakeToRun>
    <ExecutionTimeLimit>PT0S</ExecutionTimeLimit>
    <Priority>5</Priority>
  </Settings>
  <Actions Context="Author">
    <Exec>
      <Command>{exe}</Command>
      <Arguments>--tray</Arguments>
    </Exec>
  </Actions>
</Task>
"#,
        user = xml_escape(&user_id),
        exe = xml_escape(&exe.to_string_lossy()),
    );
    // schtasks erwartet UTF-16 LE mit BOM
    let mut bytes = vec![0xFF, 0xFE];
    for unit in xml.encode_utf16() {
        bytes.extend_from_slice(&unit.to_le_bytes());
    }
    let tmp = std::env::temp_dir().join(format!("pcguardian-task-{}.xml", std::process::id()));
    std::fs::write(&tmp, &bytes).map_err(|e| e.to_string())?;
    let result = run_hidden(&schtasks(), &format!("/Create /TN \"{TASK_NAME}\" /XML \"{}\" /F", tmp.display()));
    let _ = std::fs::remove_file(&tmp);
    match result {
        Ok((0, _)) => Ok(()),
        Ok((code, out)) => Err(format!("schtasks Exit-Code {code}: {}", out.lines().next().unwrap_or(""))),
        Err(e) => Err(e.to_string()),
    }
}

pub fn disable() -> Result<(), String> {
    match run_hidden(&schtasks(), &format!("/Delete /TN \"{TASK_NAME}\" /F")) {
        Ok((0, _)) => Ok(()),
        Ok((code, out)) => Err(format!("schtasks Exit-Code {code}: {}", out.lines().next().unwrap_or(""))),
        Err(e) => Err(e.to_string()),
    }
}
