# PC Guardian

Honeyfile-basierter Infostealer-Schutz für Windows 11 – reines Rust, native Win32-Oberfläche,
eine einzige `.exe` (~750 KB).

PC Guardian legt täuschend echte, aber wertlose Zugangsdaten an Orten aus, die Infostealer
gezielt absuchen. Öffnet ein unbekanntes Programm einen solchen Köder, wird es angehalten,
**bevor** es den Inhalt lesen kann, eingefroren und ausgehend in der Firewall gesperrt.

## Erkennungsprinzip (ohne Race-Condition, ohne Treiber)

| Ansatz | Problem |
| --- | --- |
| `ReadDirectoryChangesW` | meldet keine Lesezugriffe, keine PID |
| SACL-Auditing (Event 4663) | asynchron, Audit-Policy nötig → Prozess liest vor der Reaktion |
| ETW allein | asynchron (Puffer) → gleiches Rennen |
| Minifilter-Treiber | wirklich synchron, aber Kernel-Treiber mit EV-/Attestation-Signatur |

PC Guardian kombiniert stattdessen drei User-Mode-Mechanismen:

1. **Oplock-Gate** – auf jedem Köder liegt ein exklusives Win7-Oplock
   (`FSCTL_REQUEST_OPLOCK`, Read|Write|Handle). Öffnet ein anderer Prozess die Datei mit
   Datenzugriff, muss NTFS das Oplock brechen und **blockiert dessen `NtCreateFile` im Kernel**,
   bis PC Guardian den Bruch quittiert. Reine Attribut-Abfragen (Explorer, `GetFileAttributes`)
   brechen das Oplock nicht.
2. **ETW `Microsoft-Windows-Kernel-File`** (Event 12 = Create) liefert die PID des wartenden
   Öffners – das Event wird beim Absetzen des IRP geloggt, also *bevor* NTFS blockiert.
   Beim Oplock-Bruch wird die Session zweimal direkt hintereinander geflusht: Ein einzelner
   Flush stellt erst mit dem nächsten Sekundentakt zu, der zweite sofort (gemessen ~0 ms).
3. **Einfrieren vor der Quittung** – `NtSuspendProcess`, *dann* Quittung. Der wartende Thread
   wird spätestens beim Rücksprung in den User-Mode angehalten und kann kein `ReadFile` mehr
   ausführen. Zwischen Bruch und Quittung passiert bewusst keine Datei-I/O; Whitelist-Hashprüfung,
   Vorfall-Speicherung und SHA-256 (Hintergrund-Thread) folgen erst danach.

Zusätzlich hält jedes Gate eine **exklusive Byte-Range-Sperre** über die ganze Datei: Selbst wenn
die Identifikation einmal nicht rechtzeitig gelingt, liefert `ReadFile` eines Fremdprozesses nur
`ERROR_LOCK_VIOLATION`. Ohne ETW (keine Adminrechte) greift ein Fallback: Gate quittieren,
Inhalt bleibt gesperrt, Öffner über `FileProcessIdsUsingFileInformation` finden und einfrieren.

## Ordnerstruktur

```
pc-guardian/
├── Cargo.toml            Abhängigkeiten, Release-Profil (LTO, opt-level "s", panic=abort)
├── build.rs              erzeugt Icon (.ico) + Versionsinfo, bettet Manifest ein
├── build.bat             Release-Build → dist\PCGuardian.exe
├── res/app.manifest      requireAdministrator, PerMonitorV2-DPI, SegmentHeap
└── src/
    ├── main.rs           Einstiegspunkt: --tray, --selftest, Einzelinstanz
    ├── lib.rs            Modulübersicht
    ├── engine/
    │   ├── mod.rs        Engine-API (Befehle, Entscheidungen)
    │   ├── monitor.rs    Monitor-Thread: Gates, Bewertung, Einfrieren, Alarme
    │   ├── gate.rs       Oplock-Gate + Byte-Range-Sperre
    │   ├── etw.rs        ETW-Echtzeit-Session (Kernel-File)
    │   ├── process.rs    Prozessinfos, Hash, Suspend/Resume/Terminate
    │   └── whitelist.rs  integrierte, pfadgebundene System-Ausnahmen
    ├── honeyfiles.rs     Köder-Generator (Inhalte, Platzierung, Entfernen)
    ├── firewall.rs       netsh advfirewall (serieller Worker)
    ├── autostart.rs      Aufgabenplanung (Anmeldung, höchste Rechte)
    ├── notify.rs         native Toast-Benachrichtigung (WinRT)
    ├── selftest.rs       Selbsttest der kompletten Abfangkette
    ├── model.rs          JSON-Modelle + atomares Speichern
    ├── state.rs          gemeinsamer Zustand UI ↔ Engine
    ├── icon.rs           Schild-Rasterizer (für build.rs und Laufzeit)
    ├── util.rs           Helfer (UTF-16, Zeit, Pfade, Rechte, Zufall)
    └── ui/
        ├── mod.rs        Hauptfenster, Tray-Menü, Aktionen
        ├── views.rs      Layout der drei Tabs
        ├── gfx.rs        Renderer (GDI+ Formen, GDI ClearType-Text)
        ├── tray.rs       Tray-Symbol (grün/rot/gelb)
        └── theme.rs      Farben + Glyphen
```

## Bauen

Voraussetzungen: Rust (stable, `x86_64-pc-windows-msvc`) und die Visual Studio Build Tools mit
„Desktopentwicklung mit C++“ (liefert `link.exe` und `rc.exe` aus dem Windows SDK).

```
build.bat
```

oder manuell `cargo build --release` → `target\release\PCGuardian.exe`. Tests: `cargo test`.

## Starten

| Aufruf | Wirkung |
| --- | --- |
| `PCGuardian.exe` | UAC-Abfrage, Fenster öffnet sich (bzw. laufende Instanz kommt nach vorne) |
| `PCGuardian.exe --tray` | startet unsichtbar im Infobereich (so startet der Autostart) |
| `PCGuardian.exe --selftest` | prüft Gate → ETW → Einfrieren → Sperre mit einer Test-Datei in `%TEMP%` |

Beim **ersten Start** legt PC Guardian sechs Köder an und richtet den Autostart ein:

| Ort | Dateien |
| --- | --- |
| Desktop | `passwords.txt`, `seed_phrase.txt` |
| Dokumente | `Logins_<Jahr>.csv`, `Google_Backup_Codes.txt` |
| `%APPDATA%` | `MetaMask_Vault_Backup.json`, `Exodus_Keys.txt` |

Vorhandene Dateien werden nie überschrieben; gelöscht werden nur unveränderte Köder (SHA-256 aus
dem Manifest). Die Seed-Phrasen haben eine gültige BIP39-Prüfsumme, stammen aber aus frischer
Zufalls-Entropie – **niemals Geld an solche Adressen senden.**

Bedienung: X oder Minimieren → Tray. Beenden nur über Rechtsklick auf das Tray-Symbol.
Tastatur: `Strg+1..3` Tabs, `Strg+Tab` nächster Tab, `Esc` in den Tray.

## Daten

Mit Adminrechten liegen `manifest.json`, `whitelist.json`, `history.json` und `settings.json` in
`%ProgramData%\PCGuardian` mit geschützter DACL (nur SYSTEM und Administratoren). Malware mit
normalen Benutzerrechten kann so weder nachlesen, welche Dateien Köder sind, noch sich selbst auf
die Whitelist setzen. Whitelist-Einträge gelten nur bei identischem Pfad **und** SHA-256 – nach
einem Programm-Update ist eine neue Freigabe nötig. `engine.log` im selben Ordner protokolliert
jeden Vorfall mit Zeitmessung (Identifikation, Einfrieren, Quittung, Firewall).

## Ressourcenverbrauch (gemessen, Windows 11, 100 % Skalierung)

- Fenster geschlossen (Tray): ~1,8 MB Working Set, ~3,6 MB privat, 0 ms CPU in 20 s Leerlauf
- Fenster offen: ~19 MB Working Set (überwiegend geteilte System-DLLs), ~3,6 MB privat
- keine GPU-Bibliotheken; gezeichnet wird nur bei `WM_PAINT`, nie in einer Schleife

Mit Adminrechten verarbeitet zusätzlich der ETW-Consumer jedes Datei-Öffnen im System
(allokationsfreier Namensvergleich) – bei starker Datei-Aktivität fällt daher etwas CPU an.

## Grenzen

- Ohne Adminrechte: keine ETW-Identifikation, keine Firewall-Regeln, Daten nicht geschützt.
- Programme, die Ordner synchronisieren oder sichern (z. B. OneDrive-Benutzerinstallation,
  Dropbox, Backup-Software, Antivirus von Drittanbietern), öffnen die Köder ebenfalls. Sie lösen
  beim ersten Mal einen Alarm aus → „Auf Whitelist setzen“.
- Speicherabgebildete Lesezugriffe umgehen die Byte-Range-Sperre (nicht aber das Gate).
- Zugriffe über SMB-Freigaben erscheinen als `System` (PID 4) und werden nicht eingefroren.
- Malware mit Administrator- oder Kernelrechten kann jede User-Mode-Schutzsoftware aushebeln.
- Eine Firewall-Regel für ein Windows-Programm (z. B. `powershell.exe`) gilt für alle Instanzen;
  im Verlauf lässt sie sich per „Regel entfernen“ wieder aufheben.

## Fehlerbehebung

- **`LNK1104` beim Linken:** Projektpfad zu lang (> 260 Zeichen). Projekt nach z. B. `C:\dev\`
  verschieben oder `set CARGO_TARGET_DIR=C:\dev\pcg-target` setzen.
- **`rc.exe` nicht gefunden:** Windows SDK über den Visual Studio Installer nachinstallieren.

## Deinstallation

1. Im Tab „Köder“ → „Alle Köder entfernen“, im Dashboard „Mit Windows starten“ ausschalten.
2. Über das Tray-Menü beenden.
3. Ordner `%ProgramData%\PCGuardian` und `%LOCALAPPDATA%\PCGuardian` löschen.
4. Verbliebene Firewall-Regeln entfernen (Admin-PowerShell):
   `Get-NetFirewallRule -DisplayName "PC Guardian - Block*" | Remove-NetFirewallRule`
