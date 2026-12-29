# Changelog

## 1.1.0 — Unreleased

### Added
- Logon startup cleanup now makes several passes over the first ~35 seconds
  (`STARTUP_PASS_DELAYS`), so slowly starting apps are no longer missed by a
  single immediate pass.
- Live background-worker status in the GUI (running/paused/stale/stopped,
  last check, last closed processes, next check), backed by a heartbeat
  status file the worker rewrites every cycle.
- Optional tray icon (menu: open, close now, pause 1 h, exit) via `pystray` /
  `Pillow`; unavailable gracefully when dependencies are missing.
- One-hour pause ("snooze") for automatic closing, from the GUI or the tray.
- Dry-run preview button ("Показать, что закроется").
- Process picker with search, PID and full executable path; rules can be a
  bare `.exe` name or a full path that matches only that exact copy (closed
  by PID).
- Per-process enable checkboxes in the main list (rows can be parked instead
  of deleted), manual add of a name or path, delete-selected.
- Graceful close is now verified: survivors are reported as still running,
  with an opt-in force-kill fallback (off by default).
- In-app history window with statistics, fed by a JSONL event log.
- Config export/import/reset; interval presets.
- Stale/moved-autostart-entry detection with an in-GUI hint.
- Startup scan also lists the Startup folders and shows full commands and
  sources; candidate list extended (Slack, Zoom, Teams, WhatsApp, Signal,
  Viber, Notion, Dropbox, Google Drive, Brave, Opera).
- App icon, Windows version info, SHA256 checksums, and tag-triggered
  GitHub Releases from CI.

### Changed
- Config loading is field-by-field with repair instead of all-or-nothing:
  valid entries survive, a broken file is backed up to `config.json.bak`,
  and problems are reported in the GUI and the log. Config gained a schema
  version and new fields (`disabled_processes`, `force_close`, `tray_icon`,
  `snooze_until`) while staying backward compatible with old files.
- Worker waits by watching the config file mtime, so disabling or changing
  settings takes effect immediately without re-reading the file every second.
- Process enumeration uses a WinAPI ToolHelp snapshot (PID + path) with the
  previous `tasklist` parsing as fallback.
- Executable names with spaces are accepted.

### Fixed
- A single bad entry in a hand-edited config no longer discards all settings.
- "Command executed" is no longer reported as success when the process is
  actually still running.
