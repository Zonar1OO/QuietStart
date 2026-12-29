"""A small, opt-in Windows startup process cleaner. No administrator rights required."""
import argparse
import copy
import csv
from datetime import datetime, timedelta
import hashlib
import io
import json
import logging
from logging.handlers import RotatingFileHandler
import ntpath
import os
from pathlib import Path
import re
import subprocess
import sys
import threading
import time

APP_NAME = "QuietStart"
CONFIG_VERSION = 1
PROTECTED = {"system", "system idle process", "registry", "smss.exe", "csrss.exe",
             "wininit.exe", "services.exe", "lsass.exe", "winlogon.exe", "svchost.exe",
             "explorer.exe", "dwm.exe", "taskhostw.exe", "sihost.exe", "ctfmon.exe",
             "conhost.exe", "cmd.exe", "powershell.exe", "pwsh.exe", "python.exe",
             "pythonw.exe", "quietstart.exe", "taskmgr.exe", "securityhealthservice.exe", "msmpeng.exe"}
# Only well-known optional apps are suggested; registry entries alone are not proof of "junk".
STARTUP_CANDIDATES = {"steam.exe", "discord.exe", "spotify.exe", "epicgameslauncher.exe",
                      "battle.net.exe", "telegram.exe", "skype.exe", "onedrive.exe",
                      "slack.exe", "zoom.exe", "teams.exe", "whatsapp.exe", "signal.exe",
                      "viber.exe", "notion.exe", "dropbox.exe", "googledrivefs.exe",
                      "brave.exe", "opera.exe"}
DEFAULTS = {"processes": [], "disabled_processes": [], "interval": 60, "enabled": False,
            "startup_cleanup": False, "startup_processes": [], "force_close": False,
            "tray_icon": True, "snooze_until": None, "schema_version": CONFIG_VERSION}
LAST_MEMORY_CHANGE = None
LAST_CONFIG_ERRORS = []
# Waits before the 2nd/3rd/4th logon passes (the first pass runs immediately).
# Delayed apps often only appear a few seconds after logon, so a single pass misses them.
STARTUP_PASS_DELAYS = (0, 5, 10, 20)
# How long to wait for a process to really exit after a soft close / a forced close.
SOFT_CLOSE_TIMEOUT = 3.0
FORCE_CLOSE_TIMEOUT = 2.0
_TRAY_ICON = None
_BROKEN_CONFIG_SIGNATURE = None


def default_config():
    return copy.deepcopy(DEFAULTS)


def config_path():
    return Path(os.environ.get("APPDATA", str(Path.home()))) / APP_NAME / "config.json"


def config_dir():
    return config_path().parent


def now_local():
    return datetime.now().astimezone()


def parse_iso(value):
    """Parse an ISO timestamp into an aware datetime, or return None."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=now_local().tzinfo)
    return parsed


def now_iso():
    return now_local().isoformat(timespec="seconds")


def valid_name(name):
    if not isinstance(name, str) or name != name.strip() or not name.strip(". "):
        return False
    if re.search(r"[\\/:*?\"<>|\r\n\x00-\x1f]", name):
        return False
    if not re.search(r"\.exe$", name, re.IGNORECASE):
        return False
    stem = name[:-4]
    # Names with internal spaces ("My App.exe") are fine; a bare ".exe" is not.
    if not stem.strip(" ."):
        return False
    if name.lower() in PROTECTED:
        return False
    # In the frozen app the GUI must never offer to kill the running executable itself.
    if getattr(sys, "frozen", False) and name.lower() == Path(sys.executable).name.lower():
        return False
    return True


def rule_is_path(rule):
    return isinstance(rule, str) and ("\\" in rule or "/" in rule)


def normalize_rule(rule):
    """Canonical form for comparing rules (paths compared case-insensitively)."""
    if rule_is_path(rule):
        return ntpath.normpath(rule.replace("/", "\\")).lower()
    return rule.strip().lower() if isinstance(rule, str) else rule


def valid_rule(rule):
    """A rule is either a bare .exe name or a full path to an .exe (exact-copy match)."""
    if not isinstance(rule, str) or not rule or rule != rule.strip():
        return False
    if any(ch in rule for ch in '*?"<>|'):
        return False
    if rule_is_path(rule):
        return bool(ntpath.isabs(rule)) and valid_name(ntpath.basename(rule))
    return valid_name(rule)


def rule_name(rule):
    """Bare .exe name of a rule, preserving case for display/taskkill."""
    return ntpath.basename(rule.replace("/", "\\")) if isinstance(rule, str) else rule


def parse_names(text):
    names = []
    seen = set()
    for line in text.splitlines():
        name = line.strip()
        # Allow pasting a quoted full path: "C:\My App\app.exe"
        if len(name) >= 2 and name[0] == name[-1] and name[0] in "\"'":
            name = name[1:-1].strip()
        if not name:
            continue
        if not valid_rule(name):
            raise ValueError(f"Недопустимое или защищённое имя: {name}")
        key = normalize_rule(name)
        if key not in seen:
            seen.add(key)
            names.append(name)
    return names


def _clean_rule_list(value, field, predicate, errors):
    if value is None:
        return []
    if not isinstance(value, list):
        errors.append(f"«{field}» должно быть списком — заменено пустым списком")
        return []
    cleaned, seen = [], set()
    dropped = 0
    for item in value:
        if isinstance(item, str) and predicate(item) and normalize_rule(item) not in seen:
            seen.add(normalize_rule(item))
            cleaned.append(item)
        else:
            dropped += 1
    if dropped:
        errors.append(f"Из «{field}» отброшено недопустимых записей: {dropped}")
    return cleaned


def _clean_bool(data, key, default, errors):
    value = data.get(key, default)
    if isinstance(value, bool):
        return value
    errors.append(f"Настройка «{key}» должна быть true/false — использовано значение по умолчанию")
    return default


def _clean_interval(data, errors):
    raw = data.get("interval", 60)
    value = None
    if isinstance(raw, bool):
        value = None
    elif isinstance(raw, int):
        value = raw
    elif isinstance(raw, float) and raw.is_integer():
        value = int(raw)
    elif isinstance(raw, str) and re.fullmatch(r"\d+", raw.strip()):
        value = int(raw.strip())
    if value is None or not 10 <= value <= 3600:
        errors.append("«interval» должен быть числом от 10 до 3600 — использовано 60")
        return 60
    return value


def validate_config_data(data):
    """Validate (and repair) a config dict field by field.

    Returns (config, errors). Valid entries are always preserved; only the
    broken fields fall back to defaults, so a typo costs one entry, not
    the whole configuration.
    """
    errors = []
    if not isinstance(data, dict):
        return default_config(), ["Корень файла настроек не является объектом JSON"]
    cfg = default_config()
    cfg["processes"] = _clean_rule_list(data.get("processes", []), "processes", valid_rule, errors)
    cfg["disabled_processes"] = _clean_rule_list(
        data.get("disabled_processes", []), "disabled_processes", valid_rule, errors)
    enabled_keys = {normalize_rule(r) for r in cfg["processes"]}
    cfg["disabled_processes"] = [r for r in cfg["disabled_processes"]
                                 if normalize_rule(r) not in enabled_keys]
    cfg["startup_processes"] = _clean_rule_list(
        data.get("startup_processes", []), "startup_processes",
        lambda n: n.lower() in STARTUP_CANDIDATES and valid_name(n), errors)
    cfg["interval"] = _clean_interval(data, errors)
    cfg["enabled"] = _clean_bool(data, "enabled", False, errors)
    cfg["startup_cleanup"] = _clean_bool(data, "startup_cleanup", False, errors)
    cfg["force_close"] = _clean_bool(data, "force_close", False, errors)
    cfg["tray_icon"] = _clean_bool(data, "tray_icon", True, errors)
    # Invariant also enforced by the GUI: startup cleanup needs at least one
    # valid candidate, otherwise the surviving flag would be meaningless.
    if cfg["startup_cleanup"] and not cfg["startup_processes"]:
        cfg["startup_cleanup"] = False
        errors.append("«startup_cleanup» включён, но нет ни одного допустимого приложения — выключено")
    snooze_raw = data.get("snooze_until")
    if snooze_raw is not None:
        parsed = parse_iso(snooze_raw)
        if parsed is None:
            errors.append("«snooze_until» не является датой — пауза снята")
        elif parsed > now_local():
            cfg["snooze_until"] = parsed.isoformat(timespec="seconds")
        # An expired snooze silently becomes None: the pause is over.
    version = data.get("schema_version", CONFIG_VERSION)
    cfg["schema_version"] = version if isinstance(version, int) and not isinstance(version, bool) else CONFIG_VERSION
    return cfg, errors


def backup_broken_config(raw):
    """Keep a copy of a broken config next to it (once per distinct content)."""
    global _BROKEN_CONFIG_SIGNATURE
    try:
        signature = hashlib.sha256(str(config_path()).encode() + raw).hexdigest()
        if signature == _BROKEN_CONFIG_SIGNATURE:
            return None
        _BROKEN_CONFIG_SIGNATURE = signature
        backup = config_dir() / "config.json.bak"
        backup.parent.mkdir(parents=True, exist_ok=True)
        backup.write_bytes(raw)
        return backup
    except OSError:
        return None


def load_config():
    global LAST_CONFIG_ERRORS
    path = config_path()
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        LAST_CONFIG_ERRORS = []
        return default_config()
    except OSError as exc:
        LAST_CONFIG_ERRORS = [f"Не удалось прочитать настройки: {exc}"]
        return default_config()
    try:
        data = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        backup_broken_config(raw)
        LAST_CONFIG_ERRORS = [f"Файл настроек повреждён ({exc}). Загружены значения по умолчанию, "
                              "битая копия сохранена в config.json.bak"]
        return default_config()
    cfg, errors = validate_config_data(data)
    LAST_CONFIG_ERRORS = errors
    if errors:
        backup = backup_broken_config(raw)
        if backup is not None:
            LAST_CONFIG_ERRORS = errors + [f"Исходный файл сохранён в {backup.name}"]
    return cfg


def atomic_write_json(path, data):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(".tmp")
    temp.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    os.replace(temp, path)


def save_config(data):
    cfg, _ = validate_config_data(data)
    atomic_write_json(config_path(), cfg)
    return cfg


def config_mtime():
    try:
        return config_path().stat().st_mtime_ns
    except OSError:
        return None


def log_path():
    return config_path().parent / "quietstart.log"


def log_event(message):
    # Logging failures must never cause a termination to be retried or crash the worker.
    try:
        logger = logging.getLogger("QuietStart")
        if not logger.handlers:
            log_path().parent.mkdir(parents=True, exist_ok=True)
            handler = RotatingFileHandler(log_path(), maxBytes=1024 * 1024, backupCount=2, encoding="utf-8")
            handler.setFormatter(logging.Formatter("%(asctime)s %(message)s"))
            logger.addHandler(handler)
            logger.setLevel(logging.INFO)
        logger.info(message)
    except OSError:
        pass


def snooze_active(cfg, now=None):
    until = parse_iso(cfg.get("snooze_until")) if isinstance(cfg, dict) else None
    return bool(until and until > (now or now_local()))


def make_snooze_until(hours=1, now=None):
    return ((now or now_local()) + timedelta(hours=hours)).isoformat(timespec="seconds")


def snooze_value_for_save(want_pause, current_cfg=None, now=None, hours=1):
    """Snooze timestamp to persist: keep the existing expiry if already paused."""
    if not want_pause:
        return None
    now = now or now_local()
    if current_cfg and snooze_active(current_cfg, now):
        return parse_iso(current_cfg.get("snooze_until")).isoformat(timespec="seconds")
    return make_snooze_until(hours, now)


def set_snooze(hours=1, now=None):
    cfg = load_config()
    cfg["snooze_until"] = make_snooze_until(hours, now)
    save_config(cfg)
    log_event(f"Пауза включена до {cfg['snooze_until']}")
    record_event("snooze_set", message=f"до {format_ts(cfg['snooze_until'])}")
    return cfg["snooze_until"]


def clear_snooze():
    cfg = load_config()
    if cfg.get("snooze_until") is not None:
        cfg["snooze_until"] = None
        save_config(cfg)
        log_event("Пауза снята")
        record_event("snooze_cleared")
    return None


def toggle_snooze(now=None):
    """Flip a one-hour pause. Returns True if the pause is now active."""
    now = now or now_local()
    if snooze_active(load_config(), now):
        clear_snooze()
        return False
    set_snooze(1, now)
    return True


def worker_status_path():
    return config_dir() / "worker_status.json"


def read_worker_status():
    try:
        data = json.loads(worker_status_path().read_text(encoding="utf-8"))
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def update_worker_status(**updates):
    status = read_worker_status()
    status.update(updates)
    status["updated_at"] = now_iso()
    try:
        atomic_write_json(worker_status_path(), status)
    except OSError:
        pass
    return status


def format_ts(value):
    parsed = parse_iso(value) if isinstance(value, str) else None
    return parsed.strftime("%d.%m.%Y %H:%M:%S") if parsed else "—"


def worker_status_text(status, interval=60, now=None):
    now = now or now_local()
    if not status:
        return "Фоновая проверка ещё не запускалась. Включите «Автоматически закрывать» и сохраните настройки."
    last_check = format_ts(status.get("last_check"))
    if status.get("state") == "paused" or status.get("paused_until"):
        return f"⏸ Фоновая проверка на паузе до {format_ts(status.get('paused_until'))}."
    closed = status.get("last_closed") or []
    closed_text = ", ".join(closed) if closed else "ничего не закрывалось"
    if status.get("running"):
        nxt = parse_iso(status.get("next_check_at"))
        # The worker rewrites the status every cycle, so a long-overdue
        # next_check means it is probably stuck or dead without a clean exit.
        if nxt is not None and nxt < now - timedelta(seconds=180):
            return (f"⚠ Фоновая проверка числится запущенной, но не проверяла список "
                    f"с {last_check}. Возможно, она зависла — попробуйте сохранить настройки ещё раз.")
        next_text = format_ts(status.get("next_check_at")) if nxt else "скоро"
        return (f"● Фоновая проверка работает. Последняя проверка: {last_check}; "
                f"последний результат: {closed_text}; следующая: {next_text}.")
    return f"○ Фоновая проверка остановлена. Последняя проверка: {last_check}; последний результат: {closed_text}."


def events_path():
    return config_dir() / "events.jsonl"


_EVENT_LABELS = {
    "process_closed": "Закрыт",
    "process_close_failed": "Не удалось закрыть",
    "clean_summary": "Проверка завершена",
    "settings_saved": "Настройки сохранены",
    "config_imported": "Настройки импортированы",
    "config_reset": "Настройки сброшены",
    "worker_started": "Фоновая проверка запущена",
    "worker_stopped": "Фоновая проверка остановлена",
    "snooze_set": "Пауза включена",
    "snooze_cleared": "Пауза снята",
}


def record_event(kind, **fields):
    try:
        path = events_path()
        path.parent.mkdir(parents=True, exist_ok=True)
        try:
            if path.exists() and path.stat().st_size > 1024 * 1024:
                os.replace(path, path.parent / "events.1.jsonl")
        except OSError:
            pass
        payload = {"ts": now_iso(), "kind": kind}
        payload.update(fields)
        with path.open("a", encoding="utf-8") as handle:
            handle.write(json.dumps(payload, ensure_ascii=False) + "\n")
    except OSError:
        pass


def read_events(limit=300, path=None):
    path = path or events_path()
    try:
        lines = path.read_text(encoding="utf-8").splitlines()
    except OSError:
        return []
    events = []
    for line in lines[-limit:]:
        try:
            item = json.loads(line)
        except ValueError:
            continue
        if isinstance(item, dict):
            events.append(item)
    return events


def history_stats(events):
    closed = sum(1 for e in events if e.get("kind") == "process_closed")
    failed = sum(1 for e in events if e.get("kind") == "process_close_failed")
    return {"total": len(events), "closed": closed, "failed": failed,
            "last_ts": events[-1].get("ts") if events else None}


def format_event(event):
    label = _EVENT_LABELS.get(event.get("kind"), str(event.get("kind", "?")))
    when = format_ts(event.get("ts"))
    name = event.get("process") or ""
    head = f"{when}  {label}" + (f" — {name}" if name else "")
    bits = []
    if event.get("count") is not None:
        bits.append(f"проверено целей: {event['count']}")
    if event.get("memory_change_mb") is not None:
        bits.append(f"ОЗУ {event['memory_change_mb']:+.1f} МБ")
    if event.get("message"):
        bits.append(str(event["message"])[:160])
    return head + (f"  ({'; '.join(bits)})" if bits else "")


def available_memory():
    """Available physical memory in bytes, or None if unavailable."""
    if sys.platform != "win32":
        return None
    import ctypes
    from ctypes import wintypes
    class MemoryStatus(ctypes.Structure):
        _fields_ = [("length", wintypes.DWORD), ("load", wintypes.DWORD),
                    ("total_phys", ctypes.c_ulonglong), ("avail_phys", ctypes.c_ulonglong),
                    ("total_page", ctypes.c_ulonglong), ("avail_page", ctypes.c_ulonglong),
                    ("total_virtual", ctypes.c_ulonglong), ("avail_virtual", ctypes.c_ulonglong),
                    ("avail_extended", ctypes.c_ulonglong)]
    status = MemoryStatus()
    status.length = ctypes.sizeof(status)
    if ctypes.windll.kernel32.GlobalMemoryStatusEx(ctypes.byref(status)):
        return status.avail_phys
    return None


def memory_text(change):
    if change is None:
        return "Изменение доступной ОЗУ недоступно"
    return f"Изменение доступной ОЗУ: {change / 1048576:+.1f} МБ (примерно, влияет и другая активность)"


def rows_from_config(cfg):
    """GUI row state: every known rule with an enabled flag."""
    rows = [{"rule": rule, "enabled": True} for rule in cfg.get("processes", [])]
    rows += [{"rule": rule, "enabled": False} for rule in cfg.get("disabled_processes", [])]
    return rows


def rows_to_config(rows):
    enabled = [r["rule"] for r in rows if r.get("enabled")]
    disabled = [r["rule"] for r in rows if not r.get("enabled")]
    return enabled, disabled


def add_process_row(rows, rule):
    """Append a rule (enabling it if already present). Returns True if newly added."""
    key = normalize_rule(rule)
    for row in rows:
        if normalize_rule(row["rule"]) == key:
            row["enabled"] = True
            return False
    rows.append({"rule": rule, "enabled": True})
    return True


def row_matches_snapshot(rule, snapshot_row):
    if not snapshot_row:
        return False
    if normalize_rule(rule) == normalize_rule(snapshot_row.get("path") or ""):
        return True
    return rule_name(rule).lower() == (snapshot_row.get("name") or "").lower() and not rule_is_path(rule)


def first_executable(command):
    """Executable at the very beginning of a command line (never an argument later on)."""
    if not isinstance(command, str):
        return None
    command = os.path.expandvars(command.strip())
    match = re.match(r'^"([^"\r\n]+\.exe)"|^([^"\r\n]+?\.exe)(?:\s|$)', command, re.I)
    if not match:
        return None
    return match.group(1) or match.group(2)


def startup_candidates_from_commands(commands):
    """Identify only known executables, never execute a registry command."""
    found = set()
    for command in commands:
        exe = first_executable(command)
        if exe:
            name = ntpath.basename(exe).lower()
            if name in STARTUP_CANDIDATES and valid_name(name):
                found.add(name)
    return sorted(found)


def startup_entries_from_items(items):
    """items: command strings or (command, source) tuples -> deduped candidate entries."""
    entries, seen = [], set()
    for item in items:
        command, source = item if isinstance(item, tuple) else (item, "Run")
        exe = first_executable(command)
        if not exe:
            continue
        name = ntpath.basename(exe).lower()
        if name not in STARTUP_CANDIDATES or not valid_name(name) or name in seen:
            continue
        seen.add(name)
        entries.append({"name": name, "command": command,
                        "path": exe, "source": source})
    return entries


def registry_startup_items():
    import winreg
    items = []
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    # Run keys are only one of Windows' many startup mechanisms.
    for hive, hive_name in ((winreg.HKEY_CURRENT_USER, "HKCU"), (winreg.HKEY_LOCAL_MACHINE, "HKLM")):
        for view, view_name in ((winreg.KEY_WOW64_64KEY, "64"), (winreg.KEY_WOW64_32KEY, "32")):
            try:
                with winreg.OpenKey(hive, key_path, 0, winreg.KEY_READ | view) as key:
                    for index in range(winreg.QueryInfoKey(key)[1]):
                        _, value, kind = winreg.EnumValue(key, index)
                        if kind in (winreg.REG_SZ, winreg.REG_EXPAND_SZ):
                            items.append((value, f"Run {hive_name} ({view_name}-разр.)"))
            except OSError as exc:
                log_event(f"Не удалось прочитать раздел автозагрузки: {exc}")
    return items


def startup_folders():
    folders = []
    appdata = os.environ.get("APPDATA")
    if appdata:
        folders.append(Path(appdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    programdata = os.environ.get("PROGRAMDATA", r"C:\ProgramData")
    folders.append(Path(programdata) / "Microsoft" / "Windows" / "Start Menu" / "Programs" / "Startup")
    return folders


def startup_folder_items(folders=None):
    items = []
    for folder in (folders if folders is not None else startup_folders()):
        try:
            children = sorted(folder.iterdir()) if folder.exists() else []
        except OSError:
            continue
        for child in children:
            # Shortcuts (.lnk) are not parsed: their target cannot be read
            # reliably with the stdlib, so only direct .exe files are listed.
            if child.is_file() and child.suffix.lower() == ".exe":
                items.append((f'"{child}"', "папка Startup"))
    return items


def scan_startup_entries():
    entries = startup_entries_from_items(registry_startup_items())
    seen = {e["name"] for e in entries}
    for entry in startup_entries_from_items(startup_folder_items()):
        if entry["name"] not in seen:
            entries.append(entry)
            seen.add(entry["name"])
    return sorted(entries, key=lambda e: e["name"])


def scan_startup_candidates():
    return sorted({entry["name"] for entry in scan_startup_entries()})


def startup_targets(cfg, found_names):
    """Configured startup names that are actually present in autostart right now."""
    found = {str(n).lower() for n in found_names}
    return [name for name in cfg.get("startup_processes", []) if name.lower() in found]


def run_hidden(args):
    return subprocess.run(args, capture_output=True, text=True, errors="replace",
                          creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), timeout=20)


def process_snapshot():
    """All processes via the WinAPI ToolHelp snapshot: [{name, pid, path}].

    Returns None when the snapshot is unavailable (non-Windows or an API
    failure); callers then fall back to parsing `tasklist` output.
    Paths may be "" for processes we cannot open (e.g. elevated ones).
    """
    if sys.platform != "win32":
        return None
    try:
        import ctypes
        from ctypes import wintypes

        class PROCESSENTRY32W(ctypes.Structure):
            _fields_ = [("dwSize", wintypes.DWORD), ("cntUsage", wintypes.DWORD),
                        ("th32ProcessID", wintypes.DWORD), ("th32DefaultHeapID", ctypes.c_size_t),
                        ("th32ModuleID", wintypes.DWORD), ("cntThreads", wintypes.DWORD),
                        ("th32ParentProcessID", wintypes.DWORD), ("pcPriClassBase", wintypes.LONG),
                        ("dwFlags", wintypes.DWORD), ("szExeFile", ctypes.c_wchar * 260)]

        kernel32 = ctypes.windll.kernel32
        kernel32.CreateToolhelp32Snapshot.restype = wintypes.HANDLE
        kernel32.CreateToolhelp32Snapshot.argtypes = (wintypes.DWORD, wintypes.DWORD)
        kernel32.Process32FirstW.argtypes = (wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W))
        kernel32.Process32NextW.argtypes = (wintypes.HANDLE, ctypes.POINTER(PROCESSENTRY32W))
        kernel32.OpenProcess.restype = wintypes.HANDLE
        kernel32.OpenProcess.argtypes = (wintypes.DWORD, wintypes.BOOL, wintypes.DWORD)
        kernel32.QueryFullProcessImageNameW.argtypes = (wintypes.HANDLE, wintypes.DWORD,
                                                         wintypes.LPCWSTR, wintypes.LPWSTR,
                                                         ctypes.POINTER(wintypes.DWORD))
        kernel32.CloseHandle.argtypes = (wintypes.HANDLE,)

        def full_path(pid):
            handle = kernel32.OpenProcess(0x1000, False, pid)  # PROCESS_QUERY_LIMITED_INFORMATION
            if not handle:
                return ""
            try:
                buffer = ctypes.create_unicode_buffer(1024)
                size = wintypes.DWORD(len(buffer))
                if kernel32.QueryFullProcessImageNameW(handle, 0, None, buffer, ctypes.byref(size)):
                    return buffer.value
                return ""
            finally:
                kernel32.CloseHandle(handle)

        snapshot = kernel32.CreateToolhelp32Snapshot(0x00000002, 0)  # TH32CS_SNAPPROCESS
        if not snapshot or snapshot == wintypes.HANDLE(-1).value:
            return None
        rows = []
        try:
            entry = PROCESSENTRY32W()
            entry.dwSize = ctypes.sizeof(entry)
            if kernel32.Process32FirstW(snapshot, ctypes.byref(entry)):
                while True:
                    rows.append({"name": entry.szExeFile, "pid": int(entry.th32ProcessID),
                                 "path": full_path(int(entry.th32ProcessID))})
                    if len(rows) > 10000 or not kernel32.Process32NextW(snapshot, ctypes.byref(entry)):
                        break
        finally:
            kernel32.CloseHandle(snapshot)
        return rows
    except Exception:  # any ctypes/WinAPI surprise -> tasklist fallback
        return None


def paths_by_name_from_snapshot(rows):
    paths = {}
    for row in rows or []:
        path = (row.get("path") or "").strip()
        if path:
            paths.setdefault((row.get("name") or "").lower(), set()).add(normalize_rule(path))
    return paths


def running_processes():
    snapshot = process_snapshot()
    if snapshot is not None:
        return sorted({row["name"] for row in snapshot if valid_name(row.get("name", ""))}, key=str.lower)
    result = run_hidden(["tasklist", "/FO", "CSV", "/NH"])
    if result.returncode:
        raise RuntimeError(result.stderr or result.stdout)
    return sorted({row[0] for row in csv.reader(io.StringIO(result.stdout))
                   if row and valid_name(row[0])}, key=str.lower)


def running_process_rows():
    """Rows for the picker: snapshot if possible, tasklist names otherwise."""
    snapshot = process_snapshot()
    if snapshot is not None:
        rows = [row for row in snapshot if valid_name(row.get("name", ""))]
        return sorted(rows, key=lambda r: (r["name"].lower(), r["pid"]))
    return [{"name": name, "pid": None, "path": ""} for name in running_processes()]


def targets_for_rules(names, running_lower, paths_by_name):
    """Which configured rules match a running process right now.

    A bare-name rule matches any number of copies; a full-path rule matches
    only that exact copy (falling back to name matching when no path
    information is available at all for that image name).
    """
    targets = []
    for rule in names or []:
        if not valid_rule(rule):
            continue
        name_lower = rule_name(rule).lower()
        if name_lower not in running_lower:
            continue
        if rule_is_path(rule):
            known_paths = paths_by_name.get(name_lower) if paths_by_name else None
            if known_paths and normalize_rule(rule) not in known_paths:
                continue
        targets.append(rule)
    return targets


def target_details(names, snapshot=None):
    """Matching rules with the PIDs of the copies they match.

    A bare-name rule matches every copy; a full-path rule matches only
    copies whose executable path is exactly that path (when path info is
    available). Falls back to tasklist names (no PIDs/paths) if needed.
    """
    if snapshot is None:
        snapshot = process_snapshot()
    if snapshot is not None:
        rows = snapshot
    else:
        rows = [{"name": n, "pid": None, "path": ""} for n in running_processes()]
    paths_by_name = paths_by_name_from_snapshot(rows)
    details = []
    for rule in names or []:
        if not valid_rule(rule):
            continue
        name_lower = rule_name(rule).lower()
        known_paths = paths_by_name.get(name_lower)
        matched_pids = []
        matched_any = False
        for row in rows:
            if (row.get("name") or "").lower() != name_lower:
                continue
            matched_any = True
            if rule_is_path(rule) and known_paths:
                if normalize_rule(row.get("path") or "") == normalize_rule(rule):
                    matched_pids.append(row.get("pid"))
            else:
                matched_pids.append(row.get("pid"))
        if matched_any and (not rule_is_path(rule) or not known_paths or matched_pids):
            details.append({"rule": rule, "name": rule_name(rule),
                            "pids": [p for p in matched_pids if p is not None]})
    return details


def find_targets(names, snapshot=None):
    """Rules from `names` that are running now (dry-run preview uses this)."""
    return [detail["rule"] for detail in target_details(names, snapshot=snapshot)]


def wait_until_stopped(names, timeout=3.0, interval=0.25):
    """Poll until none of `names` run any more; returns the still-running subset."""
    remaining = {rule_name(n).lower(): n for n in names}
    deadline = time.monotonic() + timeout
    while remaining:
        running_lower = {n.lower() for n in running_processes()}
        remaining = {key: orig for key, orig in remaining.items() if key in running_lower}
        if not remaining or time.monotonic() >= deadline:
            break
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
    return set(remaining.values())


def wait_until_pids_gone(pids, timeout=3.0, interval=0.25):
    """Poll until none of `pids` exist any more; returns the surviving PIDs."""
    remaining = {int(p) for p in pids if p is not None}
    deadline = time.monotonic() + timeout
    while remaining:
        snapshot = process_snapshot()
        if snapshot is None:
            break  # cannot verify by PID without a snapshot; trust taskkill's code
        alive = {int(row.get("pid")) for row in snapshot if row.get("pid") is not None}
        remaining &= alive
        if not remaining or time.monotonic() >= deadline:
            break
        time.sleep(min(interval, max(0.0, deadline - time.monotonic())))
    return remaining


def terminate_targets(targets, force=False, details=None):
    """Soft-close targets, verify they exited, optionally force-kill survivors.

    Full-path rules with known PIDs are closed by PID (only that exact copy);
    bare-name rules are closed by image name (all copies), as before.
    Returns [(rule, ok, message)] where ok means the process is really gone.
    """
    pids_by_rule = {}
    if details:
        pids_by_rule = {d["rule"]: list(d.get("pids") or []) for d in details}

    def kill_args(rule, force_kill):
        pids = pids_by_rule.get(rule) or []
        if rule_is_path(rule) and pids:
            return [["taskkill", "/PID", str(pid)] + (["/F"] if force_kill else [])
                    for pid in pids]
        return [["taskkill", "/IM", rule_name(rule)] + (["/F"] if force_kill else [])]

    def still_running(rules):
        still = set()
        pid_still = set()
        for rule in rules:
            pids = pids_by_rule.get(rule) or []
            if rule_is_path(rule) and pids:
                pid_still |= wait_until_pids_gone(pids, timeout=SOFT_CLOSE_TIMEOUT)
            else:
                still |= wait_until_stopped([rule], timeout=SOFT_CLOSE_TIMEOUT)
        for rule in rules:
            pids = set(pids_by_rule.get(rule) or [])
            if rule_is_path(rule) and pids:
                if pids & pid_still:
                    still.add(rule)
            elif rule in still:
                still.add(rule)
        return still

    state = {}
    for rule in targets:
        ok, messages = True, []
        for args in kill_args(rule, False):
            result = run_hidden(args)
            ok = ok and result.returncode == 0
            message = (result.stdout or result.stderr or "").strip()
            if message:
                messages.append(message)
        state[rule] = [ok, " ".join(messages)]
    still = still_running(targets) if targets else set()
    if still and force:
        for rule in targets:
            if rule not in still:
                continue
            for args in kill_args(rule, True):
                result = run_hidden(args)
                message = (result.stdout or result.stderr or "").strip()
                if message:
                    state[rule][1] = message
                state[rule][0] = result.returncode == 0
        # Re-verify with the shorter force timeout semantics.
        still = set()
        for rule in targets:
            pids = pids_by_rule.get(rule) or []
            if rule_is_path(rule) and pids:
                if wait_until_pids_gone(pids, timeout=FORCE_CLOSE_TIMEOUT):
                    still.add(rule)
            elif wait_until_stopped([rule], timeout=FORCE_CLOSE_TIMEOUT):
                still.add(rule)
    results = []
    for rule in targets:
        ok, message = state[rule]
        if rule in still:
            ok = False
            message = (message + " Процесс всё ещё работает (возможно, нужны права администратора "
                       "или программа игнорирует закрытие).").strip()
        results.append((rule, ok, message))
    return results


def clean(names, dry_run=False, force=False):
    global LAST_MEMORY_CHANGE
    LAST_MEMORY_CHANGE = None
    details = target_details(names)
    targets = [d["rule"] for d in details]
    if dry_run:
        return [(name, True, "dry-run: было бы закрыто, сейчас ничего не закрывается") for name in targets]
    before = available_memory() if targets else None
    results = terminate_targets(targets, force=force, details=details) if targets else []
    for name, ok, message in results:
        log_event(f"{name}: {'закрыт' if ok else 'не удалось закрыть'}"
                  + (f"; {message}" if message else ""))
        record_event("process_close_failed" if not ok else "process_closed",
                     process=rule_name(name), rule=name, success=ok, message=message)
    if targets:
        # Give the OS a moment to actually reclaim the memory before measuring.
        time.sleep(0.5)
        after = available_memory()
        if before is not None and after is not None:
            LAST_MEMORY_CHANGE = after - before
        log_event(memory_text(LAST_MEMORY_CHANGE))
        record_event("clean_summary", count=len(results),
                     succeeded=sum(1 for _, ok, _ in results if ok),
                     failed=sum(1 for _, ok, _ in results if not ok),
                     memory_change_mb=(round(LAST_MEMORY_CHANGE / 1048576, 1)
                                       if LAST_MEMORY_CHANGE is not None else None))
    return results


def base_args():
    """Command that launches this app itself (GUI mode, no flags)."""
    exe = Path(sys.executable)
    if getattr(sys, "frozen", False):
        return [str(exe)]
    if exe.name.lower() == "python.exe" and exe.with_name("pythonw.exe").exists():
        exe = exe.with_name("pythonw.exe")
    return [str(exe), str(Path(__file__).resolve())]


def worker_args():
    """Use the executable itself when bundled, otherwise run the Python script."""
    return base_args() + ["--background"]


def gui_args():
    return base_args()


def _popen_env():
    env = os.environ.copy()
    # A one-file PyInstaller worker must outlive the GUI and unpack independently.
    if getattr(sys, "frozen", False):
        env["PYINSTALLER_RESET_ENVIRONMENT"] = "1"
    return env


def launch_gui():
    subprocess.Popen(gui_args(), env=_popen_env(),
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True)


def startup_command():
    return subprocess.list2cmdline(worker_args() + ["--startup"])


def set_startup(enabled):
    import winreg
    key_path = r"Software\Microsoft\Windows\CurrentVersion\Run"
    with winreg.CreateKey(winreg.HKEY_CURRENT_USER, key_path) as key:
        if enabled:
            winreg.SetValueEx(key, APP_NAME, 0, winreg.REG_SZ, startup_command())
        else:
            try:
                winreg.DeleteValue(key, APP_NAME)
            except FileNotFoundError:
                pass


def startup_entry_command():
    """Current HKCU Run value for QuietStart, or None if the entry is absent."""
    import winreg
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Microsoft\Windows\CurrentVersion\Run") as key:
            value, _ = winreg.QueryValueEx(key, APP_NAME)
            return value if isinstance(value, str) else None
    except OSError:
        return None


def classify_startup_command(command, expected_commands, path_exists=None):
    """'ok' | 'missing' | 'outdated' (old location still exists) | 'stale' (path gone)."""
    if command is None:
        return "missing"
    if command in set(expected_commands or ()):
        return "ok"
    if path_exists is None:
        path_exists = lambda p: Path(p).exists()
    exe = first_executable(command)
    if exe and path_exists(exe):
        return "outdated"
    return "stale"


def startup_path_state():
    expected = {startup_command(), subprocess.list2cmdline(worker_args())}
    return classify_startup_command(startup_entry_command(), expected)


def startup_enabled():
    try:
        return startup_path_state() == "ok"
    except Exception:
        return False


def tray_available():
    """True if the optional tray dependencies (pystray + Pillow) are importable."""
    try:
        import pystray
        import PIL.Image
        _ = (pystray, PIL.Image)
        return True
    except Exception:
        return False


def _tray_image():
    from PIL import Image, ImageDraw
    image = Image.new("RGBA", (64, 64), (0, 0, 0, 0))
    draw = ImageDraw.Draw(image)
    draw.rounded_rectangle([4, 4, 60, 60], radius=14, fill=(32, 43, 60, 255))
    draw.ellipse([14, 14, 50, 50], outline=(45, 212, 191, 255), width=5)
    draw.line([36, 38, 48, 48], fill=(45, 212, 191, 255), width=5)
    return image


def _tray_open(icon, item):
    try:
        launch_gui()
    except OSError as exc:
        log_event(f"Не удалось открыть QuietStart из трея: {exc}")


def _tray_toggle_pause(icon, item):
    try:
        active = toggle_snooze()
        update_worker_status(state="paused" if active else "running",
                             paused_until=load_config().get("snooze_until"))
    except (OSError, subprocess.SubprocessError) as exc:
        log_event(f"Ошибка паузы из трея: {exc}")


def _tray_clean_now(icon, item):
    try:
        cfg = load_config()
        results = clean(cfg["processes"], force=cfg.get("force_close", False))
        if _TRAY_ICON is not None and results:
            done = ", ".join(rule_name(n) for n, ok, _ in results if ok)
            if done:
                _tray_notify(f"Закрыто: {done}")
    except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
        log_event(f"Ошибка закрытия из трея: {exc}")


def _tray_exit(icon, item):
    try:
        cfg = load_config()
        cfg["enabled"] = False
        save_config(cfg)
    except OSError as exc:
        log_event(f"Не удалось выключить фоновую проверку из трея: {exc}")
    stop_tray()


def _tray_notify(message):
    try:
        if _TRAY_ICON is not None:
            _TRAY_ICON.notify(message, "QuietStart")
    except Exception:
        pass


def start_tray():
    """Start the (optional) tray icon in a daemon thread. Never raises."""
    global _TRAY_ICON
    if _TRAY_ICON is not None:
        return True
    if not tray_available():
        log_event("Иконка в трее недоступна: установите зависимости из requirements.txt (pystray, Pillow)")
        return False
    try:
        import pystray
        menu = pystray.Menu(
            pystray.MenuItem("Открыть QuietStart", _tray_open),
            pystray.MenuItem("Закрыть выбранные сейчас", _tray_clean_now),
            pystray.MenuItem("Пауза на 1 час", _tray_toggle_pause,
                             checked=lambda item: snooze_active(load_config())),
            pystray.MenuItem("Выключить фоновую проверку и выйти", _tray_exit),
        )
        icon = pystray.Icon("QuietStart", _tray_image(), "QuietStart", menu)
        _TRAY_ICON = icon

        def run_icon():
            try:
                icon.run()
            except Exception as exc:  # tray must never take the worker down
                log_event(f"Ошибка иконки в трее: {exc}")

        threading.Thread(target=run_icon, name="QuietStartTray", daemon=True).start()
        return True
    except Exception as exc:
        log_event(f"Не удалось показать иконку в трее: {exc}")
        _TRAY_ICON = None
        return False


def stop_tray():
    global _TRAY_ICON
    icon, _TRAY_ICON = _TRAY_ICON, None
    if icon is not None:
        try:
            icon.stop()
        except Exception:
            pass


def wait_for_reload(seconds):
    """Sleep up to `seconds`, waking early if the config file changes.

    Returns "timeout", "changed" or "disabled". Checking the file's mtime
    each second is far cheaper than re-reading/parsing the config.
    """
    if seconds <= 0:
        return "timeout"
    start_mtime = config_mtime()
    deadline = time.monotonic() + seconds
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return "timeout"
        time.sleep(min(1.0, remaining))
        if config_mtime() != start_mtime:
            return "disabled" if not load_config().get("enabled") else "changed"
        if time.monotonic() >= deadline:
            return "timeout"


def _status_after_clean(results, next_check_at=None, state="running"):
    update_worker_status(
        running=True, state=state, paused_until=None,
        last_check=now_iso(), next_check_at=next_check_at,
        last_closed=[rule_name(n) for n, ok, _ in results if ok],
        last_failed=[rule_name(n) for n, ok, _ in results if not ok])


def background(at_startup=False):
    # A named mutex prevents multiple copies of the background worker.
    import ctypes
    from ctypes import wintypes
    kernel = ctypes.windll.kernel32
    kernel.CreateMutexW.argtypes = (ctypes.c_void_p, wintypes.BOOL, wintypes.LPCWSTR)
    kernel.CreateMutexW.restype = wintypes.HANDLE
    kernel.CloseHandle.argtypes = (wintypes.HANDLE,)
    handle = kernel.CreateMutexW(None, False, "Local\\QuietStartWorker")
    if not handle:
        return
    if kernel.GetLastError() == 183:
        kernel.CloseHandle(handle)
        return
    tray_started = False
    try:
        update_worker_status(running=True, state="starting", paused_until=None,
                             pid=os.getpid(), started_at=now_iso(),
                             mode="startup" if at_startup else "background")
        record_event("worker_started", mode="startup" if at_startup else "background")
        config = load_config()
        if config.get("tray_icon", True):
            tray_started = start_tray()
        if at_startup and config["startup_cleanup"] and not snooze_active(config):
            # Several passes: apps start at different speeds after logon.
            # This never turns into continuous monitoring by itself — after
            # the passes the loop below only runs if continuous mode is on.
            for delay in STARTUP_PASS_DELAYS:
                if delay:
                    outcome = wait_for_reload(delay)
                    if outcome == "disabled":
                        break
                config = load_config()
                if not config["startup_cleanup"] or snooze_active(config):
                    break
                try:
                    log_event("Проверка выбранных программ при входе в Windows")
                    found = set(scan_startup_candidates())
                    targets = startup_targets(config, found)
                    results = clean(targets, force=config.get("force_close", False))
                    _status_after_clean(results)
                except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                    log_event(f"Ошибка проверки при входе: {exc}")
                    update_worker_status(running=True, state="running", last_check=now_iso())
        while True:
            config = load_config()
            if not config["enabled"]:
                break
            if snooze_active(config):
                until = parse_iso(config.get("snooze_until"))
                update_worker_status(running=True, state="paused",
                                     paused_until=config.get("snooze_until"),
                                     next_check_at=config.get("snooze_until"))
                wait_seconds = max(1.0, (until - now_local()).total_seconds()) if until else 60.0
                outcome = wait_for_reload(wait_seconds)
                if outcome == "disabled":
                    break
                continue
            try:
                results = clean(config["processes"], force=config.get("force_close", False))
                next_check = (now_local() + timedelta(seconds=config["interval"])).isoformat(timespec="seconds")
                _status_after_clean(results, next_check_at=next_check)
                if tray_started and results:
                    done = [rule_name(n) for n, ok, _ in results if ok]
                    if done:
                        _tray_notify("Закрыто: " + ", ".join(done))
            except (OSError, subprocess.SubprocessError, RuntimeError) as exc:
                log_event(f"Ошибка фоновой проверки: {exc}")
                update_worker_status(running=True, state="running", last_check=now_iso())
            # Wake early on a settings save so disabling/shortening the
            # interval takes effect at once instead of after a full cycle;
            # the loop head re-loads the config and honours "enabled".
            wait_for_reload(config["interval"])
    finally:
        if tray_started:
            stop_tray()
        update_worker_status(running=False, state="stopped", next_check_at=None, paused_until=None)
        record_event("worker_stopped")
        kernel.CloseHandle(handle)


def launch_worker():
    subprocess.Popen(worker_args(), env=_popen_env(),
                     creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0), close_fds=True)


def gui():
    import queue
    import tkinter as tk
    from tkinter import ttk, messagebox, filedialog

    root = tk.Tk()
    root.title("QuietStart — чистый запуск")
    root.geometry("800x860")
    root.minsize(700, 720)
    root.configure(bg="#f4f6fa")
    style = ttk.Style(root)
    style.theme_use("clam")
    style.configure("TFrame", background="#f4f6fa")
    style.configure("TLabel", background="#f4f6fa", foreground="#202b3c", font=("Segoe UI", 10))
    style.configure("Warning.TLabel", background="#f4f6fa", foreground="#9a3412", font=("Segoe UI", 10, "bold"))
    style.configure("Title.TLabel", font=("Segoe UI", 22, "bold"))
    style.configure("TButton", font=("Segoe UI", 10), padding=7)
    style.configure("TCheckbutton", background="#f4f6fa", font=("Segoe UI", 10))
    frame = ttk.Frame(root, padding=22)
    frame.pack(fill="both", expand=True)
    ttk.Label(frame, text="QuietStart", style="Title.TLabel").pack(anchor="w")
    ttk.Label(frame, text="Меньше лишних окон после запуска Windows.").pack(anchor="w", pady=(2, 12))

    cfg0 = load_config()
    process_rows = rows_from_config(cfg0)
    startup_names = list(cfg0.get("startup_processes", []))

    ttk.Label(frame, text="Закрывать только эти процессы (☑ — закрывать, ☐ — временно не трогать):").pack(anchor="w")
    tree_frame = ttk.Frame(frame)
    tree_frame.pack(fill="x", pady=(6, 4))
    tree = ttk.Treeview(tree_frame, columns=("enabled", "process", "path"),
                        show="headings", height=7, selectmode="extended")
    tree.heading("enabled", text="Закрывать")
    tree.heading("process", text="Процесс (.exe)")
    tree.heading("path", text="Путь (пусто — любая копия)")
    tree.column("enabled", width=85, anchor="center", stretch=False)
    tree.column("process", width=180, stretch=False)
    tree.column("path", width=430)
    tree.pack(fill="x", side="left", expand=True)
    tree_scroll = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
    tree_scroll.pack(side="right", fill="y")
    tree.configure(yscrollcommand=tree_scroll.set)

    def rebuild_tree(select_idx=None):
        for item in tree.get_children():
            tree.delete(item)
        for idx, row in enumerate(process_rows):
            rule = row["rule"]
            name = rule_name(rule)
            directory = rule[:-len(name)].rstrip("\\/") if rule_is_path(rule) else ""
            tree.insert("", "end", iid=str(idx),
                        values=("☑" if row.get("enabled") else "☐", name,
                                directory if directory else "— (любая копия)"))
        if select_idx is not None and 0 <= select_idx < len(process_rows):
            tree.selection_set(str(select_idx))
            tree.focus(str(select_idx))

    def toggle_row(idx):
        if 0 <= idx < len(process_rows):
            process_rows[idx]["enabled"] = not process_rows[idx].get("enabled")
            rebuild_tree(idx)

    def on_tree_click(event):
        item = tree.identify_row(event.y)
        if item and tree.identify_cell(event.x, event.y) == "#1":
            toggle_row(int(item))
            return "break"

    def on_tree_double(event):
        item = tree.identify_row(event.y)
        if item and tree.identify_cell(event.x, event.y) != "#1":
            toggle_row(int(item))
            return "break"

    def delete_selected_rows(event=None):
        selected = [int(i) for i in tree.selection()]
        if not selected:
            return "break"
        for idx in sorted(selected, reverse=True):
            if 0 <= idx < len(process_rows):
                del process_rows[idx]
        rebuild_tree(min(selected[0], len(process_rows) - 1) if process_rows else None)
        return "break"

    tree.bind("<Button-1>", on_tree_click)
    tree.bind("<Double-1>", on_tree_double)
    tree.bind("<Delete>", delete_selected_rows)
    rebuild_tree()

    manual_row = ttk.Frame(frame)
    manual_row.pack(fill="x", pady=(2, 6))
    ttk.Label(manual_row, text="Добавить вручную (.exe или полный путь):").pack(side="left")
    manual_entry = ttk.Entry(manual_row, width=34)
    manual_entry.pack(side="left", padx=(8, 6), fill="x", expand=True)

    def add_manual(event=None):
        rule = manual_entry.get().strip()
        if len(rule) >= 2 and rule[0] == rule[-1] and rule[0] in "\"'":
            rule = rule[1:-1].strip()
        if not rule:
            return
        if not valid_rule(rule):
            messagebox.showerror("Не удалось добавить",
                                 f"Недопустимое или защищённое имя/путь: {rule}")
            return
        add_process_row(process_rows, rule)
        rebuild_tree(len(process_rows) - 1)
        manual_entry.delete(0, "end")
        manual_entry.focus_set()

    ttk.Button(manual_row, text="Добавить", command=add_manual).pack(side="right")
    manual_entry.bind("<Return>", add_manual)
    ttk.Label(frame, text="Полный путь означает: закрывать только эту конкретную копию программы, а не все с таким именем.").pack(anchor="w")

    row = ttk.Frame(frame)
    row.pack(fill="x", pady=10)
    ttk.Label(row, text="Проверять каждые (сек):").pack(side="left")
    interval = tk.StringVar(value=str(cfg0["interval"]))
    ttk.Combobox(row, textvariable=interval, width=9, state="normal",
                 values=["15", "30", "60", "120", "300", "600", "1800", "3600"]).pack(side="left", padx=8)

    enabled = tk.BooleanVar(value=cfg0["enabled"])
    try:
        startup_initial = startup_enabled()
    except Exception:
        startup_initial = False
    startup = tk.BooleanVar(value=startup_initial or bool(cfg0.get("startup_cleanup")))
    startup_cleanup = tk.BooleanVar(value=cfg0["startup_cleanup"])
    force_close = tk.BooleanVar(value=bool(cfg0.get("force_close")))
    tray_icon_var = tk.BooleanVar(value=bool(cfg0.get("tray_icon", True)))
    pause_var = tk.BooleanVar(value=snooze_active(cfg0))
    startup_summary = tk.StringVar()
    worker_status_var = tk.StringVar(value="Фоновая проверка: …")
    startup_hint_var = tk.StringVar()
    status = tk.StringVar(value="Ничего не закрывается, пока вы не выберете процессы.")
    if LAST_CONFIG_ERRORS:
        status.set("⚠ Настройки при загрузке были исправлены: " + "; ".join(LAST_CONFIG_ERRORS[:2])
                   + " Полное описание — в журнале.")

    def update_startup_summary():
        startup_summary.set("При входе закрывать: " + (", ".join(startup_names) if startup_names else "ничего не выбрано"))

    def refresh_startup_hint():
        try:
            state = startup_path_state()
        except Exception:
            state = "missing"
        if state == "stale":
            startup_hint_var.set("⚠ В автозагрузке есть старая запись QuietStart, но файл по этому пути не найден. "
                                 "Нажмите «Сохранить», чтобы исправить путь.")
        elif state == "outdated":
            startup_hint_var.set("⚠ В автозагрузке осталась запись QuietStart от прежнего расположения программы. "
                                 "Нажмите «Сохранить», чтобы обновить путь.")
        elif state == "ok":
            startup_hint_var.set("Автозапуск при входе в Windows включён и указывает на этот файл программы.")
        else:
            startup_hint_var.set("")

    def refresh_worker_status(schedule=True):
        try:
            seconds = int(interval.get())
        except (ValueError, tk.TclError):
            seconds = 60
        worker_status_var.set(worker_status_text(read_worker_status(), interval=seconds))
        if schedule:
            root.after(5000, lambda: refresh_worker_status(True))

    def apply_config_to_gui(cfg):
        process_rows[:] = rows_from_config(cfg)
        rebuild_tree()
        interval.set(str(cfg.get("interval", 60)))
        enabled.set(bool(cfg.get("enabled")))
        startup_cleanup.set(bool(cfg.get("startup_cleanup")))
        startup_names[:] = list(cfg.get("startup_processes", []))
        update_startup_summary()
        force_close.set(bool(cfg.get("force_close")))
        tray_icon_var.set(bool(cfg.get("tray_icon", True)))
        pause_var.set(snooze_active(cfg))
        try:
            startup_now = startup_enabled()
        except Exception:
            startup_now = False
        startup.set(startup_now or bool(cfg.get("startup_cleanup")))
        refresh_startup_hint()
        refresh_worker_status(schedule=False)

    ttk.Checkbutton(frame, text="Автоматически закрывать выбранные процессы", variable=enabled).pack(anchor="w")
    ttk.Checkbutton(frame, text="Запускать в фоне при входе в Windows", variable=startup).pack(anchor="w", pady=(4, 2))
    ttk.Label(frame, textvariable=startup_hint_var, wraplength=700, style="Warning.TLabel").pack(anchor="w", pady=(0, 6))
    ttk.Checkbutton(frame, text="Один раз при входе закрывать выбранные найденные приложения (не файлы)", variable=startup_cleanup).pack(anchor="w")
    ttk.Label(frame, textvariable=startup_summary, wraplength=700).pack(anchor="w", pady=(4, 4))
    ttk.Checkbutton(frame, text="Если обычное закрытие не сработало — закрывать принудительно", variable=force_close).pack(anchor="w")
    ttk.Checkbutton(frame, text="Пауза на 1 час (временно ничего не закрывать)", variable=pause_var).pack(anchor="w", pady=(4, 0))
    ttk.Checkbutton(frame, text="Показывать иконку в трее, если доступна", variable=tray_icon_var).pack(anchor="w", pady=(2, 8))
    ttk.Label(frame, textvariable=worker_status_var, wraplength=700).pack(anchor="w", pady=(0, 4))

    def settings():
        names, disabled = rows_to_config(process_rows)
        try:
            seconds = int(interval.get())
        except (ValueError, tk.TclError):
            raise ValueError("Интервал должен быть числом от 10 до 3600 секунд.")
        if not 10 <= seconds <= 3600:
            raise ValueError("Интервал должен быть от 10 до 3600 секунд.")
        if startup_cleanup.get() and not startup.get():
            raise ValueError("Для проверки при входе включите запуск в фоне при входе в Windows.")
        if startup_cleanup.get() and not startup_names:
            raise ValueError("Сначала найдите и выберите приложения для закрытия при входе.")
        return {"processes": names, "disabled_processes": disabled, "interval": seconds,
                "enabled": enabled.get(), "startup_cleanup": startup_cleanup.get(),
                "startup_processes": list(startup_names), "force_close": force_close.get(),
                "tray_icon": tray_icon_var.get(),
                "snooze_until": snooze_value_for_save(pause_var.get(), load_config()),
                "schema_version": CONFIG_VERSION}

    def persist_current_settings():
        data = settings()
        saved = save_config(data)
        set_startup(startup.get())
        return saved

    def save():
        try:
            data = persist_current_settings()
            record_event("settings_saved", processes=len(data["processes"]), enabled=data["enabled"])
            log_event("Настройки сохранены")
            if data["enabled"]:
                launch_worker()
            status.set("Настройки сохранены. " + ("Фоновая проверка включена." if data["enabled"] else "Фоновая проверка выключена."))
        except (ValueError, OSError) as e:
            messagebox.showerror("Не удалось сохранить", str(e))
        refresh_startup_hint()
        root.after(800, lambda: refresh_worker_status(schedule=False))

    def reset_defaults():
        if not messagebox.askyesno("Сброс настроек",
                                   "Сбросить все настройки QuietStart к значениям по умолчанию?\n"
                                   "Список процессов будет очищен, автозапуск при входе выключен."):
            return
        try:
            data = default_config()
            save_config(data)
            set_startup(False)
            record_event("config_reset")
            apply_config_to_gui(data)
            status.set("Настройки сброшены. Автоматическое закрытие выключено.")
        except OSError as e:
            messagebox.showerror("Не удалось сбросить настройки", str(e))

    def export_settings():
        try:
            persist_current_settings()
        except (ValueError, OSError) as e:
            messagebox.showerror("Не удалось подготовить экспорт", str(e))
            return
        path = filedialog.asksaveasfilename(
            title="Экспорт настроек", defaultextension=".json",
            initialfile="quietstart-config.json",
            filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            Path(path).write_text(config_path().read_text(encoding="utf-8"), encoding="utf-8")
            status.set(f"Настройки экспортированы в {path}.")
        except OSError as e:
            messagebox.showerror("Не удалось экспортировать настройки", str(e))

    def import_settings():
        path = filedialog.askopenfilename(
            title="Импорт настроек", filetypes=[("JSON", "*.json"), ("Все файлы", "*.*")])
        if not path:
            return
        try:
            raw = Path(path).read_bytes()
            data = json.loads(raw.decode("utf-8"))
            if not isinstance(data, dict):
                raise ValueError("В файле нет объекта настроек QuietStart.")
            cfg, errors = validate_config_data(data)
            if errors and not messagebox.askyesno(
                    "Импорт с исправлениями",
                    "Часть настроек в файле недопустима и будет заменена значениями по умолчанию:\n\n"
                    + "\n".join(errors[:8]) + "\n\nИмпортировать исправленную версию?"):
                return
            if not messagebox.askyesno("Импорт настроек",
                                       "Текущие настройки будут заменены импортированными. Продолжить?"):
                return
            save_config(cfg)
            record_event("config_imported", errors=len(errors))
        except (OSError, ValueError) as e:
            messagebox.showerror("Не удалось импортировать настройки", str(e))
            return
        apply_config_to_gui(cfg)
        if cfg.get("enabled"):
            launch_worker()
        status.set("Настройки импортированы." + (f" Исправлено записей: {len(errors)}." if errors else ""))

    def choose():
        try:
            proc_rows = running_process_rows()
        except (OSError, subprocess.SubprocessError, RuntimeError) as e:
            messagebox.showerror("Ошибка списка процессов", str(e))
            return
        window = tk.Toplevel(root)
        window.title("Работающие процессы")
        window.geometry("680x520")
        ttk.Label(window, text="Выберите процессы для добавления (можно несколько):").pack(pady=8)
        search_var = tk.StringVar()
        search_row = ttk.Frame(window)
        search_row.pack(fill="x", padx=12, pady=(0, 6))
        ttk.Label(search_row, text="Поиск:").pack(side="left")
        search_entry = ttk.Entry(search_row, textvariable=search_var)
        search_entry.pack(side="left", fill="x", expand=True, padx=6)
        count_var = tk.StringVar(value="")
        box = tk.Listbox(window, selectmode="extended", font=("Consolas", 10))
        box.pack(fill="both", expand=True, padx=12)
        ttk.Label(window, textvariable=count_var).pack(pady=(4, 0))
        filtered = []

        def rebuild_picker(*_args):
            nonlocal filtered
            query = search_var.get().strip().lower()
            filtered = [r for r in proc_rows
                        if not query or query in r["name"].lower()
                        or query in (r.get("path") or "").lower()]
            box.delete(0, "end")
            existing = [row["rule"] for row in process_rows]
            for r in filtered:
                path_text = r.get("path") or "путь недоступен"
                pid_text = r.get("pid") if r.get("pid") is not None else "?"
                marker = "   ✓ уже в списке" if any(row_matches_snapshot(rule, r) for rule in existing) else ""
                box.insert("end", f"{r['name']}  •  PID {pid_text}  •  {path_text}{marker}")
            count_var.set(f"Показано: {len(filtered)} из {len(proc_rows)}. "
                          "Системные и защищённые процессы не показываются.")

        def add_selected(event=None):
            for i in box.curselection():
                if 0 <= i < len(filtered):
                    r = filtered[i]
                    add_process_row(process_rows, r.get("path") or r["name"])
            rebuild_tree(len(process_rows) - 1 if process_rows else None)
            window.destroy()

        search_entry.bind("<KeyRelease>", rebuild_picker)
        box.bind("<Double-1>", add_selected)
        rebuild_picker()
        buttons = ttk.Frame(window)
        buttons.pack(pady=10)
        ttk.Button(buttons, text="Добавить выбранные", command=add_selected).pack(side="left")
        ttk.Button(buttons, text="Отмена", command=window.destroy).pack(side="left", padx=8)
        search_entry.focus_set()
        try:
            window.grab_set()
        except tk.TclError:
            pass

    def choose_startup():
        try:
            entries = scan_startup_entries()
        except OSError as e:
            messagebox.showerror("Ошибка поиска", str(e))
            return
        window = tk.Toplevel(root)
        window.title("Кандидаты из автозагрузки")
        window.geometry("840x460")
        ttk.Label(window, text="Найдены известные приложения в автозагрузке Windows.\n"
                               "Выберите, что закрывать при входе. Список не полный; приложения не обязательно лишние.\n"
                               "Команда из реестра/папки Startup нигде не выполняется — программа только читает список.",
                  wraplength=810).pack(pady=8)
        box = tk.Listbox(window, selectmode="multiple", exportselection=False, font=("Consolas", 10))
        box.pack(fill="both", expand=True, padx=12)
        choices = list(entries)
        known = {e["name"] for e in choices}
        for name in startup_names:
            if name not in known:
                choices.append({"name": name, "command": "сохранено ранее (сейчас в автозагрузке не найдено)"})
        for index, entry in enumerate(choices):
            box.insert("end", f"{entry['name']}  —  {entry.get('command', '')}")
            if entry["name"] in startup_names:
                box.selection_set(index)
        if not choices:
            ttk.Label(window, text="Подходящих приложений не найдено.").pack()

        def apply():
            startup_names[:] = [choices[i]["name"] for i in box.curselection() if 0 <= i < len(choices)]
            update_startup_summary()
            window.destroy()

        buttons = ttk.Frame(window)
        buttons.pack(pady=10)
        ttk.Button(buttons, text="Применить выбор", command=apply).pack(side="left")
        ttk.Button(buttons, text="Отмена", command=window.destroy).pack(side="left", padx=8)

    def open_log():
        try:
            log_path().parent.mkdir(parents=True, exist_ok=True)
            log_path().touch(exist_ok=True)
            os.startfile(str(log_path()))
        except OSError as e:
            messagebox.showerror("Ошибка журнала", str(e))

    def show_history():
        events = read_events(300)
        stats = history_stats(events)
        window = tk.Toplevel(root)
        window.title("История QuietStart")
        window.geometry("820x460")
        ttk.Label(window, text=(f"Событий: {stats['total']}; закрыто процессов: {stats['closed']}; "
                                f"неудачных закрытий: {stats['failed']}; последнее событие: {format_ts(stats['last_ts'])}"),
                  wraplength=790).pack(pady=8)
        text = tk.Text(window, font=("Consolas", 9), wrap="none")
        text.pack(fill="both", expand=True, padx=12)
        if events:
            text.insert("1.0", "\n".join(format_event(e) for e in reversed(events)))
        else:
            text.insert("1.0", "История пуста. Сюда будут попадать закрытия, проверки и изменения настроек.")
        text.configure(state="disabled")
        ttk.Button(window, text="Закрыть", command=window.destroy).pack(pady=10)

    def preview_close():
        try:
            names = settings()["processes"]
            if not names:
                messagebox.showinfo("Список пуст", "Сначала добавьте имена процессов.")
                return
            targets = find_targets(names)
        except (ValueError, OSError, subprocess.SubprocessError, RuntimeError) as e:
            messagebox.showerror("Ошибка", str(e))
            return
        if targets:
            status.set("Будет закрыто сейчас: " + ", ".join(targets) + ". Ничего не закрыто.")
            messagebox.showinfo("Будет закрыто (dry-run)",
                                 "Сейчас были бы закрыты:\n\n" + "\n".join(targets)
                                 + "\n\nНа самом деле ничего не закрывается — это только предпросмотр.")
        else:
            status.set("Выбранные процессы сейчас не запущены.")
            messagebox.showinfo("Ничего не запущено", "Выбранные процессы сейчас не запущены.")

    def clean_now():
        try:
            names = settings()["processes"]
            if not names:
                messagebox.showinfo("Список пуст", "Сначала добавьте имена процессов.")
                return
            force_flag = bool(force_close.get())
            warning = ("Закрыть все запущенные экземпляры выбранных процессов? Несохранённые данные могут быть потеряны."
                       + ("\nПринудительный режим включён: если обычное закрытие не сработает, программа будет завершена насильно."
                          if force_flag else ""))
            if not messagebox.askyesno("Подтверждение", warning):
                return
        except (ValueError, OSError) as e:
            messagebox.showerror("Ошибка", str(e))
            return
        clean_btn.configure(state="disabled")
        status.set("Закрываю выбранные процессы…")
        result_queue = queue.Queue()

        def work():
            try:
                result_queue.put((clean(names, force=force_flag), None))
            except Exception as exc:  # delivered to the GUI thread below
                result_queue.put((None, exc))

        def poll():
            try:
                results, error = result_queue.get_nowait()
            except queue.Empty:
                root.after(100, poll)
                return
            clean_btn.configure(state="normal")
            if error is not None:
                status.set(f"Ошибка при закрытии: {error}")
                messagebox.showerror("Ошибка", str(error))
            elif not results:
                status.set("Выбранные процессы сейчас не запущены.")
            else:
                status.set("Результат: " + "; ".join(f"{n}: {'закрыт' if ok else 'не удалось закрыть'}"
                                                     for n, ok, _ in results)
                           + "\n" + memory_text(LAST_MEMORY_CHANGE))
                refresh_worker_status(schedule=False)

        threading.Thread(target=work, daemon=True).start()
        root.after(100, poll)

    buttons = ttk.Frame(frame)
    buttons.pack(fill="x", pady=(4, 0))
    ttk.Button(buttons, text="Выбрать из запущенных", command=choose).pack(side="left")
    ttk.Button(buttons, text="Убрать выбранные", command=delete_selected_rows).pack(side="left", padx=8)
    ttk.Button(buttons, text="Показать, что закроется", command=preview_close).pack(side="left")
    clean_btn = ttk.Button(buttons, text="Закрыть сейчас", command=clean_now)
    clean_btn.pack(side="left", padx=8)
    extra = ttk.Frame(frame)
    extra.pack(fill="x", pady=(8, 0))
    ttk.Button(extra, text="Найти приложения в автозагрузке", command=choose_startup).pack(side="left")
    ttk.Button(extra, text="История", command=show_history).pack(side="left", padx=8)
    ttk.Button(extra, text="Открыть журнал", command=open_log).pack(side="left")
    extra2 = ttk.Frame(frame)
    extra2.pack(fill="x", pady=(8, 0))
    ttk.Button(extra2, text="Экспорт настроек", command=export_settings).pack(side="left")
    ttk.Button(extra2, text="Импорт настроек", command=import_settings).pack(side="left", padx=8)
    ttk.Button(extra2, text="Обновить статус", command=lambda: refresh_worker_status(schedule=False)).pack(side="left")
    ttk.Button(extra2, text="Сбросить настройки", command=reset_defaults).pack(side="left", padx=8)
    ttk.Button(extra2, text="Сохранить", command=save).pack(side="right")
    ttk.Label(frame, textvariable=status, wraplength=700).pack(anchor="w", pady=(8, 0))
    ttk.Label(frame, text="Закрытие может привести к потере несохранённых данных. Процессы с галочкой закрываются регулярно, даже при ручном запуске.\n"
                          "Приложение не удаляет файлы и не отключает автозагрузку других программ.",
              wraplength=700).pack(anchor="w", pady=(10, 0))

    update_startup_summary()
    refresh_startup_hint()
    refresh_worker_status(schedule=True)
    root.mainloop()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--background", action="store_true")
    parser.add_argument("--startup", action="store_true")
    args = parser.parse_args()
    if sys.platform != "win32":
        print("QuietStart работает только в Windows.")
        return
    if args.background:
        background(at_startup=args.startup)
    else:
        gui()


if __name__ == "__main__":
    main()
