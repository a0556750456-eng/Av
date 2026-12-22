"""Local, single-user Windows installer for Manul."""

import hashlib
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
import webbrowser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import unquote, urlsplit


ROOT = Path(getattr(sys, "_MEIPASS", Path(__file__).resolve().parent))
ADB = ROOT / "platform-tools" / ("adb.exe" if os.name == "nt" else "adb")
API = "https://api.github.com/repos/a0556750456-eng/CLAUDE.md/releases"
PACKAGE = "com.manul.lock"
ADMIN = [f"{PACKAGE}/.admin.ManulDeviceAdminReceiver", f"{PACKAGE}/.ManulDeviceAdminReceiver"]
SERVICES = [
    [f"{PACKAGE}/.service.ManulAccessibilityService"],
    [f"{PACKAGE}/.SettingsAndShadeAccessibilityService",
     f"{PACKAGE}/.WhatsAppGuardAccessibilityService",
     f"{PACKAGE}/.MediaAndKeywordAccessibilityService"],
]
# Every Accessibility service in the current manifest. The first three are
# the core guards (required by find_components); AppLock and RemoteControl
# are inert while their feature is off, so enabling the service only makes
# the feature usable without a manual trip through Android Settings.
ACCESSIBILITY_SERVICES = [
    f"{PACKAGE}/.SettingsAndShadeAccessibilityService",
    f"{PACKAGE}/.WhatsAppGuardAccessibilityService",
    f"{PACKAGE}/.MediaAndKeywordAccessibilityService",
    f"{PACKAGE}/.AppLockAccessibilityService",
    f"{PACKAGE}/.RemoteControlAccessibilityService",
    f"{PACKAGE}/.service.ManulAccessibilityService",
]
NOTIFICATION_LISTENER = f"{PACKAGE}/.ManulMediaNotificationListener"
# Special-access AppOps that Android only grants from Settings screens
# (or not at all for a sideloaded app). Labels are shown to the user.
SPECIAL_APPOPS = [
    ("GET_USAGE_STATS", "גישה לנתוני שימוש"),
    ("SYSTEM_ALERT_WINDOW", "הצגה מעל אפליקציות"),
    ("WRITE_SETTINGS", "שינוי הגדרות מערכת"),
    ("REQUEST_INSTALL_PACKAGES", "התקנת אפליקציות"),
    ("SCHEDULE_EXACT_ALARM", "אזעקות מדויקות"),
    ("USE_FULL_SCREEN_INTENT", "התראות מסך מלא"),
]
MAX_APK = 2 * 1024 * 1024 * 1024
NO_WINDOW = getattr(subprocess, "CREATE_NO_WINDOW", 0)


class InstallerError(Exception):
    pass


def command(args, timeout=30):
    try:
        result = subprocess.run(
            [str(ADB), *args], capture_output=True, text=True, encoding="utf-8",
            errors="replace", timeout=timeout, creationflags=NO_WINDOW,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        raise InstallerError(f"לא ניתן להפעיל ADB או שהפעולה ארכה זמן רב מדי: {exc}") from exc
    output = (result.stdout + "\n" + result.stderr).strip()
    if result.returncode or re.search(r"(?im)^(?:error:|exception|security exception|failure\b)", output):
        raise InstallerError(output or f"ADB נכשל (קוד {result.returncode})")
    return output


def adb(serial, *args, timeout=30):
    return command(["-s", serial, *args], timeout)


def parse_devices(output):
    devices = []
    for line in output.splitlines():
        parts = line.split()
        if len(parts) < 2 or parts[0] == "List" or parts[0].startswith("*"):
            continue
        props = dict(p.split(":", 1) for p in parts[2:] if ":" in p)
        devices.append({"serial": parts[0], "state": parts[1],
                        "model": props.get("model", "").replace("_", " ")})
    return devices


def parse_accounts(output):
    lines = output.splitlines()
    sections = []
    for index, line in enumerate(lines):
        match = re.fullmatch(r"\s*Accounts:\s*(\d+)\s*", line)
        if not match:
            continue
        count = int(match.group(1))
        accounts = []
        for entry in lines[index + 1:index + 1 + count]:
            account = re.fullmatch(r"\s*Account \{name=(.*), type=(.*)\}\s*", entry)
            if not account:
                raise InstallerError("לא ניתן לפענח את רשימת החשבונות; יש לבדוק אותה ידנית במכשיר.")
            accounts.append({"name": account.group(1), "type": account.group(2)})
        if len(accounts) != count:
            raise InstallerError("רשימת החשבונות שהתקבלה אינה מלאה.")
        sections.extend(accounts)
    if not any(re.fullmatch(r"\s*Accounts:\s*\d+\s*", line) for line in lines):
        raise InstallerError("Android לא החזיר רשימת חשבונות מוכרת; לא ניתן לוודא מוכנות.")
    return sections



def parse_users(output):
    """Parse Android users and work profiles; unknown output must not look safe."""
    users = []
    for match in re.finditer(r"UserInfo\\{(?P<id>\\d+):(?P<name>[^:]*):(?P<flags>[0-9a-fA-F]+)\\}", output):
        flags = int(match.group("flags"), 16)
        if flags & 0x20:
            kind = "פרופיל עבודה"
        elif flags & 0x04:
            kind = "אורח"
        elif flags & 0x08:
            kind = "משתמש מוגבל"
        elif flags & 0x01:
            kind = "משתמש ראשי"
        else:
            kind = "משתמש נוסף"
        users.append({"id": int(match.group("id")), "name": match.group("name").strip(), "kind": kind})
    if not users:
        raise InstallerError("Android לא החזירה רשימת משתמשים שניתן לזהות; לא ניתן לוודא מוכנות.")
    return users


def device_users(serial):
    return parse_users(adb(serial, "shell", "pm", "list", "users", timeout=30))


def open_account_settings(serial):
    """Open the account screen using the same ordered intents as Switch Installer."""
    attempts = [
        ("shell", "am", "start", "-a", "android.settings.SYNC_SETTINGS"),
        ("shell", "am", "start", "-n", r"com.android.settings/.Settings\\$AccountDashboardActivity"),
        ("shell", "am", "start", "-a", "android.settings.SETTINGS"),
    ]
    for args in attempts:
        try:
            adb(serial, *args, timeout=20)
            return True
        except InstallerError:
            continue
    return False


def parse_owners(output):
    match = re.search(r"(?m)^\s*(\d+)\s+owners?:\s*$", output)
    if not match:
        raise InstallerError("Android החזיר תשובה לא מוכרת לבדיקת בעלי המכשיר: " + output)
    count = int(match.group(1))
    lines = re.findall(r"(?m)^\s*User\s+\d+:\s+admin=.*$", output)
    if len(lines) != count:
        raise InstallerError("רשימת בעלי המכשיר שהתקבלה אינה מלאה: " + output)
    return [line.strip() for line in lines if re.search(r"(?:^|,)DeviceOwner(?:,|$)", line)]


def parse_policy_owners(output):
    """Read the device-owner state from dumpsys device_policy output."""
    lines = output.splitlines()
    for index, line in enumerate(lines):
        if re.search(r"(?i)device owner(?:\s*\(user\s+\d+\))?\s*:", line):
            value = line.split(":", 1)[1].strip()
            if re.fullmatch(r"(?i)(?:null|none|<none>|no device owner)", value):
                return []
            if re.search(r"(?i)(?:ComponentInfo\{|admin=|[A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)", value):
                return [line.strip()]
            # Some Android releases print the owner component on the next line.
            for candidate in lines[index + 1:index + 4]:
                if re.search(r"(?i)(?:ComponentInfo\{|admin=)", candidate):
                    return [candidate.strip()]
            raise InstallerError("פורמט בעל המכשיר ב-dumpsys device_policy אינו מוכר; לא בוצע שינוי במכשיר.")
    raise InstallerError("לא ניתן למצוא בפלט Android את שורת Device Owner; לא ניתן לאמת בעלות בבטחה.")


def read_device_owners(serial):
    """Read Device Owner state across Android 9/10 OEM variations.

    Some Android builds expose dpm list-owners but return a format this
    installer cannot parse. In that case, retry using the stable
    dumpsys device_policy representation instead of treating the device
    as unverified immediately.
    """
    try:
        owners_output = adb(serial, "shell", "dpm", "list-owners", timeout=60)
        try:
            return parse_owners(owners_output)
        except InstallerError:
            # Several Android 10 vendor builds print the generic dpm usage
            # page for an unsupported subcommand. Never show that dump to users.
            pass
    except InstallerError as exc:
        detail = str(exc).lower()
        if "unknown command" not in detail and "usage: dpm" not in detail:
            raise

    policy_dump = adb(serial, "shell", "dumpsys", "device_policy", timeout=60)
    try:
        return parse_policy_owners(policy_dump)
    except InstallerError as exc:
        raise InstallerError(
            "Android לא החזירה שורת Device Owner שאפשר לזהות. "
            "בדיקת dpm list-owners אינה נתמכת במכשיר הזה, "
            "וגם dumpsys device_policy לא סיפק פורמט מוכר. "
            "לא בוצעו שינויים בטלפון."
        ) from exc


def android_sdk_version(serial):
    value = adb(serial, "shell", "getprop", "ro.build.version.sdk", timeout=10).strip()
    if not value.isdigit():
        raise InstallerError("לא ניתן לזהות את גרסת Android של המכשיר דרך ADB.")
    return int(value)


def device_provisioned_state(serial):
    value = adb(serial, "shell", "settings", "get", "global",
                "device_provisioned", timeout=10).strip()
    if value not in ("0", "1"):
        raise InstallerError(
            "Android לא החזירה מצב הגדרה ברור (device_provisioned). "
            "לא ננסה לשנות את מצב הניהול בלי לוודא שהמכשיר מוכן."
        )
    return value


def preflight(serial):
    devices = parse_devices(command(["devices", "-l"]))
    if not any(d["serial"] == serial and d["state"] == "device" for d in devices):
        raise InstallerError("המכשיר התנתק או שאישור ניפוי USB חסר. חברו אותו ואשרו את הבקשה בטלפון.")
    accounts = parse_accounts(adb(serial, "shell", "dumpsys", "account", timeout=60))
    owners = read_device_owners(serial)
    return accounts, owners


def preflight_check(serial):
    """Run non-destructive readiness checks; owner parsing is informational here."""
    devices = parse_devices(command(["devices", "-l"]))
    if not any(d["serial"] == serial and d["state"] == "device" for d in devices):
        raise InstallerError("המכשיר התנתק או שאישור ניפוי USB חסר. חברו אותו ואשרו את הבקשה בטלפון.")
    accounts = parse_accounts(adb(serial, "shell", "dumpsys", "account", timeout=60))
    try:
        owners = read_device_owners(serial)
    except InstallerError as exc:
        return accounts, [], False, str(exc)
    return accounts, owners, True, ""


def find_components(dump):
    def present(component):
        short = component.split("/", 1)[1]
        full = PACKAGE + short
        return component in dump or full in dump

    admin = next((candidate for candidate in ADMIN if present(candidate)), None)
    services = next((group for group in SERVICES if all(present(c) for c in group)), None)
    if not admin or not services:
        raise InstallerError("רכיבי הניהול או הנגישות של מנעול לא נמצאו ב-APK שהותקן. ודאו שבחרתם גרסה תואמת.")
    return admin, services


def normalize_component(component):
    """Expand the short pkg/.Class form Android sometimes stores."""
    package, _, cls = component.partition("/")
    if cls.startswith("."):
        cls = package + cls
    return f"{package}/{cls}"


def merge_components(existing, additions):
    """Merge component lists, preserving other apps' entries, deduped."""
    merged, seen = [], set()
    for entry in (existing or "").split(":"):
        entry = entry.strip()
        if not entry or entry == "null":
            continue
        key = normalize_component(entry)
        if key not in seen:
            seen.add(key)
            merged.append(entry)
    for component in additions:
        key = normalize_component(component)
        if key not in seen:
            seen.add(key)
            merged.append(component)
    return merged


def component_present(dump, component):
    short = component.split("/", 1)[1]
    return component in dump or (PACKAGE + short) in dump


def provision_permissions(serial, dump):
    """Grant every special access that cannot be granted in the app itself.

    Returns (granted_labels, failed_labels). Critical items (core
    Accessibility services, WRITE_SECURE_SETTINGS when the APK declares it)
    raise InstallerError instead of being reported as a partial success.
    Runtime permissions (camera, location, notifications, Bluetooth...),
    VPN consent, the HOME role and the call-screening role are deliberately
    not granted here: Android asks for them in context, protections stay
    off by default, and taking a role would steal it from another app.
    """
    granted, failed = [], []

    # WRITE_SECURE_SETTINGS: development permission, ADB/provisioning only.
    # Without it Manul cannot restore its own Accessibility services after
    # an update drops them.
    if "WRITE_SECURE_SETTINGS" in dump:
        adb(serial, "shell", "pm", "grant", PACKAGE,
            "android.permission.WRITE_SECURE_SETTINGS")
        verify = adb(serial, "shell", "dumpsys", "package", PACKAGE, timeout=60)
        if not re.search(r"WRITE_SECURE_SETTINGS[^\n]*granted=true", verify):
            raise InstallerError(
                "הענקת WRITE_SECURE_SETTINGS לא אומתה במכשיר; ההתקנה לא הושלמה.")
        granted.append("WRITE_SECURE_SETTINGS")

    # Accessibility services present in this APK, preserving other apps'.
    services = [c for c in ACCESSIBILITY_SERVICES if component_present(dump, c)]
    if services:
        existing = adb(serial, "shell", "settings", "get", "secure",
                       "enabled_accessibility_services").strip()
        merged = merge_components(existing, services)
        adb(serial, "shell", "settings", "put", "secure",
            "enabled_accessibility_services", ":".join(merged))
        adb(serial, "shell", "settings", "put", "secure", "accessibility_enabled", "1")
        readback = adb(serial, "shell", "settings", "get", "secure",
                       "enabled_accessibility_services").strip()
        enabled = {normalize_component(e.strip()) for e in readback.split(":") if e.strip()}
        missing = [c for c in services if normalize_component(c) not in enabled]
        if missing:
            raise InstallerError(
                "הפעלת שירותי הנגישות לא אומתה במכשיר: " + ", ".join(missing))
        granted.append(f"נגישות ({len(services)} שירותים)")

    # Notification listener (media controls in the floating menu).
    if component_present(dump, NOTIFICATION_LISTENER):
        try:
            existing = adb(serial, "shell", "settings", "get", "secure",
                           "enabled_notification_listeners").strip()
            merged = merge_components(existing, [NOTIFICATION_LISTENER])
            adb(serial, "shell", "settings", "put", "secure",
                "enabled_notification_listeners", ":".join(merged))
            readback = adb(serial, "shell", "settings", "get", "secure",
                           "enabled_notification_listeners").strip()
            if normalize_component(NOTIFICATION_LISTENER) not in {
                    normalize_component(e.strip()) for e in readback.split(":") if e.strip()}:
                raise InstallerError("readback mismatch")
            granted.append("גישה להתראות")
        except InstallerError:
            failed.append("גישה להתראות")

    # Special-access AppOps.
    for op, label in SPECIAL_APPOPS:
        try:
            try:
                adb(serial, "shell", "appops", "set", "--uid", PACKAGE, op, "allow")
            except InstallerError:
                adb(serial, "shell", "appops", "set", PACKAGE, op, "allow")
            readback = adb(serial, "shell", "appops", "get", PACKAGE, op)
            if not re.search(rf"{op}:\s*allow", readback):
                raise InstallerError("readback mismatch")
            granted.append(label)
        except InstallerError:
            failed.append(label)

    # Battery-optimization exemption so guards are not killed in background.
    try:
        adb(serial, "shell", "dumpsys", "deviceidle", "whitelist", f"+{PACKAGE}")
        readback = adb(serial, "shell", "dumpsys", "deviceidle", "whitelist")
        if PACKAGE not in readback:
            raise InstallerError("readback mismatch")
        granted.append("פטור מחיסכון בסוללה")
    except InstallerError:
        failed.append("פטור מחיסכון בסוללה")

    return granted, failed


def request_json(url):
    req = urllib.request.Request(url, headers={
        "Accept": "application/vnd.github+json", "User-Agent": "Manul-Installer",
        "X-GitHub-Api-Version": "2022-11-28",
    })
    with urllib.request.urlopen(req, timeout=30) as response:
        return json.load(response)


def latest_release():
    try:
        return request_json(API + "/latest")
    except urllib.error.HTTPError as exc:
        if exc.code != 404:
            raise
    releases = request_json(API + "?per_page=100")
    release = next((r for r in releases if not r.get("draft") and r.get("prerelease")), None)
    if not release:
        raise InstallerError("לא נמצאה גרסה רשמית או גרסת ניסיון זמינה ב-GitHub.")
    return release


class State:
    def __init__(self, directory):
        self.lock = threading.RLock()
        self.directory = Path(directory)
        self.data = {"devices": [], "device_error": "", "apk": "", "apk_label": "",
                     "job": "", "progress": 0, "message": "", "error": "",
                     "checks": None, "success": False, "owner_set": False, "diagnostic": ""}
        self.last_heartbeat = time.monotonic()
        self.close_requested = None
        self.seen = False
        self.stopping = threading.Event()

    def set(self, **values):
        with self.lock:
            self.data.update(values)

    def snapshot(self):
        with self.lock:
            return dict(self.data)

    def start_job(self, name, func, *args):
        with self.lock:
            if self.data["job"]:
                raise InstallerError("פעולה אחרת כבר מתבצעת.")
            self.data.update(job=name, progress=0, message="", error="", success=False, owner_set=False)
            threading.Thread(target=self._run, args=(func, *args), daemon=True).start()

    def _run(self, func, *args):
        try:
            func(*args)
        except Exception as exc:
            detail = str(exc) or "שגיאה לא מוכרת."
            partial = (" בעל המכשיר כבר הוגדר וייתכן שחלק מהשינויים בוצעו. "
                       "בדקו את המכשיר לפני ניסיון נוסף.") if self.snapshot()["owner_set"] else ""
            self.set(error=f"הפעולה נכשלה: {detail}{partial}", message="")
        finally:
            self.set(job="")

    def select_file(self, path, label):
        if not path.is_file() or path.stat().st_size == 0:
            raise InstallerError("קובץ ה-APK ריק או אינו קיים.")
        self.set(apk=str(path), apk_label=label, checks=None, error="", success=False)

    def download(self):
        self.set(message="מחפשים את הגרסה העדכנית ב-GitHub…", apk="", apk_label="", checks=None)
        release = latest_release()
        asset = next((a for a in release.get("assets", []) if a.get("name") == "app-release.apk"), None)
        if not asset:
            raise InstallerError("בגרסה העדכנית לא נמצא הקובץ app-release.apk. אפשר לבחור קובץ מקומי.")
        url = asset.get("browser_download_url", "")
        parsed = urlsplit(url)
        if parsed.scheme != "https" or parsed.hostname != "github.com":
            raise InstallerError("כתובת הורדת ה-APK אינה כתובת GitHub מאובטחת.")
        req = urllib.request.Request(url, headers={"User-Agent": "Manul-Installer"})
        path = self.directory / "download.apk"
        size = asset.get("size", 0)
        if not isinstance(size, int) or size <= 0 or size > MAX_APK:
            raise InstallerError("גודל ה-APK ב-GitHub אינו תקין.")
        digest = hashlib.sha256()
        downloaded = 0
        with urllib.request.urlopen(req, timeout=60) as response, path.open("wb") as target:
            while True:
                chunk = response.read(256 * 1024)
                if not chunk:
                    break
                downloaded += len(chunk)
                if downloaded > size or downloaded > MAX_APK:
                    raise InstallerError("הקובץ שהורד גדול מהצפוי.")
                target.write(chunk)
                digest.update(chunk)
                self.set(progress=int(downloaded * 100 / size), message="מורידים את קובץ ההתקנה…")
        if downloaded != size:
            raise InstallerError("ההורדה לא הושלמה. נסו שוב.")
        expected = asset.get("digest")
        if expected and expected != "sha256:" + digest.hexdigest():
            raise InstallerError("בדיקת השלמות של קובץ ההתקנה נכשלה.")
        self.select_file(path, f"GitHub {release.get('tag_name', '')} · app-release.apk")
        self.set(progress=100, message="קובץ ההתקנה מוכן.")

    def check(self, serial):
        self.set(checks=None, message="בודקים חיבור וחשבונות; אימות הבעלות הוא מידע בלבד בשלב זה…")
        accounts, owners, owner_verified, owner_error = preflight_check(serial)
        users = device_users(serial)
        extra_users = [u for u in users if u["id"] != 0]
        self.set(checks={"serial": serial, "accounts": accounts, "owners": owners,
                         "users": users, "extra_users": extra_users,
                         "owner_verified": owner_verified, "owner_error": owner_error,
                         "ok": not accounts and not extra_users},
                 message="בדיקת החיבור והחשבונות הושלמה.")


    def prepare_accounts(self, serial):
        """Open Android account settings and wait for the user to remove accounts."""
        accounts = parse_accounts(adb(serial, "shell", "dumpsys", "account", timeout=60))
        if not accounts:
            self.set(checks={"serial": serial, "accounts": [], "owners": [],
                             "owner_verified": False, "owner_error": "",
                             "ok": True, "users": device_users(serial)})
            self.set(message="לא נמצאו חשבונות. בדיקת המשתמשים הושלמה.")
            return
        opened = open_account_settings(serial)
        if not opened:
            raise InstallerError("לא ניתן לפתוח את מסך החשבונות אוטומטית. פתחו בטלפון: הגדרות ← חשבונות.")
        self.set(message="מסך החשבונות נפתח בטלפון. הסירו שם את החשבונות; המתקין בודק אוטומטית עד 5 דקות.")
        deadline = time.monotonic() + 300
        last_count = len(accounts)
        while time.monotonic() < deadline:
            time.sleep(3)
            accounts = parse_accounts(adb(serial, "shell", "dumpsys", "account", timeout=60))
            if not accounts:
                self.set(message="כל החשבונות הוסרו. אפשר לבצע שוב בדיקת מוכנות.")
                return
            if len(accounts) != last_count:
                last_count = len(accounts)
                self.set(message=f"נותרו {last_count} חשבונות. הסירו אותם במסך שנפתח בטלפון.")
        raise InstallerError(f"נותרו {len(accounts)} חשבונות. לא בוצעה התקנה; הסירו אותם ונסו שוב.")


    def diagnose(self, serial):
        """Collect a short, readable readiness report without changing the device."""
        devices = parse_devices(command(["devices", "-l"]))
        if not any(d["serial"] == serial and d["state"] == "device" for d in devices):
            raise InstallerError("המכשיר התנתק או שאישור ניפוי USB חסר.")

        lines = [
            "סיכום אבחון — לא בוצעו שינויים בטלפון.",
            "שיטת התקנה: ADB בלבד. המתקין אינו יוצר QR ואינו משנה את אפליקציית מנעול.",
        ]
        try:
            sdk = android_sdk_version(serial)
            release = adb(serial, "shell", "getprop", "ro.build.version.release", timeout=10).strip()
            supported = sdk in (28, 29)
            lines.append(
                f"גרסת Android: {release or 'לא ידועה'} (API {sdk}) — "
                f"{'נתמכת' if supported else 'לא נתמכת; המתקין מיועד ל-Android 9 ו-10'}."
            )
        except InstallerError as exc:
            lines.append("גרסת Android: לא ניתן לזהות. " + str(exc))

        provisioned = None
        try:
            provisioned = device_provisioned_state(serial)
            lines.append(
                "הגדרה ראשונית של Android: "
                + ("כבר הושלמה — מסלול ADB של המתקין אינו יכול להגדיר Device Owner במצב הזה. "
                   "אין במתקין מסלול QR, ואין לבצע איפוס נוסף לפי ההודעה הזו. "
                   "עוצרים כאן; נדרש מסלול הרשמה נתמך על ידי יצרן המכשיר."
                   if provisioned == "1" else "טרם הושלמה — אך ניפוי USB ואישור ADB חייבים להיות זמינים כבר בשלב הזה. "
                   "המתקין אינו יכול להפעיל אותם מתוך אשף ההגדרה.")
            )
        except InstallerError as exc:
            lines.append("מצב ההגדרה הראשונית: לא ניתן לאמת. " + str(exc))

        try:
            accounts = parse_accounts(adb(serial, "shell", "dumpsys", "account", timeout=60))
            lines.append(
                f"חשבונות פעילים: {len(accounts)} — "
                + ("יש להסיר אותם לפני ההתקנה." if accounts else "לא נמצאו חשבונות.")
            )
        except InstallerError as exc:
            lines.append("בדיקת חשבונות: לא הושלמה. " + str(exc))

        if provisioned == "1":
            # Device Owner provisioning is already blocked by the completed
            # setup wizard. Avoid a noisy, irrelevant OEM-specific dpm probe.
            lines.append("Device Owner: לא ניתן להגדיר במצב הנוכחי; הבדיקה דולגה כי ההגדרה הראשונית כבר הושלמה.")
        else:
            try:
                owners = read_device_owners(serial)
                lines.append(
                    "Device Owner: "
                    + ("לא מוגדר — אפשר להמשיך אם שאר התנאים תקינים."
                       if not owners else "כבר מוגדר: " + " | ".join(owners))
                )
            except InstallerError as exc:
                lines.append("בדיקת Device Owner: לא ניתן לאמת. " + str(exc))

        try:
            package = adb(serial, "shell", "dumpsys", "package", PACKAGE, timeout=60)
            admin = next((candidate for candidate in ADMIN
                          if candidate in package or PACKAGE + candidate.split("/", 1)[1] in package), None)
            lines.append(
                "רכיב מנהל המכשיר של מנעול: "
                + (admin if admin else "לא נמצא כרגע; הוא ייבדק שוב לאחר התקנת ה-APK.")
            )
        except InstallerError as exc:
            lines.append("בדיקת חבילת מנעול: " + str(exc))

        self.set(diagnostic="\n".join(lines))
        self.set(message="האבחון הסתיים. מוצג סיכום ברור של התנאים להפעלת Device Owner.")

    def install(self, serial):
        apk = self.snapshot()["apk"]
        if not apk or not Path(apk).is_file():
            raise InstallerError("יש לבחור קובץ APK לפני ההתקנה.")
        self.set(message="בודקים את מצב המכשיר…", checks=None)
        sdk = android_sdk_version(serial)
        if sdk not in (28, 29):
            release = adb(serial, "shell", "getprop", "ro.build.version.release", timeout=10).strip()
            raise InstallerError(
                f"המתקין הזה מיועד כרגע ל-Android 9 ו-10. "
                f"זוהתה גרסה {release or 'לא ידועה'} (API {sdk})."
            )
        provisioned = device_provisioned_state(serial)
        if provisioned == "1":
            raise InstallerError(
                "לא ניתן להגדיר Device Owner: ההגדרה הראשונית של Android כבר הושלמה. "
                "המתקין הזה פועל דרך ADB בלבד, ותמיכת QR הוסרה מאפליקציית מנעול. "
                "אין דרך להמשיך במסלול הזה ואין לבצע איפוס נוסף על סמך ההודעה הזו. "
                "נדרש מסלול הרשמה אחר שנתמך במפורש על ידי יצרן המכשיר."
            )
        accounts, owners = preflight(serial)
        users = device_users(serial)
        extra_users = [u for u in users if u["id"] != 0]
        self.set(checks={"serial": serial, "accounts": accounts, "owners": owners,
                         "users": users, "extra_users": extra_users,
                         "ok": not owners and not accounts and not extra_users})
        if extra_users:
            summary = ", ".join(f'{u["kind"]} (מזהה {u["id"]})' for u in extra_users)
            raise InstallerError("במכשיר קיים משתמש או פרופיל נוסף: " + summary +
                                 ". הסרתו עלולה למחוק את הנתונים שבו; המתקין לא ימחק משתמשים.")
        if accounts:
            raise InstallerError("נמצאו חשבונות במכשיר. כדי למנוע בעיות בהגדרת הניהול, יש להסיר אותם ידנית ולבדוק שוב.")
        if owners:
            raise InstallerError("נמצא בעל מכשיר קיים. המתקין לא ינסה להסיר או לעקוף אותו. יש להשתמש בתהליך הניהול הרשמי של הארגון או לאפס את המכשיר בדרך המותרת.")
        self.set(message="מתקינים את מנעול…", progress=30)
        output = adb(serial, "install", "-r", apk, timeout=300)
        if not re.search(r"(?m)^Success\s*$", output):
            if "INSTALL_FAILED_VERSION_DOWNGRADE" in output:
                raise InstallerError("במכשיר מותקנת גרסה חדשה יותר. כדי למנוע אובדן נתונים או החלשת האפליקציה, ההתקנה נעצרה. יש להשתמש ב-APK בגרסה שווה או חדשה יותר.")
            raise InstallerError("התקנת ה-APK לא אושרה: " + output)
        self.set(message="מגדירים את מנעול כבעל המכשיר…", progress=55)
        dump = adb(serial, "shell", "dumpsys", "package", PACKAGE, timeout=60)
        admin, _services = find_components(dump)
        output = adb(serial, "shell", "dpm", "set-device-owner", admin, timeout=60)
        # Do not trust localized/vendor-specific success text. The authoritative
        # result is the Device Owner state read back from Android itself.
        _accounts, owners = preflight(serial)
        expected = normalize_component(admin)
        owner_confirmed = any(
            normalize_component(component) == expected
            for owner in owners
            for component in re.findall(r"([A-Za-z0-9_.]+/[A-Za-z0-9_.$]+)", owner)
        )
        if not owner_confirmed:
            raise InstallerError(
                "Android לא אישרה את הגדרת מנעול כ-Device Owner. "
                "הפקודה החזירה: " + (output or "(ללא פלט)") +
                ". בדקו שהמכשיר עדיין בשלב הגדרה ראשוני ושאין בו בעל מכשיר אחר."
            )
        self.set(owner_set=True)
        self.set(message="מעניקים הרשאות מיוחדות ומפעילים נגישות…", progress=70)
        granted, failed = provision_permissions(serial, dump)
        self.set(message="פותחים את מנעול בטלפון…", progress=85)
        output = adb(serial, "shell", "monkey", "-p", PACKAGE, "-c",
                     "android.intent.category.LAUNCHER", "1")
        if "Events injected: 1" not in output:
            raise InstallerError("מנעול הותקנה ובעל המכשיר הוגדר, אך לא ניתן היה לפתוח אותה: " + output)
        message = ("מנעול הותקנה, הוגדרה כבעל המכשיר ונפתחה. "
                   "הרשאות שהופעלו ואומתו: " + ", ".join(granted) + ".")
        if failed:
            message += (" לא הופעלו אוטומטית ויש לאשר ידנית בהגדרות הטלפון: "
                        + ", ".join(failed) + ".")
        self.set(progress=100, message=message, success=True)

    def poll_devices(self):
        while not self.stopping.is_set():
            if not self.snapshot()["job"]:
                try:
                    devices = parse_devices(command(["devices", "-l"], timeout=10))
                    for device in devices:
                        if device["state"] == "device":
                            try:
                                device["android"] = adb(device["serial"], "shell", "getprop",
                                                        "ro.build.version.release", timeout=5)
                                if not device["model"]:
                                    device["model"] = adb(device["serial"], "shell", "getprop",
                                                          "ro.product.model", timeout=5)
                            except InstallerError:
                                device["android"] = ""
                    self.set(devices=devices, device_error="")
                except InstallerError as exc:
                    self.set(devices=[], device_error=str(exc))
            self.stopping.wait(1.5)


class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = False

    def __init__(self, state, token):
        super().__init__(("127.0.0.1", 0), Handler)
        self.state = state
        self.token = token


class Handler(BaseHTTPRequestHandler):
    server_version = "ManulInstaller"

    def log_message(self, *_args):
        pass

    def valid_host(self):
        return self.headers.get("Host") == f"127.0.0.1:{self.server.server_port}"

    def authorized(self):
        origin = self.headers.get("Origin")
        expected = f"http://127.0.0.1:{self.server.server_port}"
        return (self.valid_host() and (not origin or origin == expected)
                and secrets.compare_digest(self.headers.get("X-Manul-Token", ""), self.server.token))

    def reply(self, status, data, content_type="application/json; charset=utf-8"):
        if isinstance(data, dict):
            data = json.dumps(data, ensure_ascii=False).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Content-Security-Policy", "default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(data)

    def do_GET(self):
        path = urlsplit(self.path).path
        if not self.valid_host():
            return self.reply(403, {"error": "Forbidden"})
        if path in ("/", "/app.js", "/style.css"):
            name, mime = {"/": ("index.html", "text/html; charset=utf-8"),
                          "/app.js": ("app.js", "text/javascript; charset=utf-8"),
                          "/style.css": ("style.css", "text/css; charset=utf-8")}[path]
            return self.reply(200, (ROOT / "web" / name).read_bytes(), mime)
        if path == "/api/status" and self.authorized():
            state = self.server.state
            with state.lock:
                state.seen = True
                state.last_heartbeat = time.monotonic()
                state.close_requested = None
            return self.reply(200, state.snapshot())
        self.reply(404, {"error": "Not found"})

    def do_POST(self):
        if not self.authorized():
            return self.reply(403, {"error": "Forbidden"})
        state = self.server.state
        try:
            length = int(self.headers.get("Content-Length", "-1"))
            if length < 0:
                raise InstallerError("בקשה לא תקינה.")
            if self.path == "/api/upload":
                if not 0 < length <= MAX_APK:
                    raise InstallerError("גודל קובץ ה-APK אינו תקין.")
                label = unquote(self.headers.get("X-File-Name", ""))
                if not label.lower().endswith(".apk") or "/" in label or "\\" in label:
                    raise InstallerError("יש לבחור קובץ בעל סיומת apk.")
                with state.lock:
                    if state.data["job"]:
                        raise InstallerError("פעולה אחרת כבר מתבצעת.")
                    state.data.update(job="upload", apk="", apk_label="", checks=None, error="")
                try:
                    path = state.directory / "local.apk"
                    remaining = length
                    with path.open("wb") as target:
                        while remaining:
                            chunk = self.rfile.read(min(256 * 1024, remaining))
                            if not chunk:
                                raise InstallerError("העלאת הקובץ הופסקה.")
                            target.write(chunk)
                            remaining -= len(chunk)
                    state.select_file(path, label)
                finally:
                    state.set(job="")
            else:
                if length > 4096:
                    raise InstallerError("בקשה גדולה מדי.")
                body = json.loads(self.rfile.read(length) or b"{}")
                if self.path == "/api/close":
                    with state.lock:
                        state.close_requested = time.monotonic()
                elif self.path == "/api/download":
                    state.start_job("download", state.download)
                elif self.path in ("/api/check", "/api/install", "/api/diagnose", "/api/prepare-accounts"):
                    serial = body.get("serial")
                    if not isinstance(serial, str) or not any(
                        d["serial"] == serial and d["state"] == "device" for d in state.snapshot()["devices"]
                    ):
                        raise InstallerError("יש לבחור מכשיר מחובר ומאושר.")
                    job = ("check" if self.path == "/api/check" else
                           "diagnose" if self.path == "/api/diagnose" else
                           "prepare_accounts" if self.path == "/api/prepare-accounts" else "install")
                    action = (state.check if job == "check" else
                              state.diagnose if job == "diagnose" else
                              state.prepare_accounts if job == "prepare_accounts" else state.install)
                    state.start_job(job, action, serial)
                else:
                    return self.reply(404, {"error": "Not found"})
            self.reply(200, {"ok": True})
        except (InstallerError, ValueError, json.JSONDecodeError, OSError) as exc:
            self.reply(400, {"error": str(exc)})


def open_browser(url):
    if os.name == "nt":
        candidates = []
        for base in (os.environ.get("PROGRAMFILES(X86)"), os.environ.get("PROGRAMFILES"),
                     os.environ.get("LOCALAPPDATA")):
            if base:
                candidates.extend([Path(base) / "Microsoft/Edge/Application/msedge.exe",
                                   Path(base) / "Google/Chrome/Application/chrome.exe"])
        for browser in candidates:
            if browser.is_file():
                try:
                    subprocess.Popen([str(browser), f"--app={url}"], creationflags=NO_WINDOW)
                    return
                except OSError:
                    continue
    if not webbrowser.open(url):
        raise InstallerError("לא ניתן לפתוח דפדפן. יש להתקין Edge או Chrome ולהפעיל שוב.")


def main():
    with tempfile.TemporaryDirectory(prefix="manul-installer-") as directory:
        state = State(directory)
        server = Server(state, secrets.token_urlsafe(32))
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        url = f"http://127.0.0.1:{server.server_port}/"
        try:
            if "--smoke-test" in sys.argv:
                with urllib.request.urlopen(url, timeout=5) as response:
                    if response.status != 200 or b"app.js" not in response.read():
                        raise InstallerError("בדיקת השרת נכשלה.")
                command(["version"], timeout=10)
                return
            threading.Thread(target=state.poll_devices, daemon=True).start()
            open_browser(url + "#" + server.token)
            started = time.monotonic()
            while True:
                time.sleep(2)
                with state.lock:
                    now = time.monotonic()
                    expired = (not state.data["job"] and (
                        (state.close_requested is not None and now - state.close_requested > 7)
                        or (state.seen and now - state.last_heartbeat > 120)
                        or (not state.seen and now - started > 180)))
                if expired:
                    break
        finally:
            state.stopping.set()
            server.shutdown()
            server.server_close()
            thread.join()


if __name__ == "__main__":
    try:
        main()
    except Exception as exc:
        if os.name == "nt" and "--smoke-test" not in sys.argv:
            import ctypes
            ctypes.windll.user32.MessageBoxW(None, str(exc), "מתקין מנעול", 0x10)
        else:
            print(str(exc), file=sys.stderr)
        sys.exit(1)
