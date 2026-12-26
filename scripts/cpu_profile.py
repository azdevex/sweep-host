"""CPU profile of this machine for the relay's statistics (logging only: nothing here picks, skips or changes anything).
Linux reads /proc/cpuinfo, Windows the CentralProcessor\\0 registry key (no flags); the IMDS vmSize comes from the same IMDS answer the region is read from. Every failure gives fewer fields, never an exception:
a link must never fail or slow down because of this. Nothing here is secret, and only these fixed fields are sent."""
import hashlib
import json
import re
import sys
import urllib.request

IMDS = "http://169.254.169.254/metadata/instance?api-version=2021-02-01"
FIELDS = {"vendor_id": "vendor_id", "model name": "model_name", "cpu family": "cpu_family", "model": "model", "stepping": "stepping"}


def parse_cpuinfo(text):
    """First processor block of /proc/cpuinfo -> the fields, the sorted flags text and a short hash of it (12 hex = 6 bytes of sha256, the Worker recomputes it)."""
    out, flags = {}, None
    for line in text.splitlines():
        if not line.strip():
            if out or flags:
                break   # the first processor is enough: the cores of one VM are alike
            continue
        key, sep, value = line.partition(":")
        if not sep:
            continue
        key, value = key.strip(), value.strip()
        if key in FIELDS and FIELDS[key] not in out:
            out[FIELDS[key]] = value[:96]
        elif key in ("flags", "Features") and flags is None:   # Features: arm64
            flags = " ".join(sorted(set(value.split())))
    if flags:
        out["flags"] = flags
        out["flags_hash"] = hashlib.sha256(flags.encode()).hexdigest()[:12]
    return out


def read_cpuinfo(path="/proc/cpuinfo"):
    try:
        with open(path, encoding="utf-8", errors="replace") as handle:
            return parse_cpuinfo(handle.read())
    except OSError:
        return {}


WIN_KEY = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"


def parse_windows_cpu(values):
    """The registry values VendorIdentifier, ProcessorNameString and Identifier of CentralProcessor\\0 -> the same fields as Linux.
    Identifier reads like "Intel64 Family 6 Model 85 Stepping 7" (or "AMD64 Family 25 Model 1 Stepping 1"). No flags exist there: they stay out (never invented)."""
    values = values or {}
    out = {}
    vendor, name = str(values.get("VendorIdentifier") or "").strip(), " ".join(str(values.get("ProcessorNameString") or "").split())
    if vendor:
        out["vendor_id"] = vendor[:32]
    if name:
        out["model_name"] = name[:96]
    m = re.search(r"Family\s+(\d+)\s+Model\s+(\d+)\s+Stepping\s+(\d+)", str(values.get("Identifier") or ""), re.IGNORECASE)
    if m:
        out["cpu_family"], out["model"], out["stepping"] = m.groups()
    return out


def read_windows_cpu():
    try:
        import winreg
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, WIN_KEY) as key:
            return parse_windows_cpu({n: winreg.QueryValueEx(key, n)[0] for n in ("VendorIdentifier", "ProcessorNameString", "Identifier")})
    except Exception:
        return {}


def vm_size(imds_json):
    value = str((imds_json or {}).get("compute", {}).get("vmSize") or "")
    return value if re.fullmatch(r"[A-Za-z0-9_. -]{1,64}", value) else None


def profile(imds_json=None, cpuinfo=None):
    """The block for the claim body: {} when nothing could be read. imds_json is the already-read IMDS answer (or None)."""
    try:
        p = dict(cpuinfo if cpuinfo is not None else (read_windows_cpu() if sys.platform == "win32" else read_cpuinfo()))
        size = vm_size(imds_json)
        if size:
            p["vm_size"] = size
        return p
    except Exception:
        return {}


def read_imds():
    try:
        with urllib.request.urlopen(urllib.request.Request(IMDS, headers={"Metadata": "true"}), timeout=2) as response:
            return json.load(response)
    except Exception:
        return None
