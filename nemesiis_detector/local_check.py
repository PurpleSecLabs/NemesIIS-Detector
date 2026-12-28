"""
Local (host-based) detection for CVE-2026-142748 (NemesIIS).

Reads the file version of every installed System.Web.dll, which is the
ASP.NET file that the security update replaces, and evaluates it against the
patched-build table. This is a read-only check: it reads files and a few
registry values that name the Windows version, and sends nothing to any
vulnerable code path.

Run it on the host you are assessing, or point it at a JSON snapshot
collected from that host with collect_snapshot.ps1, so it also works from a
non-Windows analysis box.
"""

from __future__ import annotations

import json
import os
import struct
import sys
from typing import Optional

from . import versions

# Every place where .NET Framework keeps System.Web.dll. Both the 32-bit and
# the 64-bit copy must be patched, because IIS can use either one.
SYSTEM_WEB_FILES = (
    ("Microsoft.NET", "Framework64", "v4.0.30319", "System.Web.dll"),
    ("Microsoft.NET", "Framework", "v4.0.30319", "System.Web.dll"),
    ("Microsoft.NET", "Framework64", "v2.0.50727", "System.Web.dll"),
    ("Microsoft.NET", "Framework", "v2.0.50727", "System.Web.dll"),
)

_FIXED_INFO = struct.pack("<II", 0xFEEF04BD, 0x00010000)
_MARKER = "VS_VERSION_INFO".encode("utf-16-le")


def _resource_section(data: bytes) -> bytes:
    """Return the .rsrc section of a Windows program file."""
    if data[:2] != b"MZ" or len(data) < 0x40:
        raise ValueError("not a Windows program file")
    pe = struct.unpack_from("<I", data, 0x3C)[0]
    if data[pe:pe + 4] != b"PE\0\0":
        raise ValueError("not a Windows program file")
    count = struct.unpack_from("<H", data, pe + 6)[0]
    optional_size = struct.unpack_from("<H", data, pe + 20)[0]
    table = pe + 24 + optional_size
    for i in range(count):
        entry = table + 40 * i
        if data[entry:entry + 8].rstrip(b"\0") == b".rsrc":
            size, offset = struct.unpack_from("<II", data, entry + 16)
            return data[offset:offset + size]
    raise ValueError("no version information in the file")


def read_file_version(path: str) -> str:
    """Read the numeric file version (a.b.c.d) of a Windows DLL or EXE."""
    with open(path, "rb") as fh:
        section = _resource_section(fh.read())
    marker = section.find(_MARKER)
    start = section.find(_FIXED_INFO, marker) if marker >= 0 else -1
    if start < 0:
        raise ValueError("no version information in the file")
    high, low = struct.unpack_from("<II", section, start + 8)
    return f"{high >> 16}.{high & 0xFFFF}.{low >> 16}.{low & 0xFFFF}"


def collect_files(windows_dir: str) -> list:
    """Return {"key": path, "version": ...} for every System.Web.dll found."""
    findings = []
    for parts in SYSTEM_WEB_FILES:
        path = os.path.join(windows_dir, *parts)
        if not os.path.isfile(path):
            continue
        try:
            version = read_file_version(path)
        except (OSError, ValueError, struct.error) as exc:
            version = f"unreadable ({exc})"
        findings.append({"key": path, "version": version})
    return findings


def _windows_context() -> dict:
    """Read the Windows version from the registry. Only available on Windows."""
    import winreg  # imported lazily so the module loads on any OS

    names = {
        "build": "CurrentBuildNumber",
        "release": "DisplayVersion",
        "type": "InstallationType",
    }
    context = {}
    try:
        with winreg.OpenKey(
            winreg.HKEY_LOCAL_MACHINE,
            r"SOFTWARE\Microsoft\Windows NT\CurrentVersion",
        ) as handle:
            for name, value in names.items():
                try:
                    context[name] = str(winreg.QueryValueEx(handle, value)[0])
                except OSError:
                    continue
    except OSError:
        pass
    return context


def _read_json_snapshot(path: str) -> tuple:
    """
    Load a snapshot collected offline. Returns (records, windows context).

    Expected format: an object with a "dotnet_versions" list of
    {"key": "...", "version": "4.8.4813.0"} records and an optional "windows"
    object, or only the list. utf-8-sig also accepts the byte order mark that
    Windows PowerShell 5.1 writes.
    """
    with open(path, "r", encoding="utf-8-sig") as fh:
        data = json.load(fh)
    windows = {}
    if isinstance(data, dict):
        if isinstance(data.get("windows"), dict):
            windows = data["windows"]
        data = data.get("dotnet_versions")
        if isinstance(data, dict):
            data = [data]
    if not isinstance(data, list):
        raise ValueError("Snapshot must contain a list of version records.")
    normalised = []
    for item in data:
        if isinstance(item, str):
            normalised.append({"key": "(snapshot)", "version": item})
        elif isinstance(item, dict) and "version" in item:
            normalised.append(
                {"key": item.get("key", "(snapshot)"), "version": str(item["version"])}
            )
    return normalised, windows


def collect(snapshot_path: Optional[str] = None) -> tuple:
    """Gather System.Web.dll versions, live or from a snapshot."""
    if snapshot_path:
        return _read_json_snapshot(snapshot_path)
    if sys.platform != "win32":
        raise ValueError(
            "the live check runs only on Windows. Use --snapshot with a file "
            "from collect_snapshot.ps1."
        )
    windows_dir = os.environ.get("SystemRoot") or r"C:\Windows"
    return collect_files(windows_dir), _windows_context()


def assess(snapshot_path: Optional[str] = None) -> dict:
    """
    Run the full host assessment and return a structured result.

    The overall verdict is the most severe across all detected runtimes:
    AFFECTED > NEEDS_REVIEW > PATCHED > NOT_APPLICABLE.
    """
    severity_order = {
        versions.AFFECTED: 3,
        versions.NEEDS_REVIEW: 2,
        versions.PATCHED: 1,
        versions.NOT_APPLICABLE: 0,
    }

    installed, windows = collect(snapshot_path)
    runtime_results = []
    for record in installed:
        result = versions.evaluate(record["version"], windows)
        result["location"] = record["key"]
        runtime_results.append(result)

    if runtime_results:
        overall = max(
            runtime_results, key=lambda r: severity_order.get(r["verdict"], 0)
        )["verdict"]
    else:
        overall = versions.NEEDS_REVIEW

    return {
        "cve": versions.CVE_ID,
        "name": versions.CVE_NAME,
        "source": "snapshot" if snapshot_path else "live-host",
        "windows": windows,
        "runtimes_found": len(runtime_results),
        "overall_verdict": overall,
        "runtimes": runtime_results,
        "guidance": _guidance(overall, bool(runtime_results)),
    }


def _guidance(overall: str, found_any: bool) -> str:
    if not found_any:
        return (
            "No System.Web.dll was found. If this host runs IIS with ASP.NET, "
            "confirm the check ran with sufficient privileges, or supply a "
            "snapshot with --snapshot."
        )
    if overall == versions.AFFECTED:
        return (
            "At least one System.Web.dll predates the 2026-12-08 security "
            "update. Install the update and reboot. If the host was reachable "
            "from the internet, also check it for signs of an attack."
        )
    if overall == versions.NEEDS_REVIEW:
        return (
            "At least one result could not be classified with certainty. Read "
            "the notes above and compare with Microsoft's advisory for this "
            "host's Windows version."
        )
    if overall == versions.PATCHED:
        return (
            "Every System.Web.dll is at or above the patched build. Also "
            "confirm that all .NET Framework updates of December 2026 are "
            "installed and that the host has rebooted since."
        )
    return "No affected .NET Framework family detected on this host."
