"""
Fixed-version data and comparison logic for CVE-2026-142748 (NemesIIS).

The vulnerability affects the .NET Framework (not .NET Core / .NET 5+).
Microsoft shipped fixes on 2026-12-08. This module encodes the minimum
patched build for each in-support .NET Framework family and compares a
detected build against it.

The build to compare is the file version of System.Web.dll. The "Version"
value in the registry (for example 4.8.04161) looks similar, but it is a
product version that security updates do not change, so it cannot show
whether a host is patched.

Source of truth: Microsoft's advisory for CVE-2026-142748. Review the
advisory periodically in case builds change; this table is a point-in-time
snapshot and is easy to update in one place.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Optional

CVE_ID = "CVE-2026-142748"
CVE_NAME = "NemesIIS"

# Verdicts
AFFECTED = "AFFECTED"
PATCHED = "PATCHED"
NOT_APPLICABLE = "NOT_APPLICABLE"
NEEDS_REVIEW = "NEEDS_REVIEW"


@dataclass(frozen=True)
class FixedBuild:
    """A patched build threshold for one .NET Framework family."""

    family: str
    min_fixed_build: Optional[tuple]  # None => must be reviewed manually
    note: str = ""


# Minimum patched builds, keyed by family label.
#
# For the 4.6.2 - 4.7.2 in-place family, servicing converges on a single
# 4.7.x build line, so they share one threshold.
#
# 3.5 varies by OS. It is compared only when the Windows build is known (see
# FIXED_35_BY_WINDOWS_BUILD). Otherwise it is NEEDS_REVIEW, so that the tool
# never reports a false "patched" result.
FIXED_BUILDS = {
    "3.5": FixedBuild(
        family="3.5",
        min_fixed_build=None,
        note=(
            "Fixed build varies by Windows version "
            "(2.0.50727.8990 / .9077 / .9192). Confirm the installed KB "
            "against Microsoft's advisory for this host's OS."
        ),
    ),
    "4.6.2-4.7.2": FixedBuild(
        family="4.6.2-4.7.2",
        min_fixed_build=(4, 7, 4152, 0),
        note="Covers 4.6.2, 4.7, 4.7.1 and 4.7.2 (fixed build 4.7.4152.0).",
    ),
    "4.8": FixedBuild(
        family="4.8",
        min_fixed_build=(4, 8, 4813, 0),
        note="Fixed build 4.8.4813.0.",
    ),
    "4.8.1": FixedBuild(
        family="4.8.1",
        min_fixed_build=(4, 8, 9366, 0),
        note=(
            "Fixed build 4.8.9366.0; on Windows 11 26H2 the fixed build is "
            "4.8.10011.0. Verify OS build if the host runs Windows 11 26H2."
        ),
    ),
}


# Fixed 2.0.50727.x build of .NET Framework 3.5, keyed by Windows build number:
# Server 2016 / Windows 10 1607, Server 2019 / Windows 10 1809, Server 2022
# and Server 2025.
FIXED_35_BY_WINDOWS_BUILD = {14393: 8990, 17763: 9077, 20348: 9192, 26100: 9192}

# These Windows builds are shared with desktop versions that this table does
# not cover, so they count only for Windows Server.
SERVER_ONLY_35 = {26100}

FIRST_SUPPORTED_WINDOWS_BUILD = 14393  # Windows Server 2016
FIXED_481_26H2 = (4, 8, 10011, 0)

# Registry "Version" values: 3.5.30729.4926 or 4.8.04161. A file version of
# System.Web.dll has four parts and starts with 2.0.50727 for .NET 3.5.
_REGISTRY_VALUE = re.compile(r"^(?:3\.5\..*|4\.\d+\.\d{5})$")


def looks_like_registry_value(version_string: str) -> bool:
    """True for a registry product version, which cannot show patch state."""
    return bool(_REGISTRY_VALUE.match(version_string.strip()))


def parse_build(version_string: str) -> tuple:
    """
    Turn a dotted build string like '4.8.4400.0' into a tuple of ints.

    Non-numeric trailing segments are ignored so values such as
    '4.8.4400.0-preview' still parse.
    """
    parts = []
    for chunk in version_string.strip().split("."):
        digits = ""
        for ch in chunk:
            if ch.isdigit():
                digits += ch
            else:
                break
        if digits == "":
            break
        parts.append(int(digits))
    if not parts:
        raise ValueError(f"Could not parse a build number from {version_string!r}")
    return tuple(parts)


def family_for_build(build: tuple) -> Optional[str]:
    """
    Map a parsed build tuple to a FIXED_BUILDS family key.

    Returns None when the build does not correspond to a tracked family
    (for example a .NET Core build), which the caller treats as
    NOT_APPLICABLE.
    """
    if not build:
        return None
    if build[0] == 2:  # 2.0.x line == .NET Framework 3.5
        return "3.5"
    if build[:2] == (4, 8):
        # 4.8 vs 4.8.1 share the (4, 8) prefix; the third segment tells
        # them apart. 4.8.1 servicing builds start at 9xxx.
        if len(build) >= 3 and build[2] >= 9000:
            return "4.8.1"
        return "4.8"
    if build[0] == 4 and len(build) >= 2 and 6 <= build[1] <= 7:
        return "4.6.2-4.7.2"
    return None


def _to_int(value) -> Optional[int]:
    try:
        return int(str(value).strip())
    except (TypeError, ValueError):
        return None


def evaluate(version_string: str, windows: Optional[dict] = None) -> dict:
    """
    Compare a System.Web.dll file version against the patched threshold.

    windows is optional context: {"build": "17763", "release": "1809",
    "type": "Server"}. It is needed for .NET Framework 3.5 and for
    Windows 11 26H2, where the fixed build depends on the Windows version.

    Returns a dict with: verdict, family, detected_build, required_build,
    and a human-readable note.
    """
    windows = windows or {}
    win_build = _to_int(windows.get("build"))
    is_server = str(windows.get("type") or "").lower().startswith("server")

    def result(verdict, family, detected, required, note):
        return {
            "verdict": verdict,
            "family": family,
            "detected_build": detected,
            "required_build": required,
            "note": note,
        }

    if looks_like_registry_value(version_string):
        return result(
            NEEDS_REVIEW, None, version_string.strip(), None,
            "This is a registry value, and security updates do not change it. "
            "Use the file version of System.Web.dll instead, or collect a new "
            "snapshot with collect_snapshot.ps1.",
        )

    try:
        build = parse_build(version_string)
    except ValueError as exc:
        return result(NEEDS_REVIEW, None, version_string, None, str(exc))
    detected = ".".join(map(str, build))

    if not any(build):
        return result(
            NEEDS_REVIEW, None, detected, None,
            "The version could not be read from the file. Check it by hand.",
        )

    if build[0] == 4 and len(build) >= 2 and (
        build[1] < 6 or (build[1] == 6 and len(build) >= 3 and build[2] < 1586)
    ):
        return result(
            NEEDS_REVIEW, "older than 4.6.2", detected, None,
            "This .NET Framework version is out of support and gets no fix. "
            "Treat the host as exposed and upgrade.",
        )

    family = family_for_build(build)
    if family is None:
        return result(
            NOT_APPLICABLE, None, detected, None,
            "Build does not map to an affected .NET Framework family. "
            ".NET Core and .NET 5+ are not affected by this CVE.",
        )

    if win_build is not None and win_build < FIRST_SUPPORTED_WINDOWS_BUILD:
        return result(
            NEEDS_REVIEW, family, detected, None,
            "Microsoft lists no fix for this Windows version. Treat the host "
            "as exposed: take it off the internet and migrate.",
        )

    fixed = FIXED_BUILDS[family]
    required, note = fixed.min_fixed_build, fixed.note

    if family == "3.5":
        private = FIXED_35_BY_WINDOWS_BUILD.get(win_build)
        if private and (is_server or win_build not in SERVER_ONLY_35):
            required = (2, 0, 50727, private)
            note = f"Fixed build 2.0.50727.{private} for Windows build {win_build}."
    elif family == "4.8.1":
        # Builds from 4.8.10000 belong to Windows 11 26H2.
        if str(windows.get("release") or "").upper() == "26H2" or build[2] >= 10000:
            required = FIXED_481_26H2
            note = "Fixed build 4.8.10011.0 on Windows 11 26H2."

    if required is None:
        return result(NEEDS_REVIEW, family, detected, None, note)

    verdict = PATCHED if build >= required else AFFECTED
    return result(verdict, family, detected, ".".join(map(str, required)), note)
