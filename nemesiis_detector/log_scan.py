"""
IIS log triage for CVE-2026-142748 (NemesIIS).

This is a defensive aid: it reviews W3C-format IIS access logs for request
patterns that public reporting has associated with NemesIIS in the wild. It
flags requests for triage only -- a hit is not proof of compromise, and the
absence of hits is not proof of safety.

It parses logs; it does not contact any server and contains no payloads.
"""

from __future__ import annotations

import glob
import os
from dataclasses import dataclass, field
from typing import Iterable, Optional

# Signs that normal visitors do not produce.
STRONG_SIGNS = (
    ("winsxs", "address mentions the Windows folder WinSxS"),
    ("autohunt/", "user agent of the NemesIIS worm"),
)

# Reported in-the-wild activity also probes for "/default.aspx". Normal
# visitors request this page too, so these lines are counted as weak hits.
PROBE_PATHS = ("/default.aspx",)


@dataclass
class LogHit:
    file: str
    line_number: int
    raw: str
    level: str
    reason: str


@dataclass
class ScanResult:
    files_scanned: int = 0
    lines_scanned: int = 0
    hits: list = field(default_factory=list)

    def as_dict(self) -> dict:
        strong = [h for h in self.hits if h.level == "strong"]
        ordered = strong + [h for h in self.hits if h.level != "strong"]
        return {
            "files_scanned": self.files_scanned,
            "lines_scanned": self.lines_scanned,
            "hit_count": len(self.hits),
            "strong_hits": len(strong),
            "weak_hits": len(self.hits) - len(strong),
            "hits": [
                {
                    "file": h.file,
                    "line": h.line_number,
                    "level": h.level,
                    "reason": h.reason,
                    "raw": h.raw,
                }
                for h in ordered
            ],
            "note": (
                "Hits are candidates for review, not confirmed compromise. "
                "Weak hits are often normal visits. Correlate source IPs, "
                "response codes and timing with your own baseline and threat "
                "intelligence. A 404 or 500 answer does not mean that an "
                "attack failed."
            ),
        }


def _iter_log_lines(path: str) -> Iterable:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for i, line in enumerate(fh, start=1):
            yield i, line.rstrip("\n")


def classify_line(line: str) -> Optional[tuple]:
    """Return (level, reason) for a suspicious line, otherwise None."""
    lowered = line.lower()
    if lowered.startswith("#"):  # W3C header/comment lines
        return None
    for sign, reason in STRONG_SIGNS:
        if sign in lowered:
            return "strong", reason
    if any(p in lowered for p in PROBE_PATHS):
        return "weak", "request for a page that scanners also ask for"
    return None


def scan_paths(paths: list) -> ScanResult:
    """
    Scan one or more IIS log files or directories for probe indicators.

    Directories are searched for *.log recursively.
    """
    result = ScanResult()
    expanded = []
    for p in paths:
        if os.path.isdir(p):
            expanded.extend(
                glob.glob(os.path.join(p, "**", "*.log"), recursive=True)
            )
        else:
            expanded.extend(glob.glob(p))

    for file_path in sorted(set(expanded)):
        if not os.path.isfile(file_path):
            continue
        result.files_scanned += 1
        for line_no, line in _iter_log_lines(file_path):
            result.lines_scanned += 1
            found = classify_line(line)
            if found:
                result.hits.append(LogHit(file_path, line_no, line, *found))
    return result
