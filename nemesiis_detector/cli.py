"""
Command-line interface for the NemesIIS (CVE-2026-142748) detector.

Subcommands:
  host   Assess the installed System.Web.dll builds (live or from a snapshot).
  logs   Triage IIS access logs for reported probe indicators.
  check  Evaluate a single System.Web.dll version (quick offline lookup).

All subcommands are read-only and support --json for machine-readable output.

Exit codes: 0 nothing found, 1 AFFECTED or strong log hits, 2 usage or input
error, 3 NEEDS_REVIEW.
"""

from __future__ import annotations

import argparse
import sys

from . import __version__, local_check, log_scan, report, versions

EXIT_CODES = {versions.AFFECTED: 1, versions.NEEDS_REVIEW: 3}


def _add_common(parser: argparse.ArgumentParser) -> None:
    parser.add_argument(
        "--json", action="store_true", help="emit JSON instead of text"
    )
    parser.add_argument(
        "--no-color", action="store_true", help="disable coloured output"
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="nemesiis-detect",
        description=(
            f"Detection toolkit for {versions.CVE_ID} ({versions.CVE_NAME}). "
            "Read-only; authorized use on your own assets only."
        ),
    )
    parser.add_argument("--version", action="version", version=__version__)
    sub = parser.add_subparsers(dest="command", required=True)

    p_host = sub.add_parser("host", help="assess .NET Framework builds on a host")
    p_host.add_argument(
        "--snapshot",
        help="path to a JSON snapshot from collect_snapshot.ps1",
    )
    _add_common(p_host)

    p_logs = sub.add_parser("logs", help="triage IIS logs for probe indicators")
    p_logs.add_argument(
        "paths", nargs="+", help="IIS log files or directories to scan"
    )
    _add_common(p_logs)

    p_check = sub.add_parser("check", help="evaluate a single version string")
    p_check.add_argument(
        "--windows-build",
        help="Windows build number, e.g. 17763 (needed for .NET 3.5)",
    )
    p_check.add_argument(
        "--server", action="store_true", help="the host is a Windows Server"
    )
    p_check.add_argument("version", help="file version of System.Web.dll, e.g. 4.8.4400.0")
    _add_common(p_check)

    return parser


def main(argv=None) -> int:
    args = build_parser().parse_args(argv)
    use_colour = not args.no_color and sys.stdout.isatty()

    if args.command == "host":
        try:
            result = local_check.assess(snapshot_path=args.snapshot)
        except FileNotFoundError:
            print(f"Snapshot not found: {args.snapshot}", file=sys.stderr)
            return 2
        except ValueError as exc:
            print(f"Cannot check this host: {exc}", file=sys.stderr)
            return 2
        print(report.as_json(result) if args.json
              else report.render_host(result, use_colour))
        return EXIT_CODES.get(result["overall_verdict"], 0)

    if args.command == "logs":
        scan = log_scan.scan_paths(args.paths).as_dict()
        print(report.as_json(scan) if args.json
              else report.render_logs(scan, use_colour))
        if not scan["files_scanned"]:
            print("No log files found.", file=sys.stderr)
            return 2
        return 1 if scan["strong_hits"] else 0

    if args.command == "check":
        windows = {
            "build": args.windows_build,
            "type": "Server" if args.server else None,
        }
        result = versions.evaluate(args.version, windows)
        print(report.as_json(result) if args.json else
              "\n".join(f"{k:14}: {v}" for k, v in result.items()))
        return EXIT_CODES.get(result["verdict"], 0)

    return 2


if __name__ == "__main__":
    raise SystemExit(main())
