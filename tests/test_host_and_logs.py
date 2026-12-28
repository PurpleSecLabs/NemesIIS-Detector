"""Tests for the host check, the file version reader and the log triage."""

import contextlib
import io
import json
import os
import struct
import sys
import tempfile

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from nemesiis_detector import cli, local_check, log_scan, versions  # noqa: E402

SERVER_2019 = {"build": "17763", "release": "", "type": "Server"}


def fake_dll(a, b, c, d):
    """Build the smallest Windows file that carries a file version."""
    info = "VS_VERSION_INFO".encode("utf-16-le") + b"\0\0"
    info += struct.pack("<IIII", 0xFEEF04BD, 0x00010000, (a << 16) | b, (c << 16) | d)
    pe = b"PE\0\0" + struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0, 0)
    head = b"MZ" + b"\0" * 0x3A + struct.pack("<I", 0x40) + pe
    offset = len(head) + 40
    section = b".rsrc\0\0\0" + struct.pack("<IIII", len(info), 0, len(info), offset) + b"\0" * 16
    return head + section + info


def run(*args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = cli.main(list(args))
    return code, out.getvalue() + err.getvalue()


def snapshot(data, encoding="utf-8"):
    fd, path = tempfile.mkstemp(suffix=".json")
    with os.fdopen(fd, "w", encoding=encoding) as fh:
        json.dump(data, fh)
    return path


def test_registry_values_are_never_a_verdict():
    for value in ("4.8.04161", "4.8.09221", "4.7.03190", "3.5.30729.4926"):
        assert versions.evaluate(value)["verdict"] == versions.NEEDS_REVIEW, value


def test_unreadable_version_is_not_called_safe():
    for value in ("0.0.0.0", "", "unreadable (access denied)"):
        assert versions.evaluate(value)["verdict"] == versions.NEEDS_REVIEW, value


def test_35_by_windows_version():
    assert versions.evaluate("2.0.50727.9077", SERVER_2019)["verdict"] == versions.PATCHED
    assert versions.evaluate("2.0.50727.9062", SERVER_2019)["verdict"] == versions.AFFECTED
    server_2025 = {"build": "26100", "type": "Server"}
    desktop = {"build": "26100", "type": "Client"}
    assert versions.evaluate("2.0.50727.9180", server_2025)["verdict"] == versions.AFFECTED
    assert versions.evaluate("2.0.50727.9180", desktop)["verdict"] == versions.NEEDS_REVIEW


def test_481_on_windows_11_26h2():
    w = {"release": "26H2", "type": "Client"}
    assert versions.evaluate("4.8.9400.0", w)["verdict"] == versions.AFFECTED
    assert versions.evaluate("4.8.10005.0")["verdict"] == versions.AFFECTED
    assert versions.evaluate("4.8.10011.0", w)["verdict"] == versions.PATCHED


def test_old_versions_are_not_called_safe():
    assert versions.evaluate("4.0.30319.36366")["verdict"] == versions.NEEDS_REVIEW
    assert versions.evaluate("4.6.1055.0")["verdict"] == versions.NEEDS_REVIEW
    assert versions.evaluate("4.6.1586.0")["verdict"] == versions.AFFECTED
    server_2012 = {"build": "9600", "type": "Server"}
    assert versions.evaluate("4.8.4813.0", server_2012)["verdict"] == versions.NEEDS_REVIEW


def test_reads_versions_from_files():
    with tempfile.TemporaryDirectory() as root:
        for folder, runtime, version in (
            ("Framework64", "v4.0.30319", (4, 8, 4813, 0)),
            ("Framework", "v4.0.30319", (4, 8, 4805, 0)),
            ("Framework64", "v2.0.50727", (2, 0, 50727, 9077)),
        ):
            target = os.path.join(root, "Microsoft.NET", folder, runtime)
            os.makedirs(target)
            with open(os.path.join(target, "System.Web.dll"), "wb") as fh:
                fh.write(fake_dll(*version))
        found = [r["version"] for r in local_check.collect_files(root)]
        assert found == ["4.8.4813.0", "4.8.4805.0", "2.0.50727.9077"], found


def test_unreadable_file_needs_review():
    with tempfile.TemporaryDirectory() as root:
        target = os.path.join(root, "Microsoft.NET", "Framework", "v4.0.30319")
        os.makedirs(target)
        with open(os.path.join(target, "System.Web.dll"), "wb") as fh:
            fh.write(b"not a dll")
        record = local_check.collect_files(root)[0]
        assert versions.evaluate(record["version"])["verdict"] == versions.NEEDS_REVIEW


def test_host_exit_codes():
    def data(*found):
        return {"windows": SERVER_2019, "dotnet_versions": [{"key": "f", "version": v} for v in found]}

    assert run("host", "--snapshot", snapshot(data("4.8.4813.0", "2.0.50727.9077")))[0] == 0
    assert run("host", "--snapshot", snapshot(data("4.8.4813.0", "4.8.4805.0")))[0] == 1
    assert run("host", "--snapshot", snapshot(data()))[0] == 3
    assert run("host", "--snapshot", snapshot({"host": "x"}))[0] == 2
    assert run("host", "--snapshot", "missing.json")[0] == 2


def test_snapshot_from_windows_powershell():
    path = snapshot({"windows": SERVER_2019, "dotnet_versions": [{"key": "f", "version": "4.8.4813.0"}]}, "utf-8-sig")
    assert run("host", "--snapshot", path)[0] == 0


def test_snapshot_of_version_0_1_needs_review():
    old = {"dotnet_versions": [{"key": "NDP\\v4\\Full", "version": "4.8.04161"}]}
    code, text = run("host", "--snapshot", snapshot(old))
    assert code == 3 and "registry value" in text


def test_live_check_on_other_systems():
    if sys.platform != "win32":
        code, text = run("host")
        assert code == 2 and "only on Windows" in text


def test_log_levels():
    assert log_scan.classify_line("#Fields: cs-uri-stem winsxs") is None
    assert log_scan.classify_line("GET /shop/index.aspx - 200") is None
    assert log_scan.classify_line("GET /Default.aspx - 200")[0] == "weak"
    assert log_scan.classify_line("GET /a/WinSxS/b - 404")[0] == "strong"
    assert log_scan.classify_line("GET / - 200 autohunt/1.0")[0] == "strong"


def test_log_exit_codes():
    with tempfile.TemporaryDirectory() as root:
        path = os.path.join(root, "u_ex261220.log")
        with open(path, "w") as fh:
            fh.write("GET /Default.aspx - 200\n")
        assert run("logs", root)[0] == 0
        with open(path, "a") as fh:
            fh.write("GET /a/WinSxS/b - 404\n")
        code, text = run("logs", root)
        assert code == 1 and "strong hits   : 1" in text and "weak hits     : 1" in text
        assert run("logs", os.path.join(root, "nothing"))[0] == 2


if __name__ == "__main__":
    # Minimal runner so the suite works without pytest installed.
    import traceback

    passed = failed = 0
    for name, fn in sorted(globals().items()):
        if name.startswith("test_") and callable(fn):
            try:
                fn()
                passed += 1
                print(f"PASS {name}")
            except Exception:  # noqa: BLE001
                failed += 1
                print(f"FAIL {name}")
                traceback.print_exc()
    print(f"\n{passed} passed, {failed} failed")
    raise SystemExit(1 if failed else 0)
