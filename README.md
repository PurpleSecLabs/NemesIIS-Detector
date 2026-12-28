# NemesIIS Detector: CVE-2026-142748

A **read-only** detection toolkit for **CVE-2026-142748 ("NemesIIS")**, an
unauthenticated remote code execution vulnerability (code injection in
ASP.NET on the .NET Framework, reachable through IIS; CVSSv3 **9.8**).

Organizations can clone this repo and run it against **their own** assets to
answer one question: *is this host missing the NemesIIS fix, and do my logs
show signs of the attacks reported in the wild?*

> **This tool does not exploit the vulnerability.** For this CVE a single
> crafted HTTP request achieves code execution, so there is no "safe" active
> probe of the vulnerable code path. Instead, the toolkit **compares the
> installed ASP.NET files with the patched builds** and **triages IIS logs**
> for reported signs. It sends nothing to any server.

Background, attack details and indicators: PurpleSec Labs advisory
[PSL-TI-2026-002](https://www.purpleseclabs.com/#ti-2026-002).

---

## What it checks

| Component | What it does | How |
|-----------|--------------|-----|
| `host`  | Compares every installed `System.Web.dll` with the patched builds of 2026-12-08 | File versions on a live Windows host, or an offline JSON snapshot |
| `logs`  | Flags IIS access-log lines that match reported attack signs, for analyst review | W3C IIS log parsing |
| `check` | Evaluates a single file version offline | Lookup only |

Verdicts:

- `AFFECTED`: the fix is missing.
- `PATCHED`: the file is at or above the patched build.
- `NEEDS_REVIEW`: the tool cannot be sure. Read the note and check by hand.
- `NOT_APPLICABLE`: .NET Core and .NET 5+ are not affected.

**Why the file and not the registry?** The registry value `Version` (for
example `4.8.04161`) does not change when a security update is installed.
Only the file version of `System.Web.dll` shows whether the fix is there.

---

## Authorized use only

Run this **only** against systems you own or are explicitly authorized to
assess. It is read-only and non-destructive, but scanning and log collection
on systems you do not control may still be unlawful. You are responsible for
having permission. See [`SECURITY.md`](SECURITY.md).

---

## Install

```bash
git clone https://github.com/PurpleSecLabs/NemesIIS-Detector.git
cd NemesIIS-Detector
python -m nemesiis_detector --help     # runs without installing
# or install the `nemesiis-detect` command:
pip install .
```

No third-party dependencies, standard library only. Python 3.8+.

---

## Usage

### 1. Assess a host directly (run on the Windows host)

```bash
nemesiis-detect host
nemesiis-detect host --json          # machine-readable
```

### 2. Assess offline from a snapshot

Collect a read-only snapshot on each Windows host. This needs only
PowerShell, no Python:

```powershell
.\collect_snapshot.ps1 -OutFile .\WEB01.json
```

Then evaluate it from any machine (handy for a central analysis box or CI):

```bash
nemesiis-detect host --snapshot WEB01.json
```

The format is shown in [`examples/snapshot.example.json`](examples/snapshot.example.json).

### 3. Triage IIS logs

```bash
nemesiis-detect logs "C:\inetpub\logs\LogFiles\W3SVC1"
nemesiis-detect logs /var/log/iis/*.log --json
```

| Level | Sign | Meaning |
|-------|------|---------|
| Strong | `WinSxS` anywhere in the line | Normal visitors do not ask for this Windows folder |
| Strong | `autohunt/` in the user agent | Used by the NemesIIS worm |
| Weak | `/default.aspx` | Scanners ask for it, and so do normal visitors |

A hit is a **candidate for review, not proof of compromise.** Correlate
source IPs, response codes, and timing against your baseline.

### 4. Look up one version

```bash
nemesiis-detect check 4.8.4400.0
nemesiis-detect check 2.0.50727.9077 --windows-build 17763   # .NET 3.5
```

### Exit codes (for automation)

| Code | Meaning |
|------|---------|
| `0` | Patched or not applicable / no strong log hits |
| `1` | `AFFECTED` build found, or strong log hits present |
| `2` | Usage / input error |
| `3` | `NEEDS_REVIEW` |

---

## Affected versions & fixed builds

Fixes released **2026-12-08**. **Reboot after patching.** .NET Core and
.NET 5+ are **not** affected.

| .NET Framework | Fixed build of `System.Web.dll` |
|----------------|-------------|
| 4.8.1 | `4.8.9366.0` (`4.8.10011.0` on Windows 11 26H2) |
| 4.8 | `4.8.4813.0` |
| 4.6.2 / 4.7 / 4.7.1 / 4.7.2 | `4.7.4152.0` |
| 3.5 on Server 2016 | `2.0.50727.8990` |
| 3.5 on Server 2019 | `2.0.50727.9077` |
| 3.5 on Server 2022 and 2025 | `2.0.50727.9192` |

Windows Server 2012 and 2012 R2 have no fix. Take them off the internet and
migrate.

> The fixed-build table lives in one place,
> [`nemesiis_detector/versions.py`](nemesiis_detector/versions.py), so it is
> easy to update if Microsoft revises its advisory. **Always confirm against
> [Microsoft's official advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748)**,
> which is the authoritative source; this repo is a convenience, not a
> substitute.

### Interim mitigation

Where patching must wait, one publicly suggested interim mitigation is to set
`Switch.System.IO.UseLegacyPathHandling` to `false` in the application
configuration. Treat any workaround as temporary: **patch and reboot** as
soon as you can, and validate the mitigation in a test environment first.

---

## Limits

- `PATCHED` is **not** a guarantee of safety. Sophos found a server with the
  December `System.Web.dll` that was still exploitable, because another .NET
  update was missing. Confirm that all .NET Framework updates are installed
  and that the host has rebooted since.
- The tool does not look for an attacker who is already inside. If a host was
  unpatched and reachable from the internet after 2026-12-08, investigate it.
- Log triage only finds known signs.
- Version 0.2.0 was tested on Linux with sample data and with real Windows
  program files. It has not yet been tested on a live IIS server.

---

## How to extend it

- **New log signs:** add them to `STRONG_SIGNS` or `PROBE_PATHS` in `log_scan.py`.
- **Revised builds:** edit the `FIXED_BUILDS` table in `versions.py`.
- **Remote collection at scale:** run `collect_snapshot.ps1` via your existing
  config-management / remote-exec tooling and evaluate the snapshots centrally.

---

## Tests

```bash
python tests/test_versions.py          # no pytest needed
python tests/test_host_and_logs.py
# or: pytest
```

---

## Changes

**0.2.0 (2026-12-28)**

- The host check reads the file version of `System.Web.dll`. Version 0.1.0
  read a registry value that updates do not change, so patched hosts showed
  `AFFECTED`, and hosts with only .NET 3.5 showed `NOT_APPLICABLE`.
  **Repeat every check that you made with 0.1.0, and collect new snapshots.**
- .NET 3.5 gets a clear verdict on Windows Server 2016 to 2025.
- Snapshots from Windows PowerShell 5.1 can be read.
- The log check separates strong from weak signs.
- New exit code `3` for `NEEDS_REVIEW`.
- The files are in the folders that the installation needs.

---

## Disclaimer

Provided "as is", without warranty. Use this alongside your vulnerability
scanner, EDR, and Microsoft's advisory, not instead of them.

Licensed under the MIT License, see [`LICENSE`](LICENSE).
