<#
.SYNOPSIS
  Collect a read-only .NET Framework snapshot for the NemesIIS
  (CVE-2026-142748) detector.

.DESCRIPTION
  Reads the file version of every System.Web.dll, which is the ASP.NET file
  that the security update replaces, and writes a JSON snapshot that
  `nemesiis-detect host --snapshot` can evaluate on any machine. Also records
  the Windows version and whether IIS appears present, as context for triage.
  Apart from the snapshot file it writes nothing and changes nothing.

.EXAMPLE
  .\collect_snapshot.ps1 -OutFile .\WEB01.json
#>
param(
    [string]$OutFile = ".\nemesiis_snapshot.json"
)

$ErrorActionPreference = "Stop"

# Both the 32-bit and the 64-bit copy matter, because IIS can use either one.
$records = @()
foreach ($framework in "Framework64", "Framework") {
    foreach ($runtime in "v4.0.30319", "v2.0.50727") {
        $path = "$env:windir\Microsoft.NET\$framework\$runtime\System.Web.dll"
        if (Test-Path -LiteralPath $path) {
            $v = (Get-Item -LiteralPath $path).VersionInfo
            $records += [pscustomobject]@{
                key     = $path
                version = "{0}.{1}.{2}.{3}" -f $v.FileMajorPart, $v.FileMinorPart, $v.FileBuildPart, $v.FilePrivatePart
            }
        }
    }
}

$os = Get-ItemProperty -Path "HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion"

# Context only: is IIS present? (Best-effort, read-only.)
$iisPresent = Test-Path "HKLM:\SOFTWARE\Microsoft\InetStp"

$snapshot = [pscustomobject]@{
    host            = $env:COMPUTERNAME
    collected_utc   = (Get-Date).ToUniversalTime().ToString("yyyy-MM-ddTHH:mm:ssZ")
    windows         = [pscustomobject]@{
        build   = [string]$os.CurrentBuildNumber
        release = [string]$os.DisplayVersion
        type    = [string]$os.InstallationType
    }
    iis_present     = [bool]$iisPresent
    dotnet_versions = @($records)
}

$snapshot | ConvertTo-Json -Depth 5 | Out-File -FilePath $OutFile -Encoding utf8
Write-Host "Wrote snapshot to $OutFile"
