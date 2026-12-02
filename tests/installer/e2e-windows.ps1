# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# install.ps1 end to end on a disposable Windows runner (elevated), under
# Windows PowerShell 5.1 and PowerShell 7, against fixture releases on
# loopback: success, bad signature, tampered binary, too old, downgrade,
# installer without keys, PATH entry.
param([Parameter(Mandatory = $true)][string]$Fix)
$ErrorActionPreference = 'Stop'
if ($env:LOCAL_HTTPS_DISPOSABLE_VM -ne '1') { throw 'refusing to run outside a disposable CI VM' }
$port = 8766
$url = "http://127.0.0.1:$port"
$server = Start-Process python -ArgumentList '-m', 'http.server', "$port", '--bind', '127.0.0.1', '--directory', $Fix -PassThru -WindowStyle Hidden
$exe = Join-Path $env:ProgramFiles 'Local HTTPS\local-https.exe'
$failed = $false

function Invoke-Installer([string]$Shell, [string]$Script, [string]$Base, [string]$Version = '') {
    $extra = @()
    if ($Version) { $extra = @('-Version', $Version) }
    $out = & $Shell -NoProfile -ExecutionPolicy Bypass -File $Script -UpdateOnly -ReleaseBase "$url/$Base" @extra 2>&1 | Out-String
    return @{ Code = $LASTEXITCODE; Out = $out }
}
function Check([bool]$Cond, [string]$What, $Result) {
    if ($Cond) { Write-Host "ok   $What" }
    else { Write-Host "FAIL $What`n$($Result.Out)"; $script:failed = $true }
}
function Installed { ((& $exe --version) -split ' ')[-1] }

try {
    for ($i = 0; $i -lt 30; $i++) {
        try { Invoke-WebRequest -UseBasicParsing "$url/good/manifest.json" | Out-Null; break } catch { Start-Sleep -Milliseconds 500 }
    }
    foreach ($shell in @('powershell.exe', 'pwsh')) {
        Write-Host "=== $shell"
        if (Test-Path $exe) { Remove-Item -Force $exe }
        # Pre-releases only when chosen explicitly; beta.10 > beta.2 (R2-01, R2-02, R20-01).
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'beta2'
        Check ($r.Code -ne 0 -and $r.Out -match 'is a pre-release' -and -not (Test-Path $exe)) "$shell refuses a pre-release that was not chosen" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'beta2' '2.0.0-beta.3'
        Check ($r.Code -ne 0 -and $r.Out -match 'not the requested 2\.0\.0-beta\.3') "$shell refuses a manifest for another version" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'beta2' '2.0.0-beta.2'
        Check ($r.Code -eq 0 -and (Installed) -eq '2.0.0-beta.2') "$shell installs an explicit beta" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'beta10' 'v2.0.0-beta.10'
        Check ($r.Code -eq 0 -and (Installed) -eq '2.0.0-beta.10') "$shell accepts beta.10 over beta.2" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'beta2' '2.0.0-beta.2'
        Check ($r.Code -ne 0 -and $r.Out -match 'Downgrades are refused' -and (Installed) -eq '2.0.0-beta.10') "$shell refuses beta.10 -> beta.2" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'good'
        Check ($r.Code -eq 0 -and $r.Out -match 'verified with \.NET' -and (Installed) -eq '2.0.0') "$shell installs 2.0.0" $r
        $hash = (Get-FileHash $exe).Hash
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'badsig'
        Check ($r.Code -ne 0 -and $r.Out -match 'signature is NOT valid') "$shell refuses a bad signature" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'badmanifest'
        Check ($r.Code -ne 0 -and $r.Out -match 'signature is NOT valid') "$shell refuses a manifest changed after signing" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'badsigfile'
        Check ($r.Code -ne 0 -and $r.Out -match 'signature is NOT valid') "$shell refuses a garbage signature" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'badbin'
        Check ($r.Code -ne 0 -and $r.Out -match 'does not match the SHA-256') "$shell refuses a tampered binary" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'old'
        Check ($r.Code -ne 0 -and $r.Out -match 'older than 2\.0\.0') "$shell refuses a release below the minimum" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'broken'
        Check ($r.Code -ne 0 -and $r.Out -match 'does not run on this system' -and -not (Test-Path (Join-Path (Split-Path $exe) 'local-https.new.exe'))) "$shell refuses a signed binary that does not run" $r
        Check ((Get-FileHash $exe).Hash -eq $hash) "$shell refusals leave the binary unchanged" @{ Out = '' }
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'newer'
        Check ($r.Code -eq 0 -and (Installed) -eq '2.0.1' -and (Test-Path "$exe.bak") -and (Get-FileHash "$exe.bak").Hash -eq $hash) "$shell upgrades to 2.0.1 and keeps 2.0.0 as .bak" $r
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'good'
        Check ($r.Code -ne 0 -and $r.Out -match 'Downgrades are refused' -and (Installed) -eq '2.0.1') "$shell refuses a downgrade" $r
        # Primary key compromised: the recovery release is signed with the
        # backup key; installers from it no longer trust the primary.
        $r = Invoke-Installer $shell "$Fix\install.ps1" 'recovery'
        Check ($r.Code -eq 0 -and (Installed) -eq '2.0.2') "$shell installs the recovery release signed with the backup key" $r
        $r = Invoke-Installer $shell "$Fix\install.rotated.ps1" 'newer'
        Check ($r.Code -ne 0 -and $r.Out -match 'signature is NOT valid' -and (Installed) -eq '2.0.2') "$shell installer without the revoked primary refuses its signature" $r
        $r = Invoke-Installer $shell "$Fix\install.nokeys.ps1" 'good'
        Check ($r.Code -ne 0 -and $r.Out -match 'no trusted release keys') "$shell installer without keys installs nothing" $r
        # The repository's copy (real release keys, or none yet) never
        # accepts a release signed with the throwaway test key.
        $r = Invoke-Installer $shell "$PSScriptRoot\..\..\install.ps1" 'good'
        Check ($r.Code -ne 0 -and $r.Out -match 'no trusted release keys|signature is NOT valid') "$shell repository copy refuses a test-signed release" $r
    }
    Write-Host '=== --update (replaces the running executable)'
    Remove-Item -Force $exe
    $r = Invoke-Installer 'powershell.exe' "$Fix\install.ps1" 'good'
    Check ($r.Code -eq 0 -and (Installed) -eq '2.0.0') 'reinstall 2.0.0' $r
    $env:LOCAL_HTTPS_TEST_RELEASE_KEY = "$Fix\test.pub.pem"
    $env:LOCAL_HTTPS_RELEASE_BASE = "$url/badsig"
    $out = & $exe --update --yes 2>&1 | Out-String
    Check ($LASTEXITCODE -ne 0 -and $out -match 'signature is not valid' -and (Installed) -eq '2.0.0') 'update refuses a bad signature' @{ Out = $out }
    $env:LOCAL_HTTPS_RELEASE_BASE = "$url/newer"
    $out = & $exe --update --yes 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0 -and (Installed) -eq '2.0.1' -and (Test-Path "$exe.bak")) 'update to 2.0.1 with the old executable renamed aside' @{ Out = $out }
    $out = & $exe --update --yes 2>&1 | Out-String
    Check ($LASTEXITCODE -eq 0 -and $out -match 'up to date') 'next run reports up to date' @{ Out = $out }
    $out = & $exe --update --check 2>&1 | Out-String
    # R17-06: kept until a successful renewal, not removed by --update or --check.
    Check ($LASTEXITCODE -eq 0 -and (Test-Path "$exe.bak")) 'the backup is kept until a successful renewal' @{ Out = $out }
    Remove-Item Env:LOCAL_HTTPS_TEST_RELEASE_KEY, Env:LOCAL_HTTPS_RELEASE_BASE

    $path = [Environment]::GetEnvironmentVariable('Path', 'Machine')
    $dir = Split-Path $exe
    Check ((($path -split ';') | Where-Object { $_ -eq $dir }).Count -eq 1) 'machine PATH contains the install directory exactly once' @{ Out = $path }
} finally {
    Stop-Process -Id $server.Id -ErrorAction SilentlyContinue
}
if ($failed) { exit 1 }
Write-Host 'PASS: install.ps1'
# The runner's wrapper exits with $LASTEXITCODE, which is the last
# (deliberately failing) installer run.
exit 0
