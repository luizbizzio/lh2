# This Source Code Form is subject to the terms of the Mozilla Public
# License, v. 2.0. If a copy of the MPL was not distributed with this
# file, You can obtain one at https://mozilla.org/MPL/2.0/.
#
# Copyright (c) 2024-2026 Luiz Bizzio
#
# Checks install.ps1's Compare-Version and ConvertTo-Argument (R2-01,
# R2-02, R10-02) without running the installer: the two functions are
# taken from its syntax tree. Windows PowerShell 5.1 and PowerShell 7.
param([string]$Installer = (Join-Path $PSScriptRoot '..\..\install.ps1'))
$ErrorActionPreference = 'Stop'
$errs = $null
$ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path $Installer), [ref]$null, [ref]$errs)
if ($errs) { $errs | Out-String; exit 1 }
foreach ($name in 'Compare-Version', 'ConvertTo-Argument') {
    $fn = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -eq $name }, $true)
    if (-not $fn) { Write-Host "FAIL: $name not found"; exit 1 }
    . ([scriptblock]::Create($fn.Extent.Text))
}
$fails = 0
$cases = @(
    @('2.0.0', '2.0.0', 0), @('2.0.1', '2.0.0', 1), @('2.10.0', '2.9.0', 1), @('1.9.9', '2.0.0-0', -1),
    @('2.0.0', '2.0.0-0', 1), @('2.0.0-beta.1', '2.0.0-0', 1), @('2.0.0-beta.1', '2.0.0', -1),
    @('2.0.0-beta.10', '2.0.0-beta.2', 1), @('2.0.0-beta.2', '2.0.0-beta.10', -1), @('2.0.0-beta.9', '2.0.0-beta.10', -1),
    @('2.0.0-beta.10', '2.0.0-beta.10', 0), @('2.0.0-1', '2.0.0-alpha', -1), @('2.0.0-alpha', '2.0.0-alpha.1', -1),
    @('2.0.0-alpha.1', '2.0.0-alpha.beta', -1), @('2.0.0-beta.11', '2.0.0-rc.1', -1), @('2.0.0-rc.1', '2.0.0', -1)
)
foreach ($c in $cases) {
    $got = Compare-Version $c[0] $c[1]
    if ($got -ne $c[2]) { Write-Host "FAIL: $($c[0]) vs $($c[1]): got $got, want $($c[2])"; $fails++ }
}
try { Compare-Version '1.1' '2.0.0' | Out-Null; Write-Host 'FAIL: invalid versions must throw'; $fails++ } catch { }
# Arguments survive the elevated relaunch (CommandLineToArgvW rules).
$args2 = @{ 'plain' = 'plain'; 'with space' = '"with space"'; 'a"b' = '"a\"b"'; 'C:\dir with space\' = '"C:\dir with space\\"'; '' = '""' }
foreach ($k in $args2.Keys) {
    $got = ConvertTo-Argument $k
    if ($got -ne $args2[$k]) { Write-Host "FAIL: ConvertTo-Argument '$k' = $got, want $($args2[$k])"; $fails++ }
}
if ($fails) { exit 1 }
Write-Host "PASS: install.ps1 version ordering and argument quoting ($($PSVersionTable.PSVersion))"
