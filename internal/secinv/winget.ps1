# Vördr inventory: every package winget lists as installed, with the newer version it offers, as one JSON object on
# stdout (internal/secinv). It only lists; nothing is installed, upgraded or removed.
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding $false
function Out-Vordr($o) { [Console]::Out.WriteLine(($o | ConvertTo-Json -Depth 5 -Compress)) }
# The module folders of Windows PowerShell, as the winget source sets them (internal/source/winget/list.ps1).
$paths = @("$env:ProgramFiles\WindowsPowerShell\Modules", "$env:SystemRoot\system32\WindowsPowerShell\v1.0\Modules")
$docs = [Environment]::GetFolderPath('MyDocuments')
if ($docs) { $paths = @(Join-Path $docs 'WindowsPowerShell\Modules') + $paths }
$env:PSModulePath = $paths -join ';'

$mod = Get-Module -ListAvailable Microsoft.WinGet.Client | Sort-Object Version -Descending | Select-Object -First 1
if (-not $mod) {
    Out-Vordr @{ status = 'client_missing' }
    exit 0
}
try {
    Import-Module $mod.Path
    $all = @(Get-WinGetPackage)
} catch {
    Out-Vordr @{ status = 'failed'; error_type = $_.Exception.GetType().FullName }
    exit 0
}
$packages = @($all | ForEach-Object {
        $available = ''
        if ($_.IsUpdateAvailable) { $available = "$($_.AvailableVersions[0])" }
        @{ id = $_.Id; name = $_.Name; installed = "$($_.InstalledVersion)"; available = $available; source = "$($_.Source)" }
    })
Out-Vordr @{ status = 'ok'; packages = $packages }
