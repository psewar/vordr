# Vördr inventory: every package winget lists as installed, with the newer version it offers, as one JSON object on
# stdout (internal/secinv). It only lists; nothing is installed, upgraded or removed. An older copy with the newest
# version beside it has nothing available, and beside names that version (beside.ps1 of the winget source). msix: the
# newer version would come as an MSIX package (msix.ps1 there). The agent puts both files before this script.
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
# The entry of the uninstall list a package stands for: the product code of its installed version. The module has it from
# winget and keeps it to itself. '' where there is not exactly one; then nobody uninstalls the copy from here (ADR-0236).
$any = [Reflection.BindingFlags]'Instance, Public, NonPublic'
function Get-VordrEntry($p) {
    try {
        $codes = @($p.GetType().GetProperty('CatalogPackageCOM', $any).GetValue($p).InstalledVersion.ProductCodes)
        if ($codes.Count -eq 1) { return "$($codes[0])" }
    } catch { }
    return ''
}
$packages = @($all | ForEach-Object {
        $available = ''
        $beside = ''
        $besideEntry = ''
        $msix = $false
        if ($_.IsUpdateAvailable) {
            $newest = Get-VordrNewest $_
            if ($newest) {
                $beside = "$($newest.InstalledVersion)"
                $besideEntry = Get-VordrEntry $newest
            } else {
                $available = "$($_.AvailableVersions[0])"
                $msix = [bool](Get-VordrMsix $_)
            }
        }
        @{ id = $_.Id; name = $_.Name; installed = "$($_.InstalledVersion)"; available = $available; source = "$($_.Source)"
            entry = (Get-VordrEntry $_); beside = $beside; beside_entry = $besideEntry; msix = $msix }
    })
Out-Vordr @{ status = 'ok'; packages = $packages }
