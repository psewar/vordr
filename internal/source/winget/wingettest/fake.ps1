# A stand-in for Microsoft.WinGet.Client, put before a script under test: functions win over cmdlets, so the script
# asks these and no module is loaded. What winget lists with two copies of a program: each copy on its own in the whole
# list, both as one package when asked for the id.
class FakePackage {
    [string]$Id; [string]$Name; [string]$InstalledVersion; [string[]]$AvailableVersions; [bool]$IsUpdateAvailable
    [string]$Source; [object]$CatalogPackageCOM
    [string] CompareToVersion([string]$than) {
        if ($this.InstalledVersion -eq 'Unknown') { return 'Unknown' }
        return @('Lesser', 'Equal', 'Greater')[1 + ([version]$this.InstalledVersion).CompareTo([version]$than)]
    }
}
# How the module asks winget which installer an upgrade takes (msix.ps1): options from its factory, then the package's
# newest version.
class ManagementDeploymentFactory {
    static [ManagementDeploymentFactory]$Instance = [ManagementDeploymentFactory]::new()
    [object] CreateInstallOptions() { return 'options' }
}
class FakeVersion {
    [string]$InstallerType; [string]$NestedInstallerType
    [object] GetApplicableInstaller([object]$options) {
        if ($options -ne 'options') { throw 'asked without the options of the factory' }
        if (-not $this.InstallerType) { throw 'winget gave no answer' }
        return $this
    }
}
# Its entry in the uninstall list is "<id> <installed>" in lower case, except for a package of the store, which has none.
function New-Package($id, $installed, $available, $update) {
    $codes = @("$id $installed".ToLowerInvariant())
    if ($id -eq 'Example.Current') { $codes = @() }
    $installer = switch ($id) {
        'Example.Msix' { 'Msix', 'Unknown' }
        'Example.MsixInZip' { 'Zip', 'Msix' }
        'Example.Error' { '', '' }
        default { 'Exe', 'Unknown' }
    }
    [FakePackage]@{ Id = $id; Name = "$id name"; InstalledVersion = $installed; AvailableVersions = @($available, '0.1')
        IsUpdateAvailable = $update; Source = 'winget'
        CatalogPackageCOM = [pscustomobject]@{ InstalledVersion = [pscustomobject]@{ ProductCodes = $codes }
            DefaultInstallVersion = [FakeVersion]@{ InstallerType = $installer[0]; NestedInstallerType = $installer[1] } } }
}
function Get-Module { [pscustomobject]@{ Version = [version]'1.29.380'; Path = 'fake' } }
function Import-Module { }
function Get-WinGetVersion { 'v1.29.380' }
function Get-WinGetPackage($Id, $MatchOption) {
    if (-not $Id) {
        New-Package 'Example.Single' '1.0' '2.0' $true       # one copy, an update
        New-Package 'Example.Current' '3.0' '3.0' $false     # one copy, up to date
        New-Package 'Example.Copies' '4.1.0' '4.1.1' $true   # an older copy ...
        New-Package 'Example.Copies' '4.1.1' '4.1.1' $false  # ... and the newest beside it
        New-Package 'Example.Ahead' '5.0' '5.1' $true        # an older copy, and one newer than winget offers
        New-Package 'Example.Behind' '6.0' '6.2' $true       # two older copies
        New-Package 'Example.Two' '7.0' '7.1' $true          # asked for the id, winget names two packages
        New-Package 'Example.Error' '8.0' '8.1' $true        # asked for the id, winget fails
        New-Package 'Example.Unknown' 'Unknown' '9.0' $true  # winget does not know the installed version
        New-Package 'Example.Msix' '10.0' '10.1' $true       # the update is an MSIX package
        New-Package 'Example.MsixInZip' '11.0' '11.1' $true  # the same, packed in an archive
        return
    }
    if ($MatchOption -ne 'Equals') { throw "asked with $MatchOption, an upgrade asks with Equals" }
    switch ($Id) {
        'Example.Single' { New-Package $Id '1.0' '2.0' $true }
        'Example.Copies' { New-Package $Id '4.1.1' '4.1.1' $false }
        'Example.Ahead' { New-Package $Id '5.2' '5.1' $false }
        'Example.Behind' { New-Package $Id '6.1' '6.2' $true }
        'Example.Two' { New-Package $Id '7.1' '7.1' $false; New-Package $Id '7.0' '7.1' $true }
        'Example.Unknown' { New-Package $Id 'Unknown' '9.0' $true }
        'Example.Msix' { New-Package $Id '10.0' '10.1' $true }
        'Example.MsixInZip' { New-Package $Id '11.0' '11.1' $true }
        default { throw 'winget gave no answer' }
    }
}
