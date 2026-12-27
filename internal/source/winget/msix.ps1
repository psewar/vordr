# Get-VordrMsix: whether the upgrade of $p would come as an MSIX package. LocalSystem cannot register such a package for
# anyone (ADR-0275). winget itself says which installer an upgrade takes; what is installed does not tell, since some
# programs that are MSIX packages are updated by an ordinary installer. The module has the question from winget and keeps
# it to itself. No answer means $false: the package counts as before.
$VordrAny = [Reflection.BindingFlags]'Instance, Static, Public, NonPublic'
$VordrFactory = $null
function Get-VordrMsix($p) {
    try {
        if (-not $script:VordrFactory) {
            $type = @($p.GetType().Assembly.GetTypes() | Where-Object { $_.Name -eq 'ManagementDeploymentFactory' })[0]
            $script:VordrFactory = $type.GetProperty('Instance', $VordrAny).GetValue($null)
        }
        $options = $VordrFactory.GetType().GetMethod('CreateInstallOptions', $VordrAny).Invoke($VordrFactory, @())
        $package = $p.GetType().GetProperty('CatalogPackageCOM', $VordrAny).GetValue($p)
        $installer = $package.DefaultInstallVersion.GetApplicableInstaller($options)
        return "$($installer.InstallerType)" -eq 'Msix' -or "$($installer.NestedInstallerType)" -eq 'Msix'
    } catch { return $false }
}
