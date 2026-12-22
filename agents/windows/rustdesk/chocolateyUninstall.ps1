$ErrorActionPreference = 'Stop'
Stop-Service RustDesk -Force -ErrorAction SilentlyContinue
Stop-Process -Name rustdesk -Force -ErrorAction SilentlyContinue
foreach ($k in @(Get-UninstallRegistryKey -SoftwareName 'RustDesk*' | Where-Object { $_.WindowsInstaller -eq 1 })) {
    Uninstall-ChocolateyPackage -PackageName $env:ChocolateyPackageName -FileType msi -SilentArgs "$($k.PSChildName) /qn /norestart" -ValidExitCodes @(0, 1605, 1641, 3010)
}
