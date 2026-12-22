# RustDesk __VERSION__ (official, unmodified installer) preconfigured for the server of this installation.
# The RMM agent sets and rotates the access password afterwards; it is never part of this package.
$ErrorActionPreference = 'Stop'
$server = '__HOST__'
$key    = '__KEY__'
$webSocket = '__WEBSOCKET__' -eq 'Y'   # connections over port 443 only
$msi    = Join-Path $PSScriptRoot 'rustdesk.msi'
$exe    = Join-Path $env:ProgramFiles 'RustDesk\RustDesk.exe'

if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne '__SHA256__') { throw 'The RustDesk installer in this package is damaged.' }

# Remains of RustDesk's own (non MSI) setup make the MSI fail with error 1603
Remove-Item 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\RustDesk' -Recurse -Force -ErrorAction SilentlyContinue
Remove-Item 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\RustDesk' -Recurse -Force -ErrorAction SilentlyContinue

$log = Join-Path $env:TEMP 'rustdesk-msi.log'
Install-ChocolateyInstallPackage -PackageName $env:ChocolateyPackageName -FileType msi -File64 $msi `
    -SilentArgs "/qn /norestart REBOOT=ReallySuppress /l*v `"$log`"" -ValidExitCodes @(0, 1641, 3010)
if (-not (Test-Path -LiteralPath $exe)) { throw "RustDesk was not installed, see $log" }

# Processes write their settings back when they end, so they are stopped before the configuration is replaced
Stop-Service RustDesk -Force -ErrorAction SilentlyContinue
Stop-Process -Name rustdesk -Force -ErrorAction SilentlyContinue
Start-Sleep -Seconds 1

$toml = "rendezvous_server = '${server}:21116'`r`n`r`n[options]`r`ncustom-rendezvous-server = '$server'`r`nrelay-server = '$server'`r`nkey = '$key'`r`n"
if ($webSocket) { $toml += "api-server = 'https://$server'`r`nallow-websocket = 'Y'`r`n" }
$profiles = @("$env:windir\ServiceProfiles\LocalService", "$env:windir\System32\config\systemprofile", "$env:SystemDrive\Users\Default") +
    @(Get-ChildItem "$env:SystemDrive\Users" -Directory | Where-Object { $_.Name -notin 'Public', 'Default' -and (Test-Path "$($_.FullName)\AppData\Roaming") } | ForEach-Object FullName)
foreach ($p in $profiles) {
    $dir = Join-Path $p 'AppData\Roaming\RustDesk\config'
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
    [System.IO.File]::WriteAllText((Join-Path $dir 'RustDesk2.toml'), $toml, (New-Object System.Text.UTF8Encoding($false)))
}

if (-not (Get-Service RustDesk -ErrorAction SilentlyContinue)) {
    New-Service -Name RustDesk -DisplayName 'RustDesk Service' -BinaryPathName "`"$exe`" --service" -StartupType Automatic | Out-Null
}
Set-Service RustDesk -StartupType Automatic
& "$env:windir\System32\sc.exe" failure RustDesk reset= 86400 actions= restart/5000/restart/15000/restart/30000 | Out-Null
Start-Service RustDesk
(Get-Service RustDesk).WaitForStatus('Running', [TimeSpan]::FromSeconds(30))
