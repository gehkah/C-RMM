$ErrorActionPreference = 'Stop'
$targetDir = Join-Path $env:ProgramFiles 'CRMM Desktop Help'
$exe = Join-Path $targetDir 'CrmmDesktopHelp.exe'

Stop-Process -Name CrmmDesktopHelp -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
New-Item -ItemType Directory -Path $targetDir -Force | Out-Null
Copy-Item (Join-Path $PSScriptRoot 'CrmmDesktopHelp.exe') $exe -Force

# Runs without administrator rights in the session of every user (S-1-5-32-545 = Users), at logon and right after the installation
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances Parallel -ExecutionTimeLimit ([TimeSpan]::Zero)
Register-ScheduledTask -TaskName 'CRMM-DesktopHelp' -Force -Settings $settings `
    -Action (New-ScheduledTaskAction -Execute "`"$exe`"") -Trigger (New-ScheduledTaskTrigger -AtLogOn) `
    -Principal (New-ScheduledTaskPrincipal -GroupId 'S-1-5-32-545' -RunLevel Limited) | Out-Null
Start-ScheduledTask -TaskName 'CRMM-DesktopHelp' -ErrorAction SilentlyContinue
