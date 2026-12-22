Unregister-ScheduledTask -TaskName 'CRMM-DesktopHelp' -Confirm:$false -ErrorAction SilentlyContinue
Stop-Process -Name CrmmDesktopHelp -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 500
Remove-Item (Join-Path $env:ProgramFiles 'CRMM Desktop Help') -Recurse -Force -ErrorAction SilentlyContinue
