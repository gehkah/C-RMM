# Task CRMM-WeeklyUpgrade on Windows clients (Fridays 11:50, missed runs are caught up): warns the users, waits ten minutes and upgrades all packages.
# Does nothing while updates of this device are held in the dashboard.
$minutes = 10
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072

function Start-Agent {
    if ((Get-Service CrmmAgent -ErrorAction SilentlyContinue).Status -ne 'Running') { Start-Service CrmmAgent -ErrorAction SilentlyContinue }
}

function Get-RmmAnswer([string]$Query) {
    $web = New-Object System.Net.WebClient
    $secret = (Get-ItemProperty -Path 'HKLM:\SOFTWARE\CRMM' -Name Secret -ErrorAction SilentlyContinue).Secret
    if ($secret) { $web.Headers.Add('X-Host-Secret', $secret) }
    $web.DownloadString("__RMM_BASE_URL__/register.aspx?host=$env:COMPUTERNAME&$Query")
}

# The server decides; if it cannot be reached, the state the agent stored last counts
function Test-UpdateHold {
    try { if ((Get-RmmAnswer 'hold_status=1') -match '"updateHold"\s*:\s*"([01])"') { return $Matches[1] -eq '1' } } catch {}
    (Get-ItemProperty -Path 'HKLM:\SOFTWARE\CRMM' -Name UpdateHold -ErrorAction SilentlyContinue).UpdateHold -eq '1'
}

function Exit-IfHeld {
    if (Test-UpdateHold) {
        try { Get-RmmAnswer 'msg=WeeklyUpgrade-Held' | Out-Null } catch {}
        exit
    }
}

Start-Agent
Exit-IfHeld

# Lines look like "vlc|3.0.20|3.0.21|false". The agent itself closes no program of the user, so it needs no warning.
$outdated = @(choco outdated --limit-output --ignore-pinned --source=Crmm | Where-Object { $_ -match '^[^|\s]+\|[^|]*\|[^|]*\|' -and $_ -notmatch '^crmm-' })
if ($outdated.Count) {
    $time = (Get-Date).AddMinutes($minutes).ToString('HH:mm')
    $text = if ((Get-UICulture).TwoLetterISOLanguageName -eq 'de') {
        "Bitte speichern Sie Ihre Arbeit. Um $time Uhr werden Programme aktualisiert und dabei eventuell geschlossen."
    } else {
        "Please save your work. Programs will be updated at $time and may be closed."
    }
    # msg.exe is missing in Windows Home, the upgrade runs anyway
    try { & "$env:SystemRoot\System32\msg.exe" * "/TIME:$($minutes * 60)" $text } catch {}
    Start-Sleep -Seconds ($minutes * 60)
    Exit-IfHeld
}

$log = @(choco upgrade all -y --source=Crmm --no-progress 2>&1 | ForEach-Object { "$_" })
# Outdated checksum in the package: the signature of the vendor decides
[regex]::Matches(($log -join "`n"), "Checksum for '([^'`n]+)' did not meet") | ForEach-Object { $_.Groups[1].Value } | Select-Object -Unique |
    ForEach-Object { & (Join-Path $PSScriptRoot 'choco-vendor-signed.ps1') -InstallerPath $_ }
Start-Agent

try { Get-RmmAnswer 'msg=WeeklyUpgrade-Done' | Out-Null } catch {}
