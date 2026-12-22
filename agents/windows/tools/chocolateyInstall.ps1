$ErrorActionPreference = 'Stop'

# Eventuelle veraltete Registry-Endpunkt-Overrides entfernen, damit garantiert die kompilierten Konstanten greifen
try {
    if (Test-Path "HKLM:\SOFTWARE\CRMM") {
        foreach ($valName in @("ServerEndpoint", "SourceRepo", "RepoId", "PipeName")) {
            Remove-ItemProperty -Path "HKLM:\SOFTWARE\CRMM" -Name $valName -ErrorAction SilentlyContinue
        }
    }
} catch {}

$targetDir = "C:\Program Files\CRMM"
if (-not (Test-Path $targetDir)) { 
    New-Item -Path $targetDir -ItemType Directory -Force | Out-Null 
}

$serviceName   = "CrmmAgent"
$guiTarget     = Join-Path $targetDir "CrmmKiosk.exe"
$serviceTarget = Join-Path $targetDir "CrmmAgent.exe"
$iconTarget    = Join-Path $targetDir "app.ico"

# Signaturprüfung bei veralteten Prüfsummen (Agent und Freitags-Aufgabe)
Copy-Item (Join-Path $PSScriptRoot "choco-vendor-signed.ps1") $targetDir -Force

function Write-BinaryWithRetry([string]$destPath, [byte[]]$contentBytes) {
    $lastErr = $null
    for ($attempt = 1; $attempt -le 10; $attempt++) {
        try {
            [System.IO.File]::WriteAllBytes($destPath, $contentBytes)
            return
        } catch {
            $lastErr = $_
            Stop-Process -Name "CrmmKiosk", "CrmmAgent" -Force -ErrorAction SilentlyContinue
            Start-Sleep -Seconds 1
        }
    }
    throw "Konnte '$destPath' nach 10 Versuchen nicht schreiben: $lastErr"
}

foreach ($required in @("CrmmKiosk.exe", "CrmmAgent.exe")) {
    if (-not (Test-Path (Join-Path $PSScriptRoot $required))) {
        throw "Package is incomplete ($required missing). The running service was not stopped."
    }
}

try {
    $svcObj = Get-Service $serviceName -ErrorAction SilentlyContinue
    if ($svcObj) {
        try { Stop-Service $serviceName -Force -ErrorAction SilentlyContinue } catch {}
        for ($w = 0; $w -lt 20; $w++) {
            $svcCheck = Get-Service $serviceName -ErrorAction SilentlyContinue
            if (-not $svcCheck -or $svcCheck.Status -eq 'Stopped') { break }
            Start-Sleep -Milliseconds 500
        }
    }

    Stop-Process -Name "CrmmKiosk", "CrmmAgent" -Force -ErrorAction SilentlyContinue
    for ($pWait = 0; $pWait -lt 12; $pWait++) {
        if (-not (Get-Process -Name "CrmmAgent" -ErrorAction SilentlyContinue)) { break }
        Start-Sleep -Milliseconds 500
    }
    Start-Sleep -Milliseconds 600

    Copy-Item (Join-Path $PSScriptRoot "CrmmKiosk.exe") $guiTarget -Force
    Copy-Item (Join-Path $PSScriptRoot "CrmmAgent.exe") $serviceTarget -Force
    if (Test-Path (Join-Path $PSScriptRoot "app.ico")) {
        Copy-Item (Join-Path $PSScriptRoot "app.ico") $iconTarget -Force
    }
} catch {
    try { Start-Service $serviceName -ErrorAction SilentlyContinue } catch {}
    throw
}

# Falls das Skript ueber ein separates Migrations-Paket aufgerufen wurde,
# auch den lokalen Paketordner C:\ProgramData\chocolatey\lib\crmm-agent synchronisieren:
try {
    $kioskLibDir = "$env:ProgramData\chocolatey\lib\crmm-agent"
    $kioskLibTools = Join-Path $kioskLibDir "tools"
    if ($PSScriptRoot -notlike "*\crmm-agent\tools*") {
        if (-not (Test-Path $kioskLibTools)) { New-Item -Path $kioskLibTools -ItemType Directory -Force | Out-Null }
        Remove-Item (Join-Path $kioskLibDir "*.nupkg") -Force -ErrorAction SilentlyContinue
        Copy-Item $MyInvocation.MyCommand.Path (Join-Path $kioskLibTools "chocolateyInstall.ps1") -Force -ErrorAction SilentlyContinue
        $pkgVer = if ($env:chocolateyPackageVersion) { $env:chocolateyPackageVersion } else { "3.0.4" }
        $nuspecContent = @"
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2015/06/nuspec.xsd">
  <metadata>
    <id>crmm-agent</id>
    <version>$pkgVer</version>
    <title>Software Kiosk</title>
    <authors>C'RMM contributors</authors>
    <iconUrl>__RMM_BASE_URL__/icon-192.png</iconUrl>
    <description>Self-Service Software Kiosk mit Installations- und Deinstallationsfunktion</description>
  </metadata>
</package>
"@
        [System.IO.File]::WriteAllText((Join-Path $kioskLibDir "crmm-agent.nuspec"), $nuspecContent, (New-Object System.Text.UTF8Encoding($false)))
    }
} catch {}

# Chocolatey-Quellen absichern: Nur Crmm (__RMM_BASE_URL__/chocolatey/v3/index.json) behalten, alle anderen restlos entfernen
$chocoConfigPath = "$env:ProgramData\chocolatey\config\chocolatey.config"
$internalRepoUrl = "__RMM_BASE_URL__/chocolatey/v3/index.json"
if (Test-Path $chocoConfigPath) {
    try {
        [xml]$xml = Get-Content -Path $chocoConfigPath -Encoding UTF8
        $sourcesNode = $xml.SelectSingleNode("//sources")
        if ($sourcesNode) {
            $foundOwnRepo = $false
            $isModified = $false
            $nodesToRemove = @()

            foreach ($src in @($sourcesNode.source)) {
                if (-not $src) { continue }
                $val = "$($src.value)".Trim().TrimEnd('/')
                if ($val -ieq $internalRepoUrl) {
                    if (-not $foundOwnRepo) {
                        $foundOwnRepo = $true
                        if ($src.GetAttribute("id") -ne "Crmm") {
                            $src.SetAttribute("id", "Crmm")
                            $isModified = $true
                        }
                        if ($src.GetAttribute("disabled") -ne "false") {
                            $src.SetAttribute("disabled", "false")
                            $isModified = $true
                        }
                        if ($src.GetAttribute("priority") -ne "1") {
                            $src.SetAttribute("priority", "1")
                            $isModified = $true
                        }
                    } else {
                        $nodesToRemove += $src
                        $isModified = $true
                    }
                } else {
                    $nodesToRemove += $src
                    $isModified = $true
                }
            }

            foreach ($dup in $nodesToRemove) {
                [void]$sourcesNode.RemoveChild($dup)
            }

            if (-not $foundOwnRepo) {
                $newSrc = $xml.CreateElement("source")
                $newSrc.SetAttribute("id", "Crmm")
                $newSrc.SetAttribute("value", $internalRepoUrl)
                $newSrc.SetAttribute("disabled", "false")
                $newSrc.SetAttribute("bypassProxy", "false")
                $newSrc.SetAttribute("selfService", "false")
                $newSrc.SetAttribute("adminOnly", "false")
                $newSrc.SetAttribute("priority", "1")
                [void]$sourcesNode.AppendChild($newSrc)
                $isModified = $true
            }

            if ($isModified) {
                $xml.Save($chocoConfigPath)
            }
        }
    } catch {}
}

# C:\ProgramData\CRMM Verzeichnis vorab anlegen und ACL strikt auf SYSTEM + Administratoren beschränken
try {
    $rmmDataDir = "C:\ProgramData\CRMM"
    if (-not (Test-Path $rmmDataDir)) {
        New-Item -Path $rmmDataDir -ItemType Directory -Force | Out-Null
    }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $sysSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::LocalSystemSid, $null)
    $admSid = New-Object System.Security.Principal.SecurityIdentifier([System.Security.Principal.WellKnownSidType]::BuiltinAdministratorsSid, $null)
    $inherit = [System.Security.AccessControl.InheritanceFlags]::ContainerInherit -bor [System.Security.AccessControl.InheritanceFlags]::ObjectInherit
    $prop    = [System.Security.AccessControl.PropagationFlags]::None
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sysSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
    $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($admSid, [System.Security.AccessControl.FileSystemRights]::FullControl, $inherit, $prop, [System.Security.AccessControl.AccessControlType]::Allow)))
    Set-Acl -Path $rmmDataDir -AclObject $acl -ErrorAction SilentlyContinue
} catch {}

# Falls dieses Update durch einen Remote-Job des alten Dienstes ausgelöst wurde (der oben gestoppt wurde),
# melden wir den Job VOR dem Start des neuen Dienstes sauber als "completed" (verhindert File-Lock-Race auf pending_self_update_job.txt)!
try {
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
    $registryPath = "HKLM:\SOFTWARE\CRMM"
    $secret = (Get-ItemProperty -Path $registryPath -Name "Secret" -ErrorAction SilentlyContinue).Secret
    $serverEndpoint = "__RMM_BASE_URL__"
    $pendingSelfJobFile = "C:\ProgramData\CRMM\pending_self_update_job.txt"

    if ($secret -and (Test-Path $pendingSelfJobFile)) {
        try {
            $rawJobInfo = (Get-Content -Path $pendingSelfJobFile -Raw -Encoding UTF8).Trim()
            $parts = $rawJobInfo -split '\|'
            if ($parts.Count -ge 1 -and $parts[0]) {
                $jobBody = @{
                    jobId     = $parts[0]
                    host      = $env:COMPUTERNAME
                    status    = "completed"
                    packageId = if ($parts.Count -ge 3) { $parts[2] } else { "crmm-agent" }
                    action    = if ($parts.Count -ge 2) { $parts[1] } else { "upgrade" }
                    log       = "crmm-agent self-update completed successfully."
                }
                Invoke-RestMethod -Uri "$serverEndpoint/jobs.aspx?complete=1" -Method Post -Body $jobBody -Headers @{ "X-Host-Secret" = $secret } -TimeoutSec 15 -ErrorAction Stop | Out-Null
                Remove-Item -Path $pendingSelfJobFile -Force -ErrorAction SilentlyContinue
            }
        } catch {}
    }
} catch {}

# Windows-Dienst einrichten, SCM-Auto-Recovery aktivieren & garantiert starten (mit Retry-Schleife)
if (-not (Get-Service $serviceName -ErrorAction SilentlyContinue)) {
    New-Service -Name $serviceName -BinaryPathName "`"$serviceTarget`"" -StartupType Automatic -DisplayName "CRMM Agent" | Out-Null
} else {
    & "$env:SystemRoot\System32\sc.exe" config $serviceName binPath= "`"$serviceTarget`"" start= auto | Out-Null
}
try {
    & "$env:SystemRoot\System32\sc.exe" failure $serviceName reset= 86400 actions= restart/15000/restart/30000/restart/60000 | Out-Null
    & "$env:SystemRoot\System32\sc.exe" failureflag $serviceName 1 | Out-Null
} catch {}

for ($sTry = 1; $sTry -le 6; $sTry++) {
    try { Start-Service $serviceName -ErrorAction SilentlyContinue } catch {}
    Start-Sleep -Seconds 1
    $curSvc = Get-Service $serviceName -ErrorAction SilentlyContinue
    if ($curSvc -and ($curSvc.Status -eq 'Running' -or $curSvc.Status -eq 'StartPending')) { break }
    Start-Sleep -Seconds 1
}

# Geplanten Task CRMM-WeeklyUpgrade einrichten: nur auf Clients, freitags 11:50 Uhr Warnung, 12:00 Uhr Update (weekly-upgrade.ps1).
# Server werden nie von selbst aktualisiert, dort startet ein Techniker die Updates im Dashboard.
try {
    $taskName = "CRMM-WeeklyUpgrade"
    $isClientWindows = (Get-ItemProperty "HKLM:\SYSTEM\CurrentControlSet\Control\ProductOptions").ProductType -eq "WinNT"
    if (-not $isClientWindows) {
        $oldTask = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
        # Dieses Update kann aus genau diesem Task laufen: dann nur deaktivieren
        if ($oldTask -and $oldTask.State -eq 'Running') { $oldTask | Disable-ScheduledTask | Out-Null }
        elseif ($oldTask) { $oldTask | Unregister-ScheduledTask -Confirm:$false }
    } else {
    $weeklyScript = Join-Path $targetDir "weekly-upgrade.ps1"
    Copy-Item (Join-Path $PSScriptRoot "weekly-upgrade.ps1") $weeklyScript -Force
    $action = New-ScheduledTaskAction -Execute "powershell.exe" -Argument "-NoProfile -ExecutionPolicy Bypass -File `"$weeklyScript`""
    $trigger = New-ScheduledTaskTrigger -Weekly -DaysOfWeek Friday -At "11:50"
    # Ortszeit ohne UTC-Bezug, sonst verschiebt die Sommerzeit den Termin. Erst ab dem nächsten Termin, damit ein
    # Agent-Update am Freitagnachmittag nicht als verpasster Termin gilt.
    $firstRun = [DateTime]::Today.AddHours(11).AddMinutes(50)
    if ([DateTime]::Now -ge $firstRun) { $firstRun = $firstRun.AddDays(1) }
    $trigger.StartBoundary = $firstRun.ToString("yyyy-MM-dd'T'HH:mm:ss")
    # Verpasste Termine nachholen, auch im Akkubetrieb (Notebooks)
    $settings = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Hours 4)
    Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger -Settings $settings -User "SYSTEM" -Force -ErrorAction SilentlyContinue | Out-Null
    }
} catch {}

try {
    try { [System.Net.ServicePointManager]::SecurityProtocol = [System.Net.ServicePointManager]::SecurityProtocol -bor 3072 } catch {}
    $secret = (Get-ItemProperty -Path "HKLM:\SOFTWARE\CRMM" -Name "Secret" -ErrorAction SilentlyContinue).Secret
    if ($secret) {
        $pkgIcon = [char]::ConvertFromUtf32(0x1F504)
        $body = @{
            host = $env:COMPUTERNAME
            msg  = "$pkgIcon Paket 'crmm-agent' wurde erfolgreich aktualisiert"
        }
        Invoke-RestMethod -Uri "__RMM_BASE_URL__/register.aspx" -Method Post -Body $body -Headers @{ "X-Host-Secret" = $secret } -TimeoutSec 15 -ErrorAction SilentlyContinue | Out-Null
    }
} catch {}
