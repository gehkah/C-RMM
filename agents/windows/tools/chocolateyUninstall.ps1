$serviceName = "CrmmAgent"
if (Get-Service $serviceName -ErrorAction SilentlyContinue) {
    Stop-Service $serviceName -Force -ErrorAction SilentlyContinue
    $service = Get-CimInstance -ClassName Win32_Service -Filter "Name='$serviceName'"
    if ($service) { $service | Invoke-CimMethod -MethodName Delete | Out-Null }
}

Stop-Process -Name "CrmmKiosk", "CrmmAgent" -Force -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName "CRMM-WeeklyUpgrade" -Confirm:$false -ErrorAction SilentlyContinue

# ========================================================
# NEU: Abmeldung am Server senden & Registry bereinigen
# ========================================================
$regPath = "HKLM:\SOFTWARE\CRMM"
if (Test-Path $regPath) {
    $secret = (Get-ItemProperty -Path $regPath -Name "Secret" -ErrorAction SilentlyContinue).Secret
    if ($secret) {
        try {
            $hostName = $env:COMPUTERNAME
            $unregisterUrl = "__RMM_BASE_URL__/register.aspx?host=$hostName&action=Software+deinstalliert"
            Invoke-RestMethod -Uri $unregisterUrl -Method Get -Headers @{ "X-Host-Secret" = $secret } -TimeoutSec 5 -ErrorAction SilentlyContinue | Out-Null
        } catch {}
    }
    # Registry-Schlüssel entfernen
    Remove-Item -Path $regPath -Recurse -Force -ErrorAction SilentlyContinue
}

# Zielordner bereinigen
$targetDir = "C:\Program Files\CRMM"
if (Test-Path $targetDir) {
    Remove-Item $targetDir -Recurse -Force -ErrorAction SilentlyContinue
}