"""Erzeugt CRMM-Settings.ps1: setzt die Windows-11-Vorgaben bei jedem Systemstart und jeder Anmeldung erneut durch."""
from typing import Any, Dict, List

BLOAT_PATTERNS: List[str] = [
    "Microsoft.MicrosoftOfficeHub",
    "Microsoft.Office.OneNote",
    "Microsoft.OutlookForWindows",
    "MicrosoftTeams",
    "MSTeams",
    "Microsoft.BingNews",
    "Microsoft.BingWeather",
    "Microsoft.BingSearch",
    "Microsoft.BingFinance",
    "Microsoft.BingSports",
    "Microsoft.GamingApp",
    "Microsoft.XboxApp",
    "Microsoft.XboxGameOverlay",
    "Microsoft.XboxGamingOverlay",
    "Microsoft.XboxIdentityProvider",
    "Microsoft.XboxSpeechToTextOverlay",
    "Microsoft.Xbox.TCUI",
    "Microsoft.GetHelp",
    "Microsoft.Getstarted",
    "Microsoft.MicrosoftSolitaireCollection",
    "Microsoft.People",
    "Microsoft.PowerAutomateDesktop",
    "Microsoft.Todos",
    "Microsoft.WindowsFeedbackHub",
    "Microsoft.YourPhone",
    "Microsoft.ZuneMusic",
    "Microsoft.ZuneVideo",
    "Microsoft.Clipchamp",
    "Clipchamp.Clipchamp",
    "Microsoft.549981C3F5F10",
    "Microsoft.WindowsAlarms",
    "Microsoft.WindowsMaps",
    "Microsoft.WindowsCommunicationsApps",
    "Microsoft.Copilot",
    "Microsoft.Windows.DevHome",
    "MicrosoftCorporationII.QuickAssist",
    "MicrosoftCorporationII.MicrosoftFamily",
    "*Disney*",
    "*Spotify*",
    "*TikTok*",
    "*Instagram*",
    "*Facebook*",
    "*LinkedIn*",
    "*Twitter*",
    "*PrimeVideo*",
    "*Netflix*",
    "*CandyCrush*",
    "*Solitaire*",
    "*Duolingo*",
    "*McAfee*",
    "*Booking*",
    "*WhatsApp*",
    "*AdobeExpress*",
    "*CreativeCloudExpress*",
    "*PhotoshopExpress*",
    "*Messenger*",
    "*Hulu*",
    "*Roblox*",
    "*Minecraft*",
    "*BubbleWitch*",
    "*HiddenCity*",
    "*MarchofEmpires*",
    "*Asphalt*",
    "*FarmVille*",
    "*CookingFever*",
    "*Pandora*",
    "*Shazam*",
    "*Viber*",
    "*Flipboard*",
    "*AmazonAlexa*",
    "Amazon.com.Amazon",
    "*ExpressVPN*",
    "*Wunderlist*",
    "*Royal*Revolt*",
    "Microsoft.SkypeApp",
    "Microsoft.MixedReality.Portal",
    "Microsoft.Microsoft3DViewer",
    "Microsoft.Print3D",
    "Microsoft.News",
    "Microsoft.BingTranslator",
    "Microsoft.M365Companions",
    "Microsoft.StartExperiencesApp",
    "Microsoft.Wallet",
    "Microsoft.OneConnect",
    "MicrosoftWindows.CrossDevice",
]

# Wird sowohl im Staging-Skript (sofort) als auch in CRMM-Settings.ps1 (Erzwingung) ausgefuehrt.
# Richtlinienwerte gelten fuer alle Energiesparplaene und sind in der Windows-Oberflaeche gesperrt.
ALWAYS_ON_PS1 = r'''
$pcfg = "$env:SystemRoot\System32\powercfg.exe"
# Deaktiviert Ruhezustand, Hybrid-Standby und Schnellstart
& $pcfg /hibernate off 2>&1 | Out-Null
foreach ($t in @('standby-timeout-ac', 'standby-timeout-dc', 'hibernate-timeout-ac', 'hibernate-timeout-dc', 'disk-timeout-ac', 'disk-timeout-dc')) {
    & $pcfg /change $t 0 2>&1 | Out-Null
}
$pwrGuids = @(
    '29f6c1db-86da-48c5-9fdb-f2b67b1f44da', # Standby nach Leerlauf: nie
    '7bc4a2f9-d8fc-4469-b07b-33eb785aaca0', # Standby nach unbeaufsichtigtem Aufwachen: nie
    '9d7815a6-7ee4-497e-8888-515a05f02364', # Ruhezustand nach Leerlauf: nie
    'abfc2519-3608-4c2a-94ea-171b0ed546ab', # Standbyzustaende S1-S3: nicht zulassen
    '6738e2c4-e8a5-4a42-b16a-e040e769756e', # Datentraeger ausschalten: nie
    '7648efa3-dd9c-4e3e-b566-50f929386280', # Netzschalter: nichts unternehmen
    '96996bc0-ad50-47ec-923b-6f41874dd9eb', # Standby-Taste: nichts unternehmen
    '5ca83367-6e45-459f-a27b-476b1d01c936'  # Zuklappen: nichts unternehmen
)
$pwrValues = @()
foreach ($g in $pwrGuids) {
    foreach ($n in @('ACSettingIndex', 'DCSettingIndex')) {
        $pwrValues += ,@("HKLM:\SOFTWARE\Policies\Microsoft\Power\PowerSettings\$g", $n)
    }
}
# 'Energie sparen' und 'Ruhezustand' aus dem Startmenue entfernen
$pwrValues += ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'ShowSleepOption')
$pwrValues += ,@('HKLM:\SOFTWARE\Policies\Microsoft\Windows\Explorer', 'ShowHibernateOption')
# Modern Standby (S0) abschalten, wirksam ab dem naechsten Neustart
$pwrValues += ,@('HKLM:\SYSTEM\CurrentControlSet\Control\Power', 'PlatformAoAcOverride')
foreach ($v in $pwrValues) {
    if (-not (Test-Path $v[0])) { New-Item -Path $v[0] -Force -ErrorAction SilentlyContinue | Out-Null }
    Set-ItemProperty -Path $v[0] -Name $v[1] -Type DWord -Value 0 -Force -ErrorAction SilentlyContinue
}
'''

_TEMPLATE = r'''#Requires -RunAsAdministrator
# Automatisch generiert von C'RMM WindowsStager.
# Einmalig anwenden:     powershell.exe -ExecutionPolicy Bypass -File CRMM-Settings.ps1
# Dauerhaft erzwingen:   powershell.exe -ExecutionPolicy Bypass -File CRMM-Settings.ps1 -Install
# Erzwingung entfernen:  powershell.exe -ExecutionPolicy Bypass -File CRMM-Settings.ps1 -Uninstall
param([switch]$Install, [switch]$Uninstall, [switch]$SkipApps)
$ErrorActionPreference = 'Continue'
$ProgressPreference = 'SilentlyContinue'

$DebloatWin11       = @@DEBLOAT@@
$ClassicContextMenu = @@CLASSIC@@
$TaskbarAlignLeft   = @@LEFT@@
$TaskbarMinimalPins = @@PINS@@
$AlwaysOn           = @@ALWAYSON@@
$BloatPatterns = @(
@@PATTERNS@@
)
$TaskName  = 'CRMM-Settings'
$TargetDir = Join-Path $env:ProgramFiles 'CRMM\WindowsStager'
$Target    = Join-Path $TargetDir 'CRMM-Settings.ps1'

if ($Uninstall) {
    Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
    Remove-Item -Path $Target -Force -ErrorAction SilentlyContinue
    exit 0
}

if ($Install) {
    # Program Files ist fuer Standardbenutzer schreibgeschuetzt (das Skript laeuft als SYSTEM!)
    New-Item -Path $TargetDir -ItemType Directory -Force -ErrorAction Stop | Out-Null
    if ($PSCommandPath -ne $Target) { Copy-Item -Path $PSCommandPath -Destination $Target -Force -ErrorAction Stop }
    $action    = New-ScheduledTaskAction -Execute "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File `"$Target`""
    $triggers  = @((New-ScheduledTaskTrigger -AtStartup), (New-ScheduledTaskTrigger -AtLogOn))
    $principal = New-ScheduledTaskPrincipal -UserId 'S-1-5-18' -LogonType ServiceAccount -RunLevel Highest
    # Queue: eine Anmeldung waehrend des Startlaufs (Auto-Logon!) darf nicht verloren gehen
    $taskSet   = New-ScheduledTaskSettingsSet -MultipleInstances Queue -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -ExecutionTimeLimit (New-TimeSpan -Minutes 30)
    Register-ScheduledTask -TaskName $TaskName -Action $action -Trigger $triggers -Principal $principal -Settings $taskSet -Force -ErrorAction Stop | Out-Null
}

function Set-Reg([string]$Path, [string]$Name, $Value, [string]$Type = 'DWord') {
    if (-not (Test-Path $Path)) { New-Item -Path $Path -Force -ErrorAction SilentlyContinue | Out-Null }
    Set-ItemProperty -Path $Path -Name $Name -Value $Value -Type $Type -Force -ErrorAction SilentlyContinue
}

# --- Computerweite Richtlinien -------------------------------------------------
$pol = 'HKLM:\SOFTWARE\Policies\Microsoft'
if ($TaskbarAlignLeft -eq 1) {
    Set-Reg "$pol\Dsh" 'AllowNewsAndInterests' 0
    Set-Reg "$pol\Windows\WindowsCopilot" 'TurnOffWindowsCopilot' 1
}
if ($DebloatWin11 -eq 1) {
    Set-Reg "$pol\Windows\CloudContent" 'DisableWindowsConsumerFeatures' 1
    Set-Reg "$pol\Windows\CloudContent" 'DisableSoftLanding' 1
    Set-Reg "$pol\Windows\OneDrive" 'DisableFileSyncNGSC' 1
    # Automatische Neuinstallation von "Outlook (neu)" durch Windows Update sperren
    Set-Reg 'HKLM:\SOFTWARE\Microsoft\WindowsUpdate\Orchestrator\UScheduler_Oobe' 'BlockedOobeUpdaters' '["MS_Outlook"]' 'String'
}
if ($ClassicContextMenu -eq 1) {
    $as = 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components\CrmmClassicContextMenu'
    Set-Reg $as 'Version' '1,0,0,0' 'String'
    Set-Reg $as 'StubPath' 'reg.exe add "HKCU\Software\Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32" /ve /f' 'String'
}
if ($TaskbarMinimalPins -eq 1) {
    $menu = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'
    $pins = @('<taskbar:DesktopApp DesktopApplicationID="Microsoft.Windows.Explorer" />')
    foreach ($lnk in @('Google Chrome.lnk', 'Firefox.lnk', 'Mozilla Firefox.lnk')) {
        if (Test-Path (Join-Path $menu $lnk)) {
            $pins += '<taskbar:DesktopApp DesktopApplicationLinkPath="%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\' + $lnk + '" />'
        }
    }
    if ($pins.Count -eq 1) { $pins += '<taskbar:DesktopApp DesktopApplicationID="MSEdge" />' }
    $xml = '<?xml version="1.0" encoding="utf-8"?>' + "`r`n" +
        '<LayoutModificationTemplate xmlns="http://schemas.microsoft.com/Start/2014/LayoutModification" xmlns:defaultlayout="http://schemas.microsoft.com/Start/2014/FullDefaultLayout" xmlns:start="http://schemas.microsoft.com/Start/2014/StartLayout" xmlns:taskbar="http://schemas.microsoft.com/Start/2014/TaskbarLayout" Version="1">' +
        '<CustomTaskbarLayoutCollection PinListPlacement="Replace"><defaultlayout:TaskbarLayout><taskbar:TaskbarPinList>' +
        ($pins -join '') +
        '</taskbar:TaskbarPinList></defaultlayout:TaskbarLayout></CustomTaskbarLayoutCollection></LayoutModificationTemplate>'
    $file = 'C:\Windows\OEM\TaskbarLayoutModification.xml'
    New-Item -Path (Split-Path -Parent $file) -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
    $current = if (Test-Path $file) { [System.IO.File]::ReadAllText($file) } else { '' }
    # Nur bei Aenderung schreiben: ein neuer Zeitstempel loest eine erneute Anwendung aus
    if ($current -ne $xml) { [System.IO.File]::WriteAllText($file, $xml, (New-Object System.Text.UTF8Encoding($false))) }
    Set-Reg "$pol\Windows\Explorer" 'StartLayoutFile' $file 'ExpandString'
    Set-Reg "$pol\Windows\Explorer" 'LockedStartLayout' 1
}

if ($DebloatWin11 -eq 1) {
    # Werbe-Verknuepfungen im Startmenue (WhatsApp, LinkedIn, Adobe Express, Spotify ...) durch neutrale Pins ersetzen.
    # DisableWindowsConsumerFeatures gilt laut Microsoft nur fuer Enterprise/Education, diese Richtlinie auch fuer Pro (ab 24H2).
    $startMenu = 'C:\ProgramData\Microsoft\Windows\Start Menu\Programs'
    $startPins = @(
        @{ desktopAppLink = '%APPDATA%\Microsoft\Windows\Start Menu\Programs\File Explorer.lnk' },
        @{ packagedAppId = 'windows.immersivecontrolpanel_cw5n1h2txyewy!microsoft.windows.immersivecontrolpanel' }
    )
    foreach ($lnk in @('Google Chrome.lnk', 'Firefox.lnk', 'Mozilla Firefox.lnk', 'Microsoft Edge.lnk')) {
        if (Test-Path (Join-Path $startMenu $lnk)) {
            $startPins += @{ desktopAppLink = '%ALLUSERSPROFILE%\Microsoft\Windows\Start Menu\Programs\' + $lnk }
        }
    }
    $startPins += @{ packagedAppId = 'Microsoft.WindowsCalculator_8wekyb3d8bbwe!App' }
    # applyOnce: Benutzer duerfen ihr Startmenue danach selbst anpassen
    $json = [ordered]@{ applyOnce = $true; pinnedList = $startPins } | ConvertTo-Json -Depth 4 -Compress
    $jsonFile = 'C:\Windows\OEM\StartPins.json'
    New-Item -Path (Split-Path -Parent $jsonFile) -ItemType Directory -Force -ErrorAction SilentlyContinue | Out-Null
    if (-not (Test-Path $jsonFile)) { [System.IO.File]::WriteAllText($jsonFile, $json, (New-Object System.Text.UTF8Encoding($false))) }
    Set-Reg "$pol\Windows\Explorer" 'ConfigureStartPinsJSON' $jsonFile 'ExpandString'
    Set-Reg "$pol\Windows\Explorer" 'ConfigureStartPins' 1
}

# --- 24/7-Betrieb: kein Standby, kein Ruhezustand ------------------------------
if ($AlwaysOn -eq 1) {
@@ALWAYSON_BLOCK@@
}

# --- Alle aktuell angemeldeten Benutzer ----------------------------------------
$sids = Get-ChildItem 'Registry::HKEY_USERS' -ErrorAction SilentlyContinue |
    Where-Object { $_.PSChildName -match '^S-1-(5-21|12-1)-[\d-]+$' } | ForEach-Object { $_.PSChildName }
foreach ($sid in $sids) {
    $cv = "Registry::HKEY_USERS\$sid\Software\Microsoft\Windows\CurrentVersion"
    if ($TaskbarAlignLeft -eq 1) {
        Set-Reg "$cv\Explorer\Advanced" 'TaskbarAl' 0
        Set-Reg "$cv\Explorer\Advanced" 'ShowTaskViewButton' 0
    }
    if ($ClassicContextMenu -eq 1) {
        Set-Reg "Registry::HKEY_USERS\${sid}_Classes\CLSID\{86ca1aa0-34aa-4e8b-a509-50c905bae2a2}\InprocServer32" '(Default)' '' 'String'
    }
    if ($DebloatWin11 -eq 1) {
        foreach ($n in @('OneDrive', 'OneDriveSetup')) { Remove-ItemProperty -Path "$cv\Run" -Name $n -Force -ErrorAction SilentlyContinue }
        foreach ($n in @('SilentInstalledAppsEnabled', 'PreInstalledAppsEnabled', 'OemPreInstalledAppsEnabled', 'SystemPaneSuggestionsEnabled')) {
            Set-Reg "$cv\ContentDeliveryManager" $n 0
        }
    }
}

# --- Apps entfernen (zuletzt, da am langsamsten) -------------------------------
if ($DebloatWin11 -eq 1 -and -not $SkipApps) {
    $apps = @(Get-AppxPackage -AllUsers -ErrorAction SilentlyContinue)
    $prov = @(Get-AppxProvisionedPackage -Online -ErrorAction SilentlyContinue)
    foreach ($pat in $BloatPatterns) {
        foreach ($p in @($prov | Where-Object { $_.DisplayName -like $pat })) {
            try { Remove-AppxProvisionedPackage -Online -PackageName $p.PackageName -ErrorAction Stop | Out-Null } catch {}
        }
        foreach ($a in @($apps | Where-Object { $_.Name -like $pat })) {
            try { Remove-AppxPackage -Package $a.PackageFullName -AllUsers -ErrorAction Stop | Out-Null } catch {}
        }
    }
}
exit 0
'''


def build_enforce_ps1(profile: Dict[str, Any]) -> str:
    """Liefert das eigenstaendige Skript mit den im Profil aktivierten Optionen."""
    def flag(key: str) -> str:
        return "1" if int(profile.get(key) or 0) == 1 else "0"

    out = _TEMPLATE
    for token, value in (
        ("@@DEBLOAT@@", flag("debloat_win11")),
        ("@@CLASSIC@@", flag("classic_context_menu")),
        ("@@LEFT@@", flag("taskbar_align_left")),
        ("@@PINS@@", flag("taskbar_minimal_pins")),
        ("@@ALWAYSON@@", flag("always_on")),
        ("@@ALWAYSON_BLOCK@@", ALWAYS_ON_PS1.strip()),
        ("@@PATTERNS@@", ",\n".join(f"    '{p}'" for p in BLOAT_PATTERNS)),
    ):
        out = out.replace(token, value)
    return out.replace("\n", "\r\n")
