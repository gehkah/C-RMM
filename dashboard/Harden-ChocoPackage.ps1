<#
.SYNOPSIS
    Hardens community packages for unattended installation and upgrade as SYSTEM (used by Process-RepoPackageQueue.ps1).
.NOTES
    - tools/chocolateyBeforeModify.ps1 (v2): Chocolatey runs it before every upgrade and uninstall. It stops updater services and
      processes that lock files of the program, ends processes that run from its installation folder and waits until Windows
      Installer is free (prevents MSI 1618/1603). A chocolateyBeforeModify.ps1 of the original package runs afterwards.
    - chocolateyInstall.ps1 calls it as well (fallback), because on the first upgrade Chocolatey still runs the local copy of the
      older package. A stamp file prevents a second run within 120 seconds.
    - validExitCodes @(0) also accept 3010 and 1641 (reboot required); fixes for the Chrome and Edge enterprise MSI.
    - nuspec: no <license> element, vcredist2015 -> vcredist140, no dotnet4.0, rigid version ranges become minimum versions.
    The agent service CrmmAgent, the kiosk CrmmKiosk and RustDesk are never stopped. PACKAGE_HARDENING=false switches it off.
#>

function Repair-Nuspec([string]$Text) {
    # Chocolatey CLI does not know the <license> element
    $Text = $Text -replace '<license\b[^>]*>.*?</license>', ''
    $Text = $Text -replace 'id="vcredist2015"', 'id="vcredist140"'
    # Replaced by the .NET Framework that every supported Windows contains
    $Text = $Text -replace '<dependency\s+id="dotnet4\.0"[^/]*/?>', ''
    # [11.0.100, 11.0.101) -> 11.0.100: dependencies are imported in their latest version, an upper limit would block them
    return [regex]::Replace($Text, '(?i)<dependency\b[^>]*>', {
        param($depMatch)
        $tag = $depMatch.Value
        $tag = [regex]::Replace($tag, '(?i)\bversion=(?<q>["''])\s*(?:=\s*|[\[\(]\s*)(?<min>\d+(?:\.\d+)*(?:-[0-9A-Za-z\.\-]+)?)\s*(?:,\s*[^"''\]\)]*)?[\]\)]?\s*\k<q>', 'version=${q}${min}${q}')
        $tag = [regex]::Replace($tag, '(?i)\s+\bversion=(?<q>["''])\s*(?:[\[\(]\s*,\s*[^"''\]\)]*[\]\)]|=\s*[^"'']*)\s*\k<q>', '')
        return $tag
    })
}

function Repair-InstallScript([string]$Content, [string]$Pkg) {
    # 1. Reboot required is a success
    if ($Content -match '(?m)^\s*validExitCodes\s*=\s*@\(\s*0\s*\)\s*$') {
        $Content = [regex]::Replace($Content, '(?m)^(\s*validExitCodes\s*=\s*)@\(\s*0\s*\)\s*$', '${1}@(0, 3010, 1641)')
    }

    # 2. Chrome enterprise MSI: skip if the same or a newer version is installed, otherwise force (DoInstall exit code 4 / MSI 1603)
    if ($Pkg -in @('googlechrome', 'google-chrome-x64')) {
        $chromeSmartGuard = @'
$installedChromeVer = Get-ChromeVersion
if (-not $installedChromeVer) {
  foreach ($cExe in @("$env:ProgramFiles\Google\Chrome\Application\chrome.exe", "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")) {
    if (Test-Path -LiteralPath $cExe) {
      try { $installedChromeVer = (Get-Item -LiteralPath $cExe).VersionInfo.ProductVersion } catch {}
      if ($installedChromeVer) { break }
    }
  }
}
$chromeExeIntact = (Test-Path -LiteralPath "$env:ProgramFiles\Google\Chrome\Application\chrome.exe") -or (Test-Path -LiteralPath "${env:ProgramFiles(x86)}\Google\Chrome\Application\chrome.exe")
$chromeArpIntact = [bool](Get-ItemProperty 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*','HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*' -ErrorAction SilentlyContinue | Where-Object { $_.DisplayName -eq 'Google Chrome' })
try {
  if ($installedChromeVer -and $chromeExeIntact -and $chromeArpIntact -and ([version]$installedChromeVer -ge [version]$version)) {
    Write-Host "Google Chrome $installedChromeVer ist bereits installiert (>= Paketversion $version) - kein MSI-Lauf erforderlich."
    return
  }
} catch {}
'@ -replace "\r?\n", "`r`n"
        if ($Content -match 'if\s*\(\s*\$version\s*-eq\s*\(Get-ChromeVersion\)\s*\)\s*\{[^}]*\}') {
            $Content = [regex]::Replace($Content, 'if\s*\(\s*\$version\s*-eq\s*\(Get-ChromeVersion\)\s*\)\s*\{[^}]*\}', { param($m) $chromeSmartGuard })
        }
        if ($Content -notmatch 'ALLOWDOWNGRADE=1') {
            $Content = [regex]::Replace($Content, '(?i)(/quiet\s+/norestart|/qn\s+/norestart)', '$1 ALLOWDOWNGRADE=1 RUNFORCEINSTALL=1')
        }
    }

    # 3. Edge enterprise MSI: MSI 1603 if EdgeUpdate was faster
    if ($Pkg -eq 'microsoft-edge' -and $Content -notmatch 'ALLOWDOWNGRADE=1') {
        $Content = [regex]::Replace($Content, '(?i)(/quiet\s+/norestart|/qn(?:\s+/norestart)?)', '$1 ALLOWDOWNGRADE=1')
    }

    # 4. Fallback: on the first upgrade of an older package Chocolatey runs its old local chocolateyBeforeModify.ps1
    if ($Content -notmatch 'choco_bm_v2_') {
        $stamp = (($Pkg -replace '\.(install|portable|commandline|app|msi)$', '') -replace '[^a-zA-Z0-9]', '').ToLower()
        if (-not $stamp) { $stamp = 'pkg' }
        $preInstallGuard = @"
# --- Automatischer Vor-Installations-Fallback (v2) ---
`$_bmStamp = if (`$env:TEMP) { Join-Path `$env:TEMP 'choco_bm_v2_$stamp.stamp' } else { `$null }
if (-not (`$_bmStamp -and (Test-Path -LiteralPath `$_bmStamp) -and (((Get-Date) - (Get-Item -LiteralPath `$_bmStamp).LastWriteTime).TotalSeconds -lt 120))) {
    `$_bmScript = Join-Path (Split-Path -Parent `$MyInvocation.MyCommand.Definition) 'chocolateyBeforeModify.ps1'
    if (Test-Path -LiteralPath `$_bmScript) {
        `$_prevExit = `$global:LASTEXITCODE
        try { & `$_bmScript -FromInstallFallback } catch {}
        `$global:LASTEXITCODE = `$_prevExit
    }
}
# -----------------------------------------------------
"@ -replace "\r?\n", "`r`n"
        if ($Pkg -in @('googlechrome', 'google-chrome-x64') -and $Content -match '(?m)^\s*\$packageArgs\s*=') {
            $Content = ([regex]'(?m)^(\s*\$packageArgs\s*=)').Replace($Content, { param($m) $preInstallGuard + "`r`n" + $m.Groups[1].Value }, 1)
        } else {
            $tokens = $null; $errors = $null
            $ast = [System.Management.Automation.Language.Parser]::ParseInput($Content, [ref]$tokens, [ref]$errors)
            if ($ast -and $ast.ParamBlock) {
                $at = $ast.ParamBlock.Extent.EndOffset
                $Content = $Content.Substring(0, $at) + "`r`n" + $preInstallGuard + "`r`n" + $Content.Substring($at)
            } elseif ($Content -match '(?im)\A(\s*(?:#requires\b[^\r\n]*\r?\n)+)') {
                $prefix = $Matches[1]
                $Content = $prefix + $preInstallGuard + "`r`n" + $Content.Substring($prefix.Length)
            } else {
                $Content = $preInstallGuard + "`r`n" + $Content
            }
        }
    }
    return $Content
}

function New-BeforeModifyScript([string]$pkg, [string]$Existing) {
    # The block of an earlier hardening is replaced, the package's own script is kept and runs afterwards
    if ($Existing) { $Existing = [regex]::Replace($Existing, '(?s)# --- Universeller & Automatischer Vor-Upgrade Bereinigungs-Fix.*?# -{30,}\r?\n*', '').Trim() }
    $beforeModifyContent = @"
# --- Universeller & Automatischer Vor-Upgrade Bereinigungs-Fix (v2) ---
param([switch]`$FromInstallFallback)
Set-StrictMode -Off
`$ErrorActionPreference = 'SilentlyContinue'

`$targetPackage = '$pkg'
`$cleanPackage = (`$targetPackage -replace '\.(install|portable|commandline|app|msi)$', '').ToLower()
`$cleanAlpha = `$cleanPackage -replace '[^a-z0-9]', ''
`$keyword = (`$cleanPackage -split '[\-\._]' | Select-Object -First 1).ToLower()
`$isSideBySideBrowser = `$cleanAlpha -in @('googlechrome', 'googlechromex64', 'microsoftedge')

Write-Host "Suche nach blockierenden Prozessen, Updatern und MSI-Locks fuer '`$targetPackage'..."

# Bekannte Prozess- und Dienst-Mappings fuer Pakete, deren EXE/Dienst anders heisst als die Paket-ID
`$knownAppMap = @{
    'googlechrome'     = @{ Services = @('gupdate', 'gupdatem', 'GoogleUpdaterService*', 'GoogleUpdaterInternalService*'); Processes = @('GoogleUpdate', 'GoogleUpdater', 'chrmstp', 'GoogleCrashHandler', 'GoogleCrashHandler64') }
    'googlechromex64'  = @{ Services = @('gupdate', 'gupdatem', 'GoogleUpdaterService*', 'GoogleUpdaterInternalService*'); Processes = @('GoogleUpdate', 'GoogleUpdater', 'chrmstp', 'GoogleCrashHandler', 'GoogleCrashHandler64') }
    'microsoftedge'    = @{ Services = @('edgeupdate', 'edgeupdatem'); Processes = @('MicrosoftEdgeUpdate', 'msedge_installer') }
    'firefox'          = @{ Services = @('MozillaMaintenance'); Processes = @('firefox', 'updater', 'maintenanceservice', 'pingsender', 'default-browser-agent') }
    'firefoxesr'       = @{ Services = @('MozillaMaintenance'); Processes = @('firefox', 'updater', 'maintenanceservice', 'pingsender', 'default-browser-agent') }
    'firefoxmsi'       = @{ Services = @('MozillaMaintenance'); Processes = @('firefox', 'updater', 'maintenanceservice', 'pingsender', 'default-browser-agent') }
    'adobereader'      = @{ Services = @('AdobeARMservice'); Processes = @('AcroRd32', 'Acrobat', 'AdobeARM', 'AdobeCollabSync', 'RdrCEF', 'RdrServicesUpdater') }
    'adobereaderdc'    = @{ Services = @('AdobeARMservice'); Processes = @('AcroRd32', 'Acrobat', 'AdobeARM', 'AdobeCollabSync', 'RdrCEF', 'RdrServicesUpdater') }
    '7zip'             = @{ Services = @(); Processes = @('7zFM', '7zG') }
    'notepadplusplus'  = @{ Services = @(); Processes = @('notepad++') }
    'vscode'           = @{ Services = @(); Processes = @('Code') }
    'visualstudiocode' = @{ Services = @(); Processes = @('Code') }
    'libreoffice'      = @{ Services = @(); Processes = @('soffice', 'soffice.bin', 'swriter', 'scalc', 'simpress') }
    'libreofficefresh' = @{ Services = @(); Processes = @('soffice', 'soffice.bin', 'swriter', 'scalc', 'simpress') }
    'libreofficestill' = @{ Services = @(); Processes = @('soffice', 'soffice.bin', 'swriter', 'scalc', 'simpress') }
    'keepass'          = @{ Services = @(); Processes = @('KeePass') }
    'keepassxc'        = @{ Services = @(); Processes = @('KeePassXC') }
    'pdf24'            = @{ Services = @(); Processes = @('pdf24-Assistant', 'pdf24-Creator', 'pdf24-DocTool', 'pdf24-Reader', 'pdf24-OCR', 'pdf24-Toolbox') }
    'vlc'              = @{ Services = @(); Processes = @('vlc') }
    'winscp'           = @{ Services = @(); Processes = @('WinSCP') }
    'putty'            = @{ Services = @(); Processes = @('putty', 'pageant', 'psftp', 'plink') }
    'greenshot'        = @{ Services = @(); Processes = @('Greenshot') }
    'thunderbird'      = @{ Services = @(); Processes = @('thunderbird') }
    'brave'            = @{ Services = @('brave', 'bravem'); Processes = @('BraveUpdate') }
}

`$extraServices = @()
`$processNames = @()
if (`$knownAppMap.ContainsKey(`$cleanAlpha)) {
    `$extraServices += `$knownAppMap[`$cleanAlpha].Services
    `$processNames  += `$knownAppMap[`$cleanAlpha].Processes
}

if (-not `$isSideBySideBrowser) {
    `$processNames += @(`$targetPackage, `$cleanPackage, `$keyword)
}

# Prozessnamen aus EXE-Dateien des Paket-/Tools-Ordners ableiten
`$scriptToolsDir = Split-Path -Parent `$MyInvocation.MyCommand.Definition
`$searchRoot = if (`$env:ChocolateyPackageFolder -and (Test-Path -LiteralPath `$env:ChocolateyPackageFolder)) { `$env:ChocolateyPackageFolder } else { `$scriptToolsDir }

if (-not `$isSideBySideBrowser -and `$searchRoot -and (Test-Path -LiteralPath `$searchRoot)) {
    `$sourceItems = Get-ChildItem -LiteralPath `$searchRoot -File -Recurse -ErrorAction SilentlyContinue |
        Where-Object { `$_.Extension -eq '.exe' }
    `$processNames += `$sourceItems | Where-Object {
        `$_.BaseName -notmatch '^(?i)(setup|install|uninstall|update|updater|bootstrapper|msiexec|7z|choco|checksum).*$'
    } | ForEach-Object { `$_.BaseName -replace '([\-\._](x64|x86|win64|win32|amd64|setup|installer))+$', '' }
}
`$processNames = `$processNames | Where-Object { -not [string]::IsNullOrWhiteSpace(`$_) } | Select-Object -Unique

# 1. Windows-Dienste stoppen (bekannte Updater-Dienste + Keyword-Match mit System-Schutz)
`$blockedServiceKeywords = @('win', 'windows', 'microsoft', 'net', 'sys', 'system', 'app', 'usb', 'sql', 'lan', 'svc', 'service', 'client', 'agent', 'core', 'common', 'runtime', 'tools', 'update', 'host', 'choco', 'crmm', 'rustdesk')
`$servicePatterns = @(`$extraServices)
if (-not `$isSideBySideBrowser -and `$keyword.Length -ge 4 -and (`$blockedServiceKeywords -notcontains `$keyword)) {
    `$servicePatterns += "*`$keyword*"
}
foreach (`$svcPat in (`$servicePatterns | Select-Object -Unique)) {
    try {
        Get-Service -Name `$svcPat -ErrorAction SilentlyContinue | ForEach-Object {
            if (`$_.Status -eq 'Running' -and `$_.Name -notmatch '^(?i)(CrmmAgent|CrmmKiosk|RustDesk)$') {
                Write-Host "Stoppe blockierenden Dienst: `$((`$_.Name))"
                Stop-Service -Name `$_.Name -Force -ErrorAction SilentlyContinue
            }
        }
    } catch {}
}

# 2. Prozesse anhand ermittelter Namen stoppen (RMM-Agent, Kiosk & aktive RustDesk-Fernwartung strikt schuetzen)
`$blockedProcessNames = @(
    'explorer', 'svchost', 'lsass', 'csrss', 'wininit', 'winlogon', 'services', 'smss',
    'conhost', 'powershell', 'pwsh', 'cmd', 'choco', 'crmmagent',
    'crmmkiosk', 'msiexec', 'system', 'idle', 'dllhost', 'taskhostw'
)
if (`$cleanAlpha -ne 'rustdesk') {
    `$blockedProcessNames += 'rustdesk'
}
foreach (`$processName in `$processNames) {
    if (`$processName.Length -gt 2 -and (`$blockedProcessNames -notcontains `$processName.ToLower())) {
        Get-Process -Name `$processName -ErrorAction SilentlyContinue | ForEach-Object {
            if (`$_.Id -ne `$PID) {
                Write-Host "Beende Prozess: `$((`$_.Name)) (ID: `$((`$_.Id)))"
                Stop-Process -Id `$_.Id -Force -ErrorAction SilentlyContinue
            }
        }
    }
}

# 3. Normalisierter Pfad-Fallback ueber die Registry (Wortgrenzen-Schutz bei kurzen Paketnamen < 7 Zeichen, z. B. git vs. Logitech)
if (-not `$isSideBySideBrowser -and `$cleanAlpha.Length -ge 3) {
    try {
        `$regPaths = @(
            "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*",
            "HKLM:\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*"
        )
        `$escapedAlpha = [regex]::Escape(`$cleanAlpha)
        `$matchedEntries = Get-ItemProperty -Path `$regPaths -ErrorAction SilentlyContinue | Where-Object {
            `$rawDn = [string]`$_.DisplayName
            if (-not `$rawDn) { return `$false }
            if (`$cleanAlpha.Length -ge 7) {
                `$dnAlpha = (`$rawDn -replace '[^a-zA-Z0-9]', '').ToLower()
                return (`$dnAlpha -like "*`$cleanAlpha*") -or (`$rawDn -like "*`$cleanPackage*")
            } else {
                `$dnTokens = ((`$rawDn -replace '[\-_]', '') -replace '[^a-zA-Z0-9]+', ' ').Trim().ToLower()
                return (`$dnTokens -match "(^|\s)`$escapedAlpha(\s|\d|`$)")
            }
        }

        `$candidateDirs = @()
        foreach (`$entry in `$matchedEntries) {
            try {
                if (-not [string]::IsNullOrWhiteSpace(`$entry.InstallLocation)) {
                    `$candidateDirs += `$entry.InstallLocation.Trim('"', ' ')
                } elseif (-not [string]::IsNullOrWhiteSpace(`$entry.DisplayIcon)) {
                    `$iconPath = ((`$entry.DisplayIcon -split ',')[0]).Trim('"', ' ')
                    if (`$iconPath -and `$iconPath -notmatch '[<>|?*]' -and (Test-Path -LiteralPath `$iconPath -ErrorAction SilentlyContinue)) {
                        `$candidateDirs += (Split-Path -Parent `$iconPath)
                    }
                }
            } catch {}
        }

        foreach (`$loc in (`$candidateDirs | Select-Object -Unique)) {
            if (-not [string]::IsNullOrWhiteSpace(`$loc) -and `$loc.Length -gt 12 -and
                `$loc -notmatch '^(?i)([a-z]:\\windows(\\|$)|[a-z]:\\program files( \(x86\))?\\?$|[a-z]:\\programdata(\\chocolatey)?\\?$|[a-z]:\\users\\?$)' -and
                (Test-Path -LiteralPath `$loc -ErrorAction SilentlyContinue)) {
                Get-Process -ErrorAction SilentlyContinue | Where-Object {
                    `$_.Id -ne `$PID -and
                    (`$blockedProcessNames -notcontains `$_.Name.ToLower()) -and
                    `$_.Path -and `$_.Path.StartsWith(`$loc, [System.StringComparison]::OrdinalIgnoreCase)
                } | ForEach-Object {
                    Write-Host "Beende Prozess (Installationspfad-Match): `$((`$_.Path))"
                    Stop-Process -Id `$_.Id -Force -ErrorAction SilentlyContinue
                }
            }
        }
    } catch {}
}

# 4. Auf freien Windows-Installer-Mutex (Global\_MSIExecute) warten (verhindert MSI 1618/1603 bei parallelen Updates)
for (`$msiWait = 0; `$msiWait -lt 15; `$msiWait++) {
    `$msiMutex = `$null
    `$msiBusy = `$false
    try {
        `$msiMutex = [System.Threading.Mutex]::OpenExisting('Global\_MSIExecute')
        if (-not `$msiMutex.WaitOne(0)) {
            `$msiBusy = `$true
        } else {
            `$msiMutex.ReleaseMutex()
        }
    } catch [System.Threading.WaitHandleCannotBeOpenedException] {
        `$msiBusy = `$false
    } catch [System.Threading.AbandonedMutexException] {
        try { if (`$msiMutex) { `$msiMutex.ReleaseMutex() } } catch {}
        `$msiBusy = `$false
    } catch {
        `$msiBusy = `$false
    } finally {
        if (`$msiMutex) { `$msiMutex.Dispose() }
    }
    if (-not `$msiBusy) { break }
    Write-Host "Warte auf laufende Hintergrund-MSI-Installation (Global\_MSIExecute belegt)..."
    Start-Sleep -Seconds 2
}

if (`$env:TEMP) {
    `$stampName = if (`$cleanAlpha) { `$cleanAlpha } else { 'pkg' }
    try { Set-Content -LiteralPath (Join-Path `$env:TEMP "choco_bm_v2_`$stampName.stamp") -Value ([DateTime]::UtcNow.ToString('o')) -Force -ErrorAction SilentlyContinue } catch {}
}

[System.GC]::Collect()
[System.GC]::WaitForPendingFinalizers()
# -----------------------------------------------------------------------
"@
    if ($Existing) {
        $beforeModifyContent = $beforeModifyContent + "`r`n`r`nif (-not `$FromInstallFallback) {`r`n" + $Existing + "`r`n}"
    }
    return ($beforeModifyContent -replace "\r?\n", "`r`n")
}

function Invoke-PackageHardening {
    # Writes the hardened package to OutFile and returns $true; $false = nothing to change, OutFile is not written
    param([string]$Path, [string]$Id, [string]$OutFile)
    $pkg = $Id.ToLowerInvariant()
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $read = { param($e) $sr = [System.IO.StreamReader]::new($e.Open(), [Text.UTF8Encoding]::new($false), $true); try { $sr.ReadToEnd() } finally { $sr.Dispose() } }
        $replace = @{}
        $nuspec = $zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.Name -like '*.nuspec' } | Select-Object -First 1
        if ($nuspec) {
            $orig = & $read $nuspec
            $new = Repair-Nuspec $orig
            if ($new -cne $orig) { $replace[$nuspec.FullName] = $new }
        }
        # Packages without install script (meta packages) only get the nuspec fixes
        $install = $zip.Entries | Where-Object { $_.Name -ieq 'chocolateyInstall.ps1' -and $_.FullName -notmatch '^(package|_rels)/' } | Sort-Object { $_.FullName.Length } | Select-Object -First 1
        if ($install) {
            $orig = & $read $install
            $new = Repair-InstallScript $orig $pkg
            if ($new -cne $orig) { $replace[$install.FullName] = $new }
            $dir = $install.FullName.Substring(0, $install.FullName.Length - $install.Name.Length)
            $bm = $zip.Entries | Where-Object { $_.FullName -ieq "${dir}chocolateyBeforeModify.ps1" } | Select-Object -First 1
            $replace[$(if ($bm) { $bm.FullName } else { "${dir}chocolateyBeforeModify.ps1" })] = New-BeforeModifyScript $pkg $(if ($bm) { & $read $bm } else { "" })
        }
        if (-not $replace.Count) { return $false }

        $types = $zip.GetEntry('[Content_Types].xml')
        if ($types) {
            $t = & $read $types
            if ($t -notmatch '(?i)Extension="ps1"') { $replace[$types.FullName] = $t -replace '</Types>', '<Default Extension="ps1" ContentType="application/octet" /></Types>' }
        }
        $out = [System.IO.Compression.ZipFile]::Open($OutFile, "Create")
        try {
            $written = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
            foreach ($e in $zip.Entries) {
                # The signature of the community repository does not fit the changed content
                if ($e.FullName -eq ".signature.p7s" -or $e.FullName.EndsWith('/')) { continue }
                if ($replace.ContainsKey($e.FullName)) { continue }
                $src = $e.Open(); $dst = $out.CreateEntry($e.FullName, "Optimal").Open()
                try { $src.CopyTo($dst) } finally { $dst.Dispose(); $src.Dispose() }
            }
            foreach ($name in $replace.Keys) {
                # Windows PowerShell 5.1 reads scripts without byte order mark as ANSI
                $bom = $name -match '(?i)\.ps1$'
                $w = [System.IO.StreamWriter]::new($out.CreateEntry($name, "Optimal").Open(), [Text.UTF8Encoding]::new($bom))
                try { $w.Write($replace[$name]) } finally { $w.Dispose() }
            }
        } finally { $out.Dispose() }
        return $true
    } finally { $zip.Dispose() }
}
