<#
.SYNOPSIS
    Generiert catalog.html & catalog.json mit 41 Trennkategorien
    kompatibel mit Software Kiosk (KioskForm.cs).
#>

[CmdletBinding()]
param(
    [string]$RepoPath   = "/data/webroot/App_Data/Packages",
    [string]$OutputHtml = "/data/webroot/catalog.html",
    [string]$OutputJson = "/data/webroot/catalog.json"
)

Add-Type -AssemblyName System.IO.Compression.FileSystem
try { [void][System.Reflection.Assembly]::LoadFrom((Join-Path $(if ($env:RMM_SQLITE_DIR) { $env:RMM_SQLITE_DIR } else { "/app/server" }) "Crmm.dll")) } catch {}

Write-Host "Analysiere Repository und erstelle Kiosk-Katalog..." -ForegroundColor Cyan

# 1. Alle .nupkg rekursiv erfassen und Duplikate schnell in O(N) filtern (präzises SemVer-Splitting schützt Pakete wie dotnet-10.0-desktopruntime vor Kollisionen)
$idVerRegex = [regex]::new('^(?<id>.+?)\.(?<ver>\d+(?:\.\d+){1,3}(?:-(?!.*\.\d+\.\d+)[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?)$', [System.Text.RegularExpressions.RegexOptions]::Compiled)
$latestByPkgKey = [System.Collections.Generic.Dictionary[string, System.IO.FileInfo]]::new([System.StringComparer]::OrdinalIgnoreCase)
if (Test-Path -LiteralPath $RepoPath) {
    foreach ($fi in [System.IO.DirectoryInfo]::new($RepoPath).EnumerateFiles("*.nupkg", [System.IO.SearchOption]::AllDirectories)) {
        $m = $idVerRegex.Match($fi.BaseName)
        $k = if ($m.Success) { $m.Groups['id'].Value } else { $fi.BaseName }
        $existing = $null
        if (-not $latestByPkgKey.TryGetValue($k, [ref]$existing) -or $fi.LastWriteTimeUtc -gt $existing.LastWriteTimeUtc) {
            $latestByPkgKey[$k] = $fi
        }
    }
}
$pkgFiles = @($latestByPkgKey.Values)

$totalCount = if ($pkgFiles) { $pkgFiles.Count } else { 0 }
$genTime = Get-Date -Format "dd.MM.yyyy HH:mm:ss"

# 41 Trennkategorien
$catDefinitions = [ordered]@{
    "01. Client Staging Basics"              = "(?i)^(7zip(\.install)?|adobereader|googlechrome|firefox|notepadplusplus(\.install)?|powertoys|vcredist-all|pdf24|vlc(\.install)?)$"
    "02. Remoting & Fernwartung"             = "(?i)(anydesk|teamviewer|rustdesk|mremoteng|tightvnc|ultravnc|vnc|parsec|rdp|remote|screenconnect|splashtop|ammyy|supremo|aeroremote)"
    "03. Web-Browser"                        = "(?i)(chrome|firefox|brave|opera|vivaldi|tor-browser|waterfox|chromium|edge|browser|palemoon|librewolf|floorp)"
    "04. Office & Produktivitaet"            = "(?i)(office|libreoffice|openoffice|thunderbird|obsidian|joplin|logseq|notion|calibre|zettlr|typora|scrivener|onenote|word|excel)"
    "05. PDF & Dokumenten-Tools"             = "(?i)(pdf|foxit|sumatra|pdfsam|ghostscript|xchange|acrobat|cutepdf|dopdf|pandoc|epub)"
    "06. Archivierung & Kompression"         = "(?i)(7zip|winrar|peazip|bandizip|zip|tar|gzip|zstd|bzip2|unrar|arc|compress)"
    "07. Sysadmin Essentials & Sysinternals" = "(?i)(sysinternals|processhacker|systeminformer|procmon|procexp|autoruns|nirlauncher|pstools|tcpview|bginfo|lockhunter|handle|sdelete)"
    "08. Netzwerkdiagnose & Portscanner"     = "(?i)(wireshark|nmap|iperf|advanced-ip-scanner|angryip|mtr|ping|netscan|portquery|netcat|tcping|traceroute|putty|zenmap)"
    "09. Security & Antivirus Agents"        = "(?i)(sophos|malwarebytes|clamav|crowdstrike|sentinel|antivirus|defender|kaspersky|adwcleaner|hitmanpro|spybot|eset|avast|avg|trendmicro)"
    "10. VPN & Secure Gateway"               = "(?i)(wireguard|openvpn|tailscale|zerotier|forticlient|vpn|cisco-anyconnect|pomerium|cloudflared|twingate)"
    "11. Virtualisierung & Container"        = "(?i)(docker|virtualbox|vmware|vagrant|podman|qemu|wsl|hyper-v|multipass|minikube|containerd|k3s)"
    "12. Backup, Recovery & Image Tools"     = "(?i)(veeam|macrium|duplicati|syncthing|rufus|ventoy|clonezilla|backup|restic|borg|rclone|testdisk|photorec|recuva|drivesnapshot)"
    "13. Dev Editors & IDEs"                 = "(?i)(vscode|visualstudio|pycharm|intellij|eclipse|neovim|vim|sublimetext|emacs|clion|goland|webstorm|rider|datagrip|geany|notepad3|vscodium)"
    "14. Versionsverwaltung & Git Tools"     = "(?i)(git|tortoisegit|github|sourcetree|fork|subversion|mercurial|gitea|lazygit|gh|git-lfs)"
    "15. Runtime Environments & Frameworks"  = "(?i)(vcredist|dotnet|runtime|java|openjdk|jre|jdk|temurin|corretto|directx|vcxsrv|node|wsl-kernel)"
    "16. Skripting & Automatisierung"        = "(?i)(python|powershell|golang|rust|perl|ruby|php|deno|lua|julia|groovy|autohotkey|autoit|ansible|terraform|pulumi)"
    "17. Datenbank-Clients & DB-Admin"       = "(?i)(dbeaver|sql|ssms|heidi|sqlite|pgadmin|mysql|mariadb|mongo|redis|tableplus|datagrip|dbgate|navicat)"
    "18. Cloud Storage & Enterprise Sync"    = "(?i)(nextcloud|owncloud|dropbox|googledrive|onedrive|synology|seafile|pcloud|filen|mega|box-sync)"
    "19. VoIP, PBX & UC"                     = "(?i)(3cx|yealink|microsip|zoiper|linphone|sip|voip|softphone|asterisk|jitsi)"
    "20. Messaging & Collaboration"          = "(?i)(teams|slack|zoom|signal|element|matrix|discord|telegram|mattermost|threema|viber|skype|session)"
    "21. Passwort- & Secret-Management"      = "(?i)(keepass|bitwarden|1password|vault|authenticator|yubikey|lastpass|nordpass|enpass|keepassxc)"
    "22. SSH, Telnet & Serial Consoles"      = "(?i)(putty|mobaxterm|kitty|teraterm|royalts|serial|teraterm|bitvise|openssh|terminals)"
    "23. Dateimanagement & Transfer"         = "(?i)(winscp|filezilla|totalcommander|cyberduck|rclone|ftp|sftp|doublecmd|altap|fastcopy|teracopy|explorerplusplus)"
    "24. System-Monitoring & Agents"         = "(?i)(zabbix|prtg|checkmk|grafana|prometheus|telegraf|nagios|agent|datadog|splunk|elastic)"
    "25. Disk & Speicher-Analyse"            = "(?i)(treesize|wiztree|windirstat|crystaldisk|spacesniffer|diskinternals|defrag|defraggler|diskinfo)"
    "26. Hardware-Diagnose & Sensorik"       = "(?i)(hwinfo|cpu-z|gpu-z|hardwaremonitor|coretemp|aida|furmark|speccy|openhardwaremonitor)"
    "27. Bildbearbeitung & Vektorgrafik"     = "(?i)(gimp|paint|inkscape|drawio|irfanview|photoshop|krita|darktable|rawtherapee|xnview|digikam|blender)"
    "28. Video-Player & Transcoding"         = "(?i)(vlc|handbrake|k-lite|ffmpeg|mpv|potplayer|codec|obs|kdenlive|openshot|shotcut|avidemux|mkvtoolnix)"
    "29. Audiobearbeitung & Media-Tools"     = "(?i)(audacity|mp3tag|foobar|wave|audio|musicbee|reaper|sound|equalizerapo|voicemeeter|flac|mediainfo)"
    "30. Screenshot & Screen-Recording"      = "(?i)(greenshot|sharex|flameshot|camtasia|snagit|lightshot|screentogif|screenpresso|captura)"
    "31. 3D-Druck, Slicer & CAD"             = "(?i)(bambu|orcaslicer|prusa|cura|freecad|openscad|fusion|3dsmax|autocad|creality|ideamaker|superslicer|meshlab)"
    "32. Medical & Labor-Infrastruktur"      = "(?i)(weasis|dicom|imagej|medical|lab|orthanc|microdicom|dcmtk|epidata)"
    "33. Barcode, Label & Printer Services"  = "(?i)(zebra|dymo|brother|p-touch|bartender|label|barcode|cups|printer)"
    "34. Fonts, Encoding & Hex-Editoren"     = "(?i)(hxd|font|nerd-font|winmerge|hex|cascadia|jetbrains|fira|sourcecodepro|dejavu)"
    "35. CLI & Terminal Enhancements"        = "(?i)(terminal|cmder|starship|gsudo|ripgrep|fzf|bat|eza|posh|alacritty|wezterm|conemu|tabby|powershell-core)"
    "36. Windows UI Tweaks & Ergonomie"      = "(?i)(flow-launcher|everything|f.lux|eartrumpet|autohotkey|translucent|startallback|start11|winaero|classic-shell|open-shell)"
    "37. Package Management & Choco Tools"   = "(?i)(chocolatey|nuget|winget|boxstarter|chocogui|chocolateygui)"
    "38. Automation, CI/CD & Orchestration"  = "(?i)(jenkins|gitlab|packer|helm|k9s|argocd|dagger|tekton|consul)"
    "39. System-Bereinigung & Privacy"       = "(?i)(bleachbit|ooshutup|bcuninstaller|ccleaner|cleaner|geekuninstaller|revo)"
    "40. IT Emergency & Rescue Tools"        = "(?i)(shadowexplorer|hdtune|bluescreenview|boot|rescue|hiren|chntpw|eraser)"
    "41. Sonstige Tools & Utilities"         = ".*"
}

$selectOptionsHtml = [System.Text.StringBuilder]::new()
$compiledCats = [System.Collections.Generic.List[object]]::new()
$catSigBuilder = [System.Text.StringBuilder]::new()
foreach ($catName in $catDefinitions.Keys) {
    $selectOptionsHtml.AppendLine("                <option value=`"$catName`">$catName</option>") | Out-Null
    $pat = [string]$catDefinitions[$catName]
    [void]$catSigBuilder.Append($catName).Append('=').Append($pat).Append('|')
    if ($catName -ne "41. Sonstige Tools & Utilities") {
        $compiledCats.Add([PSCustomObject]@{
            Name    = $catName
            IdOnly  = ($catName -eq "01. Client Staging Basics")
            Pattern = [regex]::new($pat, [System.Text.RegularExpressions.RegexOptions]::Compiled)
        })
    }
}
$catSig = $catSigBuilder.ToString().GetHashCode().ToString("X8")

# Inkrementeller .nuspec-Metadaten-Cache (vermeidet erneutes Entpacken tausender unveränderter .nupkg-Archive)
$outParent = Split-Path -Path $OutputJson -Parent
$cacheDir = Join-Path $outParent "App_Data"
if (-not (Test-Path -LiteralPath $cacheDir)) { $cacheDir = $outParent }
$metaCachePath = Join-Path $cacheDir "catalog_meta.cache.json"
$jsSerializer = $null
if ("System.Web.Script.Serialization.JavaScriptSerializer" -as [type]) {
    $jsSerializer = [System.Web.Script.Serialization.JavaScriptSerializer]::new()
    $jsSerializer.MaxJsonLength = [int]::MaxValue
}
$cachedEntries = @{}
$cacheDirty = $false
if (Test-Path -LiteralPath $metaCachePath) {
    try {
        $rawCacheTxt = [System.IO.File]::ReadAllText($metaCachePath, [System.Text.Encoding]::UTF8)
        $rawCache = if ($null -ne $jsSerializer) { $jsSerializer.DeserializeObject($rawCacheTxt) } else { ConvertFrom-Json -InputObject $rawCacheTxt -AsHashtable }
        if ($rawCache -is [System.Collections.IDictionary] -and [string]$rawCache['catSig'] -eq $catSig -and $rawCache['items'] -is [System.Collections.IDictionary]) {
            $cachedEntries = $rawCache['items']
        } else {
            $cacheDirty = $true
        }
    } catch {
        $cachedEntries = @{}
        $cacheDirty = $true
    }
}
$nextCacheItems = [System.Collections.Generic.Dictionary[string, object]]::new([System.StringComparer]::OrdinalIgnoreCase)

$packageList = [System.Collections.Generic.List[PSCustomObject]]::new($totalCount)

foreach ($file in $pkgFiles) {
    $cacheKey = $file.FullName.ToLowerInvariant()
    $fLen = [long]$file.Length
    $fTicks = [long]$file.LastWriteTimeUtc.Ticks
    $hit = $null
    if ($cachedEntries.ContainsKey($cacheKey)) {
        $cand = $cachedEntries[$cacheKey]
        if ($cand -is [System.Collections.IDictionary] -and [long]$cand['len'] -eq $fLen -and [long]$cand['ticks'] -eq $fTicks) {
            $hit = $cand
        }
    }

    if ($null -ne $hit) {
        $nextCacheItems[$cacheKey] = $hit
        $packageList.Add([PSCustomObject]@{
            id          = [string]$hit['id']
            name        = [string]$hit['name']
            version     = [string]$hit['version']
            category    = [string]$hit['category']
            description = [string]$hit['description']
            sizeMb      = [double]$hit['sizeMb']
        })
        continue
    }

    $cacheDirty = $true
    $baseName = $file.BaseName
    $mBase = $idVerRegex.Match($baseName)
    if ($mBase.Success) {
        $pkgId  = $mBase.Groups['id'].Value
        $pkgVer = $mBase.Groups['ver'].Value
    } else {
        $pkgId  = $baseName
        $pkgVer = "1.0.0"
    }

    $pkgDesc = ""
    $pkgTitle = $pkgId
    $pkgTags = ""
    $zip = $null

    try {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($file.FullName)
        $nuspecEntry = $null
        foreach ($ze in $zip.Entries) {
            if ($ze.Name.EndsWith('.nuspec', [System.StringComparison]::OrdinalIgnoreCase)) { $nuspecEntry = $ze; break }
        }

        if ($nuspecEntry) {
            $stream = $nuspecEntry.Open()
            $reader = [System.IO.StreamReader]::new($stream, [System.Text.Encoding]::UTF8)
            try {
                [xml]$xml = $reader.ReadToEnd()
            } finally {
                $reader.Dispose()
            }

            $meta = $xml.package.metadata
            if ($meta) {
                if ($meta.id)      { $pkgId = $meta.id.Trim() }
                if ($meta.version) { $pkgVer = $meta.version.Trim() }
                if ($meta.title)   { $pkgTitle = $meta.title.Trim() }
                if ($meta.tags)    { $pkgTags = $meta.tags.Trim() }
                if ($meta.summary) {
                    $pkgDesc = $meta.summary.Trim()
                } elseif ($meta.description) {
                    $pkgDesc = $meta.description.Trim() -replace "`r`n", ' ' -replace '\s+', ' '
                }
            }
        }
    } catch {
        # Ignore invalid or unreadable package archives.
    } finally {
        if ($zip) { $zip.Dispose() }
    }

    if ([string]::IsNullOrWhiteSpace($pkgDesc)) { $pkgDesc = "Softwarepaket fuer $pkgId Distribution." }
    if ($pkgDesc.Length -gt 130) { $pkgDesc = $pkgDesc.Substring(0, 127) + "..." }

    $searchTarget = "$pkgId $pkgTitle $pkgTags $pkgDesc"

    $matchedCat = "41. Sonstige Tools & Utilities"
    foreach ($cRule in $compiledCats) {
        $targetStr = if ($cRule.IdOnly) { $pkgId } else { $searchTarget }
        if ($cRule.Pattern.IsMatch($targetStr)) {
            $matchedCat = $cRule.Name
            break
        }
    }

    $fileSizeMb = [math]::Round($fLen / 1MB, 2)
    $entryObj = @{
        len         = $fLen
        ticks       = $fTicks
        id          = [string]$pkgId
        name        = [string]$pkgTitle
        version     = [string]$pkgVer
        category    = [string]$matchedCat
        description = [string]$pkgDesc
        sizeMb      = [double]$fileSizeMb
    }
    $nextCacheItems[$cacheKey] = $entryObj

    $packageList.Add([PSCustomObject]@{
        id          = [string]$pkgId
        name        = [string]$pkgTitle
        version     = [string]$pkgVer
        category    = [string]$matchedCat
        description = [string]$pkgDesc
        sizeMb      = [double]$fileSizeMb
    })
}

if ($cacheDirty -or $nextCacheItems.Count -ne $cachedEntries.Count) {
    try {
        $tmpCache = "$metaCachePath.tmp.$PID"
        $cacheObj = @{ catSig = $catSig; items = $nextCacheItems }
        $cacheJson = if ($null -ne $jsSerializer) { $jsSerializer.Serialize($cacheObj) } else { ConvertTo-Json -InputObject $cacheObj -Depth 5 -Compress }
        [System.IO.File]::WriteAllText($tmpCache, $cacheJson, [System.Text.Encoding]::UTF8)
        if ([System.IO.File]::Exists($metaCachePath)) { [System.IO.File]::Replace($tmpCache, $metaCachePath, [NullString]::Value) } else { [System.IO.File]::Move($tmpCache, $metaCachePath) }
    } catch { }
}
$totalCount = $packageList.Count

# 1. Statische JSON für den Kiosk schreiben (Schutz vor leerem Repo & Single-Element-Array-Bug)
if ($packageList.Count -eq 0 -and (Test-Path -LiteralPath $OutputJson) -and (Get-Item -LiteralPath $OutputJson).Length -gt 10) {
    Write-Host "[WARNUNG] Keine .nupkg-Dateien gefunden – behalte bestehende catalog.json/catalog.html bei!" -ForegroundColor Yellow
    return
}
$sortedPkgs = @($packageList | Sort-Object id)
$apiJson = if ($sortedPkgs.Count -gt 0) { ConvertTo-Json -InputObject $sortedPkgs -Compress } else { "[]" }
if ($sortedPkgs.Count -eq 1 -and $apiJson.TrimStart() -notmatch '^\[') { $apiJson = "[$apiJson]" }
$tmpJson = "$OutputJson.tmp.$PID"
[System.IO.File]::WriteAllText($tmpJson, $apiJson, [System.Text.Encoding]::UTF8)
if ([System.IO.File]::Exists($OutputJson)) { [System.IO.File]::Replace($tmpJson, $OutputJson, [NullString]::Value) } else { [System.IO.File]::Move($tmpJson, $OutputJson) }

# 2. HTML Katalog generieren (mit Script-Breakout-Schutz & konsequentem HTML-Escaping)
$packagesJson = $apiJson.Replace('</', '<\/').Replace('<!--', '<\!--')
$fullHtml = @"
<!DOCTYPE html>
<html lang="de">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Paket-Katalog</title>
    <style>
        :root { --bg-base: #0f172a; --bg-surface: #1e293b; --bg-card: #334155; --text-main: #f8fafc; --text-muted: #94a3b8; --accent: #01a0e2; --code-bg: #0b1120; --border: #475569; --success: #22c55e; --warning: #f97316; }
        * { box-sizing: border-box; margin: 0; padding: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif; }
        body { background-color: var(--bg-base); color: var(--text-main); padding: 16px; min-height: 100vh; }
        .container { max-width: 1280px; margin: 0 auto; background: var(--bg-surface); border: 1px solid var(--border); border-radius: 12px; padding: 24px; }
        header { display: flex; justify-content: space-between; align-items: center; border-bottom: 1px solid var(--border); padding-bottom: 16px; margin-bottom: 20px; }
        h1 { font-size: 1.35rem; color: var(--accent); }
        .btn-nav { background: var(--bg-card); color: var(--text-main); padding: 6px 14px; border-radius: 6px; text-decoration: none; font-size: 0.8rem; font-weight: 600; border: 1px solid var(--border); }
        .summary-bar { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 12px 16px; margin-bottom: 20px; display: flex; justify-content: space-between; align-items: center; font-size: 0.85rem; }
        .controls-grid { display: grid; grid-template-columns: 1fr 1fr; gap: 12px; margin-bottom: 20px; }
        .search-box, .category-box { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 10px 14px; display: flex; align-items: center; gap: 8px; }
        .search-box input, .category-box select { background: transparent; border: none; color: var(--text-main); font-size: 0.9rem; width: 100%; outline: none; }
        .category-box select option { background: var(--bg-surface); color: var(--text-main); }
        .pkg-grid { display: grid; grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px; }
        .pkg-card { background: var(--code-bg); border: 1px solid var(--border); border-radius: 8px; padding: 14px; display: flex; flex-direction: column; justify-content: space-between; gap: 12px; }
        .pkg-header { display: flex; justify-content: space-between; align-items: flex-start; gap: 6px; }
        .pkg-link { color: var(--accent); font-weight: 700; font-size: 0.9rem; text-decoration: none; word-break: break-all; }
        .pkg-ver { font-size: 0.7rem; color: var(--text-muted); background: rgba(255,255,255,0.05); padding: 2px 6px; border-radius: 4px; }
        .pkg-category { font-size: 0.7rem; color: var(--warning); font-weight: 600; text-transform: uppercase; margin-top: 4px; }
        .pkg-desc { font-size: 0.78rem; color: var(--text-main); line-height: 1.4; margin-top: 6px; }
        .pkg-meta { font-size: 0.72rem; color: var(--text-muted); display: flex; justify-content: space-between; align-items: center; border-top: 1px solid rgba(71, 85, 105, 0.4); padding-top: 6px; }
        .btn-copy { background: var(--bg-card); border: 1px solid var(--border); color: var(--text-main); font-size: 0.75rem; font-weight: 600; padding: 6px 10px; border-radius: 6px; cursor: pointer; width: 100%; text-align: center; }
    </style>
</head>
<body>
<div class="container">
    <header>
        <h1>&#128230; Offline Repository &#8211; Paket-Katalog</h1>
        <div><a href="/" class="btn-nav">&#8592; Zur&#252;ck zur Startseite</a></div>
    </header>
    <div class="summary-bar">
        <div>Bestand: <span style="color:var(--success);font-weight:700;" id="count-display">$totalCount Pakete</span></div>
        <div style="color: var(--text-muted);">Stand: $genTime</div>
    </div>
    <div class="controls-grid">
        <div class="search-box"><input type="text" id="filter-input" placeholder="Paket suchen..." oninput="filterGrid()"></div>
        <div class="category-box">
            <select id="cat-select" onchange="filterGrid()">
                <option value="all">Alle 41 Kategorien anzeigen</option>
$($selectOptionsHtml.ToString())            </select>
        </div>
    </div>
    <div class="pkg-grid" id="pkg-grid"></div>
</div>
<script>
    var packages = $packagesJson;
    function escapeHtml(s) {
        return String(s == null ? '' : s)
            .replace(/&/g, '&amp;')
            .replace(/</g, '&lt;')
            .replace(/>/g, '&gt;')
            .replace(/"/g, '&quot;')
            .replace(/'/g, '&#39;');
    }
    function copyInstallCmd(btn) {
        var pid = btn.getAttribute('data-pkg') || '';
        if (!pid) return;
        navigator.clipboard.writeText('choco install ' + pid + ' -y --source=Crmm');
        btn.innerText = 'Kopiert!';
        setTimeout(function() { btn.innerText = 'Befehl kopieren'; }, 2000);
    }
    function filterGrid() {
        var q = document.getElementById('filter-input').value.toLowerCase().trim();
        var cat = document.getElementById('cat-select').value;
        var filtered = packages.filter(function(p) {
            return (p.id.toLowerCase().indexOf(q) !== -1 || p.category.toLowerCase().indexOf(q) !== -1 || p.description.toLowerCase().indexOf(q) !== -1) && (cat === 'all' || p.category === cat);
        });
        renderGrid(filtered);
    }
    function renderGrid(items) {
        var grid = document.getElementById('pkg-grid');
        document.getElementById('count-display').innerText = items.length + ' von ' + packages.length + ' Paketen';
        var htmlParts = new Array(items.length);
        for (var i = 0; i < items.length; i++) {
            var pkg = items[i];
            var safeId = escapeHtml(pkg.id);
            htmlParts[i] = '<div class="pkg-card"><div><div class="pkg-header"><a href="https://community.chocolatey.org/packages/' + encodeURIComponent(pkg.id) + '" target="_blank" rel="noopener" class="pkg-link">' + safeId + '</a><div class="pkg-ver">v' + escapeHtml(pkg.version) + '</div></div><div class="pkg-category">' + escapeHtml(pkg.category) + '</div><div class="pkg-desc">' + escapeHtml(pkg.description) + '</div></div><div><div class="pkg-meta"><span>&#128190; ' + escapeHtml(pkg.sizeMb) + ' MB</span></div><button type="button" class="btn-copy" data-pkg="' + safeId + '" onclick="copyInstallCmd(this)">Befehl kopieren</button></div></div>';
        }
        grid.innerHTML = htmlParts.join('');
    }
    renderGrid(packages);
</script>
</body>
</html>
"@

[System.IO.File]::WriteAllText($OutputHtml, $fullHtml, [System.Text.Encoding]::UTF8)

Write-Host "[ERFOLG] catalog.json & catalog.html generiert ($totalCount Pakete)!" -ForegroundColor Green
