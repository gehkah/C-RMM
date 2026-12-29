#!/usr/bin/env pwsh
<#
.SYNOPSIS
  C'RMM Vault: Projekte hochladen und holen (PowerShell 7 unter Windows, ohne weitere Abhängigkeiten).

.EXAMPLE
  pwsh cli/push_release.ps1 scan -Dir .
  pwsh cli/push_release.ps1 save-token -Server https://rmm.example.com/rv      # fragt nach dem Token
  pwsh cli/push_release.ps1 projects -Server https://rmm.example.com/rv
  pwsh cli/push_release.ps1 versions -Dir .
  pwsh cli/push_release.ps1 pull -Dir C:\Projekte\Shop -Server https://rmm.example.com/rv -Project shop -Version v1.2.0
  pwsh cli/push_release.ps1 create -Dir . -Server https://rmm.example.com/rv -Name "Mein Projekt" -Type web
  pwsh cli/push_release.ps1 diff -Dir .
  pwsh cli/push_release.ps1 push -Dir . -Version "v1.0.0" -Summary "Initialer Stand" -Note "## Änderungen`n- Erstimport"
#>
param(
    [Parameter(Position = 0)]
    [ValidateSet('scan', 'diff', 'push', 'pull', 'create', 'projects', 'versions', 'save-token')]
    [string]$Action = 'scan',

    [string]$Dir = '.',
    [string]$Server = '',
    [string]$Project = '',
    [string]$Token = '',
    # push: Name der neuen Version. pull: Version, 'latest' (neueste, Standard) oder 'live' (auf dem Zielsystem aktiv)
    [string]$Version = '',
    [string]$Summary = '',
    [string]$Note = '',
    [string]$NoteFile = '',
    [string]$Name = '',
    [ValidateSet('web', 'scripts', 'chocolatey', 'docker', 'dotnet', 'iis', 'config')]
    [string]$Type = 'web',
    [switch]$AllowSecrets,
    # pull: auch in einen Ordner mit fremden Dateien, lokale Änderungen verwerfen (mit Sicherung). push: trotz neuerer Version auf dem Server. create: Ordner neu zuordnen
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

if ($PSVersionTable.PSVersion.Major -lt 7) {
    throw "Bitte mit PowerShell 7+ (pwsh) ausführen (gefunden: $($PSVersionTable.PSVersion))."
}

$EmbeddedManifestName = '.releasevault-manifest.json'
$DefaultIgnores = @(
    '.git', '.git/**', '.svn', '.svn/**', '.hg', '.hg/**',
    'node_modules', 'node_modules/**', '__pycache__', '__pycache__/**',
    '.DS_Store', 'Thumbs.db', '.releasevault.json', '.releasevaultignore',
    $EmbeddedManifestName, '.releasevault-backups', '.releasevault-backups/**',
    '.releasevault-state.json', '.agents', '.agents/**'
)

$SecretGuardPatterns = @(
    '*.key', '*.pfx', '*.p12', '*.pwd', 'rmm.db', 'rmm.db-*', '*.sqlite', '*.sqlite3',
    '.env', '.master.key'
)

$DpapiEntropy   = [System.Text.Encoding]::UTF8.GetBytes('ReleaseVault.Tray.Token.v1')

function Protect-VaultToken([string]$Plain) {
    if ([string]::IsNullOrWhiteSpace($Plain)) { return '' }
    $bytes = [System.Text.Encoding]::UTF8.GetBytes($Plain.Trim())
    $enc   = [System.Security.Cryptography.ProtectedData]::Protect($bytes, $DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
    return 'dpapi:' + [Convert]::ToBase64String($enc)
}

function Unprotect-VaultToken([string]$Stored) {
    if ([string]::IsNullOrWhiteSpace($Stored)) { return '' }
    $s = $Stored.Trim()
    if (-not $s.StartsWith('dpapi:', [StringComparison]::OrdinalIgnoreCase)) { return $s }
    try {
        $enc = [Convert]::FromBase64String($s.Substring(6))
        $dec = [System.Security.Cryptography.ProtectedData]::Unprotect($enc, $DpapiEntropy, [System.Security.Cryptography.DataProtectionScope]::CurrentUser)
        return [System.Text.Encoding]::UTF8.GetString($dec).Trim()
    } catch {
        return ''
    }
}

# One token per server: the token of one vault must never be sent to another one
function Get-TokenStoreFile([string]$ServerUrl) {
    if ([string]::IsNullOrWhiteSpace($ServerUrl)) { throw "Server-URL fehlt (-Server oder .releasevault.json)." }
    $u = [Uri]$ServerUrl.Trim().TrimEnd('/')
    if ($u.Scheme -ne 'https' -and -not $u.IsLoopback) { throw "Nur https:// ist erlaubt, sonst wäre das Token im Netz lesbar: $ServerUrl" }
    $id = ($u.Authority + $u.AbsolutePath).TrimEnd('/').ToLowerInvariant() -replace '[^a-z0-9.-]', '_'
    return Join-Path $env:APPDATA "ReleaseVault\tokens\$id.txt"
}

function Resolve-VaultToken([string]$ExplicitToken, [string]$ServerUrl) {
    $file = Get-TokenStoreFile $ServerUrl
    if (-not [string]::IsNullOrWhiteSpace($ExplicitToken)) { return $ExplicitToken.Trim() }
    if (Test-Path -LiteralPath $file) { return (Unprotect-VaultToken (Get-Content -LiteralPath $file -Raw)) }
    if (-not [string]::IsNullOrWhiteSpace($env:RV_TOKEN)) { return $env:RV_TOKEN.Trim() }
    return ''
}

if ($Action -eq 'save-token') {
    $tokenFile = Get-TokenStoreFile $Server
    if ([string]::IsNullOrWhiteSpace($Token)) { $Token = Read-Host -MaskInput "API-Token für $Server" }
    if ([string]::IsNullOrWhiteSpace($Token)) { throw "Kein Token eingegeben." }
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $tokenFile) | Out-Null
    [System.IO.File]::WriteAllText($tokenFile, (Protect-VaultToken $Token))
    Write-Host "API-Token für $Server DPAPI-verschlüsselt gespeichert." -ForegroundColor Green
    exit 0
}

function Read-IgnorePatterns([string]$FilePath) {
    if (-not (Test-Path -LiteralPath $FilePath -PathType Leaf)) { return @() }
    $out = [System.Collections.Generic.List[string]]::new()
    foreach ($raw in [System.IO.File]::ReadAllLines($FilePath)) {
        $line = $raw.Trim()
        if ([string]::IsNullOrEmpty($line) -or $line.StartsWith('#') -or $line.StartsWith('!')) { continue }
        $line = $line -replace '^(\./|/)+', ''
        $out.Add($line)
        if ($line.EndsWith('/')) {
            $t = $line.TrimEnd('/')
            $out.Add($t)
            $out.Add("$t/**")
        }
    }
    return $out.ToArray()
}

function Convert-GlobToRegex([string]$Glob) {
    $escaped = [Regex]::Escape($Glob)
    $escaped = $escaped -replace '\\\*\\\*', '.*'
    $escaped = $escaped -replace '\\\*', '[^/]*'
    $escaped = $escaped -replace '\\\?', '[^/]'
    return "^$escaped$"
}

function Test-MatchAny([string]$RelPath, [string[]]$Patterns) {
    # Only a leading "./" or "/", never the dot of ".env": otherwise .env in a subfolder is not recognised
    $rel = ($RelPath -replace '\\', '/') -replace '^(\./|/)+', ''
    if ([string]::IsNullOrEmpty($rel) -or $rel -eq '.') { return $false }
    $segments = $rel -split '/'
    foreach ($raw in $Patterns) {
        if ([string]::IsNullOrWhiteSpace($raw)) { continue }
        $p = (($raw.Trim() -replace '\\', '/') -replace '^(\./|/)+', '').TrimEnd('/')
        if ([string]::IsNullOrEmpty($p)) { continue }
        if ($rel -eq $p -or $rel.StartsWith("$p/")) { return $true }
        if ($p.EndsWith('/**')) {
            $prefix = $p.Substring(0, $p.Length - 3)
            if ($rel -eq $prefix -or $rel.StartsWith("$prefix/")) { return $true }
        }
        $rx = Convert-GlobToRegex $p
        if ($rel -match $rx) { return $true }
        if (-not $p.Contains('/')) {
            foreach ($seg in $segments) {
                if ($seg -match $rx) { return $true }
            }
        }
    }
    return $false
}

function Get-FileSha256Hex([string]$FullPath) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try {
        $fs = [System.IO.File]::OpenRead($FullPath)
        try {
            $hash = $sha.ComputeHash($fs)
            return ([System.BitConverter]::ToString($hash) -replace '-', '').ToLowerInvariant()
        } finally {
            $fs.Dispose()
        }
    } finally {
        $sha.Dispose()
    }
}

function Build-LocalManifest([string]$RootDir, [string[]]$ExtraIgnore) {
    $absRoot = (Resolve-Path -LiteralPath $RootDir).Path.TrimEnd('\', '/')
    $patterns = [System.Collections.Generic.List[string]]::new()
    $patterns.AddRange([string[]]$DefaultIgnores)
    $gi = @(Read-IgnorePatterns (Join-Path $absRoot '.gitignore'))
    if ($gi.Count -gt 0) { $patterns.AddRange([string[]]$gi) }
    $rvi = @(Read-IgnorePatterns (Join-Path $absRoot '.releasevaultignore'))
    if ($rvi.Count -gt 0) { $patterns.AddRange([string[]]$rvi) }
    if ($ExtraIgnore -and $ExtraIgnore.Count -gt 0) { $patterns.AddRange([string[]]$ExtraIgnore) }
    $patArr = $patterns.ToArray()

    $files = [System.Collections.Generic.List[hashtable]]::new()
    [long]$totalBytes = 0

    function Walk-Dir([string]$CurrentDir) {
        foreach ($entry in (Get-ChildItem -LiteralPath $CurrentDir -Force | Sort-Object Name)) {
            $rel = $entry.FullName.Substring($absRoot.Length + 1) -replace '\\', '/'
            if (Test-MatchAny $rel $patArr) { continue }
            if ($entry.PSIsContainer) {
                # Skip Windows ReparsePoints / Junctions pointing outside unless normal cloud dir
                Walk-Dir $entry.FullName
            } else {
                if (-not $AllowSecrets -and (Test-MatchAny $rel $SecretGuardPatterns)) {
                    throw "SICHERHEITS-STOPP: Sensible Datei '$rel' ist NICHT in .releasevaultignore ausgeschlossen! Abbruch zum Schutz deiner Keys/Datenbanken."
                }
                $hash = Get-FileSha256Hex $entry.FullName
                [long]$sz = $entry.Length
                $mode = if ($rel.EndsWith('.sh') -or $rel.EndsWith('.py')) { 493 } else { 420 } # 0755 vs 0644
                $files.Add(@{
                    path   = $rel
                    size   = $sz
                    sha256 = $hash
                    mode   = $mode
                })
                $totalBytes += $sz
            }
        }
    }

    Walk-Dir $absRoot
    $arr = $files.ToArray()
    [System.Array]::Sort($arr, [System.Comparison[hashtable]]{
        param($x, $y)
        return [System.StringComparer]::Ordinal.Compare([string]$x.path, [string]$y.path)
    })
    $sorted = @($arr)
    [long]$totalBytes = 0
    foreach ($f in $sorted) { $totalBytes += [long]$f.size }

    $sb = [System.Text.StringBuilder]::new()
    foreach ($f in $sorted) {
        [void]$sb.Append("F:$($f.path):$($f.size):$($f.sha256)`n")
    }
    $rootBytes = [System.Text.Encoding]::UTF8.GetBytes($sb.ToString())
    $sha = [System.Security.Cryptography.SHA256]::Create()
    $rootHash = ([System.BitConverter]::ToString($sha.ComputeHash($rootBytes)) -replace '-', '').ToLowerInvariant()
    $sha.Dispose()

    return @{
        schema_version = '1'
        created_at     = (Get-Date).ToUniversalTime().ToString('yyyy-MM-ddTHH:mm:ssZ')
        files          = $sorted
        total_files    = $sorted.Count
        total_bytes    = $totalBytes
        root_hash      = $rootHash
    }
}

function Compare-Manifests($OldM, $NewM) {
    $oldMap = @{}
    if ($OldM -and $OldM.files) {
        foreach ($f in $OldM.files) { $oldMap[$f.path] = $f }
    }
    $newMap = @{}
    foreach ($f in $NewM.files) { $newMap[$f.path] = $f }

    $added = [System.Collections.Generic.List[object]]::new()
    $modified = [System.Collections.Generic.List[object]]::new()
    $deleted = [System.Collections.Generic.List[object]]::new()
    $unchanged = 0

    foreach ($p in ($newMap.Keys | Sort-Object)) {
        $nf = $newMap[$p]
        if (-not $oldMap.ContainsKey($p)) {
            $added.Add($nf)
        } elseif ($oldMap[$p].sha256 -ne $nf.sha256) {
            $modified.Add(@{ path = $p; old_size = $oldMap[$p].size; new_size = $nf.size })
        } else {
            $unchanged++
        }
    }
    foreach ($p in ($oldMap.Keys | Sort-Object)) {
        if (-not $newMap.ContainsKey($p)) {
            $deleted.Add($oldMap[$p])
        }
    }
    return @{ added = $added; modified = $modified; deleted = $deleted; unchanged = $unchanged }
}

function New-ReleaseTarGz([string]$RootDir, [hashtable]$Manifest, [string]$OutTarGz) {
    Add-Type -AssemblyName System.Formats.Tar
    $absRoot = (Resolve-Path -LiteralPath $RootDir).Path.TrimEnd('\', '/')
    $fsOut = [System.IO.File]::Create($OutTarGz)
    try {
        $gz = [System.IO.Compression.GZipStream]::new($fsOut, [System.IO.Compression.CompressionLevel]::Optimal, $false)
        try {
            $tw = [System.Formats.Tar.TarWriter]::new($gz, [System.Formats.Tar.TarEntryFormat]::Pax, $false)
            try {
                foreach ($f in $Manifest.files) {
                    $full = Join-Path $absRoot ($f.path -replace '/', '\')
                    $entry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $f.path)
                    $entry.Mode = [System.IO.UnixFileMode]$f.mode
                    $entry.DataStream = [System.IO.File]::OpenRead($full)
                    try {
                        $tw.WriteEntry($entry)
                    } finally {
                        $entry.DataStream.Dispose()
                    }
                }
                $mJson = ($Manifest | ConvertTo-Json -Depth 6 -Compress)
                $mBytes = [System.Text.Encoding]::UTF8.GetBytes($mJson)
                $mEntry = [System.Formats.Tar.PaxTarEntry]::new([System.Formats.Tar.TarEntryType]::RegularFile, $EmbeddedManifestName)
                $mEntry.Mode = [System.IO.UnixFileMode]420
                $mEntry.DataStream = [System.IO.MemoryStream]::new($mBytes)
                $tw.WriteEntry($mEntry)
                $mEntry.DataStream.Dispose()
            } finally {
                $tw.Dispose()
            }
        } finally {
            $gz.Dispose()
        }
    } finally {
        $fsOut.Dispose()
    }
}

# Remembers which version this folder is based on: needed to remove files that a newer version no longer has,
# and to notice that somebody else uploaded in the meantime
function Read-VaultState {
    if (-not (Test-Path -LiteralPath $stateFile)) { return $null }
    try { return Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } catch { return $null }
}
function Write-VaultState([string]$VersionTag, $Files) {
    @{ version = $VersionTag; files = $Files } | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath $stateFile -Encoding utf8NoBOM
}

function Backup-LocalFile([string]$Rel) {
    $bak = Join-Path $backupRoot ($Rel -replace '/', '\')
    New-Item -ItemType Directory -Force -Path (Split-Path -Parent $bak) | Out-Null
    Copy-Item -LiteralPath (Join-Path $absDir ($Rel -replace '/', '\')) -Destination $bak -Force
}

# For 'pull' create the target directory if it does not exist yet
if ($Action -eq 'pull' -and -not (Test-Path -LiteralPath $Dir)) {
    New-Item -ItemType Directory -Force -Path $Dir | Out-Null
}
$absDir = (Resolve-Path -LiteralPath $Dir).ProviderPath.TrimEnd('\', '/')
$cfgFile = Join-Path $absDir '.releasevault.json'
$stateFile = Join-Path $absDir '.releasevault-state.json'
$backupRoot = Join-Path $absDir ".releasevault-backups\$((Get-Date).ToString('yyyyMMdd-HHmmss'))"
$extraIgnore = @()
$linked = $null
if (Test-Path -LiteralPath $cfgFile) {
    $linked = Get-Content -LiteralPath $cfgFile -Raw | ConvertFrom-Json
    if (-not $Server -and $linked.server_url) { $Server = $linked.server_url }
    # "projects" and "create" are about the server, not about the project of this folder
    if (-not $Project -and $linked.project -and $Action -notin 'projects', 'create') { $Project = $linked.project }
    if ($linked.ignore) { $extraIgnore = @($linked.ignore) }
}
if (-not $Server) { $Server = $env:RV_SERVER_URL }

if ($Action -ne 'scan') {
    if ([string]::IsNullOrWhiteSpace($Server)) { throw "Server-URL fehlt (-Server oder .releasevault.json)." }
    if ([string]::IsNullOrWhiteSpace($Project) -and $Action -notin 'projects', 'create') { throw "Projekt fehlt (-Project oder .releasevault.json)." }
    $Server = $Server.Trim().TrimEnd('/')
    $Token = Resolve-VaultToken $Token $Server
    if ([string]::IsNullOrWhiteSpace($Token)) { throw "API-Token fehlt! Einmalig speichern mit: pwsh push_release.ps1 save-token -Server $Server" }
    $headers = @{ Authorization = "Bearer $Token" }
}

if ($Action -eq 'projects') {
    $ws = Invoke-RestMethod -Uri "$Server/api/v1/client/workspace" -Headers $headers
    $ws.projects | Sort-Object name | ForEach-Object {
        [pscustomobject]@{ Slug = $_.slug; Name = $_.name; Typ = $_.project_type; Neueste = $_.latest_version; Live = $_.active_version }
    } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    exit 0
}

if ($Action -in 'versions', 'pull') {
    # Newest first
    $releases = @((Invoke-RestMethod -Uri "$Server/api/v1/projects/$Project/releases" -Headers $headers).releases)
}

if ($Action -eq 'versions') {
    $releases | ForEach-Object {
        [pscustomobject]@{ Version = $_.version_tag; Status = $_.status; Erstellt = ([datetime]$_.created_at).ToLocalTime().ToString('dd.MM.yyyy HH:mm'); Von = $_.author_name; Kurzfassung = $_.change_summary }
    } | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
    exit 0
}

if ($Action -eq 'pull') {
    if ($linked -and (($linked.project -and $linked.project -ne $Project) -or ($linked.server_url -and $linked.server_url.TrimEnd('/') -ne $Server))) {
        throw "Der Ordner gehört zu $($linked.server_url)/projects/$($linked.project). Bitte einen anderen Ordner wählen."
    }
    if (-not $linked -and -not $Force -and (Get-ChildItem -LiteralPath $absDir -Force | Select-Object -First 1)) {
        throw "Der Ordner ist nicht leer und gehört zu keinem Projekt: $absDir. Bitte einen leeren Ordner wählen (oder -Force)."
    }
    $uri = "$Server/api/v1/projects/$Project/workspace.zip"
    if ($Version -ne 'live') {
        $wanted = if (-not $Version -or $Version -eq 'latest') { $releases | Where-Object status -ne 'archived' | Select-Object -First 1 }
                  else { $releases | Where-Object version_tag -eq $Version | Select-Object -First 1 }
        if (-not $wanted) { throw "Version nicht gefunden: $($Version ? $Version : 'das Projekt hat noch keine'). Vorhanden: $($releases.version_tag -join ', ')" }
        $uri += "?release_id=$($wanted.id)"
    }

    Add-Type -AssemblyName System.IO.Compression.FileSystem
    $tmpZip = Join-Path ([System.IO.Path]::GetTempPath()) ("rv-pull-" + [guid]::NewGuid().ToString('N') + '.zip')
    try {
        $resp = Invoke-WebRequest -Uri $uri -Headers $headers -OutFile $tmpZip -PassThru -TimeoutSec 600
        $pulled = @($resp.Headers['X-ReleaseVault-Version'])[0]

        $state = Read-VaultState
        $files = @{}
        $updated = 0; $backedUp = 0; $removed = 0
        $kept = [System.Collections.Generic.List[string]]::new()
        $zip = [System.IO.Compression.ZipFile]::OpenRead($tmpZip)
        try {
            foreach ($entry in $zip.Entries) {
                if ([string]::IsNullOrEmpty($entry.Name)) { continue }
                $rel = ($entry.FullName -replace '\\', '/').TrimStart('/')
                $dst = [System.IO.Path]::GetFullPath((Join-Path $absDir ($rel -replace '/', '\')))
                # Never outside of the folder, and never into the local git repository
                if (-not $dst.StartsWith("$absDir\", [StringComparison]::OrdinalIgnoreCase) -or $rel -match '^\.git(/|$)') {
                    Write-Host "  übersprungen: $rel" -ForegroundColor Yellow
                    continue
                }
                # Added by the server for people who download the zip
                if ($rel -eq 'ANTIGRAVITY_START.md') { continue }
                $exists = Test-Path -LiteralPath $dst -PathType Leaf
                # Local settings of this folder
                if ($rel -in '.releasevaultignore', '.releasevault.json' -and $exists) { continue }

                New-Item -ItemType Directory -Force -Path (Split-Path -Parent $dst) | Out-Null
                $new = "$dst.rv-new"
                [System.IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $new, $true)
                $hash = Get-FileSha256Hex $new
                if ($rel -notin '.releasevaultignore', '.releasevault.json') { $files[$rel] = $hash }
                if ($exists) {
                    $old = Get-FileSha256Hex $dst
                    if ($old -eq $hash) { Remove-Item -LiteralPath $new -Force; continue }
                    # Changed only here, not on the server: the local change stays
                    if ($state -and $state.files[$rel] -eq $hash -and -not $Force) { Remove-Item -LiteralPath $new -Force; $kept.Add($rel); continue }
                    # Only what was changed here needs a backup, the rest is in the vault
                    if (-not $state -or $state.files[$rel] -ne $old) { Backup-LocalFile $rel; $backedUp++ }
                }
                Move-Item -LiteralPath $new -Destination $dst -Force
                $updated++
            }
        } finally {
            $zip.Dispose()
        }

        # Files of the previous version that this one no longer has
        if ($state) {
            foreach ($rel in @($state.files.Keys)) {
                $dst = Join-Path $absDir ($rel -replace '/', '\')
                if ($files.ContainsKey($rel) -or -not (Test-Path -LiteralPath $dst -PathType Leaf)) { continue }
                if ((Get-FileSha256Hex $dst) -eq $state.files[$rel]) { Remove-Item -LiteralPath $dst -Force; $removed++ }
                elseif ($Force) { Backup-LocalFile $rel; $backedUp++; Remove-Item -LiteralPath $dst -Force; $removed++ }
                else { $kept.Add($rel) }
            }
        }
        Write-VaultState $pulled $files

        Write-Host "'$Project' $pulled geholt nach ${absDir}: $updated geschrieben, $removed entfernt." -ForegroundColor Green
        if ($backedUp) { Write-Host "  $backedUp lokal geänderte Datei(en) gesichert unter: $backupRoot" -ForegroundColor Yellow }
        foreach ($rel in $kept) { Write-Host "  lokale Änderung behalten: $rel" -ForegroundColor Yellow }
        $newest = $releases | Where-Object status -ne 'archived' | Select-Object -First 1
        if ($newest -and $newest.version_tag -ne $pulled) { Write-Host "  Hinweis: Die neueste Version ist $($newest.version_tag)." -ForegroundColor Yellow }
        exit 0
    } finally {
        if (Test-Path -LiteralPath $tmpZip) { Remove-Item -LiteralPath $tmpZip -Force }
    }
}

if ($Action -eq 'create') {
    if ([string]::IsNullOrWhiteSpace($Name)) { throw "Bitte -Name angeben." }
    if ($linked -and -not $Force) { throw "Der Ordner gehört bereits zu $($linked.server_url)/projects/$($linked.project). Mit -Force wird er dem neuen Projekt zugeordnet." }
    $body = @{ name = $Name; slug = $Project; description = $Summary; project_type = $Type } | ConvertTo-Json
    $created = Invoke-RestMethod -Method Post -Uri "$Server/api/v1/client/projects" -Headers $headers -ContentType 'application/json; charset=utf-8' -Body $body
    if ($linked) { Backup-LocalFile '.releasevault.json' }
    if (Test-Path -LiteralPath $stateFile) { Remove-Item -LiteralPath $stateFile -Force }
    $newCfg = [ordered]@{ server_url = $Server; project = $created.project.slug }
    if ($extraIgnore) { $newCfg.ignore = $extraIgnore }
    $newCfg | ConvertTo-Json | Set-Content -LiteralPath $cfgFile -Encoding utf8NoBOM
    Write-Host "Projekt angelegt: $Server/projects/$($created.project.slug)" -ForegroundColor Green
    exit 0
}

$manifest = Build-LocalManifest -RootDir $absDir -ExtraIgnore $extraIgnore

if ($Action -eq 'scan') {
    $mb = [Math]::Round($manifest.total_bytes / 1MB, 2)
    Write-Host "Scan erfolgreich für '$($Project ? $Project : $absDir)':" -ForegroundColor Cyan
    Write-Host "  Dateien  : $($manifest.total_files) ($mb MB)"
    Write-Host "  RootHash : $($manifest.root_hash)"
    foreach ($f in ($manifest.files | Select-Object -First 25)) {
        Write-Host ("    {0,-52} {1,9:N0} B" -f $f.path, $f.size) -ForegroundColor Gray
    }
    if ($manifest.total_files -gt 25) {
        Write-Host "    ... (+ $($manifest.total_files - 25) weitere Dateien)" -ForegroundColor DarkGray
    }
    exit 0
}

$resp = Invoke-RestMethod -Method Get -Uri "$Server/api/v1/projects/$Project/latest-manifest" -Headers $headers
$state = Read-VaultState
$outdated = $state -and $resp.version_tag -and $state.version -ne $resp.version_tag

if ($Action -eq 'diff') {
    if ($outdated) { Write-Host "Achtung: Dieser Ordner beruht auf $($state.version), die neueste Version ist $($resp.version_tag)." -ForegroundColor Yellow }
    $diff = Compare-Manifests -OldM $resp.manifest -NewM $manifest
    if (-not $resp.version_tag) {
        Write-Host "Erstes Release für '$Project': $($manifest.total_files) Dateien" -ForegroundColor Cyan
    } else {
        Write-Host "Diff gegen '$($resp.version_tag)': +$($diff.added.Count) neu, ~$($diff.modified.Count) geändert, -$($diff.deleted.Count) entfernt ($($diff.unchanged) unverändert)" -ForegroundColor Cyan
    }
    foreach ($a in $diff.added)    { Write-Host "  + $($a.path)" -ForegroundColor Green }
    foreach ($m in $diff.modified) { Write-Host "  ~ $($m.path)" -ForegroundColor Yellow }
    foreach ($d in $diff.deleted)  { Write-Host "  - $($d.path)" -ForegroundColor Red }
    exit 0
}

if ($Action -eq 'push') {
    if ($outdated -and -not $Force) {
        throw "Dieser Ordner beruht auf $($state.version), auf dem Server ist aber schon $($resp.version_tag). Der Upload würde deren Änderungen zurücknehmen. Zuerst 'pull' (geänderte Dateien werden gesichert) oder bewusst mit -Force."
    }
    if ($NoteFile -and (Test-Path -LiteralPath $NoteFile)) {
        $Note = Get-Content -LiteralPath $NoteFile -Raw
    }
    if ([string]::IsNullOrWhiteSpace($Version)) {
        $Version = 'v' + (Get-Date).ToUniversalTime().ToString('yyyy.MM.dd-HHmmss')
    }
    $tmpTar = Join-Path ([System.IO.Path]::GetTempPath()) ("rv-$Project-" + [guid]::NewGuid().ToString('N').Substring(0, 8) + '.tar.gz')
    try {
        Write-Host "Packe & signiere $($manifest.total_files) Dateien für '$Project' ($Version)..." -ForegroundColor Cyan
        New-ReleaseTarGz -RootDir $absDir -Manifest $manifest -OutTarGz $tmpTar
        $arcSizeKB = [Math]::Round((Get-Item -LiteralPath $tmpTar).Length / 1KB, 1)

        $httpClient = [System.Net.Http.HttpClient]::new()
        $httpClient.Timeout = [TimeSpan]::FromMinutes(10)
        $httpClient.DefaultRequestHeaders.Authorization = [System.Net.Http.Headers.AuthenticationHeaderValue]::new('Bearer', $Token.Trim())
        $httpClient.DefaultRequestHeaders.UserAgent.ParseAdd('ReleaseVault-CLI/1.1')
        try {
            $form = [System.Net.Http.MultipartFormDataContent]::new()
            $form.Add([System.Net.Http.StringContent]::new($Version), 'version_tag')
            $form.Add([System.Net.Http.StringContent]::new($Summary), 'change_summary')
            $form.Add([System.Net.Http.StringContent]::new($Note), 'change_note')
            $form.Add([System.Net.Http.StringContent]::new('cli'), 'source_type')

            $fileStream = [System.IO.File]::OpenRead($tmpTar)
            try {
                $fileContent = [System.Net.Http.StreamContent]::new($fileStream)
                $fileContent.Headers.ContentType = [System.Net.Http.Headers.MediaTypeHeaderValue]::Parse('application/gzip')
                $form.Add($fileContent, 'archive', "$Version.tar.gz")

                $httpResp = $httpClient.PostAsync("$Server/api/v1/projects/$Project/releases", $form).GetAwaiter().GetResult()
                $bodyText = $httpResp.Content.ReadAsStringAsync().GetAwaiter().GetResult()
                if (-not $httpResp.IsSuccessStatusCode) {
                    throw "Upload fehlgeschlagen (HTTP $([int]$httpResp.StatusCode)): $bodyText"
                }
                $resObj = $bodyText | ConvertFrom-Json
                $sent = @{}
                foreach ($f in $manifest.files) { $sent[$f.path] = $f.sha256 }
                Write-VaultState $resObj.release.version_tag $sent
                Write-Host "Erfolgreich als Entwurf eingereicht ($arcSizeKB KB)!" -ForegroundColor Green
                Write-Host "  Projekt    : $Project"
                Write-Host "  Version    : $($resObj.release.version_tag)"
                Write-Host "  Review-URL : $($resObj.review_url)" -ForegroundColor Yellow
            } finally {
                $fileStream.Dispose()
            }
        } finally {
            $httpClient.Dispose()
        }
    } finally {
        if (Test-Path -LiteralPath $tmpTar) { Remove-Item -LiteralPath $tmpTar -Force }
    }
}
