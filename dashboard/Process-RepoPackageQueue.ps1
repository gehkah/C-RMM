<#
.SYNOPSIS
    Loads packages requested in the dashboard from the Chocolatey community repository into the internal feed
    (including dependencies) and queues the requested client installations afterwards.
    -PackageId imports one package directly. -Background runs the daily cycle: the most downloaded packages (TOP_PACKAGES),
    the own list and new versions of everything imported before (PACKAGE_REFRESH_HOUR). It continues where it stopped.
    Afterwards it imports dependencies that packages in the feed need and the feed does not contain.
.NOTES
    online  = packages are copied unmodified, the client downloads installers from the vendor
    offline = the installers are put into the package, see New-OfflinePackage.ps1
    auto    = offline if OFFLINE_PACKAGES=true and possible, otherwise online
    Every package is hardened for installation as SYSTEM first, see Harden-ChocoPackage.ps1.
    Requests to the community repository are throttled (CHOCO_*_DELAY_*). After HTTP 403/429 that does not go away, all imports
    pause for CHOCO_BLOCK_PAUSE_MIN minutes, so the block of the own address does not get longer.
#>
[CmdletBinding()]
param(
    [string]$WebRoot = $(if ($env:RMM_WEBROOT) { $env:RMM_WEBROOT } else { "/data/webroot" }),
    [string]$UpstreamUrl = "https://community.chocolatey.org/api/v2",
    [string]$PackageId = "",
    [ValidateSet("auto", "online", "offline")][string]$Mode = "auto",
    [switch]$Background,
    [switch]$ForceCycle,   # with -Background: start a new cycle now, even if today's is done (button in the dashboard)
    [string]$FeedDir = "/feed/packages",
    [string]$ListDir = "/package-lists"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
if (-not $PackageId -and -not $Background) { Remove-Item -LiteralPath (Join-Path $WebRoot "App_Data/repo_queue.trigger") -Force -ErrorAction SilentlyContinue }
[void][System.Reflection.Assembly]::LoadFrom((Join-Path $(if ($env:RMM_SQLITE_DIR) { $env:RMM_SQLITE_DIR } else { "/app/server" }) "System.Data.SQLite.dll"))
Add-Type -AssemblyName System.IO.Compression
. (Join-Path $PSScriptRoot "New-OfflinePackage.ps1")
. (Join-Path $PSScriptRoot "Harden-ChocoPackage.ps1")
. (Join-Path $PSScriptRoot "Package-Versions.ps1")
function Get-EnvInt([string]$Name, [int]$Default) { $v = 0; if ([int]::TryParse("$([Environment]::GetEnvironmentVariable($Name))", [ref]$v) -and $v -ge 0) { $v } else { $Default } }
$apiDelayMs    = Get-EnvInt CHOCO_API_DELAY_MS 600      # at least this long between two requests
$batchDelayMs  = Get-EnvInt CHOCO_BATCH_DELAY_MS 1200   # additionally between two packages of the daily cycle
$nupkgDelaySec = Get-EnvInt CHOCO_NUPKG_DELAY_SEC 6     # additionally before each package download
$blockPauseMin = Get-EnvInt CHOCO_BLOCK_PAUSE_MIN 60
$harden = $env:PACKAGE_HARDENING -ne "false"
# On the data volume: /tmp is kept in memory and packages can have several hundred MB
$work = Join-Path (Split-Path $WebRoot) ("tmp/import-" + [guid]::NewGuid().ToString("N"))
[void](New-Item -ItemType Directory -Path $work -Force)
$maxBytes = [long]$(if ($env:OFFLINE_MAX_MB) { $env:OFFLINE_MAX_MB } else { 2000 }) * 1MB
# What was imported and how: { "id": { "version": "1.2", "mode": "auto", "offline": true, "note": "" } }
$stateFile = Join-Path $WebRoot "App_Data/imported-packages.json"
$state = if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
if (-not $state) { $state = @{} }
$stateStamp = if (Test-Path -LiteralPath $stateFile) { (Get-Item -LiteralPath $stateFile).LastWriteTimeUtc } else { [datetime]::MinValue }
$feedRoot = $env:FEED_PUSH_URL -replace '/api/v2/package$', ''

$idRx   = '^[a-z0-9][a-z0-9._+\-]{0,99}$'
$hostRx = '^[A-Z0-9][A-Z0-9\-_\.]{0,62}$'
$db = [System.Data.SQLite.SQLiteConnection]::new("Data Source=$WebRoot/App_Data/rmm.db;Version=3;BusyTimeout=20000;Default Timeout=30;Pooling=False;")
$db.Open()

function Invoke-Sql([string]$Sql, [hashtable]$P = @{}) {
    $cmd = $db.CreateCommand()
    try {
        $cmd.CommandText = $Sql
        foreach ($k in $P.Keys) { [void]$cmd.Parameters.AddWithValue("@$k", $P[$k]) }
        $r = $cmd.ExecuteReader()
        try {
            while ($r.Read()) {
                $row = @{}
                for ($i = 0; $i -lt $r.FieldCount; $i++) { $row[$r.GetName($i)] = [string]$r.GetValue($i) }
                [PSCustomObject]$row
            }
        } finally { $r.Dispose() }
    } finally { $cmd.Dispose() }
}

function Save-PackageState([string]$Id, [hashtable]$Entry) {
    # Queue and daily cycle run at the same time: read again under a lock and change only this package
    $lock = $null
    for ($i = 0; -not $lock; $i++) {
        try { $lock = [System.IO.File]::Open("$stateFile.lock", "OpenOrCreate", "ReadWrite", "None") } catch { if ($i -gt 600) { throw }; Start-Sleep -Milliseconds 100 }
    }
    try {
        $current = if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
        if (-not $current) { $current = @{} }
        $current[$Id] = $Entry; $state[$Id] = $Entry
        $current | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$stateFile.tmp"; Move-Item -LiteralPath "$stateFile.tmp" -Destination $stateFile -Force
    } finally { $lock.Dispose() }
}

# Pause after a block, as Unix time; worker.sh reads it as well
$pauseFile = Join-Path $WebRoot "App_Data/upstream-pause"
function Assert-NotPaused {
    if (-not (Test-Path -LiteralPath $pauseFile)) { return }
    $until = 0L; [void][long]::TryParse((Get-Content -LiteralPath $pauseFile -Raw), [ref]$until)
    if ([DateTimeOffset]::UtcNow.ToUnixTimeSeconds() -lt $until) {
        throw "RATELIMIT: imports from the community repository pause until $([DateTimeOffset]::FromUnixTimeSeconds($until).ToLocalTime().ToString('HH:mm'))"
    }
}
$script:lastUpstream = [datetime]::MinValue
function Invoke-Upstream([string]$Uri, [string]$Method = "Get", [string]$OutFile = "", [switch]$NoRedirect) {
    Assert-NotPaused
    $wait = $apiDelayMs - ([datetime]::UtcNow - $script:lastUpstream).TotalMilliseconds
    if ($wait -gt 0) { Start-Sleep -Milliseconds ([int]$wait) }
    if ($OutFile -and $nupkgDelaySec) { Start-Sleep -Seconds $nupkgDelaySec }
    $code = 0; $r = $null
    for ($attempt = 1; $attempt -le 3; $attempt++) {
        # Own name: the firewall of the repository answers the default user agent of PowerShell with HTTP 403
        $p = @{ Uri = $Uri; Method = $Method; UserAgent = "CRMM"; SkipHttpErrorCheck = $true; TimeoutSec = $(if ($OutFile) { 900 } else { 60 }) }
        if ($NoRedirect) { $p.MaximumRedirection = 0; $p.ErrorAction = "SilentlyContinue" }
        if ($OutFile) { $p.OutFile = $OutFile; $p.PassThru = $true }
        try { $r = Invoke-WebRequest @p } catch { if ($attempt -lt 3) { Start-Sleep -Seconds 10; continue }; throw }
        finally { $script:lastUpstream = [datetime]::UtcNow }
        $code = if ($r) { [int]$r.StatusCode } else { 0 }
        if ($code -eq 429 -and $attempt -lt 3) {
            $after = 0; [void][int]::TryParse("$($r.Headers['Retry-After'])", [ref]$after)
            $s = [Math]::Max($after + 3, $(if ($attempt -eq 1) { 65 } else { 180 }))
            Write-Host "[upstream] HTTP 429, waiting $s seconds"
            Start-Sleep -Seconds $s; continue
        }
        if ($code -eq 403 -and $attempt -eq 1) { Start-Sleep -Seconds 12; continue }
        if ($code -ge 500 -and $attempt -lt 3) { Start-Sleep -Seconds 10; continue }
        break
    }
    if ($code -in 403, 429) {
        $reason = "$($r.Content)" -replace '(?s)<(style|script).*?</\1>', '' -replace '<[^>]+>', ' ' -replace '\s+', ' '
        Write-Host "[upstream] HTTP $code for $Uri (CF-RAY $($r.Headers['CF-RAY'])): $($reason.Substring(0, [Math]::Min(300, $reason.Length)))"
        Set-Content -LiteralPath $pauseFile -Value ([DateTimeOffset]::UtcNow.AddMinutes([Math]::Max($blockPauseMin, 1)).ToUnixTimeSeconds()) -NoNewline
        throw "RATELIMIT: the community repository answered HTTP $code, all imports pause for $blockPauseMin minutes"
    }
    return $r
}

$done = [System.Collections.Generic.Dictionary[string, string]]::new([StringComparer]::OrdinalIgnoreCase)
function Get-LatestVersion([string]$Id) {
    # Without a version the repository redirects to the file of the latest stable package
    $r = Invoke-Upstream "$UpstreamUrl/package/$Id" -Method Head -NoRedirect
    if ($r.StatusCode -eq 404) { throw "package '$Id' does not exist in the community repository" }
    if ("$($r.Headers.Location)" -match ('(?i)/' + [regex]::Escape($Id) + '\.(\d[0-9A-Za-z.\-]*)\.nupkg')) { return $Matches[1] }
    return ""
}
function Resolve-DependencyVersion([string]$Id, [string]$Range) {
    # Returns "" if the latest version fits, otherwise the newest version the dependency allows
    if ($Id -notmatch $idRx) { throw "invalid package id '$Id'" }
    if (-not $Range.Trim()) { return "" }
    $latest = Get-LatestVersion $Id
    if ($latest -and (Test-VersionRange $latest $Range)) { return "" }
    $best = ""; $bestListed = $false
    $url = "$UpstreamUrl/FindPackagesById()?id='$Id'"
    for ($page = 0; $url -and $page -lt 50; $page++) {
        $r = Invoke-Upstream $url
        if ($r.StatusCode -ne 200) { throw "versions of '$Id' could not be read (HTTP $($r.StatusCode))" }
        [xml]$feed = $r.Content
        foreach ($p in $feed.SelectNodes("//*[local-name()='properties']")) {
            $v = $p.SelectSingleNode("*[local-name()='Version']").InnerText
            if ($v -notmatch '^\d+(\.\d+){0,3}$' -or -not (Test-VersionRange $v $Range)) { continue }
            $published = $p.SelectSingleNode("*[local-name()='Published']")
            $listed = -not $published -or $published.InnerText -notlike '1900-*'   # withdrawn versions only if nothing else fits
            if (-not $best -or ($listed -and -not $bestListed) -or ($listed -eq $bestListed -and (Compare-PackageVersion $v $best) -gt 0)) { $best = $v; $bestListed = $listed }
        }
        $next = $feed.SelectSingleNode("//*[local-name()='link' and @rel='next']")
        $url = if ($next) { $next.GetAttribute("href") } else { "" }
        if ($url -and -not $url.StartsWith("$UpstreamUrl/")) { throw "unexpected address in the version list of '$Id'" }
    }
    if (-not $best) { throw "no version of '$Id' fits the required range $Range" }
    return $best
}
# $Wanted: empty = latest, otherwise a version that another package needs. Only the latest one is recorded and refreshed.
# $Latest: latest version if already known from the list of the daily cycle, saves one request
function Sync-PackageState {
    # ./rmmctl push can mark packages as own while a long daily cycle runs
    $stamp = if (Test-Path -LiteralPath $stateFile) { (Get-Item -LiteralPath $stateFile).LastWriteTimeUtc } else { [datetime]::MinValue }
    if ($stamp -eq $script:stateStamp) { return }
    $script:stateStamp = $stamp
    $fresh = if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
    if ($fresh) { foreach ($k in $fresh.Keys) { $state[$k] = $fresh[$k] } }
}
$broken = @{}   # what failed in this run, with the reason
function Copy-Package([string]$Id, [string]$PkgMode, [int]$Depth = 0, [string]$Wanted = "", [string]$Latest = "") {
    # A failed dependency must fail every package that needs it. Otherwise the next one would count it as imported.
    $key = if ($Wanted) { "$Id@$Wanted".ToLowerInvariant() } else { $Id.ToLowerInvariant() }
    if ($broken.ContainsKey($key)) { throw $broken[$key] }
    try { return Import-Package $Id $PkgMode $Depth $Wanted $Latest }
    catch {
        [void]$done.Remove($key)
        $text = "$_"
        if ($Depth -gt 0 -and $text -notlike "RATELIMIT*" -and $text -notlike "dependency *") { $text = "dependency ${key}: $text" }
        if ($text -notlike "RATELIMIT*") { $broken[$key] = $text }
        throw $text
    }
}
function Import-Package([string]$Id, [string]$PkgMode, [int]$Depth = 0, [string]$Wanted = "", [string]$Latest = "") {
    $Id = $Id.ToLowerInvariant(); $key = if ($Wanted) { "$Id@$Wanted" } else { $Id }
    if ($done.ContainsKey($key)) { return $done[$key] }
    # Own packages (./rmmctl push) are never replaced by the community package with the same id, also not as a dependency
    Sync-PackageState
    if ($state[$Id] -and $state[$Id].mode -eq "own") {
        Write-Host "[queue] $Id is an own package, the community version is not imported"
        $done[$key] = [string]$state[$Id].version
        return $done[$key]
    }
    if ($Id -notmatch $idRx) { throw "invalid package id '$Id'" }
    if ($Depth -gt 8) { throw "dependency chain too deep at '$Id'" }
    $done[$key] = ""   # breaks cycles
    $offline = $PkgMode -in "offline", "auto-offline" -or ($PkgMode -eq "auto" -and $env:OFFLINE_PACKAGES -eq "true")
    $latest = if ($Wanted) { $Wanted } elseif ($Latest) { $Latest } else { Get-LatestVersion $Id }
    $inFeed = $latest -and (Invoke-WebRequest -Uri "$feedRoot/v3/registration/$Id/$($latest.ToLowerInvariant()).json" -SkipHttpErrorCheck -TimeoutSec 30).StatusCode -eq 200
    $dir = Join-Path $work $key; [void](New-Item -ItemType Directory -Path $dir -Force)
    $tmp = Join-Path $dir "original.nupkg"
    try {
        $dl = Invoke-Upstream "$UpstreamUrl/package/$Id$(if ($Wanted) { "/$Wanted" } elseif ($Latest) { "/$Latest" })" -OutFile $tmp
        if ($dl.StatusCode -eq 404) { throw "package '$Id' does not exist in the community repository" }
        if ($dl.StatusCode -ne 200) { throw "download of '$Id' failed (HTTP $($dl.StatusCode))" }
        # Before reading the dependencies: the hardening also changes them in the nuspec. Not for Chocolatey itself,
        # nothing may be stopped while it upgrades itself.
        if ($harden -and $Id -ne "chocolatey") {
            $hardened = Join-Path $dir "hardened.nupkg"
            if (Invoke-PackageHardening -Path $tmp -Id $Id -OutFile $hardened) { Remove-Item -LiteralPath $tmp; Move-Item -LiteralPath $hardened -Destination $tmp }
        }
        $zip = [System.IO.Compression.ZipFile]::OpenRead($tmp)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.Name -like '*.nuspec' } | Select-Object -First 1
            if (-not $entry) { throw "package '$Id' has no nuspec" }
            $sr = [System.IO.StreamReader]::new($entry.Open())
            try { [xml]$spec = $sr.ReadToEnd() } finally { $sr.Dispose() }
        } finally { $zip.Dispose() }
        if ([string]$spec.package.metadata.id -ine $Id) { throw "repository returned '$($spec.package.metadata.id)' instead of '$Id'" }
        $version = [string]$spec.package.metadata.version
        # Dependencies that cannot be converted are imported unchanged, many are only needed on old Windows versions
        foreach ($dep in $spec.SelectNodes("//*[local-name()='dependency']")) {
            if ($dep.id -ieq "chocolatey") { continue }
            $depVersion = Resolve-DependencyVersion $dep.id ([string]$dep.version)
            [void](Copy-Package $dep.id $(if ($offline) { "auto-offline" } else { "online" }) ($Depth + 1) $depVersion)
        }
        $known = if ($Wanted) { $null } else { $state[$Id] }; $note = ""; $file = $tmp; $isOffline = $false
        if ($Wanted -and $inFeed) { $done[$key] = $version; return $version }
        if ($inFeed -and $known -and $known.version -eq $version -and ([bool]$known.offline -or [bool]$known.note -or -not $offline) -and ($PkgMode -notin "offline", "online" -or [bool]$known.offline -eq $offline)) {
            Write-Host "[queue] $Id $version is already in the feed"
            $done[$key] = $version
            return $version
        }
        if ($offline) {
            $converted = Join-Path $dir "offline.nupkg"
            try {
                if ((Convert-ToOfflinePackage -Path $tmp -Id $Id -Version $version -OutFile $converted -WorkDir $dir -MaxBytes $maxBytes) -gt 0) { $file = $converted }
                $isOffline = $true
            } catch {
                if ($PkgMode -eq "offline") { throw "offline package not possible: $_" }
                $note = "needs internet on the client: $_"
                Write-Host "[queue] $Id ${version}: $note"
            }
        }
        $push = { Invoke-WebRequest -Uri $env:FEED_PUSH_URL -Method Put -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -Form @{ package = Get-Item -LiteralPath $file } -TimeoutSec 1800 -SkipHttpErrorCheck }
        $resp = & $push
        # 409 = this version is already in the feed. It is replaced only if it was imported in the other form before.
        if ($resp.StatusCode -eq 409 -and $known -and [bool]$known.offline -ne $isOffline) {
            $del = Invoke-WebRequest -Uri "$env:FEED_PUSH_URL/$Id/$version" -Method Delete -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -SkipHttpErrorCheck -TimeoutSec 60
            if ($del.StatusCode -notin 200, 204) { throw "feed could not replace '$Id' $version (HTTP $($del.StatusCode))" }
            $resp = & $push
        }
        if ($resp.StatusCode -notin 200, 201, 202, 409) { throw "feed rejected '$Id' $version (HTTP $($resp.StatusCode))" }
        Write-Host "[queue] $Id $version -> HTTP $($resp.StatusCode)$(if ($isOffline) { ' (offline)' })"
        if ($Wanted) { $done[$key] = $version; return $version }
        $keep = if ($PkgMode -in "offline", "online" -and $Depth -eq 0) { $PkgMode } elseif ($known.mode) { $known.mode } else { "auto" }
        # upstream: the version as the repository lists it, it can be written differently than in the nuspec (1.0 / 1.0.0)
        Save-PackageState $Id @{ version = $version; upstream = $latest; mode = $keep; offline = $isOffline; note = $note; hardened = $harden }
        $done[$key] = $version
        return $version
    } finally { Remove-Item -LiteralPath $dir -Recurse -Force -ErrorAction SilentlyContinue }
}

# Daily cycle. The list holds "id|version" (empty version = look it up) and is worked through in order; after an interruption
# (block, restart) the next run continues at "next". -1 = done for today.
$cycleFile  = Join-Path $WebRoot "App_Data/package-cycle.json"
# Written by the dashboard: settings override the environment, the trigger stops a running cycle so worker.sh starts a new one
$settingsFile = Join-Path $WebRoot "App_Data/package-settings.json"
$cycleTrigger = Join-Path $WebRoot "App_Data/package-cycle.trigger"
$failedFile = Join-Path $WebRoot "App_Data/package-failed.json"   # id -> version, error, tries, at
$depFile = Join-Path $WebRoot "App_Data/package-dependencies.json"  # dependencies missing in the feed, see Repair-Dependencies
function Test-RetryDue($Entry) {
    # Failed packages are tried again every day, after 5 attempts once a week. Entries of older versions have no date.
    if ($Entry -isnot [System.Collections.IDictionary] -or -not $Entry.at) { return $true }
    $wait = if ([int]$Entry.tries -ge 5) { 160 } else { 20 }
    return [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() - [long]$Entry.at -gt $wait * 3600
}
function New-FailedEntry($Old, [string]$Version, [string]$ErrorText) {
    $tries = if ($Old -is [System.Collections.IDictionary] -and $Old.version -eq $Version) { [int]$Old.tries + 1 } else { 1 }
    if ($ErrorText.Length -gt 300) { $ErrorText = $ErrorText.Substring(0, 300) }
    return @{ version = $Version; error = $ErrorText; tries = $tries; at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() }
}
function Save-Json($Value, [string]$Path) { $Value | ConvertTo-Json -Depth 3 -Compress | Set-Content -LiteralPath "$Path.tmp"; Move-Item -LiteralPath "$Path.tmp" -Destination $Path -Force }
function Read-IdList([string]$Name) {
    # One package id per line, # starts a comment
    $f = Join-Path $ListDir $Name
    if (-not (Test-Path -LiteralPath $f)) { return @() }
    @(Get-Content -LiteralPath $f | ForEach-Object { ($_ -replace '#.*$', '').Trim().ToLowerInvariant() } | Where-Object { $_ -match $idRx })
}
function Get-TopPackages([int]$Count) {
    $list = [System.Collections.Generic.List[string]]::new()
    $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
    # The repository returns fewer entries per request than asked for (currently 40), so continue after what really arrived
    for ($skip = 0; $skip -lt $Count; $skip += $entries.Count) {
        $n = [Math]::Min(100, $Count - $skip)
        $r = Invoke-Upstream "$UpstreamUrl/Packages()?`$filter=IsLatestVersion&`$orderby=DownloadCount%20desc&`$top=$n&`$skip=$skip&`$select=Id,Version"
        if ($r.StatusCode -ne 200) { throw "list of the most downloaded packages could not be read (HTTP $($r.StatusCode))" }
        [xml]$feed = $r.Content
        $entries = $feed.SelectNodes("//*[local-name()='entry']")
        if (-not $entries.Count) { break }
        foreach ($e in $entries) {
            $id = "$($e.SelectSingleNode("*[local-name()='title']").InnerText)".Trim().ToLowerInvariant()
            $v = "$($e.SelectSingleNode(".//*[local-name()='Version']").InnerText)".Trim()
            if ($v -notmatch '^\d[0-9A-Za-z.\-]*$') { $v = "" }
            if ($id -match $idRx -and $seen.Add($id)) { $list.Add("$id|$v") }
        }
        if ($batchDelayMs) { Start-Sleep -Milliseconds $batchDelayMs }
    }
    return , $list
}
function Invoke-DailyCycle {
    $top = Get-EnvInt TOP_PACKAGES 0
    try {
        if (Test-Path -LiteralPath $settingsFile) {
            $ps = Get-Content -LiteralPath $settingsFile -Raw | ConvertFrom-Json -AsHashtable
            $t = 0
            if ($ps -and [int]::TryParse("$($ps.topPackages)", [ref]$t) -and $t -ge 0 -and $t -le 10000) { $top = $t }
        }
    } catch { Write-Host "[cycle] package-settings.json not readable: $_" }
    $refresh = "$env:PACKAGE_REFRESH_HOUR" -match '^\d{1,2}$'
    $hour = if ($refresh) { [int]$env:PACKAGE_REFRESH_HOUR } else { 3 }
    $include = Read-IdList "include.txt"
    if (-not $top -and -not $refresh -and -not $include.Count) { return }
    $today = Get-Date -Format "yyyy-MM-dd"
    $settings = "$top|$refresh|$($include -join ',')"
    $cycle = if (Test-Path -LiteralPath $cycleFile) { Get-Content -LiteralPath $cycleFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
    # Right after the installation or a change of the settings, then once a day from PACKAGE_REFRESH_HOUR (otherwise 3:00)
    if ($ForceCycle -or -not $cycle -or $cycle.settings -ne $settings -or ($cycle.day -ne $today -and (Get-Date).Hour -ge $hour)) {
        $cycle = @{ day = $today; settings = $settings; list = $null; next = 0 }
    }
    if ($cycle.next -lt 0) { return }
    Assert-NotPaused
    if ($null -eq $cycle.list) {
        $list = [System.Collections.Generic.List[string]]::new()
        $seen = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        if ($top) { foreach ($e in (Get-TopPackages $top)) { if ($seen.Add($e.Split('|')[0])) { $list.Add($e) } } }
        foreach ($id in $include) { if ($seen.Add($id)) { $list.Add("$id|") } }
        if ($refresh) { foreach ($id in @($state.Keys | Sort-Object)) { if ($seen.Add($id)) { $list.Add("$id|") } } }
        $cycle.list = @($list); $cycle.next = 0
        Save-Json $cycle $cycleFile
        Write-Host "[cycle] $($list.Count) packages to check (top $top, own list $($include.Count), updates $(if ($refresh) { 'on' } else { 'off' }))"
    }
    $block = [System.Collections.Generic.HashSet[string]]::new([string[]]@(Read-IdList "blacklist.txt"), [StringComparer]::OrdinalIgnoreCase)
    $failed = if (Test-Path -LiteralPath $failedFile) { Get-Content -LiteralPath $failedFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
    if (-not $failed) { $failed = @{} }
    $total = @($cycle.list).Count; $imported = 0
    for ($i = [int]$cycle.next; $i -lt $total; $i++) {
        if (Test-Path -LiteralPath $cycleTrigger) {
            $cycle.next = $i; Save-Json $cycle $cycleFile
            Write-Host "[cycle] restart requested in the dashboard - stopping at $($i + 1)/$total"
            return
        }
        $id, $v = "$($cycle.list[$i])".Split('|', 2)
        Sync-PackageState
        $known = $state[$id]
        if (-not ($block.Contains($id) -or $id -match '(?i)unofficial|unoficcial|deprecated|retired' -or ($known -and -not $refresh) -or ($known -and $known.mode -eq "own"))) {
            try {
                if (-not $v) { $v = Get-LatestVersion $id }
                if ($v -and -not ($known -and ($known.version -eq $v -or $known.upstream -eq $v)) -and
                    ("$(if ($failed[$id] -is [System.Collections.IDictionary]) { $failed[$id].version } else { $failed[$id] })" -ne $v -or (Test-RetryDue $failed[$id]))) {
                    Write-Host "[cycle] $($i + 1)/$total $id $v"
                    [void](Copy-Package $id $(if ($known.mode) { $known.mode } else { "auto" }) -Latest $v)
                    if ($failed.ContainsKey($id)) { $failed.Remove($id); Save-Json $failed $failedFile }
                    $imported++
                    if ($batchDelayMs) { Start-Sleep -Milliseconds $batchDelayMs }
                }
            } catch {
                if ("$_" -like "RATELIMIT*") {
                    $cycle.next = $i; Save-Json $cycle $cycleFile
                    Write-Host "[cycle] $_ - continues with $($i + 1)/$total"
                    return
                }
                Write-Host "[cycle] ${id}: $_"
                if ($v) { $failed[$id] = New-FailedEntry $failed[$id] $v "$_"; Save-Json $failed $failedFile }
            }
        }
        if (($i + 1) % 10 -eq 0) { $cycle.next = $i + 1; Save-Json $cycle $cycleFile }
    }
    # Imported in another way meanwhile (as a dependency, on request): no longer failed
    Sync-PackageState
    foreach ($id in @($failed.Keys)) {
        $v = if ($failed[$id] -is [System.Collections.IDictionary]) { $failed[$id].version } else { $failed[$id] }
        if ($state[$id] -and ($state[$id].version -eq $v -or $state[$id].upstream -eq $v)) { $failed.Remove($id); Save-Json $failed $failedFile }
    }
    $cycle.next = -1; Save-Json $cycle $cycleFile
    # For the warning in the dashboard, see Package-CycleStatus.ps1
    Save-Json @{ day = $cycle.day; at = [DateTimeOffset]::UtcNow.ToUnixTimeSeconds() } (Join-Path $WebRoot "App_Data/package-cycle-last.json")
    Write-Host "[cycle] done for today: $imported packages imported or updated, $($failed.Count) failed (App_Data/package-failed.json)"
}

function Repair-Dependencies {
    # Every package in the feed must be installable from the feed alone, own packages included. Whatever a dependency needs
    # and the feed does not contain is imported in the newest version that fits, with its own dependencies.
    if (-not (Test-Path -LiteralPath $FeedDir) -or (Test-Path -LiteralPath $cycleTrigger)) { return }
    $cycle = if (Test-Path -LiteralPath $cycleFile) { Get-Content -LiteralPath $cycleFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
    if ($cycle -and $cycle.next -ge 0) { return }   # paused or stopped, the missing ones may still be in the list
    $old = if (Test-Path -LiteralPath $depFile) { Get-Content -LiteralPath $depFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
    $entries = if ($old -and $old.missing) { $old.missing } else { @{} }
    $getSignature = {
        $names = foreach ($d in Get-ChildItem -LiteralPath $FeedDir -Directory) { foreach ($v in Get-ChildItem -LiteralPath $d.FullName -Directory) { "$($d.Name)/$($v.Name)" } }
        [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes((@($names | Sort-Object) -join "`n"))))
    }
    # Unchanged feed and nothing to try again: done
    if ($old -and $old.feed -eq (& $getSignature) -and -not @($entries.Values | Where-Object { Test-RetryDue $_ }).Count) { return }
    $missing = @{}
    for ($round = 0; $round -lt 3; $round++) {
        $feed = Read-FeedPackages $FeedDir; $found = @{}
        foreach ($list in $feed.Values) {
            foreach ($p in $list) {
                try { $deps = @(Get-Dependencies $p) } catch { Write-Host "[deps] $($p.Id) $($p.Version) cannot be read: $_"; continue }
                foreach ($d in $deps) {
                    if (-not $d.Id -or $d.Id -eq "chocolatey") { continue }
                    if ($feed.ContainsKey($d.Id) -and @(Select-FittingVersion $feed[$d.Id] $d.Range).Count) { continue }
                    $k = "$($d.Id) $($d.Range)".Trim()
                    if (-not $found.ContainsKey($k)) { $found[$k] = @{ id = $d.Id; range = $d.Range; neededBy = "$($p.Id) $($p.Version)" } }
                }
            }
        }
        $missing = @{}; $changed = $false
        foreach ($k in @($found.Keys | Sort-Object)) {
            $f = $found[$k]; $e = $entries[$k]
            if ($e -and -not (Test-RetryDue $e)) { $e.neededBy = $f.neededBy; $missing[$k] = $e; continue }
            try {
                Sync-PackageState
                if ($state[$f.id] -and $state[$f.id].mode -eq "own") { throw "$($f.id) is an own package, publish a version that fits $($f.range)" }
                Write-Host "[deps] $($f.neededBy) needs $k, importing it"
                [void](Copy-Package $f.id "auto" 0 (Resolve-DependencyVersion $f.id $f.range))
                $changed = $true
                if ($batchDelayMs) { Start-Sleep -Milliseconds $batchDelayMs }
            } catch {
                if ("$_" -like "RATELIMIT*") { throw }
                Write-Host "[deps] ${k}: $_"
                $n = New-FailedEntry $e $f.range "$_"; $n.id = $f.id; $n.neededBy = $f.neededBy
                $missing[$k] = $n; $entries[$k] = $n
            }
        }
        if (-not $changed) { break }
    }
    Save-Json @{ feed = (& $getSignature); missing = $missing } $depFile
    if ($missing.Count) { Write-Host "[deps] $($missing.Count) dependencies are missing in the feed (App_Data/package-dependencies.json)" }
}

try {
    if ($PackageId) {
        try { $ver = Copy-Package $PackageId $Mode } catch { [Console]::Error.WriteLine("ERROR: $_"); exit 1 }
        Write-Host "$PackageId $ver is available in the feed."
        return
    }
    if ($Background) {
        try { Invoke-DailyCycle } catch { Write-Host "[cycle] $_" }
        try { Repair-Dependencies } catch { Write-Host "[deps] $_" }
        return
    }
    $now = Get-Date -Format "dd.MM.yyyy HH:mm:ss"
    foreach ($item in @(Invoke-Sql "SELECT PackageId, RequestedBy, AutoDeployHosts, AutoDeployAction FROM RepoPackageQueue WHERE Status IN ('pending','downloading')")) {
        $id = $item.PackageId.Trim().ToLowerInvariant()
        Invoke-Sql "UPDATE RepoPackageQueue SET Status='downloading' WHERE PackageId=@p" @{ p = $item.PackageId }
        try {
            $ver = Copy-Package $id auto
            Invoke-Sql "UPDATE RepoPackageQueue SET Status='synced', AutoDeployHosts='', LastError=@n WHERE PackageId=@p" @{ p = $item.PackageId; n = "$($state[$id].note)" }
        } catch {
            Write-Host "[queue] $id failed: $_"
            if ("$_" -like "RATELIMIT*") {
                # Stays in the queue; worker.sh starts it again when the pause is over
                Invoke-Sql "UPDATE RepoPackageQueue SET Status='pending', LastError=@e WHERE PackageId=@p" @{ p = $item.PackageId; e = "$_" }
                [void](New-Item -ItemType File -Path (Join-Path $WebRoot "App_Data/repo_queue.trigger") -Force)
                break
            }
            Invoke-Sql "UPDATE RepoPackageQueue SET Status='failed', LastError=@e WHERE PackageId=@p" @{ p = $item.PackageId; e = "$_" }
            continue
        }
        $action = if ($item.AutoDeployAction -eq "upgrade") { "upgrade" } else { "install" }
        foreach ($h in ($item.AutoDeployHosts -split '[,;]+' | ForEach-Object { $_.Trim().ToUpperInvariant() } | Where-Object { $_ -match $hostRx } | Select-Object -Unique)) {
            foreach ($job in @(@($id, $ver, $action), @("cve-scan", "latest", "cvescan"))) {
                if (@(Invoke-Sql "SELECT Id FROM Jobs WHERE UPPER(Host)=@h AND LOWER(PackageId)=@p AND Status IN ('pending','in_progress') LIMIT 1" @{ h = $h; p = $job[0] }).Count) { continue }
                Invoke-Sql "INSERT INTO Jobs (Id, Host, PackageId, Version, Action, Status, CreatedAt, CompletedAt, OutputLog, TriggeredBy) VALUES (@id,@h,@p,@v,@a,'pending',@now,'','',@by)" @{
                    id = [guid]::NewGuid().ToString("N").Substring(0, 8); h = $h; p = $job[0]; v = $job[1]; a = $job[2]; now = $now; by = $item.RequestedBy
                }
            }
        }
    }
} finally {
    $db.Dispose()
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}
