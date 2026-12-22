<#
.SYNOPSIS
    Keeps only the newest versions of every package in the internal feed (KEEP_VERSIONS, ./rmmctl prune).
.DESCRIPTION
    Also kept, even if they are older:
      - versions another kept package depends on, if no newer kept version satisfies the dependency
      - versions of jobs that are not finished yet
      - the version the import from the community repository regards as current
      - the newest stable version, if only pre-releases are newer
      - everything that was published less than an hour ago (an import may be running)
#>
[CmdletBinding()]
param(
    [int]$Keep = -1,
    [switch]$DryRun,
    [string]$PackageDir = "/feed/packages",
    [string]$WebRoot = $(if ($env:RMM_WEBROOT) { $env:RMM_WEBROOT } else { "/data/webroot" })
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
. (Join-Path $PSScriptRoot "Package-Versions.ps1")

try {
    if ($Keep -lt 0) { $n = 0; $Keep = if ([int]::TryParse("$env:KEEP_VERSIONS", [ref]$n)) { $n } else { 0 } }
    if ($Keep -lt 1) { Write-Host "[prune] off (KEEP_VERSIONS is 0 or empty)"; exit 0 }

    $feed = Read-FeedPackages $PackageDir

    $todo = [System.Collections.Generic.Queue[object]]::new()
    function Set-Kept($Version, [string]$Reason) { if (-not $Version.Reason) { $Version.Reason = $Reason; $todo.Enqueue($Version) } }
    foreach ($list in $feed.Values) {
        $top = @($list | Select-Object -First $Keep)
        $stable = $list | Where-Object { $_.Version -notmatch '-' } | Select-Object -First 1
        if ($stable -and -not @($top | Where-Object { $_.Version -notmatch '-' }).Count) { $top[-1] = $stable }
        foreach ($v in $top) { Set-Kept $v "newest" }
        foreach ($v in $list) { if ($v.File.LastWriteTimeUtc -gt [datetime]::UtcNow.AddHours(-1)) { Set-Kept $v "just published" } }
    }
    $stateFile = Join-Path $WebRoot "App_Data/imported-packages.json"
    $pinned = [System.Collections.Generic.List[object]]::new()
    if (Test-Path -LiteralPath $stateFile) {
        $state = Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable
        foreach ($id in $state.Keys) { $pinned.Add(@($id, [string]$state[$id].version, "current import")) }
    }
    [void][System.Reflection.Assembly]::LoadFrom((Join-Path $(if ($env:RMM_SQLITE_DIR) { $env:RMM_SQLITE_DIR } else { "/app/server" }) "System.Data.SQLite.dll"))
    $db = [System.Data.SQLite.SQLiteConnection]::new("Data Source=$WebRoot/App_Data/rmm.db;Version=3;BusyTimeout=20000;Default Timeout=30;Pooling=False;")
    $db.Open()
    try {
        $cmd = $db.CreateCommand(); $cmd.CommandText = "SELECT PackageId, Version FROM Jobs WHERE COALESCE(CompletedAt, '') = '' AND COALESCE(Version, '') <> ''"
        $r = $cmd.ExecuteReader()
        try { while ($r.Read()) { $pinned.Add(@([string]$r["PackageId"], [string]$r["Version"], "open job")) } } finally { $r.Dispose() }
    } finally { $db.Dispose() }
    foreach ($p in $pinned) {
        if ($p[1] -notmatch '^\d+(\.\d+){0,3}([-+].*)?$' -or -not $feed.ContainsKey($p[0])) { continue }
        foreach ($v in $feed[$p[0]]) { if ((Compare-PackageVersion $v.Version $p[1]) -eq 0) { Set-Kept $v $p[2] } }
    }

    # A package that cannot be read stops the run: its dependencies are unknown
    while ($todo.Count) {
        $v = $todo.Dequeue()
        try { $deps = @(Get-Dependencies $v) } catch { throw "nothing deleted, $($v.Id) $($v.Version) cannot be read: $_" }
        foreach ($d in $deps) {
            if (-not $feed.ContainsKey($d.Id)) { continue }
            $fits = @(Select-FittingVersion $feed[$d.Id] $d.Range)
            if ($fits.Count -and -not @($fits | Where-Object { $_.Reason }).Count) { Set-Kept $fits[0] "needed by $($v.Id) $($v.Version)" }
        }
    }

    $count = 0; $bytes = 0L; $failed = 0
    foreach ($id in @($feed.Keys | Sort-Object)) {
        foreach ($v in $feed[$id]) {
            if ($v.Reason) {
                if ($DryRun -and $v.Reason -ne "newest") { Write-Host "[prune] keeps    $id $($v.Version) ($($v.Reason))" }
                continue
            }
            if (-not $DryRun) {
                $r = Invoke-WebRequest -Uri "$env:FEED_PUSH_URL/$id/$($v.Version)" -Method Delete -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -SkipHttpErrorCheck -TimeoutSec 60
                if ($r.StatusCode -notin 200, 204, 404) { Write-Host "[prune] $id $($v.Version): feed answered HTTP $($r.StatusCode)"; $failed++; continue }
            }
            Write-Host "[prune] $(if ($DryRun) { 'would delete' } else { 'deleted' }) $id $($v.Version)"
            $count++; $bytes += $v.File.Length
        }
    }
    Write-Host "[prune] $count old versions $(if ($DryRun) { 'would be deleted' } else { 'deleted' }), $([Math]::Round($bytes / 1MB)) MB, $Keep newest kept per package$(if ($failed) { ", $failed failed" })"
    exit $(if ($failed) { 1 } else { 0 })
} catch {
    [Console]::Error.WriteLine("ERROR: $_")
    exit 1
}
