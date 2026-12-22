<#
.SYNOPSIS
    Publishes an own .nupkg in the internal feed (./rmmctl push, upload in the dashboard) or removes a version (./rmmctl delete).
.DESCRIPTION
    Own packages are marked "own" in App_Data/imported-packages.json. The import from the community repository leaves them
    alone afterwards: the daily cycle does not update them, and a community package with the same id never replaces them.
    -Harden adds the same changes as for imported packages (chocolateyBeforeModify.ps1, exit codes, see Harden-ChocoPackage.ps1).
#>
[CmdletBinding()]
param(
    [string]$Path = "",
    [switch]$Harden,
    [string]$UploadDir = "",   # publish everything the dashboard has stored here
    [string]$DeleteId = "",
    [string]$DeleteVersion = "",
    [string]$WebRoot = $(if ($env:RMM_WEBROOT) { $env:RMM_WEBROOT } else { "/data/webroot" })
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
. (Join-Path $PSScriptRoot "Harden-ChocoPackage.ps1")
$stateFile = Join-Path $WebRoot "App_Data/imported-packages.json"
$feedRoot = $env:FEED_PUSH_URL -replace '/api/v2/package$', ''
$idRx = '^[a-z0-9][a-z0-9._+\-]{0,99}$'

function Update-PackageState([string]$Id, $Entry) {
    # Same lock as Process-RepoPackageQueue.ps1, which may run at the same time. $null removes the package.
    $lock = $null
    for ($i = 0; -not $lock; $i++) {
        try { $lock = [System.IO.File]::Open("$stateFile.lock", "OpenOrCreate", "ReadWrite", "None") } catch { if ($i -gt 600) { throw }; Start-Sleep -Milliseconds 100 }
    }
    try {
        $current = if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { $null }
        if (-not $current) { $current = @{} }
        if ($null -eq $Entry) { $current.Remove($Id) } else { $current[$Id] = $Entry }
        $current | ConvertTo-Json -Depth 4 | Set-Content -LiteralPath "$stateFile.tmp"; Move-Item -LiteralPath "$stateFile.tmp" -Destination $stateFile -Force
    } finally { $lock.Dispose() }
}
function Get-FeedVersions([string]$Id) {
    $r = Invoke-WebRequest -Uri "$feedRoot/v3/package/$Id/index.json" -SkipHttpErrorCheck -TimeoutSec 30
    if ($r.StatusCode -ne 200) { return @() }
    return @(($r.Content | ConvertFrom-Json).versions)
}

function Publish-Package([string]$File, [bool]$WithHardening) {
    if (-not (Test-Path -LiteralPath $File)) { throw "file not found" }
    $zip = $null
    try { $zip = [System.IO.Compression.ZipFile]::OpenRead($File) } catch { throw "this is not a .nupkg file (not a zip archive)" }
    try {
        $entry = $zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.Name -like '*.nuspec' } | Select-Object -First 1
        if (-not $entry) { throw "the package has no .nuspec file in its root" }
        $sr = [System.IO.StreamReader]::new($entry.Open())
        try { [xml]$spec = $sr.ReadToEnd() } finally { $sr.Dispose() }
    } finally { $zip.Dispose() }
    $id = ([string]$spec.package.metadata.id).ToLowerInvariant()
    $version = [string]$spec.package.metadata.version
    if ($id -notmatch $idRx) { throw "invalid package id '$id'" }
    if (-not $version) { throw "the .nuspec has no version" }

    $source = $File
    if ($WithHardening) {
        $hardened = "$File.hardened"
        if (Invoke-PackageHardening -Path $File -Id $id -OutFile $hardened) { $source = $hardened; Write-Host "hardened for installation as SYSTEM" }
        else { Write-Host "hardening: nothing to change" }
    }
    $r = Invoke-WebRequest -Uri $env:FEED_PUSH_URL -Method Put -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -Form @{ package = Get-Item -LiteralPath $source } -TimeoutSec 1800 -SkipHttpErrorCheck
    if ($source -ne $File) { Remove-Item -LiteralPath $source -Force -ErrorAction SilentlyContinue }
    if ($r.StatusCode -eq 409) { throw "$id $version is already in the feed. Raise the version in the .nuspec, or remove it first: rmmctl delete $id $version" }
    if ($r.StatusCode -notin 200, 201, 202) { throw "feed answered HTTP $($r.StatusCode)" }
    Update-PackageState $id @{ version = $version; upstream = ""; mode = "own"; offline = $false; note = ""; hardened = [bool]$WithHardening }
    return "$id $version published. The daily import from the community repository leaves $id alone from now on."
}

try {
    if ($DeleteId) {
        $id = $DeleteId.ToLowerInvariant()
        if ($id -notmatch $idRx -or $DeleteVersion -notmatch '^\d[0-9A-Za-z.\-+]*$') { throw "usage: rmmctl delete ID VERSION" }
        $r = Invoke-WebRequest -Uri "$env:FEED_PUSH_URL/$id/$DeleteVersion" -Method Delete -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -SkipHttpErrorCheck -TimeoutSec 60
        if ($r.StatusCode -eq 404) { throw "$id $DeleteVersion is not in the feed" }
        if ($r.StatusCode -notin 200, 204) { throw "feed answered HTTP $($r.StatusCode)" }
        $left = @(Get-FeedVersions $id)
        if (-not $left.Count) { Update-PackageState $id $null; Write-Host "$id $DeleteVersion removed, no version of $id is left in the feed" }
        else { Write-Host "$id $DeleteVersion removed, still in the feed: $($left -join ', ')" }
        exit 0
    }

    if ($UploadDir) {
        # Files uploaded in the dashboard, one after the other. The result goes into the .json next to the file, the dashboard shows it.
        foreach ($f in @(Get-ChildItem -LiteralPath $UploadDir -Filter *.nupkg -File | Sort-Object LastWriteTimeUtc)) {
            $metaFile = [System.IO.Path]::ChangeExtension($f.FullName, ".json")
            $meta = try { Get-Content -LiteralPath $metaFile -Raw | ConvertFrom-Json -AsHashtable } catch { $null }
            if (-not $meta) { $meta = @{ file = $f.Name } }
            try { $meta.message = "$(Publish-Package $f.FullName ([bool]$meta.harden))"; $meta.status = "published" }
            catch { $meta.message = "$_"; $meta.status = "failed" }
            Write-Host "[own] $($meta.file) from $($meta.by): $($meta.message)"
            $meta | ConvertTo-Json -Compress | Set-Content -LiteralPath "$metaFile.tmp"; Move-Item -LiteralPath "$metaFile.tmp" -Destination $metaFile -Force
            Remove-Item -LiteralPath $f.FullName -Force
        }
        Get-ChildItem -LiteralPath $UploadDir -Filter *.json -File | Sort-Object LastWriteTimeUtc -Descending | Select-Object -Skip 50 | Remove-Item -Force
        exit 0
    }

    Write-Host (Publish-Package $Path ([bool]$Harden))
} catch {
    [Console]::Error.WriteLine("ERROR: $_")
    exit 1
}
