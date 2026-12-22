<#
.SYNOPSIS
    Builds the package "rustdesk-managed" from an official RustDesk release (default: the newest) with server and key of
    this installation, publishes it in the internal feed and tells the Linux agents which version to use.
.NOTES
    Called by ./rmmctl rustdesk-client and once automatically after the installation.
    The fourth digit of the package version counts rebuilds with changed settings.
#>
[CmdletBinding()]
param(
    [ValidatePattern('^(latest|\d+(\.\d+){1,2})$')][string]$Version = "latest",
    [string]$WebRoot = $(if ($env:RMM_WEBROOT) { $env:RMM_WEBROOT } else { "/data/webroot" }),
    [string]$TemplateDir = "/app/rustdesk"
)
$ErrorActionPreference = "Stop"
$ProgressPreference = "SilentlyContinue"
Add-Type -AssemblyName System.IO.Compression
$server = "$env:RMM_RUSTDESK_HOST"; $key = "$env:RMM_RUSTDESK_KEY"; $ws = if ("$env:RMM_RUSTDESK_WEBSOCKET" -eq "Y") { "Y" } else { "N" }
if ($server -notmatch '^[A-Za-z0-9.\-]+$' -or $key -notmatch '^[A-Za-z0-9+/=]+$') { throw "RMM_RUSTDESK_HOST and RMM_RUSTDESK_KEY are not set, remote control is disabled." }

$ref = if ($Version -eq "latest") { "latest" } else { "tags/$Version" }
$release = Invoke-RestMethod "https://api.github.com/repos/rustdesk/rustdesk/releases/$ref" -UserAgent "CRMM" -TimeoutSec 60 -MaximumRetryCount 2 -RetryIntervalSec 5
$v = [string]$release.tag_name
if ($v -notmatch '^\d+(\.\d+){1,2}$') { throw "Unexpected release name '$v'" }
$sums = @{}
foreach ($a in $release.assets) { if ([string]$a.digest -match '^sha256:([0-9a-f]{64})$') { $sums[$a.name] = $Matches[1] } }
$msiName = "rustdesk-$v-x86_64.msi"
if (-not $sums[$msiName]) { throw "Release $v has no $msiName with a checksum" }

$templates = foreach ($f in "chocolateyInstall.ps1", "chocolateyUninstall.ps1") { Get-Content -LiteralPath (Join-Path $TemplateDir $f) -Raw }
$hash = [Convert]::ToHexString([System.Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes("$server|$key|$ws|$($sums[$msiName])|$templates"))).ToLowerInvariant()
$stateFile = Join-Path $WebRoot "App_Data/rustdesk-client-build.json"
$state = if (Test-Path -LiteralPath $stateFile) { Get-Content -LiteralPath $stateFile -Raw | ConvertFrom-Json -AsHashtable } else { @{} }
$three = if ($v.Split('.').Count -eq 2) { "$v.0" } else { $v }

$tmp = Join-Path ([IO.Path]::GetTempPath()) ("rd" + [guid]::NewGuid().ToString("N"))
[void](New-Item -ItemType Directory -Path $tmp)
try {
    if ($state.hash -ne $hash) {
        $revs = if ($state.revisions) { $state.revisions } else { @{} }
        $rev = [int]$revs[$three] + 1
        $pkgVersion = "$three.$rev"
        Write-Host "[rustdesk] downloading $msiName"
        $msi = Join-Path $tmp "rustdesk.msi"
        Invoke-WebRequest "https://github.com/rustdesk/rustdesk/releases/download/$v/$msiName" -OutFile $msi -TimeoutSec 600 -MaximumRetryCount 2 -RetryIntervalSec 5
        if ((Get-FileHash -LiteralPath $msi -Algorithm SHA256).Hash -ne $sums[$msiName]) { throw "Checksum of $msiName is wrong" }
        $install = $templates[0].Replace("__VERSION__", $v).Replace("__HOST__", $server).Replace("__KEY__", $key).Replace("__WEBSOCKET__", $ws).Replace("__SHA256__", $sums[$msiName])
        $nuspec = @"
<?xml version="1.0" encoding="utf-8"?>
<package xmlns="http://schemas.microsoft.com/packaging/2011/08/nuspec.xsd">
  <metadata>
    <id>rustdesk-managed</id>
    <version>$pkgVersion</version>
    <title>RustDesk (remote control)</title>
    <authors>RustDesk</authors>
    <projectUrl>https://github.com/rustdesk/rustdesk</projectUrl>
    <description>Official RustDesk $v for unattended remote control, preconfigured for $server. Licence: AGPL-3.0, source code: https://github.com/rustdesk/rustdesk/tree/$v</description>
    <tags>rustdesk remote</tags>
  </metadata>
</package>
"@
        $types = '<?xml version="1.0" encoding="utf-8"?><Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"><Default Extension="nuspec" ContentType="application/octet"/><Default Extension="ps1" ContentType="application/octet"/><Default Extension="msi" ContentType="application/octet"/></Types>'
        $nupkg = Join-Path $tmp "rustdesk-managed.$pkgVersion.nupkg"
        $zip = [IO.Compression.ZipFile]::Open($nupkg, "Create")
        try {
            # Windows PowerShell 5.1 reads scripts without byte order mark as ANSI
            foreach ($f in @(@("rustdesk-managed.nuspec", $nuspec), @("[Content_Types].xml", $types), @("tools/chocolateyInstall.ps1", $install), @("tools/chocolateyUninstall.ps1", $templates[1]))) {
                $w = [IO.StreamWriter]::new($zip.CreateEntry($f[0]).Open(), [Text.UTF8Encoding]::new($f[0] -like "*.ps1"))
                try { $w.Write($f[1]) } finally { $w.Dispose() }
            }
            [void][IO.Compression.ZipFileExtensions]::CreateEntryFromFile($zip, $msi, "tools/rustdesk.msi", "NoCompression")
        } finally { $zip.Dispose() }
        $resp = Invoke-WebRequest -Uri $env:FEED_PUSH_URL -Method Put -Headers @{ "X-NuGet-ApiKey" = $env:FEED_API_KEY } -Form @{ package = Get-Item -LiteralPath $nupkg } -TimeoutSec 300 -SkipHttpErrorCheck
        if ($resp.StatusCode -notin 200, 201, 202) { throw "The feed rejected the package (HTTP $($resp.StatusCode))" }
        $revs[$three] = $rev
        $state = @{ hash = $hash; package = $pkgVersion; revisions = $revs }
        $state | ConvertTo-Json | Set-Content -LiteralPath $stateFile
        Write-Host "[rustdesk] published rustdesk-managed $pkgVersion"
    } else { Write-Host "[rustdesk] rustdesk-managed $($state.package) is up to date" }

    $deb = [ordered]@{}
    foreach ($n in "rustdesk-$v-x86_64.deb", "rustdesk-$v-aarch64.deb", "rustdesk-$v-armv7-sciter.deb") { if ($sums[$n]) { $deb[$n] = $sums[$n] } }
    $manifest = Join-Path $WebRoot "rustdesk-client.json"
    [ordered]@{ version = $v; package = $state.package; deb = $deb } | ConvertTo-Json | Set-Content -LiteralPath "$manifest.tmp"
    Move-Item -LiteralPath "$manifest.tmp" -Destination $manifest -Force
} finally { Remove-Item -LiteralPath $tmp -Recurse -Force -ErrorAction SilentlyContinue }
