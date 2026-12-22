# Versions and dependencies of the packages in the feed, for Process-RepoPackageQueue.ps1 and Remove-OldVersions.ps1
function Compare-PackageVersion([string]$A, [string]$B) {
    $pa, $pb = foreach ($v in $A, $B) { , @(($v -split '[-+]')[0] -split '\.' | ForEach-Object { [long]$_ }) }
    for ($i = 0; $i -lt 4; $i++) { $c = ([long]$pa[$i]).CompareTo([long]$pb[$i]); if ($c) { return $c } }
    $sa, $sb = foreach ($v in $A, $B) { $s = ($v -split '\+')[0]; $n = $s.IndexOf('-'); if ($n -ge 0) { $s.Substring($n + 1) } else { "" } }
    if (-not $sa -or -not $sb) { return ([bool]$sb).CompareTo([bool]$sa) }   # a pre-release is older than the release
    $xa = $sa -split '\.'; $xb = $sb -split '\.'
    for ($i = 0; $i -lt [Math]::Min($xa.Count, $xb.Count); $i++) {
        $na = 0L; $nb = 0L; $ia = [long]::TryParse($xa[$i], [ref]$na); $ib = [long]::TryParse($xb[$i], [ref]$nb)
        $c = if ($ia -and $ib) { $na.CompareTo($nb) } elseif ($ia -ne $ib) { $ib.CompareTo($ia) } else { [string]::Compare($xa[$i], $xb[$i], [StringComparison]::OrdinalIgnoreCase) }
        if ($c) { return $c }
    }
    return $xa.Count.CompareTo($xb.Count)
}
function Test-VersionRange([string]$Version, [string]$Range) {
    # NuGet notation: 1.2 = this or newer, [1.2] = exactly this, [1.0,2.0) = from 1.0 to below 2.0
    $Range = $Range -replace '\s', ''
    if (-not $Range) { return $true }
    if ($Range -match '^\[([^,\[\]()]+)\]$') { return (Compare-PackageVersion $Version $Matches[1]) -eq 0 }
    if ($Range -match '^([\[(])([^,\[\]()]*),([^,\[\]()]*)([\])])$') {
        $open, $min, $max, $close = $Matches[1..4]
        if ($min) { $c = Compare-PackageVersion $Version $min; if ($c -lt 0 -or ($c -eq 0 -and $open -eq '(')) { return $false } }
        if ($max) { $c = Compare-PackageVersion $Version $max; if ($c -gt 0 -or ($c -eq 0 -and $close -eq ')')) { return $false } }
        return $true
    }
    return (Compare-PackageVersion $Version $Range) -ge 0
}
Add-Type -AssemblyName System.IO.Compression, System.IO.Compression.FileSystem
function Read-FeedPackages([string]$Dir) {
    # id -> versions, newest first
    $feed = [System.Collections.Generic.Dictionary[string, object]]::new([StringComparer]::OrdinalIgnoreCase)
    foreach ($idDir in Get-ChildItem -LiteralPath $Dir -Directory) {
        $list = [System.Collections.Generic.List[object]]::new()
        foreach ($verDir in Get-ChildItem -LiteralPath $idDir.FullName -Directory) {
            $file = Get-ChildItem -LiteralPath $verDir.FullName -Filter *.nupkg -File | Select-Object -First 1
            if ($file -and $verDir.Name -match '^\d+(\.\d+){0,3}([-+].*)?$') { $list.Add([pscustomobject]@{ Id = $idDir.Name; Version = $verDir.Name; File = $file; Reason = "" }) }
        }
        if (-not $list.Count) { continue }
        $list.Sort([Comparison[object]] { param($a, $b) Compare-PackageVersion $b.Version $a.Version })
        $feed[$idDir.Name] = $list
    }
    return $feed
}
function Select-FittingVersion($Versions, [string]$Range) {
    # Pre-releases only count if the dependency names one
    $Versions | Where-Object { ($_.Version -notmatch '-' -or $Range -match '-') -and (Test-VersionRange $_.Version $Range) }
}
function Get-Dependencies($Version) {
    # The feed stores the .nuspec next to the package
    $nuspec = Get-ChildItem -LiteralPath $Version.File.DirectoryName -Filter *.nuspec -File | Select-Object -First 1
    [xml]$spec = if ($nuspec) { [System.IO.File]::ReadAllText($nuspec.FullName) } else {
        $zip = [System.IO.Compression.ZipFile]::OpenRead($Version.File.FullName)
        try {
            $entry = $zip.Entries | Where-Object { $_.FullName -notmatch '/' -and $_.Name -like '*.nuspec' } | Select-Object -First 1
            $sr = [System.IO.StreamReader]::new($entry.Open()); try { $sr.ReadToEnd() } finally { $sr.Dispose() }
        } finally { $zip.Dispose() }
    }
    foreach ($d in $spec.SelectNodes("//*[local-name()='dependency']")) { @{ Id = $d.GetAttribute("id").ToLowerInvariant(); Range = $d.GetAttribute("version") } }
}
