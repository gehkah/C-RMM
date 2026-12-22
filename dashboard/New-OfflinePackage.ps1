<#
.SYNOPSIS
    Functions that turn a community package into one that contains the vendor installers (used by Process-RepoPackageQueue.ps1).
.NOTES
    The install script is analysed as syntax tree, never executed. Every downloaded file must match a checksum that the package
    already contains, and the client checks it again. If an address can only be determined on the client, the conversion is refused
    instead of producing a package that silently needs the internet.
#>
$script:InstallerExt = '\.(exe|msi|msu|msp|msix|msixbundle|appx|appxbundle|zip|7z|cab|iso|jar|ttf|otf)$'

function Resolve-StaticString($Ast, [hashtable]$Vars) {
    # Returns the value of a string expression, or $null if it is only known at run time
    if ($Ast -is [System.Management.Automation.Language.StringConstantExpressionAst]) { return $Ast.Value }
    if ($Ast -is [System.Management.Automation.Language.ConstantExpressionAst]) { return [string]$Ast.Value }
    if ($Ast -is [System.Management.Automation.Language.CommandExpressionAst]) { return Resolve-StaticString $Ast.Expression $Vars }
    if ($Ast -is [System.Management.Automation.Language.ParenExpressionAst]) { return Resolve-StaticString $Ast.Pipeline $Vars }
    if ($Ast -is [System.Management.Automation.Language.PipelineAst]) {
        if ($Ast.PipelineElements.Count -ne 1) { return $null }
        return Resolve-StaticString $Ast.PipelineElements[0] $Vars
    }
    if ($Ast -is [System.Management.Automation.Language.SubExpressionAst]) {
        if ($Ast.SubExpression.Statements.Count -ne 1) { return $null }
        return Resolve-StaticString $Ast.SubExpression.Statements[0] $Vars
    }
    if ($Ast -is [System.Management.Automation.Language.VariableExpressionAst]) { return $Vars[$Ast.VariablePath.UserPath.ToLowerInvariant()] }
    if ($Ast -is [System.Management.Automation.Language.BinaryExpressionAst] -and $Ast.Operator -eq 'Plus') {
        $l = Resolve-StaticString $Ast.Left $Vars; $r = Resolve-StaticString $Ast.Right $Vars
        if ($null -eq $l -or $null -eq $r) { return $null }
        return $l + $r
    }
    if ($Ast -is [System.Management.Automation.Language.ExpandableStringExpressionAst]) {
        $text = $Ast.Value
        foreach ($n in $Ast.NestedExpressions) {
            $v = Resolve-StaticString $n $Vars
            if ($null -eq $v) { return $null }
            $at = $text.IndexOf($n.Extent.Text, [StringComparison]::Ordinal)
            if ($at -lt 0) { return $null }
            $text = $text.Remove($at, $n.Extent.Text.Length).Insert($at, $v)
        }
        return $text
    }
    return $null
}

function Test-UrlContext($Ast) {
    # Value of a hashtable entry "url..." or of a parameter "-Url..."
    $p = $Ast.Parent
    while ($p -is [System.Management.Automation.Language.CommandExpressionAst] -or $p -is [System.Management.Automation.Language.PipelineAst] -or $p -is [System.Management.Automation.Language.ParenExpressionAst]) { $p = $p.Parent }
    if ($p -is [System.Management.Automation.Language.HashtableAst]) {
        foreach ($kv in $p.KeyValuePairs) { if ($kv.Item2.Extent.StartOffset -le $Ast.Extent.StartOffset -and $kv.Item2.Extent.EndOffset -ge $Ast.Extent.EndOffset) { return $kv.Item1.Extent.Text.Trim('"', "'") -match '^url' } }
    }
    if ($p -is [System.Management.Automation.Language.AssignmentStatementAst]) { return $p.Left.Extent.Text -match '(?i)^\$(\w+:)?url|\.url|\[.url' }
    if ($p -is [System.Management.Automation.Language.CommandAst]) {
        $i = $p.CommandElements.IndexOf($Ast)
        return $i -gt 0 -and $p.CommandElements[$i - 1] -is [System.Management.Automation.Language.CommandParameterAst] -and $p.CommandElements[$i - 1].ParameterName -match '^url'
    }
    return $false
}

function Test-PublicHost([string]$Name) {
    # The worker can reach the internal services, a package must not be able to address them
    foreach ($ip in [System.Net.Dns]::GetHostAddresses($Name)) {
        if ($ip.IsIPv4MappedToIPv6) { $ip = $ip.MapToIPv4() }
        $b = $ip.GetAddressBytes()
        if ([System.Net.IPAddress]::IsLoopback($ip) -or $ip.IsIPv6LinkLocal -or $ip.IsIPv6UniqueLocal -or ($b.Length -eq 4 -and
            ($b[0] -in 0, 10, 127 -or ($b[0] -eq 172 -and $b[1] -ge 16 -and $b[1] -le 31) -or ($b[0] -eq 192 -and $b[1] -eq 168) -or ($b[0] -eq 169 -and $b[1] -eq 254)))) { return $false }
    }
    return $true
}

function Convert-ToOfflinePackage {
    # Writes the converted package to OutFile and returns the number of embedded files; 0 = the package needs no download, nothing is written
    param([string]$Path, [string]$Id, [string]$Version, [string]$OutFile, [string]$WorkDir, [long]$MaxBytes)
    if ($Id -like "*.extension") { return 0 }   # only functions for other packages, no downloads of their own
    $zip = [System.IO.Compression.ZipFile]::OpenRead($Path)
    try {
        $texts = @{}; $hashes = [System.Collections.Generic.HashSet[string]]::new([StringComparer]::OrdinalIgnoreCase)
        foreach ($e in $zip.Entries) {
            if ($e.FullName -match '(?i)\.(ps1|psm1|psd1|json|txt|xml)$' -and $e.FullName -notmatch '(?i)^(package/|_rels/|\[Content)' -and $e.Length -lt 2MB) {
                $sr = [System.IO.StreamReader]::new($e.Open()); try { $t = $sr.ReadToEnd() } finally { $sr.Dispose() }
                foreach ($m in [regex]::Matches($t, '(?<![0-9a-fA-F])([0-9a-fA-F]{128}|[0-9a-fA-F]{64}|[0-9a-fA-F]{40}|[0-9a-fA-F]{32})(?![0-9a-fA-F])')) { [void]$hashes.Add($m.Value) }
                if ($e.FullName -match '(?i)\.psm?1$' -and $e.Name -notmatch '(?i)^chocolatey(Uninstall|BeforeModify)\.ps1$') { $texts[$e.FullName] = $t }
            }
        }
        $asts = @{}; $vars = @{}
        foreach ($f in $texts.Keys) {
            $errors = $null; $tokens = $null
            $asts[$f] = [System.Management.Automation.Language.Parser]::ParseInput($texts[$f], [ref]$tokens, [ref]$errors)
            if ($errors.Count) { throw "$f cannot be analysed: $($errors[0].Message)" }
        }
        $constant = @{ 'env:chocolateypackageversion' = $Version; 'env:chocolateypackagename' = $Id; 'env:packageversion' = $Version; 'env:packagename' = $Id }
        foreach ($k in $constant.Keys) { $vars[$k] = $constant[$k] }
        $assignments = foreach ($a in $asts.Values) { $a.FindAll({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left -is [System.Management.Automation.Language.VariableExpressionAst] }, $true) }
        # A few rounds, because variables refer to each other. Two different values make a variable unknown.
        foreach ($round in 1..4) {
            $next = @{}; $bad = @{}
            foreach ($as in $assignments) {
                $n = $as.Left.VariablePath.UserPath.ToLowerInvariant()
                $v = if ($as.Operator -eq 'Equals') { Resolve-StaticString $as.Right $vars } else { $null }
                if ($null -eq $v -or ($next.ContainsKey($n) -and $next[$n] -cne $v)) { $bad[$n] = $true } else { $next[$n] = $v }
            }
            $vars = @{}; foreach ($k in $constant.Keys) { $vars[$k] = $constant[$k] }
            foreach ($k in $next.Keys) { if (-not $bad[$k]) { $vars[$k] = $next[$k] } }
        }

        $files = @{}; $edits = @{}; $names = @{}
        foreach ($f in $asts.Keys) {
            $strings = $asts[$f].FindAll({ param($n) $n -is [System.Management.Automation.Language.StringConstantExpressionAst] -or $n -is [System.Management.Automation.Language.ExpandableStringExpressionAst] -or
                ($n -is [System.Management.Automation.Language.BinaryExpressionAst] -and $n.Operator -eq 'Plus') -or $n -is [System.Management.Automation.Language.VariableExpressionAst] }, $true)
            $end = -1
            foreach ($s in ($strings | Sort-Object { $_.Extent.StartOffset }, { -$_.Extent.EndOffset })) {
                if ($s.Extent.StartOffset -lt $end) { continue }   # part of an expression that was already handled
                $isVar = $s -is [System.Management.Automation.Language.VariableExpressionAst]
                $value = Resolve-StaticString $s $vars
                $context = Test-UrlContext $s
                if ($null -eq $value) {
                    # A plain variable is replaced where it gets its value, so only composed addresses are a problem here
                    if (-not $isVar -and ($context -or $s.Extent.Text -match '(?i)^.?https?://')) { throw "an address is only known on the client: $($s.Extent.Text)" }
                    continue
                }
                if ($isVar) { if (-not $context -or $value -notmatch '^https?://') { continue } }
                if ($value -notmatch '^(?i)https?://[^\s]+$') { continue }
                $uri = [Uri]$value
                if ($uri.AbsolutePath -notmatch "(?i)$script:InstallerExt" -and -not $context) { continue }
                $end = $s.Extent.EndOffset
                $dir = $f.Substring(0, $f.LastIndexOf('/') + 1)
                if (-not $files.ContainsKey("$dir|$value")) {
                    if (-not (Test-PublicHost $uri.Host)) { throw "refusing to download from the internal address $($uri.Host)" }
                    $tmp = Join-Path $WorkDir ([guid]::NewGuid().ToString("N"))
                    $pause = 0; if (-not [int]::TryParse("$env:CHOCO_INSTALLER_DELAY_SEC", [ref]$pause)) { $pause = 3 }
                    if ($pause -gt 0) { Start-Sleep -Seconds $pause }   # vendors limit requests as well
                    $final = & curl -fsSL --proto '=https,http' --proto-redir '=https,http' --retry 2 --connect-timeout 30 --max-time 3000 --max-filesize $MaxBytes `
                        -A 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) chocolatey command line' -o $tmp -w '%{url_effective}' -- $value 2>&1
                    if ($LASTEXITCODE -eq 63) { throw "installer is larger than $([int]($MaxBytes / 1MB)) MB: $value" }
                    if ($LASTEXITCODE -ne 0) { throw "download failed (curl $LASTEXITCODE): $value" }
                    $ok = $false
                    foreach ($alg in "SHA256", "SHA512", "SHA1", "MD5") { if ($hashes.Contains((Get-FileHash -LiteralPath $tmp -Algorithm $alg).Hash)) { $ok = $true; break } }
                    if (-not $ok) { throw "the file from the vendor matches no checksum of the package (the package may be outdated): $value" }
                    $name = [Uri]::UnescapeDataString(([Uri]$value).Segments[-1])
                    if ($name -notmatch "(?i)$script:InstallerExt") { $name = [Uri]::UnescapeDataString(([Uri]"$final").Segments[-1]) }
                    if ($name -notmatch "(?i)$script:InstallerExt") { throw "file type of $value is unknown" }
                    $name = $name -replace '[^A-Za-z0-9._\-]', '_'
                    $base = $name; $i = 1
                    while ($names.ContainsKey("$dir$name") -or $zip.GetEntry("$dir$name")) { $name = "$($i)_$base"; $i++ }
                    $names["$dir$name"] = $tmp; $files["$dir|$value"] = $name
                    Write-Host "[offline] $Id ${Version}: $name ($([math]::Round((Get-Item $tmp).Length / 1MB, 1)) MB, checksum ok)"
                }
                if (-not $edits[$f]) { $edits[$f] = [System.Collections.Generic.List[object]]::new() }
                $edits[$f].Add(@($s.Extent.StartOffset, $s.Extent.EndOffset, "(Join-Path `$PSScriptRoot '$($files["$dir|$value"])')"))
            }
        }
        if (-not $names.Count) { return 0 }

        $out = [System.IO.Compression.ZipFile]::Open($OutFile, "Create")
        try {
            foreach ($e in $zip.Entries) {
                if ($e.FullName -eq ".signature.p7s" -or $e.FullName.EndsWith('/')) { continue }
                if ($edits.ContainsKey($e.FullName)) {
                    $t = $texts[$e.FullName]
                    foreach ($ed in ($edits[$e.FullName] | Sort-Object { $_[0] } -Descending)) { $t = $t.Remove($ed[0], $ed[1] - $ed[0]).Insert($ed[0], $ed[2]) }
                    # Windows PowerShell 5.1 reads scripts without byte order mark as ANSI
                    $w = [System.IO.StreamWriter]::new($out.CreateEntry($e.FullName).Open(), [Text.UTF8Encoding]::new($true))
                    try { $w.Write($t) } finally { $w.Dispose() }
                } else {
                    $src = $e.Open(); $dst = $out.CreateEntry($e.FullName, "Fastest").Open()
                    try { $src.CopyTo($dst) } finally { $dst.Dispose(); $src.Dispose() }
                }
            }
            foreach ($n in $names.Keys) {
                [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($out, $names[$n], $n, "NoCompression")
                # No command line shim for the installer
                if ($n -match '(?i)\.exe$' -and -not $zip.GetEntry("$n.ignore")) { [void]$out.CreateEntry("$n.ignore") }
            }
        } finally { $out.Dispose() }
        return $names.Count
    } finally { $zip.Dispose() }
}
