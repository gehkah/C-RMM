# Warning for the dashboard if the daily package cycle (Process-RepoPackageQueue.ps1) has not finished for more than $MaxHours hours.
# 36 instead of 24: a cycle starts at a fixed hour, but takes between minutes and half a day.
function Get-PackageCycleWarning([string]$WebRoot, [string]$ListDir = "/package-lists", [int]$MaxHours = 36, [datetime]$Now = (Get-Date)) {
    $read = { param($Name) $f = Join-Path $WebRoot "App_Data/$Name"; if (Test-Path -LiteralPath $f) { try { Get-Content -LiteralPath $f -Raw | ConvertFrom-Json -AsHashtable } catch {} } }
    # Switched off: no most downloaded packages, no updates, no own list
    $settings = & $read "package-settings.json"
    $top = if ($settings -and "$($settings.topPackages)" -ne "") { "$($settings.topPackages)" } else { "$env:TOP_PACKAGES" }
    $include = Join-Path $ListDir "include.txt"
    $hasList = (Test-Path -LiteralPath $include) -and @(Get-Content -LiteralPath $include | Where-Object { ($_ -replace '#.*$', '').Trim() }).Count
    if ($top -in "", "0" -and "$env:PACKAGE_REFRESH_HOUR" -notmatch '^\d{1,2}$' -and -not $hasList) { return "" }

    $cycleFile = Join-Path $WebRoot "App_Data/package-cycle.json"
    $last = & $read "package-cycle-last.json"
    $cycle = & $read "package-cycle.json"
    $since = $null; $text = "letzter vollständiger Durchlauf am"
    if ($last -and $last.at) { $since = [DateTimeOffset]::FromUnixTimeSeconds([long]$last.at).LocalDateTime }
    elseif ($cycle -and $null -ne $cycle.next -and [long]$cycle.next -lt 0) { $since = (Get-Item -LiteralPath $cycleFile).LastWriteTime }   # finished before package-cycle-last.json existed
    elseif ($cycle -and "$($cycle.day)" -match '^\d{4}-\d\d-\d\d$') { $since = [datetime]::ParseExact($cycle.day, "yyyy-MM-dd", [cultureinfo]::InvariantCulture); $text = "Durchlauf nicht fertig seit" }
    elseif (Test-Path -LiteralPath $cycleFile) { $since = (Get-Item -LiteralPath $cycleFile).LastWriteTime; $text = "Status nicht lesbar seit" }
    if (-not $since -or ($Now - $since).TotalHours -le $MaxHours) { return "" }

    $reason = ""
    $pauseFile = Join-Path $WebRoot "App_Data/upstream-pause"; $until = 0L
    if ((Test-Path -LiteralPath $pauseFile) -and [long]::TryParse("$(Get-Content -LiteralPath $pauseFile -Raw)".Trim(), [ref]$until) -and $until -gt [DateTimeOffset]::new($Now).ToUnixTimeSeconds()) {
        $reason = "<span>Pausiert bis $([DateTimeOffset]::FromUnixTimeSeconds($until).LocalDateTime.ToString('HH:mm')), das Community-Repository lehnt Anfragen ab (HTTP 403/429).</span>"
    }
    # Every text is one node, so the translation rules of the dashboard match it
    return '<div id="pkg-cycle-warning" role="alert" style="display:flex;flex-wrap:wrap;align-items:center;gap:10px;margin-bottom:12px;padding:10px 14px;border-radius:6px;font-size:0.85rem;font-weight:600;color:#f59e0b;background:rgba(245,158,11,0.12);border:1px solid rgba(245,158,11,0.5);">' +
        "<span>⚠️ Paket-Updates stehen still: $text $($since.ToString('dd.MM.yyyy HH:mm'))</span>$reason" +
        '<button type="button" onclick="openPkgImportModal()" class="upgrade-btn" style="background:#0284c7;padding:5px 11px;font-size:0.78rem;margin-left:auto;">📦 Paket-Import</button></div>'
}
