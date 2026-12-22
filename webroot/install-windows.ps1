# __RMM_BRAND_NAME__ - installs Chocolatey (if missing) and the RMM agent on a Windows client. Run as administrator.
$ErrorActionPreference = 'Stop'
$principal = [Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()
if (-not $principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) { throw 'Please run this command in an elevated PowerShell.' }
[Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor [Net.SecurityProtocolType]::Tls12

$choco = Join-Path $env:ProgramData 'chocolatey\bin\choco.exe'
if (-not (Test-Path $choco)) {
    # Chocolatey from the own feed if it was imported there (./rmmctl package chocolatey), so clients need no internet
    $feed = '__RMM_BASE_URL__/chocolatey/v3/package/chocolatey'
    $web = New-Object System.Net.WebClient
    $own = $null
    try {
        $own = (ConvertFrom-Json $web.DownloadString("$feed/index.json")).versions | Where-Object { $_ -match '^[2-9]\.[0-9.]+$' } | Sort-Object { [version]$_ } | Select-Object -Last 1
    } catch {}
    if ($own) {
        $dir = Join-Path $env:TEMP ('choco-' + [guid]::NewGuid().ToString('N'))
        New-Item -ItemType Directory -Path $dir | Out-Null
        try {
            $web.DownloadFile("$feed/$own/chocolatey.$own.nupkg", "$dir\chocolatey.zip")
            Add-Type -AssemblyName System.IO.Compression.FileSystem
            [System.IO.Compression.ZipFile]::ExtractToDirectory("$dir\chocolatey.zip", "$dir\p")
            & "$dir\p\tools\chocolateyInstall.ps1"
        } finally { Remove-Item $dir -Recurse -Force -ErrorAction SilentlyContinue }
    } else {
        Invoke-Expression $web.DownloadString('https://community.chocolatey.org/install.ps1')
    }
}
$version = [version](((& $choco --version) | Select-Object -Last 1) -replace '[^0-9.].*$', '')
if ($version.Major -lt 2) {
    # The internal feed speaks NuGet v3, which needs Chocolatey 2 or newer
    & $choco upgrade chocolatey -y --source=https://community.chocolatey.org/api/v2/
}
& $choco install crmm-agent -y --source='__RMM_BASE_URL__/chocolatey/v3/index.json'
if ($LASTEXITCODE -notin 0, 1641, 3010) { throw "Agent installation failed (exit code $LASTEXITCODE)." }
if ('__RMM_RUSTDESK_HOST__') {
    # Remote control; the agent sets the access password. A failure does not stop the onboarding.
    & $choco install rustdesk-managed -y --source='__RMM_BASE_URL__/chocolatey/v3/index.json'
    if ($LASTEXITCODE -notin 0, 1641, 3010) { Write-Warning 'RustDesk could not be installed, install rustdesk-managed from the dashboard later.' }
}
Write-Host 'Agent installed. Approve the new device in the dashboard to activate it.' -ForegroundColor Green
