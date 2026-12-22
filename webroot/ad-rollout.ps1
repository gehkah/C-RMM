<#
.SYNOPSIS
    Installs the RMM agent on the computers of an Active Directory domain through PowerShell remoting (WinRM).
.DESCRIPTION
    Finds enabled Windows computers, registers each one at the RMM server and runs the normal installation command on it.
    New devices stay in quarantine until somebody approves them in the dashboard. Computers that are switched off or not
    reachable are tried again at the next run; with -InstallTask this happens every hour without further work.
    Get the bootstrap token and the complete command with: ./rmmctl ad-rollout
.EXAMPLE
    .\ad-rollout.ps1 -BootstrapToken <token> -WhatIf
    Only shows which computers would be handled.
.EXAMPLE
    .\ad-rollout.ps1 -BootstrapToken <token> -SearchBase "OU=Clients,DC=example,DC=com" -IncludeServers
.EXAMPLE
    .\ad-rollout.ps1 -BootstrapToken <token> -InstallTask -TaskCredential (Get-Credential)
    Copies the script to %ProgramData%\CRMM-Rollout and runs it every hour with this account. The account needs
    administrator rights on the target computers and the right to log on as a batch job on this machine.
#>
[CmdletBinding(SupportsShouldProcess = $true)]
param(
    [string]$BootstrapToken = "",
    [string]$TokenFile = "",
    [string]$SearchBase = "",
    [string[]]$ComputerName = @(),
    [switch]$IncludeServers,
    [switch]$ServersOnly,
    [int]$InactiveDays = 60,
    # New devices need an approval; the server keeps at most 60 waiting devices
    [ValidateRange(1, 50)][int]$MaxPerRun = 50,
    [ValidateRange(1, 50)][int]$ThrottleLimit = 10,
    [switch]$Force,
    [switch]$InstallTask,
    [System.Management.Automation.PSCredential]$TaskCredential,
    [string]$StateFile = ""
)
$ErrorActionPreference = 'Stop'
$baseUrl = '__RMM_BASE_URL__'
$dataDir = Join-Path $env:ProgramData 'CRMM-Rollout'

function Protect-Folder([string]$Path, [string]$Account) {
    # The script runs with far-reaching rights and the token lies next to it: no access for normal users
    if (-not (Test-Path -LiteralPath $Path)) { New-Item -ItemType Directory -Path $Path | Out-Null }
    $acl = New-Object System.Security.AccessControl.DirectorySecurity
    $acl.SetAccessRuleProtection($true, $false)
    $ids = @((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-18')), (New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
    if ($Account) { $ids += (New-Object System.Security.Principal.NTAccount($Account)) }
    foreach ($id in $ids) { $acl.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($id, 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow'))) }
    Set-Acl -LiteralPath $Path -AclObject $acl
}

$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { throw 'Please run this script in an elevated PowerShell.' }
if ($TokenFile) { $BootstrapToken = [IO.File]::ReadAllText($TokenFile).Trim() }
if ($BootstrapToken -notmatch '^[0-9a-fA-F]{32,128}$') { throw 'The bootstrap token is missing or wrong. Show it on the server with: ./rmmctl ad-rollout' }

if ($InstallTask) {
    if (-not $TaskCredential) { throw '-InstallTask needs -TaskCredential (Get-Credential)' }
    if ($SearchBase.Contains('"')) { throw '-SearchBase must not contain quotation marks' }
    if ($PSCmdlet.ShouldProcess($env:COMPUTERNAME, 'create the hourly task "CRMM-Rollout"')) {
        Protect-Folder $dataDir $TaskCredential.UserName
        if ($MyInvocation.MyCommand.Path -ne "$dataDir\ad-rollout.ps1") { Copy-Item -LiteralPath $MyInvocation.MyCommand.Path -Destination "$dataDir\ad-rollout.ps1" -Force }
        [IO.File]::WriteAllText("$dataDir\token.txt", $BootstrapToken)
        $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$dataDir\ad-rollout.ps1`" -TokenFile `"$dataDir\token.txt`" -InactiveDays $InactiveDays -MaxPerRun $MaxPerRun -ThrottleLimit $ThrottleLimit"
        if ($SearchBase) { $arguments += " -SearchBase `"$SearchBase`"" }
        if ($IncludeServers) { $arguments += ' -IncludeServers' }
        if ($ServersOnly) { $arguments += ' -ServersOnly' }
        $action = New-ScheduledTaskAction -Execute "$env:windir\System32\WindowsPowerShell\v1.0\powershell.exe" -Argument $arguments
        $trigger = New-ScheduledTaskTrigger -Once -At (Get-Date).AddMinutes(2) -RepetitionInterval (New-TimeSpan -Hours 1) -RepetitionDuration (New-TimeSpan -Days 3650)
        $settings = New-ScheduledTaskSettingsSet -MultipleInstances IgnoreNew -StartWhenAvailable -ExecutionTimeLimit (New-TimeSpan -Hours 6)
        Register-ScheduledTask -TaskName 'CRMM-Rollout' -Action $action -Trigger $trigger -Settings $settings -RunLevel Highest -Force `
            -User $TaskCredential.UserName -Password $TaskCredential.GetNetworkCredential().Password | Out-Null
        Write-Host "Task 'CRMM-Rollout' created. Log: $dataDir\rollout.log"
    }
    return
}

# --- Which computers? ---
if (-not $StateFile) { $StateFile = Join-Path $dataDir 'completed.json' }
$done = @{}
if (Test-Path -LiteralPath $StateFile) {
    $json = Get-Content -LiteralPath $StateFile -Raw | ConvertFrom-Json
    foreach ($p in $json.PSObject.Properties) { $done[$p.Name] = $p.Value }
}
if ($ComputerName) {
    $found = @($ComputerName | ForEach-Object { New-Object PSObject -Property @{ Name = $_.Split('.')[0].ToUpperInvariant(); Address = $_ } })
} else {
    Import-Module ActiveDirectory
    $query = @{ Filter = 'Enabled -eq $true -and OperatingSystem -like "Windows*"'; Properties = 'DNSHostName', 'OperatingSystem', 'LastLogonDate' }
    if ($SearchBase) { $query.SearchBase = $SearchBase }
    $found = @(Get-ADComputer @query | Where-Object {
        $server = $_.OperatingSystem -like '*Server*'
        $(if ($ServersOnly) { $server } elseif ($IncludeServers) { $true } else { -not $server }) -and
        $_.LastLogonDate -and $_.LastLogonDate -gt (Get-Date).AddDays(-$InactiveDays)
    } | Sort-Object Name | ForEach-Object {
        New-Object PSObject -Property @{ Name = $_.Name.ToUpperInvariant(); Address = $(if ($_.DNSHostName) { $_.DNSHostName } else { $_.Name }) }
    })
}
$open = @($found | Where-Object { $Force -or -not $done.ContainsKey($_.Name) })
Write-Host ("Computers: {0}, already done: {1}, open: {2}" -f $found.Count, ($found.Count - $open.Count), $open.Count)
$targets = @($open | Where-Object { $PSCmdlet.ShouldProcess($_.Address, 'install the RMM agent') })
if (-not $targets.Count) { return }

# --- Runs on every target computer ---
$work = {
    param($BaseUrl, $Token, $Force)
    $ErrorActionPreference = 'Stop'
    $r = New-Object PSObject -Property @{ Computer = $env:COMPUTERNAME; Result = 'Failed'; Detail = '' }
    $file = ''
    try {
        $service = Get-Service -Name CrmmAgent -ErrorAction SilentlyContinue
        if ($service -and $service.Status -eq 'Running' -and -not $Force) { $r.Result = 'Present'; $r.Detail = 'agent already running'; return $r }
        [Net.ServicePointManager]::SecurityProtocol = [Net.ServicePointManager]::SecurityProtocol -bor 3072

        # Same place, format and protection as the agent uses, so it continues with this secret
        $key = [Microsoft.Win32.Registry]::LocalMachine.CreateSubKey('SOFTWARE\CRMM')
        $acl = New-Object System.Security.AccessControl.RegistrySecurity
        $acl.SetAccessRuleProtection($true, $false)
        foreach ($sid in 'S-1-5-18', 'S-1-5-32-544') {
            $acl.AddAccessRule((New-Object System.Security.AccessControl.RegistryAccessRule((New-Object System.Security.Principal.SecurityIdentifier($sid)), 'FullControl', 'ContainerInherit,ObjectInherit', 'None', 'Allow')))
        }
        $key.SetAccessControl($acl)
        $secret = [string]$key.GetValue('Secret')
        if (-not $secret) { $secret = [guid]::NewGuid().ToString('N'); $key.SetValue('Secret', $secret) }
        $key.Close()

        # Register before the agent starts: only this request carries the token that lifts the limit for unknown devices
        $web = New-Object System.Net.WebClient
        $web.Headers.Add('X-Host-Secret', $secret)
        $web.Headers.Add('X-Bootstrap-Token', $Token)
        try { [void]$web.DownloadString("$BaseUrl/register.aspx?host=$([uri]::EscapeDataString($env:COMPUTERNAME))&action=RolloutDaemon-Init") }
        catch {
            $inner = $_.Exception; while ($inner -and -not ($inner -is [System.Net.WebException])) { $inner = $inner.InnerException }
            $code = if ($inner -and $inner.Response) { [int]$inner.Response.StatusCode } else { 0 }
            if ($code -eq 401) { throw 'the server knows this computer with another secret: remove it in the dashboard first' }
            if ($code -eq 429) { throw 'too many devices are waiting for approval: approve them in the dashboard' }
            throw "server not reachable: $($inner.Message)"
        }
        $file = Join-Path $env:TEMP ('rmm-' + [guid]::NewGuid().ToString('N') + '.ps1')
        (New-Object System.Net.WebClient).DownloadFile("$BaseUrl/install-windows.ps1", $file)
        $ErrorActionPreference = 'Continue'   # Chocolatey also writes harmless messages to the error stream
        $output = & powershell.exe -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $file 2>&1 | ForEach-Object { "$_" }
        $exit = $LASTEXITCODE
        $ErrorActionPreference = 'Stop'
        $service = Get-Service -Name CrmmAgent -ErrorAction SilentlyContinue
        if ($exit -ne 0 -or -not $service -or $service.Status -ne 'Running') {
            throw "installation failed (exit code $exit): $(@($output | Where-Object { $_.Trim() } | Select-Object -Last 4) -join ' | ')"
        }
        $r.Result = 'Installed'; $r.Detail = 'waiting for approval in the dashboard'
    } catch { $r.Detail = "$($_.Exception.Message)" }
    finally { if ($file) { Remove-Item -LiteralPath $file -Force -ErrorAction SilentlyContinue } }
    return $r
}

if (-not (Test-Path -LiteralPath $dataDir)) { Protect-Folder $dataDir '' }
$batch = @($targets | Select-Object -First $MaxPerRun)
Write-Host ("Installing on {0} computers, this can take several minutes ..." -f $batch.Count)
$results = @(Invoke-Command -ComputerName @($batch | ForEach-Object { $_.Address }) -ThrottleLimit $ThrottleLimit -ScriptBlock $work -ArgumentList $baseUrl, $BootstrapToken, ([bool]$Force) `
    -SessionOption (New-PSSessionOption -OpenTimeout 20000 -OperationTimeout 3600000) -ErrorAction SilentlyContinue |
    Where-Object { $_.Computer } | Select-Object Computer, Result, Detail)
$answered = @($results | ForEach-Object { $_.Computer })
$results += @($batch | Where-Object { $answered -notcontains $_.Name } | ForEach-Object {
    New-Object PSObject -Property @{ Computer = $_.Name; Result = 'Unreachable'; Detail = 'no WinRM connection (switched off, firewall, or remoting not enabled)' }
} | Select-Object Computer, Result, Detail)

foreach ($r in $results) { if ('Installed', 'Present' -contains $r.Result) { $done[$r.Computer] = (Get-Date).ToString('s') } }
[IO.File]::WriteAllText("$StateFile.tmp", (ConvertTo-Json ([PSCustomObject]$done)))
Move-Item -LiteralPath "$StateFile.tmp" -Destination $StateFile -Force
Write-Host ($results | Sort-Object Result, Computer | Format-Table -AutoSize -Wrap | Out-String -Width 160)
$log = $results | ForEach-Object { '{0:s} {1} {2} {3}' -f (Get-Date), $_.Computer, $_.Result, $_.Detail }
Add-Content -LiteralPath (Join-Path $dataDir 'rollout.log') -Value $log -Encoding UTF8
if (@($results | Where-Object { $_.Result -eq 'Installed' }).Count) { Write-Host "Approve the new devices: $baseUrl/result.html" }
if ($targets.Count -gt $batch.Count) { Write-Host ("{0} computers are left. Approve the devices first, then run the script again." -f ($targets.Count - $batch.Count)) }
