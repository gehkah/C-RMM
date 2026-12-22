<#
.SYNOPSIS
    Creates the proxy hosts of this installation in the bundled NPMplus and requests a certificate through the Cloudflare DNS.
    Started by ./rmmctl npmplus-setup. Safe to run again; hosts added by hand are not touched.
.NOTES
    Standard input, one value per line: e-mail, password, parent domain, host names (comma separated), Cloudflare API token (may be empty).
#>
$ErrorActionPreference = "Stop"
trap { [Console]::Error.WriteLine("ERROR: $_"); exit 1 }
$mail, $password, $parent, $names, $token = 1..5 | ForEach-Object { ([string][Console]::In.ReadLine()).Trim() }
$hosts = @($names -split ',' | Where-Object { $_ })
$api = "https://npmplus:81/api"
$common = @{ SkipCertificateCheck = $true; ContentType = "application/json"; TimeoutSec = 60 }

function Invoke-Npm([string]$Method, [string]$Path, $Body, [int]$Timeout = 60) {
    $p = $common.Clone(); $p.TimeoutSec = $Timeout
    if ($null -ne $Body) { $p.Body = $Body | ConvertTo-Json -Depth 6 }
    try { $result = Invoke-RestMethod @p -Method $Method -Uri "$api/$Path" -WebSession $session; $result }   # the variable unrolls lists
    catch {
        $m = "$($_.ErrorDetails.Message)"; try { $m = ($m | ConvertFrom-Json).error.message } catch {}
        throw "NPMplus: $Method $Path failed: $(if ($m) { $m } else { $_.Exception.Message })"
    }
}

$session = $null
for ($i = 1; -not $session; $i++) {
    try {
        Invoke-RestMethod @common -Method Post -Uri "$api/tokens" -SessionVariable s -Body (@{ identity = $mail; secret = $password } | ConvertTo-Json) | Out-Null
        $session = $s
    } catch {
        if ([int]$_.Exception.Response.StatusCode -in 400, 401, 403) { throw "NPMplus rejected the login. If you changed its password, put the new one into NPMPLUS_ADMIN_PASSWORD in .env." }
        if ($i -ge 40) { throw "NPMplus does not answer ($($_.Exception.Message)). The first start needs access to Let's Encrypt, see ./rmmctl logs npmplus" }
        Start-Sleep -Seconds 3
    }
}

# One wildcard covers all names directly below the parent domain and keeps them out of the public certificate logs
$single = @($hosts | Where-Object { $_.Substring(0, $_.Length - $parent.Length - 1).Contains('.') }).Count -eq 0
[string[]]$wanted = if ($single) { "*.$parent" } else { $hosts }
$same = @(Invoke-Npm GET "nginx/certificates" | Where-Object { $_.provider -eq "letsencrypt" -and -not (Compare-Object @($_.domain_names) @($wanted)) })
$certificate = if ($same) { [int]$same[-1].id } else { 0 }
$problem = ""
if ($token) {
    Write-Host "[npmplus] requesting a certificate for $($wanted -join ', ') (up to a few minutes)"
    try {
        $new = Invoke-Npm POST "nginx/certificates" @{
            provider = "letsencrypt"; domain_names = $wanted
            meta = @{ dns_challenge = $true; dns_provider = "cloudflare"; dns_provider_credentials = "dns_cloudflare_api_token=$token" }
        } 600
        $certificate = [int]$new.id
    } catch { $problem = "$_".Replace($token, "***") }
}

$existing = @(Invoke-Npm GET "nginx/proxy-hosts")
foreach ($h in $hosts) {
    $body = @{
        domain_names = @($h); forward_scheme = "http"; forward_host = "proxy"; forward_port = 80
        certificate_id = $certificate; ssl_forced = $true; hsts_enabled = $true
        # Packages of several hundred MB are passed on directly instead of being stored on disk first
        npmplus_proxy_response_buffering = $true   # true = do not buffer
        npmplus_x_frame_options = "upstream"
    }
    $old = $existing | Where-Object { $_.domain_names -contains $h } | Select-Object -First 1
    if ($old -and $certificate -eq 0 -and $old.certificate_id) { $body.certificate_id = [int]$old.certificate_id }
    $r = if ($old) { $body.Remove("domain_names"); Invoke-Npm PUT "nginx/proxy-hosts/$($old.id)" $body } else { Invoke-Npm POST "nginx/proxy-hosts" $body }
    if ($r.npmplus_nginx_err) { throw "NPMplus could not activate ${h}: $($r.npmplus_nginx_err)" }
    Write-Host "[npmplus] $h -> proxy ($(if ($body.certificate_id) { "certificate $($body.certificate_id)" } else { 'NO certificate' }))"
}
if ($token -and -not $problem) {
    foreach ($c in $same) { try { Invoke-Npm DELETE "nginx/certificates/$($c.id)" | Out-Null } catch { Write-Host "[npmplus] old certificate $($c.id) was kept: $_" } }
}
if ($problem) { [Console]::Error.WriteLine("ERROR: no certificate. $problem`nDetails: ./rmmctl logs npmplus. Usual reasons: token without permission for this zone, domain not at Cloudflare."); exit 1 }
if (-not ($certificate -or ($existing | Where-Object { $_.domain_names -contains $hosts[0] -and $_.certificate_id }))) {
    Write-Host "[npmplus] ATTENTION: without a certificate the RMM cannot be reached. Run ./rmmctl npmplus-setup with a Cloudflare token, or add a certificate in NPMplus and select it in all hosts."
}
