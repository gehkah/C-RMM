# Vendors such as Google and TeamViewer replace the installer behind a fixed address, so the checksum in the package is often outdated.
# For the packages listed here the digital signature of the vendor counts instead: if it is valid, exactly this file is allowed
# by its own checksum. All other packages still fail when the checksum is wrong.
param([Parameter(Mandatory = $true)][string]$InstallerPath)

# Package id = name of the signer (Get-AuthenticodeSignature FILE shows it as CN=...)
$publishers = @{
    'googlechrome' = 'Google LLC'
    'teamviewer'   = 'TeamViewer Germany GmbH'
}

if ($InstallerPath -notmatch '\\chocolatey\\([A-Za-z0-9._-]+)\\([0-9][A-Za-z0-9.+-]*)\\[^\\]+$') { Write-Output "[SIGNATUR] Unbekannter Pfad: $InstallerPath"; exit 1 }
$id = $Matches[1]; $version = $Matches[2]
$publisher = $publishers[$id]
if (-not $publisher) { Write-Output "[SIGNATUR] $id steht nicht auf der Liste der Hersteller, die falsche Pruefsumme bleibt ein Fehler."; exit 1 }

# Check a copy that only administrators can change
$work = Join-Path $PSScriptRoot ('verify-' + [guid]::NewGuid().ToString('N'))
try {
    New-Item -ItemType Directory -Path $work -ErrorAction Stop | Out-Null
    $copy = Join-Path $work (Split-Path $InstallerPath -Leaf)
    Copy-Item -LiteralPath $InstallerPath -Destination $copy -ErrorAction Stop
    $signature = Get-AuthenticodeSignature -LiteralPath $copy
    $signer = if ($signature.SignerCertificate) { $signature.SignerCertificate.GetNameInfo('SimpleName', $false) } else { '-' }
    if ($signature.Status -ne 'Valid' -or $signer -cne $publisher) {
        Write-Output "[SIGNATUR] $id abgelehnt: Signatur $($signature.Status), Unterzeichner $signer, erwartet $publisher"
        exit 1
    }
    $hash = (Get-FileHash -LiteralPath $copy -Algorithm SHA256).Hash
} catch {
    Write-Output "[SIGNATUR] $id konnte nicht geprueft werden: $($_.Exception.Message)"
    exit 1
} finally {
    Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction SilentlyContinue
}

Write-Output "[SIGNATUR] $id ${version}: Pruefsumme im Paket veraltet, Datei ist gueltig signiert von $publisher. Installation mit SHA256 $hash"
choco upgrade $id -y --source=Crmm --no-progress "--version=$version" --force "--checksum=$hash" --checksumtype=sha256 "--checksum64=$hash" --checksumtype64=sha256
exit $LASTEXITCODE
