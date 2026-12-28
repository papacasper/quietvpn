# Download the official wireguard-nt package, check it, and put wireguard.dll next
# to quietvpn.exe. The binary is never committed.
$ErrorActionPreference = 'Stop'
$version = '1.1'
$zipHash = 'DCEB30A9BC4BE48CCE0F74160FC88A585A2C2627366E8F846FC6658F9038DACE'
$dllHash = 'B1B85E072C45D81358BE29D94C599DC76652F912BE8C0F0A41E2D5D89A6461D3'  # also in src/wg.rs

$root = Split-Path $PSScriptRoot -Parent
$work = Join-Path $root "vendor\wireguard-nt-$version"
New-Item -ItemType Directory -Force $work | Out-Null
$zip = Join-Path $work "wireguard-nt-$version.zip"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Invoke-WebRequest "https://download.wireguard.com/wireguard-nt/wireguard-nt-$version.zip" -OutFile $zip -UseBasicParsing
if ((Get-FileHash $zip -Algorithm SHA256).Hash -ne $zipHash) { throw 'zip hash mismatch' }

Add-Type -AssemblyName System.IO.Compression.FileSystem
$dll = Join-Path $work 'wireguard.dll'
$archive = [IO.Compression.ZipFile]::OpenRead($zip)
try {
    $entry = $archive.GetEntry('wireguard-nt/bin/amd64/wireguard.dll')
    [IO.Compression.ZipFileExtensions]::ExtractToFile($entry, $dll, $true)
} finally { $archive.Dispose() }

$signature = Get-AuthenticodeSignature $dll
if ($signature.Status -ne 'Valid') { throw "Authenticode check failed: $($signature.Status)" }
if ($signature.SignerCertificate.Subject -notmatch '(^|, )O=WireGuard LLC(,|$)') {
    throw "unexpected signer: $($signature.SignerCertificate.Subject)"
}
if ((Get-FileHash $dll -Algorithm SHA256).Hash -ne $dllHash) { throw 'dll hash mismatch' }
"Signature valid: $($signature.SignerCertificate.Subject.Split(',')[0])"

foreach ($profileDir in 'debug', 'release') {
    $target = Join-Path $root "target\$profileDir"
    New-Item -ItemType Directory -Force $target | Out-Null
    Copy-Item $dll $target -Force
    "Installed $target\wireguard.dll"
}
