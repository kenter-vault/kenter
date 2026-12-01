# release-msi.ps1 - build the MAINNET Windows MSI for a release, on Windows.
#
#   powershell -File packaging\windows\release-msi.ps1
#
# The app release is cut on the laptop by notes/ops/scripts/release-app.sh,
# but the MSI can only be built on Windows. This wrapper:
#
#   1. loads the permanent mainnet ids from notes/release/mainnet-build.env
#      into the environment (so the right network is baked in);
#   2. runs build-msi.ps1 -Mainnet;
#   3. self-checks the built binaries: the mainnet ids ARE present and the
#      testnet ids are NOT (the same guard release-app.sh applies on Linux);
#   4. prints the MSI and its SHA256, to copy to the laptop's dist/.
#
# Build it from the SAME commit the laptop will build from (the release tag),
# then: copy dist\kenter-<version>-mainnet-x64.msi to the laptop and run
# release-app.sh there. The MSI is not code-signed (no certificate yet).

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path "$PSScriptRoot\..\..").Path
Set-Location $repo

function Import-EnvFile($path) {
    if (-not (Test-Path $path)) { throw "no env file at $path" }
    $vals = @{}
    foreach ($line in Get-Content $path) {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $i = $t.IndexOf('=')
        if ($i -lt 1) { continue }
        $k = $t.Substring(0, $i).Trim()
        $v = $t.Substring($i + 1).Trim()
        Set-Item "env:$k" $v
        $vals[$k] = $v
    }
    return $vals
}

# A binary byte-scan for an exact ASCII string (Select-String is unreliable on
# binaries; this reads the bytes as Latin1 and checks for the substring).
function Test-BinaryContains($file, $needle) {
    $bytes = [System.IO.File]::ReadAllBytes($file)
    $text = [System.Text.Encoding]::GetEncoding('ISO-8859-1').GetString($bytes)
    return $text.Contains($needle)
}

Write-Host "== Loading mainnet build ids =="
$envfile = "$repo\notes\release\mainnet-build.env"
if (Test-Path $envfile) {
    $main = Import-EnvFile $envfile
} elseif ($env:KENTER_MAINNET_MINT -and $env:KENTER_MAINNET_ROSTER -and $env:KENTER_MAINNET_RELAYS) {
    # No private env file (e.g. a public checkout): take ids already in the
    # environment. The mainnet ids are public anyway.
    $main = @{
        KENTER_MAINNET_MINT   = $env:KENTER_MAINNET_MINT
        KENTER_MAINNET_ROSTER = $env:KENTER_MAINNET_ROSTER
        KENTER_MAINNET_RELAYS = $env:KENTER_MAINNET_RELAYS
    }
} else {
    throw "no $envfile and KENTER_MAINNET_MINT/_ROSTER/_RELAYS not set"
}
foreach ($k in 'KENTER_MAINNET_MINT','KENTER_MAINNET_ROSTER','KENTER_MAINNET_RELAYS') {
    if (-not $main[$k]) { throw "$k missing (env file and environment)" }
    Set-Item "env:$k" $main[$k]
    Write-Host "  $k = $($main[$k])"
}
# Testnet ids: must be ABSENT from a mainnet build. Optional file.
$test = @{}
if (Test-Path "$repo\notes\release\testnet-build.env") {
    foreach ($line in Get-Content "$repo\notes\release\testnet-build.env") {
        $t = $line.Trim()
        if (-not $t -or $t.StartsWith('#')) { continue }
        $i = $t.IndexOf('='); if ($i -lt 1) { continue }
        $test[$t.Substring(0,$i).Trim()] = $t.Substring($i+1).Trim()
    }
}

Write-Host "`n== Building the MSI (mainnet) =="
& "$PSScriptRoot\build-msi.ps1" -Mainnet
if ($LASTEXITCODE) { throw 'build-msi.ps1 failed' }

Write-Host "`n== Network self-check =="
$exes = @("$repo\target\release\kenter-ui.exe", "$repo\target\release\kenter-node.exe")
foreach ($exe in $exes) {
    if (-not (Test-Path $exe)) { throw "expected binary not found: $exe" }
    $name = Split-Path $exe -Leaf
    # Mainnet relay domain must be present.
    if (-not (Test-BinaryContains $exe $main['KENTER_MAINNET_RELAYS'])) {
        throw "$name does NOT contain the mainnet relay ($($main['KENTER_MAINNET_RELAYS'])) - wrong build"
    }
    if (-not (Test-BinaryContains $exe $main['KENTER_MAINNET_MINT'])) {
        throw "$name does NOT contain the mainnet mint id - wrong build"
    }
    # Testnet ids must be absent.
    foreach ($k in 'KENTER_TESTNET_RELAYS','KENTER_TESTNET_MINT','KENTER_TESTNET_ROSTER') {
        if ($test[$k] -and (Test-BinaryContains $exe $test[$k])) {
            throw "$name CONTAINS a testnet id ($k) - this is not a clean mainnet build"
        }
    }
    Write-Host "  ok  $name : mainnet ids present, no testnet ids"
}

$version = (Select-String -Path "$repo\crates\kenter-node\Cargo.toml" -Pattern '^version = "(.+)"').Matches[0].Groups[1].Value
$msi = "$repo\dist\kenter-$version-mainnet-x64.msi"
if (-not (Test-Path $msi)) { throw "MSI not found at $msi" }
$sha = (Get-FileHash -Path $msi -Algorithm SHA256).Hash.ToLower()

Write-Host "`n== Done =="
Write-Host "  MSI    : $msi"
Write-Host "  SHA256 : $sha"
Write-Host "`nCopy the MSI to the laptop (e.g. onto the Lexar), then on the laptop run:"
Write-Host "  MSI=/path/to/kenter-$version-mainnet-x64.msi bash ~/repos/release-app.sh v$version"
