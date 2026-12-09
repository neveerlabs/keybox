param(
    [Parameter(Mandatory = $true)]
    [string]$VcpkgRoot
)

$ErrorActionPreference = 'Stop'
$resolvedVcpkgRoot = (Resolve-Path -LiteralPath $VcpkgRoot).Path
$vcpkg = Join-Path $resolvedVcpkgRoot 'vcpkg.exe'
if (-not (Test-Path -LiteralPath $vcpkg -PathType Leaf)) {
    throw "vcpkg.exe was not found at '$vcpkg'. Bootstrap vcpkg first."
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$env:VCPKG_ROOT = $resolvedVcpkgRoot
& $vcpkg install --triplet x64-windows --x-manifest-root $projectRoot
if ($LASTEXITCODE -ne 0) {
    throw "vcpkg install failed with exit code $LASTEXITCODE."
}

Write-Output 'Pinned libsodium dependency installed for x64-windows.'
Write-Output "In the shell used for Flutter builds, run:"
Write-Output "`$env:VCPKG_ROOT = '$resolvedVcpkgRoot'"
Write-Output 'flutter build windows --release'
