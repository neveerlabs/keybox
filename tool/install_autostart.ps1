param(
    [switch]$Uninstall
)

$ErrorActionPreference = 'Stop'
$runKeyPath = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run'
$valueName = 'Keybox'

if ($Uninstall) {
    Remove-ItemProperty -Path $runKeyPath -Name $valueName -ErrorAction SilentlyContinue
    Write-Output 'Removed Keybox autostart entry.'
    exit 0
}

$projectRoot = Split-Path -Parent $PSScriptRoot
$candidates = @(
    (Join-Path $projectRoot 'build\windows\x64\runner\Release\keybox.exe'),
    (Join-Path $projectRoot 'build\windows\runner\Release\keybox.exe')
)
$binary = $candidates | Where-Object { Test-Path -LiteralPath $_ -PathType Leaf } | Select-Object -First 1
if (-not $binary) {
    throw 'Keybox release binary not found. Build the Windows release first.'
}

if (-not (Test-Path -LiteralPath $runKeyPath)) {
    New-Item -Path $runKeyPath -Force | Out-Null
}
$command = '"{0}" --background' -f $binary
New-ItemProperty -Path $runKeyPath -Name $valueName -Value $command -PropertyType String -Force | Out-Null
Write-Output "Installed Keybox autostart entry for: $binary"
