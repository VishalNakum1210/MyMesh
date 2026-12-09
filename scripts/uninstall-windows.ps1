param(
    [switch]$Purge
)
$ErrorActionPreference = 'SilentlyContinue'

$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\MyMesh'
$DataDir = Join-Path $env:USERPROFILE '.mymesh'
$StartMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\MyMesh'
$DesktopLnk = Join-Path ([Environment]::GetFolderPath('Desktop')) 'MyMesh.lnk'
$StartupVbs = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\Startup\meshagent.vbs'

Write-Host "Stopping MyMesh processes..." -ForegroundColor Yellow
Get-Process MyMesh, meshagent, meshhub, meshctl | Stop-Process -Force
Start-Sleep -Milliseconds 500

# Remove shortcuts and startup entries
Remove-Item $DesktopLnk -Force
Remove-Item $StartupVbs -Force
Remove-Item $StartMenuDir -Recurse -Force

# Remove from User PATH
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath) {
    $parts = ($userPath -split ';') | Where-Object { $_ -and ($_ -ne $InstallDir) }
    [Environment]::SetEnvironmentVariable('Path', ($parts -join ';'), 'User')
}

# Remove install directory
Remove-Item $InstallDir -Recurse -Force

# Optionally purge all keys, manifests, and hub database
if ($Purge) {
    Remove-Item $DataDir -Recurse -Force
    Write-Host "Removed all MyMesh data and keys ($DataDir)." -ForegroundColor Red
} else {
    Write-Host "Kept config/keys in $DataDir (re-run with -Purge to remove permanently)."
}

Write-Host "MyMesh has been uninstalled." -ForegroundColor Green
