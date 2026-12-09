param(
    [switch]$NoLaunch
)
$ErrorActionPreference = 'Stop'

$ScriptDir = Split-Path -Parent $MyInvocation.MyCommand.Path
$InstallDir = Join-Path $env:LOCALAPPDATA 'Programs\MyMesh'
$DataDir = Join-Path $env:USERPROFILE '.mymesh'
$StartMenuDir = Join-Path $env:APPDATA 'Microsoft\Windows\Start Menu\Programs\MyMesh'
$DesktopDir = [Environment]::GetFolderPath('Desktop')

Write-Host "Installing MyMesh to $InstallDir..." -ForegroundColor Cyan

# 1. Check Tailscale prerequisite and install via winget if missing
if (-not (Get-Command tailscale -ErrorAction SilentlyContinue)) {
    Write-Host "Tailscale not found. Checking winget..." -ForegroundColor Yellow
    if (Get-Command winget -ErrorAction SilentlyContinue) {
        Write-Host "Installing Tailscale via winget..." -ForegroundColor Yellow
        winget install --id Tailscale.Tailscale --exact --silent --accept-package-agreements --accept-source-agreements
    } else {
        Write-Warning "Tailscale is not installed and winget was not found. Install Tailscale from https://tailscale.com/download"
    }
} else {
    Write-Host "Tailscale found." -ForegroundColor Green
}

# 2. Stop running MyMesh processes so binaries can be updated cleanly
Get-Process MyMesh, meshagent, meshhub, meshctl -ErrorAction SilentlyContinue | Stop-Process -Force -ErrorAction SilentlyContinue
Start-Sleep -Milliseconds 400

# 3. Copy binaries and uninstaller
New-Item -ItemType Directory -Force -Path $InstallDir, $DataDir, $StartMenuDir | Out-Null
foreach ($bin in @('MyMesh.exe', 'meshhub.exe', 'meshagent.exe', 'meshctl.exe', 'uninstall-windows.ps1')) {
    $src = Join-Path $ScriptDir $bin
    if (Test-Path $src) {
        Copy-Item $src (Join-Path $InstallDir $bin) -Force
    }
}

# 4. Add InstallDir to User PATH
$userPath = [Environment]::GetEnvironmentVariable('Path', 'User')
if ($userPath -notlike "*$InstallDir*") {
    $newPath = if ($userPath) { "$userPath;$InstallDir" } else { $InstallDir }
    [Environment]::SetEnvironmentVariable('Path', $newPath, 'User')
}

# 5. Create Desktop & Start Menu shortcuts
$wsh = New-Object -ComObject WScript.Shell
foreach ($lnk in @(
    (Join-Path $DesktopDir 'MyMesh.lnk'),
    (Join-Path $StartMenuDir 'MyMesh.lnk')
)) {
    $sc = $wsh.CreateShortcut($lnk)
    $sc.TargetPath = Join-Path $InstallDir 'MyMesh.exe'
    $sc.WorkingDirectory = $InstallDir
    $sc.Description = 'MyMesh - Encrypted Device Mesh'
    $sc.Save()
}

$unLnk = $wsh.CreateShortcut((Join-Path $StartMenuDir 'Uninstall MyMesh.lnk'))
$unLnk.TargetPath = 'powershell.exe'
$unLnk.Arguments = "-ExecutionPolicy Bypass -File `"$(Join-Path $InstallDir 'uninstall-windows.ps1')`" -Purge"
$unLnk.WorkingDirectory = $env:USERPROFILE
$unLnk.Description = 'Permanently uninstall MyMesh'
$unLnk.Save()

Write-Host ""
Write-Host "MyMesh installed successfully!" -ForegroundColor Green
Write-Host "  App Dir  : $InstallDir"
Write-Host "  Shortcut : $(Join-Path $DesktopDir 'MyMesh.lnk')"
Write-Host "  Uninstall: Start Menu -> MyMesh -> Uninstall MyMesh"

if (-not $NoLaunch) {
    Start-Process -FilePath (Join-Path $InstallDir 'MyMesh.exe')
}
