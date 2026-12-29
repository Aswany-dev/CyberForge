param(
  [Parameter(Mandatory = $true)]
  [string]$Version
)

$ErrorActionPreference = "Stop"

$ReleaseDir = Join-Path $PSScriptRoot "..\release-dist"
$SetupExe = Join-Path $ReleaseDir "CyberForge-Setup-$Version.exe"
$PortableExe = Join-Path $ReleaseDir "CyberForge-Portable-$Version.exe"

Write-Host "Verifying Tauri 2 Windows release artifacts for CyberForge v$Version..."
foreach ($exe in @($SetupExe, $PortableExe)) {
  if (-not (Test-Path $exe)) {
    throw "Missing expected executable: $exe"
  }
  $sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
  if ($sizeMb -lt 1.5) {
    throw "Executable looks unexpectedly small ($sizeMb MB): $exe"
  }
  Write-Host "  Found $([System.IO.Path]::GetFileName($exe)) ($sizeMb MB)"
}

$InstallDir = "C:\cf-install-test"
$DataDir = "C:\cf-data-test"
$PortableDir = "C:\cf-portable-test"
$PortableExeCopy = Join-Path $PortableDir "CyberForge-Portable-$Version.exe"
$PortableSiblingData = Join-Path $PortableDir "CyberForge-Data"

foreach ($dir in @($InstallDir, $DataDir, $PortableDir)) {
  if (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir
  }
}

function Assert-NoOrphanProcesses {
  Start-Sleep -Seconds 1
  $procs = Get-Process | Where-Object { $_.ProcessName -like "CyberForge*" }
  if ($procs) {
    $ids = ($procs | Select-Object -ExpandProperty Id) -join ", "
    $procs | Stop-Process -Force -ErrorAction SilentlyContinue
    throw "Orphaned CyberForge process(es) remained running: $ids"
  }
}

function Run-SmokePass {
  param(
    [string]$ExePath,
    [string]$TargetDataDir,
    [bool]$VerifyPersistence,
    [string]$Label,
    [bool]$UseOverride = $true
  )
  Write-Host "`n--- $Label ---"
  $env:CYBERFORGE_SMOKE_TEST = "1"
  if ($UseOverride) {
    $env:CYBERFORGE_DATA_DIR = $TargetDataDir
  } else {
    Remove-Item Env:CYBERFORGE_DATA_DIR -ErrorAction SilentlyContinue
  }
  if ($VerifyPersistence) {
    $env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE = "1"
  } else {
    Remove-Item Env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE -ErrorAction SilentlyContinue
  }

  $proc = Start-Process -FilePath $ExePath -PassThru
  $finished = $proc.WaitForExit(60000)
  if (-not $finished) {
    $proc.Kill()
    throw "$Label timed out after 60 seconds."
  }
  if ($proc.ExitCode -ne 0) {
    $errFile = Join-Path $TargetDataDir "smoke-error.json"
    if (Test-Path $errFile) {
      Write-Host "Smoke error report:"
      Get-Content $errFile | Write-Host
    }
    $logFile = Join-Path $TargetDataDir "logs\cyberforge.log"
    if (Test-Path $logFile) {
      Write-Host "CyberForge log tail:"
      Get-Content $logFile -Tail 40 | Write-Host
    }
    throw "$Label failed with exit code $($proc.ExitCode)"
  }

  $reportName = if ($VerifyPersistence) { "smoke-pass2.json" } else { "smoke-pass1.json" }
  $reportFile = Join-Path $TargetDataDir $reportName
  if (-not (Test-Path $reportFile)) {
    throw "$Label did not produce $reportFile"
  }
  Write-Host (Get-Content $reportFile -Raw)
  Assert-NoOrphanProcesses
}

# 1. Silent per-user NSIS installation (/D= must be unquoted and final)
Write-Host "`n--- Silent NSIS Install into $InstallDir ---"
$installProc = Start-Process -FilePath $SetupExe -ArgumentList "/S /D=$InstallDir" -Wait -PassThru
if ($installProc.ExitCode -ne 0) {
  throw "NSIS silent install failed with exit code $($installProc.ExitCode)"
}

$InstalledExe = Join-Path $InstallDir "CyberForge.exe"
$UninstallerExe = Join-Path $InstallDir "uninstall.exe"
if (-not (Test-Path $InstalledExe)) {
  throw "Installed CyberForge.exe missing at $InstalledExe"
}
if (-not (Test-Path $UninstallerExe)) {
  $altUninst = Get-ChildItem -Path $InstallDir -Filter "*uninstall*.exe" -ErrorAction SilentlyContinue | Select-Object -First 1
  if ($altUninst) {
    $UninstallerExe = $altUninst.FullName
  } else {
    throw "Uninstaller missing in $InstallDir"
  }
}
Write-Host "Installed successfully: $InstalledExe (uninstaller: $UninstallerExe)"

# 2. Smoke Test Pass 1 (fresh DB, Isolation Guard, nmap, NexBank SQLi & patch)
Run-SmokePass -ExePath $InstalledExe -TargetDataDir $DataDir -VerifyPersistence $false -Label "Installed Pass 1"

# 3. Verify SQLite database lives outside install directory
$DbFile = Join-Path $DataDir "data\cyberforge.db"
if (-not (Test-Path $DbFile)) {
  throw "Expected SQLite DB missing at $DbFile"
}
$InstallDb = Get-ChildItem -Path $InstallDir -Filter "*.db" -Recurse -ErrorAction SilentlyContinue
if ($InstallDb) {
  throw "Database file unexpectedly written inside install dir!"
}

# 4. Smoke Test Pass 2 (restart persistence check)
Run-SmokePass -ExePath $InstalledExe -TargetDataDir $DataDir -VerifyPersistence $true -Label "Installed Pass 2 (Persistence)"

# 5. Silent Uninstall & confirm user data is PRESERVED
Write-Host "`n--- Silent NSIS Uninstall ---"
Start-Process -FilePath $UninstallerExe -ArgumentList "/S" -Wait | Out-Null
$removed = $false
for ($i = 0; $i -lt 25; $i++) {
  if (-not (Test-Path $InstalledExe)) {
    $removed = $true
    break
  }
  Start-Sleep -Seconds 1
}
if (-not $removed) {
  throw "Uninstall failed: $InstalledExe still exists after 25 seconds."
}
if (-not (Test-Path $DbFile)) {
  throw "Uninstall erased user database at $DbFile!"
}
Write-Host "Uninstall clean and user SQLite database preserved at $DbFile."

# 6. Verify Standalone Portable Executable (uses sibling CyberForge-Data automatically)
New-Item -ItemType Directory -Force -Path $PortableDir | Out-Null
Copy-Item $PortableExe $PortableExeCopy
Run-SmokePass -ExePath $PortableExeCopy -TargetDataDir $PortableSiblingData -VerifyPersistence $false -Label "Portable EXE Pass 1" -UseOverride $false
Run-SmokePass -ExePath $PortableExeCopy -TargetDataDir $PortableSiblingData -VerifyPersistence $true -Label "Portable EXE Pass 2 (Persistence)" -UseOverride $false

# Cleanup temp test directories
Remove-Item Env:CYBERFORGE_SMOKE_TEST -ErrorAction SilentlyContinue
Remove-Item Env:CYBERFORGE_DATA_DIR -ErrorAction SilentlyContinue
Remove-Item Env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE -ErrorAction SilentlyContinue
foreach ($dir in @($InstallDir, $DataDir, $PortableDir)) {
  if (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }
}

Write-Host "`nALL TAURI 2 WINDOWS INSTALLER, PERSISTENCE, UNINSTALL & PORTABLE VERIFICATION CHECKS PASSED!"
