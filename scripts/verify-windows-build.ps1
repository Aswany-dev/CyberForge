param(
  [Parameter(Mandatory = $true)]
  [string]$Version
)

$ErrorActionPreference = "Stop"

$ReleaseDir = Join-Path $PSScriptRoot "..\apps\desktop\release"
$SetupExe = Join-Path $ReleaseDir "CyberForge-Setup-$Version.exe"
$PortableExe = Join-Path $ReleaseDir "CyberForge-Portable-$Version.exe"

Write-Host "Verifying Windows release artifacts for CyberForge v$Version..."
foreach ($exe in @($SetupExe, $PortableExe)) {
  if (-not (Test-Path $exe)) {
    throw "Missing expected executable: $exe"
  }
  $sizeMb = [math]::Round((Get-Item $exe).Length / 1MB, 2)
  if ($sizeMb -lt 30) {
    throw "Executable looks unexpectedly small ($sizeMb MB): $exe"
  }
  Write-Host "  Found $([System.IO.Path]::GetFileName($exe)) ($sizeMb MB)"
}

$InstallDir = "C:\cf-install-test"
$DataDir = "C:\cf-data-test"
$PortableDataDir = "C:\cf-portable-data-test"

foreach ($dir in @($InstallDir, $DataDir, $PortableDataDir)) {
  if (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir
  }
}

function Assert-NoOrphanProcesses {
  Start-Sleep -Seconds 2
  $procs = Get-Process -Name "CyberForge" -ErrorAction SilentlyContinue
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
    [string]$Label
  )
  Write-Host "`n--- $Label ---"
  $env:CYBERFORGE_SMOKE_TEST = "1"
  $env:CYBERFORGE_DATA_DIR = $TargetDataDir
  if ($VerifyPersistence) {
    $env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE = "1"
  } else {
    Remove-Item Env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE -ErrorAction SilentlyContinue
  }

  $proc = Start-Process -FilePath $ExePath -PassThru
  $finished = $proc.WaitForExit(90000)
  if (-not $finished) {
    $proc.Kill()
    throw "$Label timed out after 90 seconds."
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

# 1. Silent per-user NSIS installation (/D= must be unquoted and the final argument)
Write-Host "`n--- Silent NSIS Install into $InstallDir ---"
$installProc = Start-Process -FilePath $SetupExe -ArgumentList "/S /D=$InstallDir" -Wait -PassThru
if ($installProc.ExitCode -ne 0) {
  throw "NSIS silent install failed with exit code $($installProc.ExitCode)"
}

$InstalledExe = Join-Path $InstallDir "CyberForge.exe"
$UninstallerExe = Join-Path $InstallDir "Uninstall CyberForge.exe"
if (-not (Test-Path $InstalledExe)) {
  throw "Installed CyberForge.exe missing at $InstalledExe"
}
if (-not (Test-Path $UninstallerExe)) {
  throw "Uninstaller missing at $UninstallerExe"
}
Write-Host "Installed successfully: $InstalledExe"

# 2. Smoke Test Pass 1 (fresh DB, UI mount, Isolation Guard, nmap, NexBank SQLi & patch)
Run-SmokePass -ExePath $InstalledExe -TargetDataDir $DataDir -VerifyPersistence $false -Label "Installed Pass 1"

# 3. Verify SQLite database was created in external data directory (NOT install dir)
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
# Wait for NSIS background temporary uninstaller to finish removing install directory
Start-Sleep -Seconds 6
if (Test-Path $InstalledExe) {
  throw "Uninstall failed: $InstalledExe still exists."
}
if (-not (Test-Path $DbFile)) {
  throw "Uninstall erased user database at $DbFile!"
}
Write-Host "Uninstall clean and user SQLite database preserved at $DbFile."

# 6. Verify Portable Executable
Run-SmokePass -ExePath $PortableExe -TargetDataDir $PortableDataDir -VerifyPersistence $false -Label "Portable EXE Pass 1"
Run-SmokePass -ExePath $PortableExe -TargetDataDir $PortableDataDir -VerifyPersistence $true -Label "Portable EXE Pass 2 (Persistence)"

# Cleanup temp test directories
Remove-Item Env:CYBERFORGE_SMOKE_TEST -ErrorAction SilentlyContinue
Remove-Item Env:CYBERFORGE_DATA_DIR -ErrorAction SilentlyContinue
Remove-Item Env:CYBERFORGE_SMOKE_TEST_VERIFY_PERSISTENCE -ErrorAction SilentlyContinue
foreach ($dir in @($InstallDir, $DataDir, $PortableDataDir)) {
  if (Test-Path $dir) {
    Remove-Item -Recurse -Force $dir -ErrorAction SilentlyContinue
  }
}

Write-Host "`nALL WINDOWS INSTALLER, PERSISTENCE, UNINSTALL & PORTABLE VERIFICATION CHECKS PASSED!"
