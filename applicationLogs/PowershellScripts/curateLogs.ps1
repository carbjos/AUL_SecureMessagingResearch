<# 
.SYNOPSIS
  Curate OSLog-like text files in two passes:
   1) Keep only lines containing any allowed process tokens.
   2) From those, drop lines containing noisy patterns.

.DESCRIPTION
  - PowerShell v5 compatible
  - Streams line-by-line
  - Default: writes to "<root>\_curated\<original-relative-path>".
  - Use -InPlace to overwrite originals (creates a .bak beside each file).

.EXAMPLES
  .\curateLogs.ps1 -Path "D:\Logs"
  .\curateLogs.ps1 -Path "D:\Logs" -Recurse
  .\curateLogs.ps1 -Path "D:\Logs" -InPlace

#>

[CmdletBinding()]
param(
  [Parameter(Mandatory=$true)]
  [string]$Path,

  [switch]$Recurse,

  # Write curated files into "<Path>\_curated\..." instead of overwriting:
  [string]$OutDir = "_curated",

  # Overwrite original files (creates .bak backups). If set, OutDir is ignored.
  [switch]$InPlace
)

# --- Include markers (phase 1 must match one of these) ---
$Include = @(
  '¶applecamerad¶',
  '¶appstored¶',
  '¶apsd¶',
  '¶backboardd¶',
  '¶callservicesd¶',
  '¶cfprefsd¶',
  '¶CommCenter¶',
  '¶ContainerMetadataExtractor¶',
  '¶dasd¶',
  '¶Element¶',
  '¶extensionkitservice¶',
  '¶filecoordinationd¶',
  '¶fileproviderd¶',
  '¶InCallService¶',
  '¶installcoordinationd¶',
  '¶installd¶',
  '¶keybagd¶',
  '¶lsd¶',
  '¶mDNSResponder¶',
  '¶mediaserverd¶',
  '¶mobile_installation_proxy¶',
  '¶nehelper¶',
  '¶networkserviceproxy¶',
  '¶notification_proxy¶',
  '¶nsurlsessiond¶',
  '¶pkd¶',
  '¶powerd¶',
  '¶privacyaccountingd¶',
  '¶RiotNSE¶',
  '¶runningboardd¶',
  '¶SafariViewService¶',
  '¶securityd¶',
  '¶SimpleX NSE¶',
  '¶SimpleX¶',
  '¶SpringBoard¶',
  '¶tccd¶',
  '¶trustd¶',
  '¶UserEventAgent¶',
  '¶wifid¶'
)

# --- Exclude snippets (phase 2 drop if line contains any of these) ---
$Exclude = @(
  '¶aggregated¶ - AddValueForScalarKey com.apple.power.state.',
  '¶backboardd¶ DHML:',
  "¶backboardd¶`tDHML:",
  '¶backboardd¶[0]:',
  '¶backboardd¶[01/01] Esensor',
  '¶backboardd¶[1]:',
  '¶backboardd¶[2]: _luxFilter',
  '¶backboardd¶[4]:',
  '¶backboardd¶[10]:',
  '¶backboardd¶[20]:',
  '¶backboardd¶[40]:',
  '¶backboardd¶[200]:',
  '¶backboardd¶[BRT update:',
  '¶backboardd¶[ColorEffects.c',
  '¶backboardd¶[HID] [MT]',
  '¶backboardd¶0.200000 0.100000',
  '¶backboardd¶0x1000004ae:',
  '¶backboardd¶Acc',
  '¶backboardd¶ALS event',
  '¶backboardd¶Ambient Change',
  '¶backboardd¶BIN 13',
  '¶backboardd¶brightness change',
  '¶backboardd¶Caps after global scaling',
  '¶backboardd¶CBEDRServerDisplayBrightness',
  '¶backboardd¶CFXAmmoliteUpdateTarget:',
  '¶backboardd¶Changing nitsCap',
  '¶backboardd¶Color',
  '¶backboardd¶EDR SetDisplayBrightness',
  '¶backboardd¶F2',
  '¶backboardd¶input ambient color sample',
  '¶backboardd¶key={     Display = 1;     String = DisplayBrightness',
  '¶backboardd¶key=DisplayBrightness',
  '¶backboardd¶libEDR',
  '¶backboardd¶LOWLUX',
  '¶backboardd¶lux',
  '¶backboardd¶Median filter computed',
  '¶backboardd¶Motion event',
  '¶backboardd¶Multitouch event',
  '¶backboardd¶Notification block key=DisplayBrightness, value={',
  '¶backboardd¶now=',
  '¶backboardd¶Pivoting',
  '¶backboardd¶policies: combination: []',
  '¶backboardd¶ScheduleSetBrightnessIn_block_invoke',
  '¶backboardd¶Set ambient color',
  '¶backboardd¶Set ambient color sample',
  '¶backboardd¶SetBLDriverNitsCap',
  '¶backboardd¶SetBLDriverNitsCap',
  '¶backboardd¶SetLibEDRBrightness',
  '¶backboardd¶SetLogicalBrightnessInternal',
  '¶backboardd¶Skip processing of backlight',
  '¶backboardd¶SLBI other current=',
  '¶backboardd¶Superbright',
  '¶backboardd¶Superbright EDR',
  '¶backboardd¶Tristimulus values',
  '¶backboardd¶UISensor mode',
  '¶locationd¶#CLPDM,isPressureAvailableForLocation',
  '¶locationd¶(onMotionStateUpdate',
  '¶locationd¶[CLGBE]',
  '¶locationd¶{"msg":"got motion state notification',
  '¶locationd¶ActivitySpectator',
  '¶locationd¶Altitude',
  '¶locationd¶AmbientLight',
  '¶locationd¶BaroAlt',
  '¶locationd¶BoutService',
  '¶locationd¶CoarseElevation',
  '¶locationd¶ExtendedSteps',
  '¶locationd¶IndoorOutdoor',
  '¶locationd¶Input, Elevation',
  '¶locationd¶MotionState',
  '¶locationd¶Type,CLOscar,onBodyStatus',
  '¶locationd¶Type,MotionCoprocessor',
  '¶SpringBoard¶[Accelerometer]',
  '¶SpringBoard¶[Accelerometer]',
  '¶SpringBoard¶[CLGyro]',
  '¶SpringBoard¶[CLSensorFusionService]',
  '¶SpringBoard¶Device is stationary and Timeout exceeded, turning off device motion gyro heartbeat and bias estimator.',
  '¶SpringBoard¶looked up value (     "en-US" ) for key AppleLanguages in CFPrefsPlistSource<0x282fd8380> (Domain: kCFPreferencesAnyApplication, User: kCFPreferencesCurrentUser, ByHost: No, Container: (null), Contents Need Refresh: No) via CFPrefsSearchListSource<0x282ff6d80> (Domain: com.apple.springboard, Container: (null))',
  '¶SpringBoard¶pill=0x10d4f4080 luma',
  '¶SpringBoard¶Set device motion sensor status',
  '¶SpringBoard¶Set gyro data',
  '¶SpringBoard¶Setting gyro',
  '¶SpringBoard¶Type,Gyro'
)

# --- Helpers ---
function Test-LineMatchesAny {
  param([string]$Line, [string[]]$Patterns, [switch]$IgnoreCase)
  $comparison = if ($IgnoreCase) {[System.StringComparison]::OrdinalIgnoreCase} else {[System.StringComparison]::Ordinal}
  foreach ($p in $Patterns) {
    if ($Line.IndexOf($p, $comparison) -ge 0) { return $true }
  }
  return $false
}

function Ensure-Directory {
  param([string]$FilePath)
  $dir = Split-Path -Path $FilePath -Parent
  if (-not [string]::IsNullOrEmpty($dir)) {
    New-Item -ItemType Directory -Path $dir -Force | Out-Null
  }
}

function Filter-OneFile {
  param(
    [string]$InputPath,
    [string]$OutputPath
  )
  $encoding = New-Object System.Text.UTF8Encoding($false)

  $tmpPhase1 = [System.IO.Path]::GetTempFileName()
  $seen1 = 0; $kept1 = 0
  $sr1 = $null; $sw1 = $null
  try {
    $sr1 = New-Object System.IO.StreamReader($InputPath)
    $sw1 = New-Object System.IO.StreamWriter($tmpPhase1, $false, $encoding)
    while (($line = $sr1.ReadLine()) -ne $null) {
      $seen1++
      if (Test-LineMatchesAny -Line $line -Patterns $Include) {
        $sw1.WriteLine($line)
        $kept1++
      }
    }
  } finally {
    if ($sr1) { $sr1.Close() }
    if ($sw1) { $sw1.Close() }
  }

  $seen2 = 0; $kept2 = 0; $dropped2 = 0
  $sr2 = $null; $sw2 = $null
  try {
    Ensure-Directory -FilePath $OutputPath
    $sr2 = New-Object System.IO.StreamReader($tmpPhase1)
    $sw2 = New-Object System.IO.StreamWriter($OutputPath, $false, $encoding)
    while (($line = $sr2.ReadLine()) -ne $null) {
      $seen2++
      if (Test-LineMatchesAny -Line $line -Patterns $Exclude -IgnoreCase) {
        $dropped2++
      } else {
        $sw2.WriteLine($line)
        $kept2++
      }
    }
  } finally {
    if ($sr2) { $sr2.Close() }
    if ($sw2) { $sw2.Close() }
    Remove-Item -Force -ErrorAction SilentlyContinue $tmpPhase1
  }

  [pscustomobject]@{
    File        = $InputPath
    Phase1Seen  = $seen1
    Phase1Kept  = $kept1
    Phase2Seen  = $seen2
    FinalKept   = $kept2
    Phase2Dropped = $dropped2
    Output      = $OutputPath
  }
}

# --- Main ---
$rootPath = (Resolve-Path -Path $Path).Path

# Build file list
$gciParams = @{ Path = $rootPath; File = $true }
if ($Recurse) { $gciParams.Recurse = $true }
$files = Get-ChildItem @gciParams

if (-not $InPlace) {
  $outRoot = Join-Path -Path $rootPath -ChildPath $OutDir
  New-Item -ItemType Directory -Path $outRoot -Force | Out-Null
}

$results = @()
$counter = 0
foreach ($f in $files) {
  $counter++
  Write-Progress -Activity "Curating logs" -Status "$counter / $($files.Count): $($f.Name)" -PercentComplete (($counter/$($files.Count))*100)

  if ($InPlace) {
    $tmpOut = [System.IO.Path]::GetTempFileName()
    $res = Filter-OneFile -InputPath $f.FullName -OutputPath $tmpOut

    # Backup & replace
    $bak = "$($f.FullName).bak"
    try {
      if (Test-Path $bak) { Remove-Item -Force $bak }
      Rename-Item -Path $f.FullName -NewName $bak
      Move-Item -Force -Path $tmpOut -Destination $f.FullName
      $res.Output = $f.FullName
    } catch {
      Write-Warning "Failed to replace $($f.FullName): $($_.Exception.Message)"
      # Try to restore original if something went wrong
      if (Test-Path $bak -and -not (Test-Path $f.FullName)) {
        Rename-Item -Path $bak -NewName $f.Name
      }
    }
    $results += $res
  } else {
    # Mirror relative path into outRoot
    $rel = $f.FullName.Substring($rootPath.Length).TrimStart('\','/')
    $outPath = Join-Path -Path $outRoot -ChildPath $rel
    $results += (Filter-OneFile -InputPath $f.FullName -OutputPath $outPath)
  }
}
Write-Progress -Activity "Curating logs" -Completed

# Summary
$totIn  = ($results | Measure-Object -Property Phase1Seen -Sum).Sum
$totP1  = ($results | Measure-Object -Property Phase1Kept -Sum).Sum
$totP2K = ($results | Measure-Object -Property FinalKept -Sum).Sum
$totP2D = ($results | Measure-Object -Property Phase2Dropped -Sum).Sum

"Files processed : {0}" -f $results.Count
"Lines seen P1   : {0}" -f $totIn
"Kept after P1   : {0}" -f $totP1
"Dropped in P2   : {0}" -f $totP2D
"Final kept      : {0}" -f $totP2K
if (-not $InPlace) {
  "Output root    : {0}" -f $outRoot
} else {
  "Mode           : In-place (backups .bak)"
}
