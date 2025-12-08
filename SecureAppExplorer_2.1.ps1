<# 
.SYNOPSIS
  Filter Apple Unified Log exports to known patterns showing user behavior for SimpleX and Element

.PARAMETER Path
  Path to the UTF-8 log file (with CRLF line endings), or a folder when -FolderMode is used.

.PARAMETER OutFile
  Optional path to write matches. If omitted, matches print to the console.

.PARAMETER IncludeCategory
  If set, output includes a leading [Category] tag.

.PARAMETER FolderMode
  If set, treat -Path as a folder and run patterns against all files in that folder (no recurse).

.EXAMPLE
  .\SecureApp_AULExplorer.ps1 -Path .\AllLogs.txt -OutFile .\InstallEvidence.txt -IncludeCategory

.EXAMPLE
  .\SecureApp_AULExplorer.ps1 -Path .\LogsFolder -FolderMode -IncludeCategory
#>

[CmdletBinding()]
param(
  [Parameter(Mandatory = $true)]
  [string]$Path,

  [string]$OutFile,

  [switch]$IncludeCategory,

  [switch]$FolderMode
)

$patternSpecs = @(
  @{ Key = 'Element - Account Creation'; Rx = '^.*\bElement\b.*\[MXCryptoMachine\].*Initialized the crypto machine for\s+@\S+:matrix\.org' }
  @{ Key = 'Element - Room Conversant Changes'; Rx = '^.*\bElement\b.*\[MXCryptoV2\].*handleRoomMemberEvent.*Tracking new user.*MXMembership\(rawValue:\s*\d+\)' }
  @{ Key = 'Element - Newly Discovered User/Device'; Rx = '^.*\bElement\b.*\[MXCryptoSDK\].*identities::manager: Adding a new device to the device store user_id="@[^"]+:matrix\.org" device_id="[^"]+"' }
  @{ Key = 'Element - Determine Who Sent Event'; Rx = '^.*\bElement\b.*\[MXCryptoSDK\].*receive_to_device_event\{sender="@[^"]+:matrix\.org"\s+event_type="m\.room\.encrypted"' }
  @{ Key = 'Element - Leaked Messages in MXKMessageTextView'; Rx = '^.*\bElement\b.*startURLificationForContainer <MXKMessageTextView:.*text = ''(?<msg>.*?)'';' }
  @{ Key = 'Element - Message Read Time'; Rx = '^.*\bElement\b.*\[MXHTTPClient\].*POST _matrix/client/(?:r0|v3)/rooms/![^/]+/receipt/m\.read/[^ \t]+' }
  @{ Key = 'Element - Message Sent Time'; Rx = '^.*\bElement\b.*\[MXRoom\].*sendEventOfType:\sm\.room\.message.*:matrix\.org$' }
  @{ Key = 'Element - Identify All Known Users in a Room'; Rx = '^.*\bElement\b.*\[MXCryptoSDK\].*identities::manager: Created a /keys/query request.*users=\[[^\]]+\]' }
  @{ Key = 'Element - New Incoming Call'; Rx = '^.*\bElement\b.*Provider <CXXPCProvider:.*> was asked to report a new incoming call with UUID:\s*[0-9A-F-]+.*remoteHandle=<CXHandle.*value=!.*:matrix\.org>' }
  @{ Key = 'Element - New Outgoing Call'; Rx = '^.*\bElement\b.*transaction: <CXTransaction.*<CXStartCallAction\b.*handle=<CXHandle.*value=!.*:matrix\.org>' }
  @{ Key = 'Element - Call Ended'; Rx = '^.*\bElement\b.*Provider <CXXPCProvider:.*> was notified that action <CXEndCallAction\b.*> completed' }
  @{ Key = 'Element - User Left Group'; Rx = '^.*\bElement\b.*\[MXHTTPClient\].*POST _matrix/client/(?:r0|v3)/rooms/![^/]+/leave\b' }

  @{ Key = 'SimpleX - Account Creation'; Rx = '^.*\bSimpleX\b.*chatSendCmd createActiveUser: activeUser' }
  @{ Key = 'SimpleX - Contact Request Received'; Rx = '^.*\bSimpleX\b.*processReceivedMsg: contactConnected' }
  @{ Key = 'SimpleX - Contact Request Sent'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiConnect: sentInvitation' }
  @{ Key = 'SimpleX - Time Message Received'; Rx = '^.*\bSimpleX\b.*processReceivedMsg: newChatItems' }
  @{ Key = 'SimpleX - Time Message Received Confirmation'; Rx = '^.*\bSimpleX\b.*NtfManager\.notifyMessageReceived' }
  @{ Key = 'SimpleX - Time Message Sent'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiSendMessages\b' }
  @{ Key = 'SimpleX - Join a Group'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiJoinGroup: userAcceptedGroupSent' }
  @{ Key = 'SimpleX - Create a Group'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiNewGroup: groupCreated' }
  @{ Key = 'SimpleX - Invite User To Group'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiAddMember: sentGroupInvitation' }
  @{ Key = 'SimpleX - New Incoming Call'; Rx = '^.*\bSimpleX\b.*Provider <CXXPCProvider:.*> was asked to report a new incoming call with UUID:\s*[0-9A-F-]+.*remoteHandle=<CXHandle.*type=Generic value=@\d+>.*localizedCallerName=' }
  @{ Key = 'SimpleX - New Outgoing Call'; Rx = '^.*\bSimpleX\b.*CallController\.startCall\b' }
  @{ Key = 'SimpleX - New Outgoing Call - Provider Update'; Rx = '^.*\bSimpleX\b.*Provider <CXXPCProvider:.*> was asked to report that call with UUID\s+[0-9A-F-]+\s+updated with update <CXCallUpdate' }
  @{ Key = 'SimpleX - New Outgoing Call - Provider Start'; Rx = '^.*\bSimpleX\b.*transaction: <CXTransaction.*<CXStartCallAction\b.*handle=<CXHandle.*value=.*' }
  @{ Key = 'SimpleX - Call Ended'; Rx = '^.*\bSimpleX\b.*Provider <CXXPCProvider:.*> was notified that action <CXEndCallAction\b.*> completed' }
  @{ Key = 'SimpleX - Leaked Messages in UITextView'; Rx = '^.*\bSpringBoard\b.*startURLificationForContainer <UITextView:.*text = ''(?<msg>.*?)'';' }
  @{ Key = 'SimpleX - Delete Chat'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiDeleteChat: contactDeleted' }
  @{ Key = 'SimpleX - Clear Chat'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiClearChat: chatCleared' }
  @{ Key = 'SimpleX - Leave Chat'; Rx = '^.*\bSimpleX\b.*chatSendCmd apiLeaveGroup\b' }
  @{ Key = 'SimpleX - QueueID – queues deleted'; Rx = '^.*\bSimpleX\b.*chatRecvMsg event: \* agentRcvQueuesDeleted\b' }
  @{ Key = 'SimpleX - QueueID – connections deleted'; Rx = '^.*\bSimpleX\b.*chatRecvMsg event: \* agentConnsDeleted\b' }
)

# Resolve files
if ($FolderMode) {
  if (-not (Test-Path -LiteralPath $Path)) {
    throw "Folder not found: $Path"
  }

  $items = Get-ChildItem -LiteralPath $Path -File
  if (-not $items) {
    Write-Host "No files found in folder: $Path"
    return
  }
} else {
  if (-not (Test-Path -LiteralPath $Path)) {
    throw "Input file not found: $Path"
  }

  $items = @(Get-Item -LiteralPath $Path)
}

# Collect results as objects
$results = @()
$fileCounts = @{}

foreach ($item in $items) {

  # Initialize count for this file
  $fileCounts[$item.FullName] = 0

  try {
    Get-Content -LiteralPath $item.FullName -Encoding UTF8 -ErrorAction Stop | ForEach-Object {
      $line = $_

      # Extract application (3rd token in AUL: <level> <time> <app> <message>)
      $app = 'Unknown'
      if ($line -match '^\s*\S+\s+\S+\s+(\S+)') {
        $app = $matches[1]
      }

      foreach ($p in $patternSpecs) {
        if ($line -match $p.Rx) {
          $results += [PSCustomObject]@{
            Application = $app
            Category    = $p.Key
            File        = $item.FullName
            Line        = $line
          }

          # Bump count for this file
          $fileCounts[$item.FullName]++

          break
        }
      }
    }
  }
  catch {
    Write-Warning ("Failed to process file '{0}': {1}" -f $item.FullName, $_.Exception.Message)
  }
}

if (-not $results -or -not $results.Count) {
  if ($FolderMode) {
    Write-Host "Per-file match counts:"
    $fileCounts.GetEnumerator() |
      Sort-Object Name |
      ForEach-Object {
        "{0}`t{1}" -f (Split-Path $_.Key -Leaf), $_.Value
      }
  }

  Write-Host "No matches found."
  return
}


# Group by Application
$grouped = $results | Group-Object Application | Sort-Object Name

if ($OutFile) {
  $sb = New-Object System.Text.StringBuilder

  foreach ($g in $grouped) {
    foreach ($r in $g.Group) {
      if ($IncludeCategory) {
        [void]$sb.AppendLine(("[{0}] {1}" -f $r.Category, $r.Line))
      } else {
        [void]$sb.AppendLine($r.Line)
      }
    }
    [void]$sb.AppendLine()
  }

  $sb.ToString() | Set-Content -LiteralPath $OutFile -Encoding UTF8
} else {
  foreach ($g in $grouped) {
    foreach ($r in $g.Group) {
      if ($IncludeCategory) {
        "[{0}] {1}" -f $r.Category, $r.Line
      } else {
        $r.Line
      }
    }
  }
}

if ($FolderMode) {
  Write-Host ""
  Write-Host "Per-file match counts:"
  $fileCounts.GetEnumerator() |
    Sort-Object Name |
    ForEach-Object {
      "{0}`t{1}" -f (Split-Path $_.Key -Leaf), $_.Value
    }
}