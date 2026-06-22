<#
.SYNOPSIS
    Tracks the full interactive session lifecycle - Logon, Disconnect,
    Reconnect, and Logoff - in one chronological text log.

.DESCRIPTION
    Each lifecycle stage is read from exactly one authoritative event
    source, so nothing gets double-logged across two different logs
    describing the same moment:

        Logon      - Security log, Event 4624 (as before)
        Logoff     - Security log, Event 4634 - a real, explicit Sign Out
                     only. Filtered the same way as logons (skips the
                     DWM/UMFD session-plumbing accounts, SYSTEM/service
                     principals, and non-interactive logon types).
        Disconnect - Microsoft-Windows-TerminalServices-LocalSessionManager
                     /Operational, Event 24. Fires when an RDP session is
                     left running in the background (window closed,
                     network drop) WITHOUT signing out - this is the case
                     that never produces a 4634, since the session is
                     still alive on the server.
        Reconnect  - same TS-LSM log, Event 25. Fires when a client
                     reattaches to that still-running disconnected session.

    Run via the Scheduled Task set up by Register-LogonAuditTask.ps1,
    which triggers on all four event IDs across both logs.

    Log line format (tab-separated):
        Timestamp  Action  User  Type  Workstation=..  SourceIP=..
    Disconnect/Reconnect rows leave Workstation/SourceIP blank - the RDS
    session log does not carry those fields the way 4624 does.

    MONTHLY ROTATION: rather than one ever-growing file, each line is
    written to C:\Logs\LogonAudit-MM-yyyy.log based on that EVENT's own
    timestamp (not "now") - e.g. everything from June 2026 lands in
    LogonAudit-06-2026.log, July in LogonAudit-07-2026.log, and so on. A
    new file appears automatically the first time an event from a new
    month is logged; nothing needs to be scheduled separately to create
    it. Using the event's own timestamp (rather than the time the script
    happens to run) means a small backlog processed just after midnight
    on the 1st still lands in the correct prior month's file instead of
    bleeding into the new one.

    PREREQUISITES:
      - "Audit Logon Events" Success auditing enabled (for 4624/4634):
            auditpol /set /subcategory:"Logon" /success:enable
      - The TS-LSM Operational log enabled (Register-LogonAuditTask.ps1
        does this for you, but to check manually):
            wevtutil gl "Microsoft-Windows-TerminalServices-LocalSessionManager/Operational"
#>

# ---- EDIT THESE PATHS IF NEEDED ----
$LogDir       = 'C:\Logs'
$LogPrefix    = 'LogonAudit'                              # files are named <LogPrefix>-MM-yyyy.log
$StateFile    = 'C:\Logs\LogonAudit.state.json'
$LegacyMarker = 'C:\Logs\LogonAudit.lastid'                # only used once, to migrate from the earlier (single-file) version of this script
# -------------------------------------

if (-not (Test-Path $LogDir)) { New-Item -Path $LogDir -ItemType Directory -Force | Out-Null }

function Get-MonthlyLogPath {
    param([datetime]$Date)
    Join-Path $LogDir ("{0}-{1:MM-yyyy}.log" -f $LogPrefix, $Date)
}

$LogonTypeMap = @{
    2  = 'Interactive (console)'
    7  = 'Unlock'
    10 = 'RemoteInteractive (RDP)'
    11 = 'CachedInteractive'
}

# ---- load persisted state (last RecordId seen per log, + dedupe key) ----
$state = @{ SecurityId = 0; TsLsmId = 0; LastKey = '' }
if (Test-Path $StateFile) {
    try {
        $loaded = Get-Content $StateFile -Raw | ConvertFrom-Json
        $state.SecurityId = [int64]$loaded.SecurityId
        $state.TsLsmId    = [int64]$loaded.TsLsmId
        $state.LastKey    = [string]$loaded.LastKey
    } catch { }
}
elseif (Test-Path $LegacyMarker) {
    # One-time migration from the earlier (logon-only) version of this
    # script, so upgrading doesn't re-log every historical logon as if it
    # were new.
    $raw = @(Get-Content $LegacyMarker -ErrorAction SilentlyContinue)
    if ($raw.Count -ge 1 -and $raw[0] -match '^\d+$') { $state.SecurityId = [int64]$raw[0] }
    if ($raw.Count -ge 2) { $state.LastKey = $raw[1] }
}

$rows = New-Object System.Collections.Generic.List[object]

# ---- Logon (4624) + Logoff (4634) - Security log ----
$secEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Security'; Id = 4624, 4634 } -MaxEvents 500 -ErrorAction SilentlyContinue |
               Where-Object { $_.RecordId -gt $state.SecurityId })

foreach ($evt in $secEvents) {
    $xml  = [xml]$evt.ToXml()
    $data = @{}
    foreach ($n in $xml.Event.EventData.Data) { $data[$n.Name] = $n.'#text' }

    $logonType = 0
    [void][int]::TryParse($data['LogonType'], [ref]$logonType)
    if (-not $LogonTypeMap.ContainsKey($logonType)) { continue }

    $user = $data['TargetUserName']
    if ($user -match '\$$' -or
        $user -in @('ANONYMOUS LOGON', 'SYSTEM', 'LOCAL SERVICE', 'NETWORK SERVICE') -or
        $user -match '^(DWM|UMFD)-\d+$') { continue }

    $rows.Add([ordered]@{
        Time        = $evt.TimeCreated
        Action      = if ($evt.Id -eq 4624) { 'Logon' } else { 'Logoff' }
        User        = "$($data['TargetDomainName'])\$user"
        Type        = $LogonTypeMap[$logonType]
        Workstation = $data['WorkstationName']
        SourceIP    = $data['IpAddress']
    })
}
if ($secEvents.Count -gt 0) { $state.SecurityId = ($secEvents | Sort-Object RecordId | Select-Object -Last 1).RecordId }

# ---- Disconnect (24) + Reconnect (25) - RDS session log ----
$tsEvents = @()
try {
    $tsEvents = @(Get-WinEvent -FilterHashtable @{ LogName = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'; Id = 24, 25 } -MaxEvents 500 -ErrorAction Stop |
                  Where-Object { $_.RecordId -gt $state.TsLsmId })
} catch { }

foreach ($evt in $tsEvents) {
    $xml  = [xml]$evt.ToXml()
    $data = @{}
    foreach ($n in $xml.Event.EventData.Data) { $data[$n.Name] = $n.'#text' }

    $user = $data['User']
    if (-not $user) { continue }

    $rows.Add([ordered]@{
        Time        = $evt.TimeCreated
        Action      = if ($evt.Id -eq 24) { 'Disconnect' } else { 'Reconnect' }
        User        = $user
        Type        = 'RemoteInteractive (RDP)'
        Workstation = ''
        SourceIP    = ''
    })
}
if ($tsEvents.Count -gt 0) { $state.TsLsmId = ($tsEvents | Sort-Object RecordId | Select-Object -Last 1).RecordId }

if ($rows.Count -gt 0) {
    # Written in true chronological order regardless of which log an
    # event came from, so Logon/Disconnect/Reconnect/Logoff read as one
    # timeline rather than batched by source.
    $lastKey = $state.LastKey
    foreach ($r in ($rows | Sort-Object Time)) {
        $timeStr = $r.Time.ToString('yyyy-MM-dd HH:mm:ss')

        # Collapses the duplicate event Windows itself generates for one
        # physical logon/logoff when UAC is on (a linked full-token +
        # filtered-token pair, same user/action/time, different LogonId).
        $key = "$($r.Action)|$($r.User)|$($r.Type)|$($r.Workstation)|$($r.SourceIP)|$timeStr"
        if ($key -eq $lastKey) { continue }
        $lastKey = $key

        # Routed by the EVENT's own month, not the current month - so a
        # late-30th/31st backlog processed just after midnight still lands
        # in the correct prior month's file.
        $targetLogFile = Get-MonthlyLogPath -Date $r.Time
        $line = "$timeStr`t$($r.Action)`t$($r.User)`t$($r.Type)`tWorkstation=$($r.Workstation)`tSourceIP=$($r.SourceIP)"
        Add-Content -Path $targetLogFile -Value $line
    }
    $state.LastKey = $lastKey
}

($state | ConvertTo-Json -Compress) | Set-Content -Path $StateFile
