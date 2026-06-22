<#
.SYNOPSIS
    One-time setup: registers a Scheduled Task that fires Write-LogonAudit.ps1
    on every Logon (4624), Logoff (4634), Disconnect (24), and Reconnect
    (25) event, across both the Security log and the RDS session log.

.DESCRIPTION
    Run this ONCE, as Administrator, on the server you want to monitor.
    It builds the event-subscription trigger via the underlying CIM task
    classes, because the New-ScheduledTaskTrigger cmdlet has no built-in
    "on event" trigger type. A single Query List with two <Query> blocks
    (one per log) covers all four event IDs in one task - the same
    XML query syntax used by an Event Viewer Custom View.

    Also enables the TerminalServices-LocalSessionManager/Operational log
    if it isn't already - it's one of the "Applications and Services
    Logs" that can be left disabled on some builds, and Disconnect/
    Reconnect tracking silently produces nothing if it is.

    The task runs as SYSTEM (no logged-on account needed, and a regular
    user cannot stop or tamper with it without admin rights).

    -MultipleInstances IgnoreNew means if a second event fires while the
    script is still running from a previous one, the second firing is
    skipped rather than queued - this is safe specifically because
    Write-LogonAudit.ps1 always processes every event newer than the last
    one it logged, not just the single event that triggered it, so nothing
    is lost; it just gets picked up on the next firing.
#>

#Requires -RunAsAdministrator

$TaskName   = 'LogonAudit-SessionLifecycle'
$ScriptPath = 'C:\Scripts\Write-LogonAudit.ps1'
$TsLsmLog   = 'Microsoft-Windows-TerminalServices-LocalSessionManager/Operational'

if (-not (Test-Path $ScriptPath)) {
    throw "Write-LogonAudit.ps1 not found at $ScriptPath - copy it there first (or edit `$ScriptPath above to match where you placed it)."
}

# Make sure the RDS session log is actually collecting events - harmless
# to run even if it's already enabled.
wevtutil set-log $TsLsmLog /enabled:true 2>$null

# Remove any previous registration of this task (including the old
# logon-only task name, if this server was set up before) so re-running
# this setup script is safe and idempotent.
Unregister-ScheduledTask -TaskName $TaskName -Confirm:$false -ErrorAction SilentlyContinue
Unregister-ScheduledTask -TaskName 'LogonAudit-OnEvent4624' -Confirm:$false -ErrorAction SilentlyContinue

$EventQuery = @"
<QueryList>
  <Query Id="0" Path="Security">
    <Select Path="Security">*[System[(EventID=4624 or EventID=4634)]]</Select>
  </Query>
  <Query Id="1" Path="$TsLsmLog">
    <Select Path="$TsLsmLog">*[System[(EventID=24 or EventID=25)]]</Select>
  </Query>
</QueryList>
"@

$Action    = New-ScheduledTaskAction -Execute 'powershell.exe' `
                -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$ScriptPath`""

$TriggerClass = Get-CimClass -ClassName MSFT_TaskEventTrigger -Namespace 'Root/Microsoft/Windows/TaskScheduler'
$Trigger      = New-CimInstance -CimClass $TriggerClass -ClientOnly -Property @{
    Subscription = $EventQuery
    Enabled      = $true
}

$Principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$Settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 5)

Register-ScheduledTask -TaskName $TaskName -Action $Action -Trigger $Trigger -Principal $Principal -Settings $Settings `
    -Description 'Logs Logon (4624), Logoff (4634), Disconnect (24), Reconnect (25) to C:\Logs\LogonAudit.log' | Out-Null

Write-Host "Scheduled task '$TaskName' registered. It will fire on Logon, Logoff, Disconnect, and Reconnect." -ForegroundColor Green
Write-Host "Verify Security auditing is enabled with:  auditpol /get /subcategory:`"Logon`"" -ForegroundColor Yellow
Write-Host "Confirm the RDS session log is enabled with:  wevtutil gl `"$TsLsmLog`"" -ForegroundColor Yellow
Write-Host "Test it by RDP-ing in, disconnecting (don't sign out), reconnecting, then signing out - then check C:\Logs\LogonAudit.log for all four lines." -ForegroundColor Yellow
