param(
  [string]$NodeId = $env:COMPUTERNAME.ToLower(),
  [string]$HubUrl = "ws://127.0.0.1:7890/ws/node",
  [string]$Token = "dev-token",
  [string]$NodeExe = "E:\\YDW\\Gemini_Project\\004\\target\\release\\omni-node.exe",
  [string]$BridgePy = "E:\\YDW\\Gemini_Project\\004\\adapters\\windows-gui-bridge\\bridge.py"
)
$ErrorActionPreference = "Stop"
$user = [System.Security.Principal.WindowsIdentity]::GetCurrent().Name
$nodeAction = New-ScheduledTaskAction -Execute $NodeExe -Argument "--node-id $NodeId --hub-url $HubUrl --token $Token --gui-pipe \\\\.\\pipe\\omni-remote-gui"
$trigger = New-ScheduledTaskTrigger -AtLogOn -User $user
$settings = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -RestartCount 999 -RestartInterval (New-TimeSpan -Minutes 1)
Register-ScheduledTask -TaskName "OmniRemoteNode" -Action $nodeAction -Trigger $trigger -Settings $settings -User $user -RunLevel Limited -Force
$bridgeAction = New-ScheduledTaskAction -Execute "python.exe" -Argument "$BridgePy --pipe \\\\.\\pipe\\omni-remote-gui"
Register-ScheduledTask -TaskName "OmniRemoteGuiBridge" -Action $bridgeAction -Trigger $trigger -Settings $settings -User $user -RunLevel Limited -Force
Write-Host "Registered Session 1+ interactive tasks OmniRemoteNode and OmniRemoteGuiBridge for $user"
