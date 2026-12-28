# Independent dead-man switch for live tunnel tests. A SYSTEM scheduled task that
# does not depend on quietvpn, this shell or the remote session.
#   failsafe.ps1 Arm [-Minutes 6] [-Peer ADDRESS] [-PeerPort 22]
#   failsafe.ps1 Disarm
# The task starts at once and counts the minutes on a stopwatch, so a step of the
# Windows clock cannot bring it forward or put it off. It also starts over if the
# PC restarts while armed.
# Firing kills quietvpn, which removes its adapter, routes and DNS, and removes
# the kill switch filters. If the internet, or a peer that answered at arm time,
# is still unreachable, it reboots.
param(
    [Parameter(Mandatory)][ValidateSet('Arm', 'Disarm', 'Wait', 'Fire')][string]$Action,
    [ValidateRange(2, 120)][int]$Minutes = 6,
    # A machine that must stay reachable, such as the one you administer this PC from.
    [string]$Peer = '',
    [int]$PeerPort = 22,
    [switch]$CheckPeer
)
$ErrorActionPreference = 'Continue'
$task = 'quietvpn-failsafe'
$log = Join-Path $env:ProgramData 'quietvpn-failsafe.log'

function Test-Tcp($address, $port) {
    $client = New-Object Net.Sockets.TcpClient
    try { $client.ConnectAsync($address, $port).Wait(4000) -and $client.Connected }
    catch { $false }
    finally { $client.Close() }
}
function Test-Network {
    $internet = (Test-Tcp '1.1.1.1' 443) -or (Test-Tcp '8.8.8.8' 443)
    $internet -and (-not $CheckPeer -or (Test-Tcp $Peer $PeerPort))
}
function Write-Log($text) { "$(Get-Date -Format o) $text" | Add-Content $log }

# The same fixed keys as src/killswitch.rs. Nothing else is touched.
function Remove-KillSwitch {
    Add-Type -Namespace QuietVpn -Name Wfp -MemberDefinition @'
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineOpen0(IntPtr server, uint authn, IntPtr identity, IntPtr session, out IntPtr engine);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmEngineClose0(IntPtr engine);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmFilterDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmSubLayerDeleteByKey0(IntPtr engine, ref Guid key);
[DllImport("fwpuclnt.dll")] public static extern uint FwpmProviderDeleteByKey0(IntPtr engine, ref Guid key);
'@
    $engine = [IntPtr]::Zero
    $code = [QuietVpn.Wfp]::FwpmEngineOpen0([IntPtr]::Zero, 10, [IntPtr]::Zero, [IntPtr]::Zero, [ref]$engine)
    if ($code -ne 0) { Write-Log ('cannot open the filter engine: 0x{0:x}' -f $code); return }
    $removed = 0
    foreach ($slot in 0..511) {
        $key = [Guid]('3c9e2a10-7b41-4f0a-9d2e-{0:x12}' -f $slot)
        if ([QuietVpn.Wfp]::FwpmFilterDeleteByKey0($engine, [ref]$key) -eq 0) { $removed++ }
    }
    $sublayer = [Guid]'2b7d91e4-0c5f-4a36-8e19-f3a2c4b6d801'
    $code = [QuietVpn.Wfp]::FwpmSubLayerDeleteByKey0($engine, [ref]$sublayer)
    $provider = [Guid]'9a4e6c21-5d83-4b7a-b1f4-2c6e8d0a3f57'
    $null = [QuietVpn.Wfp]::FwpmProviderDeleteByKey0($engine, [ref]$provider)
    $null = [QuietVpn.Wfp]::FwpmEngineClose0($engine)
    Write-Log ('kill switch: removed {0} filters, sublayer result 0x{1:x}' -f $removed, $code)
}

function Invoke-Fire {
    Write-Log 'fired'
    # Not again after the reboot this may end in.
    Disable-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue | Out-Null
    Get-Process quietvpn -ErrorAction SilentlyContinue | ForEach-Object {
        Write-Log "killing quietvpn pid $($_.Id)"
        Stop-Process -Id $_.Id -Force
    }
    Start-Sleep 5
    Remove-KillSwitch
    if (Get-NetAdapter -Name 'quietvpn' -ErrorAction SilentlyContinue) {
        Write-Log 'adapter still present; disabling it'
        Disable-NetAdapter -Name 'quietvpn' -Confirm:$false
    }
    foreach ($try in 1..4) {
        Start-Sleep 10
        if (Test-Network) { Write-Log 'network OK'; return }
    }
    Write-Log 'network still broken; rebooting'
    shutdown.exe /r /f /t 5
}

switch ($Action) {
    'Arm' {
        $arguments = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`" Wait -Minutes $Minutes"
        if ($Peer) {
            $arguments += " -Peer $Peer -PeerPort $PeerPort"
            if (Test-Tcp $Peer $PeerPort) { $arguments += ' -CheckPeer' }
            else { Write-Warning "$Peer`:$PeerPort does not answer; the fail-safe will check the internet only" }
        }
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Register-ScheduledTask -TaskName $task -Force -ErrorAction Stop `
            -Action (New-ScheduledTaskAction -Execute 'powershell.exe' -Argument $arguments) `
            -Trigger (New-ScheduledTaskTrigger -AtStartup) `
            -Principal (New-ScheduledTaskPrincipal -UserId 'SYSTEM' -RunLevel Highest) `
            -Settings (New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries) |
            Out-Null
        Start-ScheduledTask -TaskName $task -ErrorAction Stop
        Start-Sleep 2
        if ((Get-ScheduledTask -TaskName $task).State -ne 'Running') { throw 'the fail-safe did not start' }
        "Armed: fires in $Minutes minutes"
    }
    'Disarm' {
        Stop-ScheduledTask -TaskName $task -ErrorAction SilentlyContinue
        Unregister-ScheduledTask -TaskName $task -Confirm:$false -ErrorAction Stop
        'Disarmed'
    }
    'Wait' {
        $elapsed = [Diagnostics.Stopwatch]::StartNew()
        while ($elapsed.Elapsed.TotalMinutes -lt $Minutes) { Start-Sleep 5 }
        Invoke-Fire
    }
    'Fire' { Invoke-Fire }
}
