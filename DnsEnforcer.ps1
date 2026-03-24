#requires -RunAsAdministrator
param(
    [switch]$OneShot
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

$Root   = Join-Path $env:ProgramData 'DnsEnforcer'
$LogDir = Join-Path $Root 'logs'
$State  = Join-Path $Root 'state.json'
$Lock   = Join-Path $Root 'watcher.lock'
$Group  = 'DNS Enforcer'

function Ensure-Dirs {
    foreach ($p in @($Root, $LogDir)) {
        if (-not (Test-Path $p)) {
            New-Item -ItemType Directory -Path $p -Force | Out-Null
        }
    }
}

function Log($level, $msg, $data) {
    Ensure-Dirs
    $line = [ordered]@{
        ts    = (Get-Date).ToString('o')
        level = $level
        msg   = $msg
        data  = $data
    } | ConvertTo-Json -Compress -Depth 6

    $f = Join-Path $LogDir ("enforcer-{0}.log" -f (Get-Date).ToString('yyyyMMdd'))
    Add-Content -Path $f -Value $line -Encoding UTF8
}

function Is-Admin {
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $p  = New-Object Security.Principal.WindowsPrincipal($id)
    return $p.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
}

function Acquire-Lock {
    if (Test-Path $Lock) {
        try {
            $existingPid = [int](Get-Content $Lock)
            if (Get-Process -Id $existingPid -ErrorAction SilentlyContinue) {
                return $false
            }
        } catch {}
    }

    Set-Content -Path $Lock -Value $PID -Encoding ASCII
    return $true
}

function Release-Lock {
    if (Test-Path $Lock) {
        Remove-Item $Lock -Force -ErrorAction SilentlyContinue
    }
}

function Get-ActiveCtx {
    $r4 = Get-NetRoute -AddressFamily IPv4 -DestinationPrefix '0.0.0.0/0' |
        Where-Object { $_.State -eq 'Alive' } |
        Sort-Object RouteMetric, InterfaceMetric |
        Select-Object -First 1

    if (-not $r4) {
        return $null
    }

    $cfg = Get-NetIPConfiguration -InterfaceIndex $r4.InterfaceIndex -Detailed
    if (-not $cfg -or $cfg.NetAdapter.Status -ne 'Up') {
        return $null
    }

    $ipv4 = $cfg.IPv4Address | Select-Object -First 1

    $r6 = Get-NetRoute -AddressFamily IPv6 -DestinationPrefix '::/0' -ErrorAction SilentlyContinue |
        Where-Object { $_.InterfaceIndex -eq $cfg.InterfaceIndex -and $_.State -eq 'Alive' } |
        Sort-Object RouteMetric, InterfaceMetric |
        Select-Object -First 1

    $ipv6 = $cfg.IPv6Address |
        Where-Object { $_.IPAddress -notmatch '^fe80:' } |
        Select-Object -First 1

    $dns4 = @($cfg.DNSServer.ServerAddresses | Where-Object { $_ -match '^\d+\.\d+\.\d+\.\d+$' })
    $dns6 = @($cfg.DNSServer.ServerAddresses | Where-Object { $_ -match ':' })

    [pscustomobject]@{
        IfIndex   = $cfg.InterfaceIndex
        IfAlias   = $cfg.InterfaceAlias
        IPv4      = if ($ipv4) { $ipv4.IPAddress } else { $null }
        Prefix4   = if ($ipv4) { $ipv4.PrefixLength } else { $null }
        Gateway4  = $r4.NextHop
        IPv6      = if ($ipv6) { $ipv6.IPAddress } else { $null }
        Gateway6  = if ($r6) { $r6.NextHop } else { $null }
        Dns4      = $dns4
        Dns6      = $dns6
    }
}

function Reset-GroupRules {
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Ensure-BasePolicy([bool]$strictDnsEnforcement) {
    $outbound = if ($strictDnsEnforcement) { 'Block' } else { 'Allow' }
    Set-NetFirewallProfile -Profile Domain,Private,Public -DefaultOutboundAction $outbound | Out-Null
}

function Allow-Rule($name, $proto, $rport, $raddr) {
    $common = @{
        DisplayName   = $name
        Group         = $Group
        Direction     = 'Outbound'
        Action        = 'Allow'
        Protocol      = $proto
        RemoteAddress = $raddr
        Profile       = 'Any'
    }

    if ($proto -in @('TCP', 'UDP')) {
        New-NetFirewallRule @common -RemotePort $rport | Out-Null
    }
    else {
        New-NetFirewallRule @common | Out-Null
    }
}

function Block-Rule($name, $proto, $rport, $raddr) {
    $common = @{
        DisplayName   = $name
        Group         = $Group
        Direction     = 'Outbound'
        Action        = 'Block'
        Protocol      = $proto
        RemoteAddress = $raddr
        Profile       = 'Any'
    }

    if ($proto -in @('TCP', 'UDP')) {
        New-NetFirewallRule @common -RemotePort $rport | Out-Null
    }
    else {
        New-NetFirewallRule @common | Out-Null
    }
}

function Apply-Policy($ctx) {
    if (-not $ctx) {
        Log 'WARN' 'No active context; skipping' @{}
        return
    }

    $ApprovedDns4 = @(
        '185.228.168.168',
        '185.228.169.168'
    )

    $ApprovedDns6 = @(
        '2a0d:2a00:1::',
        '2a0d:2a00:2::'
    )

    $decision = Resolve-DnsMode -ctx $ctx -approved4 $ApprovedDns4 -approved6 $ApprovedDns6
    $dnsTargets = @($decision.DnsTargets | Select-Object -Unique)
    $strictMode = @('direct-approved', 'router-enforce-approved') -contains $decision.Mode

    Ensure-BasePolicy -strictDnsEnforcement $strictMode
    Reset-GroupRules

    if ($dnsTargets.Count -gt 0) {
        foreach ($dns in $dnsTargets) {
            Allow-Rule "Allow DNS UDP 53 to $dns" 'UDP' 53 $dns
            Allow-Rule "Allow DNS TCP 53 to $dns" 'TCP' 53 $dns
        }
    }

    if ($strictMode) {
        # General web access in strict mode (outbound default block).
        Allow-Rule 'Allow HTTP (TCP 80)'   'TCP' 80  'Any'
        Allow-Rule 'Allow HTTPS (TCP 443)' 'TCP' 443 'Any'
        Allow-Rule 'Allow HTTPS/QUIC transport (UDP 443)' 'UDP' 443 'Any'

        # DHCP
        Allow-Rule 'Allow DHCPv4 client (UDP 67-68)' 'UDP' '67-68' 'Any'
        Allow-Rule 'Allow DHCPv6 client (UDP 546-547)' 'UDP' '546-547' 'Any'

        # Connectivity diagnostics
        Allow-Rule 'Allow ICMPv4' 'ICMPv4' 'Any' 'Any'
        Allow-Rule 'Allow ICMPv6' 'ICMPv6' 'Any' 'Any'
    }
    else {
        # Best-effort DNS enforcement for fallback mode with outbound default allow.
        $detectedTargets = @($ctx.Dns4 + $ctx.Dns6 | Select-Object -Unique)
        $blockedTargets = @(
            $detectedTargets | Where-Object { $_ -and ($_ -notin $dnsTargets) }
        )
        foreach ($dns in $blockedTargets) {
            Block-Rule "Block DNS UDP 53 to $dns" 'UDP' 53 $dns
            Block-Rule "Block DNS TCP 53 to $dns" 'TCP' 53 $dns
        }
    }

    # Block classic DoT
    Block-Rule 'Block DoT (TCP 853)' 'TCP' 853 'Any'

    $state = [ordered]@{
        ifAlias        = $ctx.IfAlias
        ipv4           = $ctx.IPv4
        gateway4       = $ctx.Gateway4
        dnsDetected4   = $ctx.Dns4
        ipv6           = $ctx.IPv6
        gateway6       = $ctx.Gateway6
        dnsDetected6   = $ctx.Dns6
        mode           = $decision.Mode
        modeReason     = $decision.Reason
        dnsAllowed     = $dnsTargets
        applied        = (Get-Date).ToString('o')
    }

    $state | ConvertTo-Json -Depth 6 | Set-Content -Path $State -Encoding UTF8
    Log 'INFO' 'Policy applied' $state
}

function Test-IsIPv4Private($ip) {
    if ($ip -match '^10\.') { return $true }
    if ($ip -match '^192\.168\.') { return $true }
    if ($ip -match '^172\.(1[6-9]|2[0-9]|3[0-1])\.') { return $true }
    if ($ip -match '^169\.254\.') { return $true }
    return $false
}

function Test-IsIPv6Localish($ip) {
    if (-not $ip) { return $false }
    $s = $ip.ToLowerInvariant()
    return (
        $s.StartsWith('fe80:') -or   # link-local
        $s.StartsWith('fc') -or      # ULA fc00::/7
        $s.StartsWith('fd')
    )
}

function Resolve-DnsMode($ctx, $approved4, $approved6) {
    $detected4 = @($ctx.Dns4)
    $detected6 = @($ctx.Dns6)

    $hasApproved4 = @($detected4 | Where-Object { $_ -in $approved4 }).Count -gt 0
    $hasApproved6 = @($detected6 | Where-Object { $_ -in $approved6 }).Count -gt 0

    if ($hasApproved4 -or $hasApproved6) {
        return [pscustomobject]@{
            Mode       = 'direct-approved'
            DnsTargets = @($approved4 + $approved6 | Select-Object -Unique)
            Reason     = 'Detected approved CleanBrowsing resolver directly'
        }
    }

    $local4 = @(
        $detected4 | Where-Object {
            ($_ -eq $ctx.Gateway4) -or (Test-IsIPv4Private $_)
        }
    )

    $local6 = @(
        $detected6 | Where-Object {
            ($_ -eq $ctx.Gateway6) -or (Test-IsIPv6Localish $_)
        }
    )

    $all4AreLocal = ($detected4.Count -eq 0) -or ($local4.Count -eq $detected4.Count)
    $all6AreLocal = ($detected6.Count -eq 0) -or ($local6.Count -eq $detected6.Count)

    if (($local4.Count -gt 0 -or $local6.Count -gt 0) -and $all4AreLocal -and $all6AreLocal) {
        return [pscustomobject]@{
            Mode       = 'router-enforce-approved'
            DnsTargets = @($approved4 + $approved6 | Select-Object -Unique)
            Reason     = 'Detected local/gateway DNS; enforcing approved resolver targets'
        }
    }

    $detectedAny = @($detected4 + $detected6 | Select-Object -Unique)
    if ($detectedAny.Count -gt 0) {
        return [pscustomobject]@{
            Mode       = 'carrier-fallback'
            DnsTargets = $detectedAny
            Reason     = 'Detected non-approved/non-local DNS; allowing detected resolver(s) as fallback'
        }
    }

    return [pscustomobject]@{
        Mode       = 'unknown-no-dns-allow'
        DnsTargets = @()
        Reason     = 'Detected DNS is neither approved resolver nor entirely local/gateway'
    }
}

try {
    if (-not (Is-Admin)) {
        throw "Run as Administrator"
    }

    Ensure-Dirs

    if (-not $OneShot) {
        if (-not (Acquire-Lock)) {
            Log 'WARN' 'Watcher already running; exit' @{ pid = $PID }
            exit 0
        }
    }

    $ctx = Get-ActiveCtx
    Apply-Policy $ctx

    if ($OneShot) {
        Log 'INFO' 'One-shot done' @{ pid = $PID }
        exit 0
    }

    Register-ObjectEvent -InputObject ([System.Net.NetworkInformation.NetworkChange]) `
        -EventName NetworkAddressChanged `
        -SourceIdentifier 'DnsEnforcer.NetChange' `
        -Action {
            Start-Sleep -Seconds 2
            powershell -NoProfile -ExecutionPolicy Bypass -File "$using:PSCommandPath" -OneShot | Out-Null
        } | Out-Null

    while ($true) {
        Wait-Event -Timeout 300 | Out-Null
    }
}
finally {
    if (-not $OneShot) {
        Release-Lock
    }
}
