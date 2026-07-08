# Firewall.psm1
# Alle Aktionen sind auf die Firewall-Gruppe "Gameserver" beschraenkt.
# Das Modul fasst NIEMALS andere Firewall-Regeln an -> harte Sicherheitsgrenze.

$script:NamePattern = '^[A-Za-z0-9_\- ]{1,60}$'

function Test-PortList {
    param([int[]]$Ports)
    foreach ($p in $Ports) {
        if ($p -lt 1 -or $p -gt 65535) { return $false }
    }
    return $true
}

function Test-RemoteValue {
    param([string]$Remote)
    if ([string]::IsNullOrWhiteSpace($Remote) -or $Remote -eq 'Any') { return $true }
    foreach ($r in $Remote.Split(',')) {
        $r = $r.Trim()
        # IPv4 optional mit CIDR-Suffix
        if ($r -notmatch '^\d{1,3}(\.\d{1,3}){3}(/\d{1,2})?$') { return $false }
    }
    return $true
}

function ConvertTo-RemoteString {
    param($Value)
    if ($null -eq $Value) { return 'Any' }
    if ($Value -is [array]) { return ($Value -join ',') }
    return [string]$Value
}

function Get-GameserverRules {
    [CmdletBinding()]
    param([string]$Group = 'Gameserver')

    $rules = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue
    $map = [ordered]@{}

    foreach ($rule in $rules) {
        $base  = $rule.DisplayName
        $proto = $null
        if ($rule.DisplayName -match '^(.*) \((TCP|UDP)\)$') {
            $base  = $Matches[1]
            $proto = $Matches[2]
        }

        $portFilter = $rule | Get-NetFirewallPortFilter
        $addrFilter = $rule | Get-NetFirewallAddressFilter

        if (-not $map.Contains($base)) {
            $map[$base] = [ordered]@{
                name    = $base
                tcp     = @()
                udp     = @()
                remote  = 'Any'
                enabled = $true
            }
        }

        # Ports als Strings lassen: koennen Bereiche ("5000-5020") oder Keywords sein
        $ports = @($portFilter.LocalPort) | Where-Object { $_ -and $_ -ne 'Any' }

        if     ($proto -eq 'TCP') { $map[$base].tcp = $ports }
        elseif ($proto -eq 'UDP') { $map[$base].udp = $ports }

        $map[$base].remote  = ConvertTo-RemoteString $addrFilter.RemoteAddress
        # aktiv nur, wenn ALLE Teilregeln (TCP/UDP) aktiv sind
        $map[$base].enabled = $map[$base].enabled -and ($rule.Enabled -eq 'True')
    }

    return @($map.Values | ForEach-Object { [pscustomobject]$_ })
}

function Remove-RuleByDisplayName {
    param([string]$DisplayName, [string]$Group)
    # -Group und -DisplayName sind in Get-NetFirewallRule verschiedene Parameter-Sets
    # -> erst nach Gruppe filtern, dann nach DisplayName.
    Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
        Where-Object DisplayName -EQ $DisplayName |
        Remove-NetFirewallRule -ErrorAction SilentlyContinue
}

function Add-GameserverRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [int[]]$Tcp = @(),
        [int[]]$Udp = @(),
        [string]$Remote = 'Any',
        [string]$Group = 'Gameserver'
    )

    if ($Name -notmatch $script:NamePattern) { throw "Ungueltiger Name (erlaubt: Buchstaben, Zahlen, _ - Leerzeichen, max. 60)." }
    if (-not (Test-PortList $Tcp)) { throw "Ungueltiger TCP-Port (erlaubt 1-65535)." }
    if (-not (Test-PortList $Udp)) { throw "Ungueltiger UDP-Port (erlaubt 1-65535)." }
    if (($Tcp.Count + $Udp.Count) -eq 0) { throw "Mindestens ein Port (TCP oder UDP) noetig." }
    if (-not (Test-RemoteValue $Remote)) { throw "Ungueltige Quelle (IPv4/CIDR, kommagetrennt, oder 'Any')." }

    $remoteVal = if ([string]::IsNullOrWhiteSpace($Remote)) { 'Any' } else { $Remote }
    $remoteArr = $remoteVal.Split(',') | ForEach-Object { $_.Trim() }
    $created = @()

    # TCP
    Remove-RuleByDisplayName "$Name (TCP)" $Group
    if ($Tcp.Count -gt 0) {
        New-NetFirewallRule -DisplayName "$Name (TCP)" -Group $Group -Direction Inbound `
            -Protocol TCP -LocalPort $Tcp -RemoteAddress $remoteArr -Action Allow -ErrorAction Stop | Out-Null
        $created += "$Name (TCP)"
    }

    # UDP
    Remove-RuleByDisplayName "$Name (UDP)" $Group
    if ($Udp.Count -gt 0) {
        New-NetFirewallRule -DisplayName "$Name (UDP)" -Group $Group -Direction Inbound `
            -Protocol UDP -LocalPort $Udp -RemoteAddress $remoteArr -Action Allow -ErrorAction Stop | Out-Null
        $created += "$Name (UDP)"
    }

    return $created
}

function Remove-GameserverRule {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [string]$Group = 'Gameserver'
    )

    if ($Name -notmatch $script:NamePattern) { throw "Ungueltiger Name." }

    $removed = $false
    foreach ($proto in 'TCP', 'UDP') {
        $rule = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
            Where-Object DisplayName -EQ "$Name ($proto)"
        if ($rule) { $rule | Remove-NetFirewallRule; $removed = $true }
    }
    if (-not $removed) { throw "Regel '$Name' nicht gefunden." }
}

function Get-OpenPortRules {
    # Alle aktiven eingehenden Allow-Regeln mit KONKRETEN numerischen Ports
    # (Einzelport oder Bereich). Keyword-Ports (RPC, Teredo, ...) und "Any"
    # werden ausgeblendet -> die hunderten Windows-Standardregeln fallen raus.
    #
    # Performance: Bei ~800 Regeln waere ein Get-NetFirewallPortFilter pro Regel
    # viel zu langsam. Daher 3 Bulk-Abfragen und Verknuepfung ueber
    # PortFilter.InstanceID == Rule.Name.
    # Windows-Standardregeln haben eine Gruppe im Format "@FirewallAPI.dll,-NNNN".
    # Ohne -IncludeSystem werden diese ausgeblendet -> nur ad-hoc/manuelle Regeln.
    [CmdletBinding()]
    param(
        [string]$Group = 'Gameserver',
        [switch]$IncludeSystem
    )

    $rules = Get-NetFirewallRule -Direction Inbound -Action Allow -Enabled True -ErrorAction SilentlyContinue

    $portByRule = @{}
    foreach ($p in (Get-NetFirewallPortFilter -ErrorAction SilentlyContinue)) { $portByRule[$p.InstanceID] = $p }
    $addrByRule = @{}
    foreach ($a in (Get-NetFirewallAddressFilter -ErrorAction SilentlyContinue)) { $addrByRule[$a.InstanceID] = $a }

    $result = @()
    foreach ($rule in $rules) {
        if (-not $IncludeSystem -and $rule.Group -like '@*') { continue }

        $pf = $portByRule[$rule.Name]
        if (-not $pf -or $pf.Protocol -notin @('TCP', 'UDP')) { continue }

        $ports = @($pf.LocalPort) | Where-Object { $_ -and $_ -match '^\d+(-\d+)?$' }
        if ($ports.Count -eq 0) { continue }

        $af = $addrByRule[$rule.Name]
        $remote = if ($af) { ConvertTo-RemoteString $af.RemoteAddress } else { 'Any' }

        $result += [pscustomobject]@{
            displayName = $rule.DisplayName
            ruleName    = $rule.Name              # interner eindeutiger Bezeichner (fuer Adopt)
            group       = [string]$rule.Group
            protocol    = $pf.Protocol
            ports       = @($ports)
            remote      = $remote
            managed     = ($rule.Group -eq $Group)
        }
    }
    return $result
}

function Get-PortConflicts {
    # Findet Regeln AUSSERHALB der verwalteten Gruppe, die einen der Ports schon freigeben.
    [CmdletBinding()]
    param([int[]]$Tcp = @(), [int[]]$Udp = @(), [string]$Group = 'Gameserver')

    $tcpStr = @($Tcp | ForEach-Object { [string]$_ })
    $udpStr = @($Udp | ForEach-Object { [string]$_ })

    $conflicts = @()
    foreach ($r in (Get-OpenPortRules -Group $Group)) {
        if ($r.managed) { continue }
        $check = if ($r.protocol -eq 'TCP') { $tcpStr } else { $udpStr }
        # Vergleich als String (Ports koennen Bereiche sein); Best-Effort-Warnung.
        $hit = @($r.ports | Where-Object { $check -contains $_ })
        if ($hit.Count -gt 0) {
            $conflicts += [pscustomobject]@{
                displayName = $r.displayName
                protocol    = $r.protocol
                ports       = $hit
            }
        }
    }
    return $conflicts
}

function Add-ExistingRuleToGroup {
    # Uebernimmt eine bestehende Regel in die verwaltete Gruppe:
    # legt sie im Namensschema "<Name> (TCP|UDP)" neu an und entfernt das Original.
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$RuleName,
        [string]$Group = 'Gameserver'
    )

    $rule = Get-NetFirewallRule -Name $RuleName -ErrorAction SilentlyContinue
    if (-not $rule) { throw "Regel nicht gefunden." }
    if ($rule.Group -eq $Group) { throw "Regel wird bereits verwaltet." }

    $pf = $rule | Get-NetFirewallPortFilter
    if ($pf.Protocol -notin @('TCP', 'UDP')) { throw "Nur TCP/UDP-Regeln koennen uebernommen werden." }
    # Ports als Strings (Einzelport oder Bereich); Keyword-Ports werden abgelehnt.
    $ports = @($pf.LocalPort) | Where-Object { $_ -and $_ -match '^\d+(-\d+)?$' }
    if ($ports.Count -eq 0) { throw "Regel hat keine konkreten numerischen Ports (Keyword-/Any-Ports koennen nicht uebernommen werden)." }

    $af = $rule | Get-NetFirewallAddressFilter
    $remoteArr = @($af.RemoteAddress)   # 'Any' oder Liste, direkt fuer New-NetFirewallRule

    $base = $rule.DisplayName
    if ($base -match '^(.*) \((TCP|UDP)\)$') { $base = $Matches[1] }
    if ($base -notmatch $script:NamePattern) { throw "Name '$base' enthaelt unzulaessige Zeichen fuer die Uebernahme." }

    $newName = "$base ($($pf.Protocol))"
    $exists = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue | Where-Object DisplayName -EQ $newName
    if ($exists) { throw "Im verwalteten Bereich existiert bereits '$newName'." }

    # Direkt neu anlegen (unterstuetzt Port-Bereiche, umgeht die Int-Validierung von Add-GameserverRule)
    New-NetFirewallRule -DisplayName $newName -Group $Group -Direction Inbound `
        -Protocol $pf.Protocol -LocalPort $ports -RemoteAddress $remoteArr -Action Allow -ErrorAction Stop | Out-Null
    # Original eindeutig per interner ID entfernen (nicht per DisplayName -> keine Verwechslung)
    Remove-NetFirewallRule -Name $rule.Name -ErrorAction Stop

    return $newName
}

function Set-GameserverRuleEnabled {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Name,
        [Parameter(Mandatory)][bool]$Enabled,
        [string]$Group = 'Gameserver'
    )
    if ($Name -notmatch $script:NamePattern) { throw "Ungueltiger Name." }

    $found = $false
    foreach ($proto in 'TCP', 'UDP') {
        $rule = Get-NetFirewallRule -Group $Group -ErrorAction SilentlyContinue |
            Where-Object DisplayName -EQ "$Name ($proto)"
        if ($rule) {
            if ($Enabled) { $rule | Enable-NetFirewallRule } else { $rule | Disable-NetFirewallRule }
            $found = $true
        }
    }
    if (-not $found) { throw "Regel '$Name' nicht gefunden." }
}

function Get-DuplicateRules {
    # Findet Regeln, die denselben Port + Protokoll + Quelle mehrfach freigeben.
    # System-Regeln (@FirewallAPI...) werden ohne -IncludeSystem ignoriert.
    [CmdletBinding()]
    param([string]$Group = 'Gameserver', [switch]$IncludeSystem)

    $open = Get-OpenPortRules -Group $Group -IncludeSystem:$IncludeSystem
    $buckets = @{}
    foreach ($r in $open) {
        $key = '{0}|{1}|{2}' -f $r.protocol, ((@($r.ports) | Sort-Object) -join ','), $r.remote
        if (-not $buckets.ContainsKey($key)) { $buckets[$key] = @() }
        $buckets[$key] += $r
    }

    $dups = @()
    foreach ($k in $buckets.Keys) {
        $rules = @($buckets[$k])
        if ($rules.Count -lt 2) { continue }

        # Behalten: bevorzugt eine bereits verwaltete Regel, sonst die erste
        $keep = @($rules | Where-Object managed | Select-Object -First 1)
        if ($keep.Count -eq 0) { $keep = $rules[0] } else { $keep = $keep[0] }
        $remove = @($rules | Where-Object { $_.ruleName -ne $keep.ruleName })

        $dups += [pscustomobject]@{
            protocol = $rules[0].protocol
            ports    = $rules[0].ports
            remote   = $rules[0].remote
            keep     = $keep.displayName
            count    = $rules.Count
            remove   = @($remove | ForEach-Object { [pscustomobject]@{ ruleName = $_.ruleName; displayName = $_.displayName } })
        }
    }
    return $dups
}

function Invoke-DuplicateCleanup {
    # Entfernt pro Duplikat-Gruppe alle bis auf eine Regel. Gibt die entfernten Namen zurueck.
    [CmdletBinding()]
    param([string]$Group = 'Gameserver', [switch]$IncludeSystem)

    $removed = @()
    foreach ($d in (Get-DuplicateRules -Group $Group -IncludeSystem:$IncludeSystem)) {
        foreach ($r in $d.remove) {
            Remove-NetFirewallRule -Name $r.ruleName -ErrorAction SilentlyContinue
            $removed += $r.displayName
        }
    }
    return $removed
}

function Get-PortListenStatus {
    # Welche Ports lauschen aktuell tatsaechlich (unabhaengig von der Firewall)?
    [CmdletBinding()]
    param()
    $tcp = @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty LocalPort)
    $udp = @(Get-NetUDPEndpoint -ErrorAction SilentlyContinue |
        Select-Object -ExpandProperty LocalPort)
    return [pscustomobject]@{
        tcp = @($tcp | Sort-Object -Unique)
        udp = @($udp | Sort-Object -Unique)
    }
}

Export-ModuleMember -Function Get-GameserverRules, Add-GameserverRule, Remove-GameserverRule, `
    Get-OpenPortRules, Get-PortConflicts, Add-ExistingRuleToGroup, `
    Set-GameserverRuleEnabled, Get-DuplicateRules, Invoke-DuplicateCleanup, Get-PortListenStatus
