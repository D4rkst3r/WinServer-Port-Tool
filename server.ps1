# server.ps1 - Gameserver Port Manager (Pode Web-Dashboard)
# Startet einen lokalen Webserver, der Firewall-Regeln der Gruppe "Gameserver" verwaltet.
# Erfordert Admin-Rechte (Firewall-Cmdlets) und PowerShell 7+ (pwsh).

# --- AUTO-ADMIN ---
if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process pwsh.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

$root = $PSScriptRoot
if (-not (Test-Path "$root/logs")) { New-Item -ItemType Directory "$root/logs" | Out-Null }

Import-Module Pode -ErrorAction Stop

# $root in den Pode-Server-Scope bringen: Start-PodeServer laeuft in eigenem Runspace,
# aeussere Variablen sind dort nicht sichtbar. Env-Var wird zuverlaessig vererbt.
$env:PORTMGR_ROOT = $root

Start-PodeServer {
    $root = $env:PORTMGR_ROOT

    $settings = Get-Content "$root/config/settings.json" -Raw | ConvertFrom-Json

    # Module in alle Route-Runspaces laden
    Import-PodeModule -Path "$root/modules/Firewall.psm1"
    Import-PodeModule -Path "$root/modules/Auth.psm1"

    # Geteilter State (Routes laufen in eigenen Runspaces)
    Set-PodeState -Name 'root'      -Value $root                     | Out-Null
    Set-PodeState -Name 'group'     -Value $settings.firewallGroup   | Out-Null
    Set-PodeState -Name 'whitelist' -Value @($settings.ipWhitelist)  | Out-Null

    Add-PodeEndpoint -Address $settings.bindAddress -Port $settings.port -Protocol Http
    Enable-PodeSessionMiddleware -Duration ($settings.sessionTimeoutMinutes * 60) -Extend

    Write-Host ("Port Manager laeuft auf http://{0}:{1}" -f $settings.bindAddress, $settings.port) -ForegroundColor Green

    # --- 1. IP-Whitelist (laeuft zuerst) ---
    Add-PodeMiddleware -Name 'IPWhitelist' -ScriptBlock {
        $wl = Get-PodeState -Name 'whitelist'
        $ip = $WebEvent.Request.RemoteEndPoint.Address.ToString()
        if ($ip -eq '::1') { $ip = '127.0.0.1' }
        if ($ip -like '::ffff:*') { $ip = $ip.Substring(7) }

        if ($wl -notcontains 'Any' -and $wl -notcontains $ip) {
            Set-PodeResponseStatus -Code 403
            Write-PodeJsonResponse -Value @{ error = 'Zugriff verweigert (IP nicht in Whitelist).' }
            return $false
        }
        return $true
    }

    # --- 2. Auth-Gate fuer /api/* (ausser Login) ---
    Add-PodeMiddleware -Name 'AuthGate' -ScriptBlock {
        $path = $WebEvent.Path
        if ($path -like '/api/*' -and $path -ne '/api/login') {
            if (-not $WebEvent.Session.Data.user) {
                Set-PodeResponseStatus -Code 401
                Write-PodeJsonResponse -Value @{ error = 'Nicht angemeldet.' }
                return $false
            }
        }
        return $true
    }

    # --- Statisches Frontend ---
    Add-PodeStaticRoute -Path '/' -Source "$root/www" -Defaults @('index.html')

    # --- Login ---
    Add-PodeRoute -Method Post -Path '/api/login' -ScriptBlock {
        $root = Get-PodeState -Name 'root'
        $username = [string]$WebEvent.Data.username
        $password = [string]$WebEvent.Data.password

        $users = (Get-Content "$root/config/users.json" -Raw | ConvertFrom-Json).users
        $u = $users | Where-Object { $_.username -eq $username } | Select-Object -First 1

        if ($u -and (Test-PasswordHash -Password $password -Stored $u.hash)) {
            $WebEvent.Session.Data.user = $username
            Write-AuditLog -Root $root -User $username -Action 'login' -Detail 'ok'
            Write-PodeJsonResponse -Value @{ ok = $true; user = $username }
        }
        else {
            Start-Sleep -Milliseconds 400
            Write-AuditLog -Root $root -User $username -Action 'login' -Detail 'FEHLGESCHLAGEN'
            Set-PodeResponseStatus -Code 401
            Write-PodeJsonResponse -Value @{ error = 'Benutzername oder Passwort falsch.' }
        }
    }

    # --- Logout ---
    Add-PodeRoute -Method Post -Path '/api/logout' -ScriptBlock {
        $WebEvent.Session.Data.user = $null
        Write-PodeJsonResponse -Value @{ ok = $true }
    }

    # --- Aktueller User ---
    Add-PodeRoute -Method Get -Path '/api/me' -ScriptBlock {
        Write-PodeJsonResponse -Value @{ user = $WebEvent.Session.Data.user }
    }

    # --- Regeln auflisten ---
    Add-PodeRoute -Method Get -Path '/api/rules' -ScriptBlock {
        $group = Get-PodeState -Name 'group'
        $rules = Get-GameserverRules -Group $group
        Write-PodeJsonResponse -Value @{ rules = @($rules) }
    }

    # --- Bereits offene Ports (auch ausserhalb der verwalteten Gruppe) ---
    Add-PodeRoute -Method Get -Path '/api/open-ports' -ScriptBlock {
        $group = Get-PodeState -Name 'group'
        $includeSystem = ($WebEvent.Query['system'] -eq '1')
        $open = Get-OpenPortRules -Group $group -IncludeSystem:$includeSystem
        Write-PodeJsonResponse -Value @{ ports = @($open) }
    }

    # --- Regel anlegen/aktualisieren ---
    Add-PodeRoute -Method Post -Path '/api/rules' -ScriptBlock {
        $root  = Get-PodeState -Name 'root'
        $group = Get-PodeState -Name 'group'
        $b = $WebEvent.Data
        try {
            $tcp = @(); if ($b.tcp) { $tcp = @($b.tcp | ForEach-Object { [int]$_ }) }
            $udp = @(); if ($b.udp) { $udp = @($b.udp | ForEach-Object { [int]$_ }) }
            $remote = if ($b.remote) { [string]$b.remote } else { 'Any' }
            $force  = [bool]$b.force

            # Duplikat-Pruefung: warnen, wenn ein Port ausserhalb der Gruppe schon offen ist
            if (-not $force) {
                $conflicts = @(Get-PortConflicts -Tcp $tcp -Udp $udp -Group $group)
                if ($conflicts.Count -gt 0) {
                    Set-PodeResponseStatus -Code 409
                    Write-PodeJsonResponse -Value @{ conflict = $true; conflicts = $conflicts }
                    return
                }
            }

            $created = Add-GameserverRule -Name ([string]$b.name) -Tcp $tcp -Udp $udp -Remote $remote -Group $group
            Write-AuditLog -Root $root -User $WebEvent.Session.Data.user -Action 'add' `
                -Detail ("{0} tcp=[{1}] udp=[{2}] remote={3} force={4}" -f $b.name, ($tcp -join ','), ($udp -join ','), $remote, $force)
            Write-PodeJsonResponse -Value @{ ok = $true; created = $created }
        }
        catch {
            Set-PodeResponseStatus -Code 400
            Write-PodeJsonResponse -Value @{ error = $_.Exception.Message }
        }
    }

    # --- Bestehende Regel in die verwaltete Gruppe uebernehmen ---
    Add-PodeRoute -Method Post -Path '/api/rules/adopt' -ScriptBlock {
        $root  = Get-PodeState -Name 'root'
        $group = Get-PodeState -Name 'group'
        $ruleName = [string]$WebEvent.Data.ruleName
        try {
            $newName = Add-ExistingRuleToGroup -RuleName $ruleName -Group $group
            Write-AuditLog -Root $root -User $WebEvent.Session.Data.user -Action 'adopt' -Detail ("{0} -> {1}" -f $ruleName, $newName)
            Write-PodeJsonResponse -Value @{ ok = $true; name = $newName }
        }
        catch {
            Set-PodeResponseStatus -Code 400
            Write-PodeJsonResponse -Value @{ error = $_.Exception.Message }
        }
    }

    # --- Regel aktivieren/deaktivieren ---
    Add-PodeRoute -Method Post -Path '/api/rules/:name/enabled' -ScriptBlock {
        $root  = Get-PodeState -Name 'root'
        $group = Get-PodeState -Name 'group'
        $name  = $WebEvent.Parameters['name']
        $enabled = [bool]$WebEvent.Data.enabled
        try {
            Set-GameserverRuleEnabled -Name $name -Enabled $enabled -Group $group
            Write-AuditLog -Root $root -User $WebEvent.Session.Data.user -Action 'toggle' -Detail ("{0} -> {1}" -f $name, $(if ($enabled) { 'aktiv' } else { 'inaktiv' }))
            Write-PodeJsonResponse -Value @{ ok = $true }
        }
        catch {
            Set-PodeResponseStatus -Code 400
            Write-PodeJsonResponse -Value @{ error = $_.Exception.Message }
        }
    }

    # --- Live-Port-Status (was lauscht tatsaechlich?) ---
    Add-PodeRoute -Method Get -Path '/api/port-status' -ScriptBlock {
        Write-PodeJsonResponse -Value (Get-PortListenStatus)
    }

    # --- Duplikate: Vorschau ---
    Add-PodeRoute -Method Get -Path '/api/duplicates' -ScriptBlock {
        $group = Get-PodeState -Name 'group'
        $includeSystem = ($WebEvent.Query['system'] -eq '1')
        $dups = @(Get-DuplicateRules -Group $group -IncludeSystem:$includeSystem)
        Write-PodeJsonResponse -Value @{ duplicates = $dups }
    }

    # --- Duplikate: aufraeumen ---
    Add-PodeRoute -Method Post -Path '/api/dedup' -ScriptBlock {
        $root  = Get-PodeState -Name 'root'
        $group = Get-PodeState -Name 'group'
        $includeSystem = ($WebEvent.Data.system -eq $true)
        try {
            $removed = @(Invoke-DuplicateCleanup -Group $group -IncludeSystem:$includeSystem)
            Write-AuditLog -Root $root -User $WebEvent.Session.Data.user -Action 'dedup' -Detail ("entfernt: {0}" -f ($removed -join '; '))
            Write-PodeJsonResponse -Value @{ ok = $true; removed = $removed }
        }
        catch {
            Set-PodeResponseStatus -Code 400
            Write-PodeJsonResponse -Value @{ error = $_.Exception.Message }
        }
    }

    # --- Regel loeschen ---
    Add-PodeRoute -Method Delete -Path '/api/rules/:name' -ScriptBlock {
        $root  = Get-PodeState -Name 'root'
        $group = Get-PodeState -Name 'group'
        $name = $WebEvent.Parameters['name']
        try {
            Remove-GameserverRule -Name $name -Group $group
            Write-AuditLog -Root $root -User $WebEvent.Session.Data.user -Action 'remove' -Detail $name
            Write-PodeJsonResponse -Value @{ ok = $true }
        }
        catch {
            Set-PodeResponseStatus -Code 400
            Write-PodeJsonResponse -Value @{ error = $_.Exception.Message }
        }
    }
}
