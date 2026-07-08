# setup.ps1 - Ersteinrichtung des Port Managers
# - installiert Pode (falls noetig)
# - legt einen Admin-Benutzer an
# - oeffnet den Dashboard-Port nur fuer die IP-Whitelist

# --- AUTO-ADMIN ---
if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    Start-Process pwsh.exe "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`"" -Verb RunAs
    exit
}

$root = $PSScriptRoot
Import-Module "$root/modules/Auth.psm1" -Force

Write-Host "`n=== Port Manager Setup ===`n" -ForegroundColor Cyan

# 1. Pode installieren
if (-not (Get-Module -ListAvailable -Name Pode)) {
    Write-Host "[*] Pode wird installiert..." -ForegroundColor Yellow
    if ((Get-PackageProvider -ListAvailable -Name NuGet -ErrorAction SilentlyContinue) -eq $null) {
        Install-PackageProvider -Name NuGet -Force | Out-Null
    }
    Install-Module -Name Pode -Scope AllUsers -Force -AllowClobber
    Write-Host "[+] Pode installiert." -ForegroundColor Green
} else {
    Write-Host "[=] Pode bereits vorhanden." -ForegroundColor Green
}

# 2. Admin-Benutzer anlegen
Write-Host "`n--- Admin-Benutzer anlegen ---" -ForegroundColor Cyan
$username = Read-Host "Benutzername"
$sec1 = Read-Host "Passwort" -AsSecureString
$sec2 = Read-Host "Passwort wiederholen" -AsSecureString
$pw1 = [System.Net.NetworkCredential]::new('', $sec1).Password
$pw2 = [System.Net.NetworkCredential]::new('', $sec2).Password

if ($pw1 -ne $pw2) { Write-Host "[ERROR] Passwoerter stimmen nicht ueberein." -ForegroundColor Red; exit 1 }
if ($pw1.Length -lt 8) { Write-Host "[ERROR] Passwort muss mind. 8 Zeichen haben." -ForegroundColor Red; exit 1 }

$hash = New-PasswordHash -Password $pw1
$usersPath = "$root/config/users.json"
$users = if (Test-Path $usersPath) { @((Get-Content $usersPath -Raw | ConvertFrom-Json).users) } else { @() }
$users = @($users | Where-Object { $_.username -ne $username })
$users += [pscustomobject]@{ username = $username; hash = $hash }
@{ users = $users } | ConvertTo-Json -Depth 5 | Set-Content $usersPath -Encoding UTF8
Write-Host "[+] Benutzer '$username' gespeichert." -ForegroundColor Green

# 3. Firewall-Regel fuer das Dashboard
$settings = Get-Content "$root/config/settings.json" -Raw | ConvertFrom-Json
$isLocal = $settings.bindAddress -in @('127.0.0.1', 'localhost', '::1')

Write-Host "`n--- Dashboard-Port $($settings.port) ---" -ForegroundColor Cyan

# Alte Regel aus evtl. frueheren Laeufen immer entfernen
Get-NetFirewallRule -DisplayName 'PortManager-Dashboard' -ErrorAction SilentlyContinue | Remove-NetFirewallRule -ErrorAction SilentlyContinue

if ($isLocal) {
    Write-Host "[=] bindAddress = $($settings.bindAddress) -> nur lokal erreichbar." -ForegroundColor Green
    Write-Host "    Kein Port nach aussen geoeffnet. Dashboard im Browser AUF dem Server oeffnen." -ForegroundColor Gray
} else {
    $whitelist = @($settings.ipWhitelist)
    New-NetFirewallRule -DisplayName 'PortManager-Dashboard' -Direction Inbound -Protocol TCP `
        -LocalPort $settings.port -RemoteAddress $whitelist -Action Allow | Out-Null
    Write-Host "[+] Dashboard-Port nur fuer Whitelist ($($whitelist -join ', ')) geoeffnet." -ForegroundColor Green
}

Write-Host "`n[FERTIG] Starte den Server mit:  pwsh -File .\server.ps1" -ForegroundColor Green
if ($isLocal) {
    Write-Host "         Dashboard (im Browser auf dem Server): http://127.0.0.1:$($settings.port)`n" -ForegroundColor Green
} else {
    Write-Host "         Dashboard: http://<server-ip>:$($settings.port)`n" -ForegroundColor Green
}
