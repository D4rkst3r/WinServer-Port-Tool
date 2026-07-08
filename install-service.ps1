# install-service.ps1 - Port Manager beim Systemstart automatisch starten
# Registriert server.ps1 als geplante Aufgabe (SYSTEM, hoechste Rechte, beim Boot).
#
#   Installieren:    pwsh -File .\install-service.ps1
#   Deinstallieren:  pwsh -File .\install-service.ps1 -Uninstall

param([switch]$Uninstall)

# --- AUTO-ADMIN ---
if (!([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    $argList = "-NoProfile -ExecutionPolicy Bypass -File `"$PSCommandPath`""
    if ($Uninstall) { $argList += " -Uninstall" }
    Start-Process pwsh.exe $argList -Verb RunAs
    exit
}

$taskName = 'GameserverPortManager'
$root     = $PSScriptRoot

if ($Uninstall) {
    $existing = Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($existing) {
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
        Write-Host "[+] Aufgabe '$taskName' entfernt." -ForegroundColor Green
    } else {
        Write-Host "[=] Keine Aufgabe '$taskName' vorhanden." -ForegroundColor Yellow
    }
    return
}

# pwsh-Pfad ermitteln (fuer die Task-Action)
$pwsh = (Get-Command pwsh.exe -ErrorAction SilentlyContinue).Source
if (-not $pwsh) { Write-Host "[ERROR] pwsh.exe nicht gefunden. PowerShell 7 installiert?" -ForegroundColor Red; exit 1 }

$serverScript = Join-Path $root 'server.ps1'
if (-not (Test-Path $serverScript)) { Write-Host "[ERROR] server.ps1 nicht gefunden neben diesem Skript." -ForegroundColor Red; exit 1 }

$action = New-ScheduledTaskAction -Execute $pwsh `
    -Argument "-NoProfile -ExecutionPolicy Bypass -WindowStyle Hidden -File `"$serverScript`"" `
    -WorkingDirectory $root

$trigger   = New-ScheduledTaskTrigger -AtStartup
$principal = New-ScheduledTaskPrincipal -UserId 'SYSTEM' -LogonType ServiceAccount -RunLevel Highest
$settings  = New-ScheduledTaskSettingsSet -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries `
    -ExecutionTimeLimit ([TimeSpan]::Zero) -RestartCount 3 -RestartInterval (New-TimeSpan -Minutes 1)

Register-ScheduledTask -TaskName $taskName -Action $action -Trigger $trigger `
    -Principal $principal -Settings $settings -Force | Out-Null

Write-Host "[+] Aufgabe '$taskName' registriert (Start beim Boot, als SYSTEM)." -ForegroundColor Green
Write-Host "    Jetzt sofort starten? Mit:  Start-ScheduledTask -TaskName '$taskName'" -ForegroundColor Gray
Write-Host "    Status pruefen:             Get-ScheduledTask -TaskName '$taskName'" -ForegroundColor Gray
Write-Host "`nHinweis: Der Server laeuft dann im Hintergrund unter SYSTEM. Das Dashboard" -ForegroundColor Yellow
Write-Host "         ist weiterhin nur lokal (http://127.0.0.1:8088) erreichbar." -ForegroundColor Yellow
