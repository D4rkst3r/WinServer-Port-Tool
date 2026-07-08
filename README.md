# Gameserver Port Manager

Web-Dashboard zum Verwalten von eingehenden Firewall-Regeln fuer Gameserver auf
Windows Server. Backend in PowerShell ([Pode](https://badgerati.github.io/Pode/)),
laeuft als Admin und fasst ausschliesslich Firewall-Regeln der Gruppe **`Gameserver`** an.

## Voraussetzungen

- Windows Server / Windows 11
- **PowerShell 7+** (`pwsh`) — das Krypto-API (PBKDF2) braucht .NET Core
- Adminrechte (Firewall-Cmdlets)

## Einrichtung

Standard ist **localhost-only** — das Dashboard ist von aussen gar nicht erreichbar
und wird im Browser direkt auf dem Server (z.B. per RDP/mRemoteNG) geoeffnet. Kein
Port nach aussen, keine Whitelist noetig.

1. **Setup ausfuehren** (installiert Pode, legt Admin-User an):

   ```powershell
   pwsh -File .\setup.ps1
   ```

2. **Server starten**:

   ```powershell
   pwsh -File .\server.ps1
   ```

   Dashboard im Browser auf dem Server: `http://127.0.0.1:8088`

### Alternativ: von aussen erreichbar (nicht empfohlen fuer Root-Server)

Wenn du bewusst vom eigenen PC zugreifen willst, in `config/settings.json`:

```json
{
  "bindAddress": "0.0.0.0",
  "port": 8088,
  "ipWhitelist": ["203.0.113.7"],
  "firewallGroup": "Gameserver",
  "sessionTimeoutMinutes": 60
}
```

`bindAddress` auf `0.0.0.0` und deine feste IP in `ipWhitelist`. Dann oeffnet
`setup.ps1` den Port nur fuer diese IP. Bei dynamischer Heim-IP bricht das taeglich —
besser ueber ein VPN (WireGuard/Tailscale) loesen. Nach jeder Whitelist-Aenderung
`setup.ps1` erneut ausfuehren.

## Bereits vorhandene Firewall-Regeln

Das Dashboard **verwaltet** nur Regeln der Gruppe `Gameserver`, **zeigt** aber auch
andere offene Ports:

- **Panel „Bereits offen"** listet vorhandene eingehende Allow-Regeln mit konkreten
  Ports, die *nicht* zur Gruppe gehoeren (z.B. manuell angelegte oder alte
  `CheckAndOpen.ps1`-Regeln). Windows-Standardregeln (`@FirewallAPI.dll,...`) sind
  standardmaessig ausgeblendet — Checkbox „Windows-Standardregeln anzeigen" blendet sie ein.
- **Übernehmen** holt so eine Regel in die Gruppe `Gameserver` (legt sie im Schema
  `Name (TCP|UDP)` neu an, entfernt das Original) — damit ist sie ab dann verwaltbar.
- **Duplikat-Warnung**: Beim Anlegen prueft das Backend, ob der Port bereits durch
  eine andere Regel offen ist, und fragt nach, bevor eine zweite Regel entsteht.

## Sicherheitsmodell

| Schicht | Schutz |
|---------|--------|
| Netzwerk | Firewall-Regel `PortManager-Dashboard` oeffnet den Port nur fuer die Whitelist |
| App | IP-Whitelist-Middleware prueft jede Anfrage erneut (403 bei fremder IP) |
| Auth | Login mit PBKDF2/SHA256-Passworthash, Session-Cookie |
| Autorisierung | Backend legt/entfernt nur Regeln der Gruppe `Gameserver` — nichts anderes |
| Nachvollziehbarkeit | Jede Aenderung landet in `logs/audit.log` |

## Als Dienst / bei Serverstart

Optional per Scheduled Task beim Systemstart (unter SYSTEM, hoechste Rechte):

```powershell
$action  = New-ScheduledTaskAction -Execute 'pwsh.exe' -Argument '-NoProfile -File "C:\Pfad\zu\port\server.ps1"'
$trigger = New-ScheduledTaskTrigger -AtStartup
Register-ScheduledTask -TaskName 'GameserverPortManager' -Action $action -Trigger $trigger -RunLevel Highest -User 'SYSTEM'
```

## Dateien

```
port/
├─ server.ps1            # Pode-Webserver + REST-API
├─ setup.ps1            # Ersteinrichtung
├─ modules/
│  ├─ Firewall.psm1     # Get/Add/Remove-GameserverRule (nur Gruppe "Gameserver")
│  └─ Auth.psm1         # PBKDF2-Hash + Audit-Log
├─ config/
│  ├─ settings.json     # Bind-IP, Port, Whitelist
│  └─ users.json        # Benutzer (Hashes) — von setup.ps1 befuellt
├─ www/                 # Frontend (Login + Dashboard)
└─ logs/audit.log       # Aenderungsprotokoll
```
