# Auth.psm1
# Passwort-Hashing via PBKDF2 (Rfc2898 / SHA256) + Audit-Logging.
# Benoetigt PowerShell 7+ (.NET Core Krypto-APIs).

function New-PasswordHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Password,
        [int]$Iterations = 210000
    )
    $salt = New-Object byte[] 16
    [System.Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($salt)

    $deriver = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $Password, $salt, $Iterations, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try { $hash = $deriver.GetBytes(32) } finally { $deriver.Dispose() }

    return ('{0}.{1}.{2}' -f $Iterations,
        [Convert]::ToBase64String($salt),
        [Convert]::ToBase64String($hash))
}

function Test-PasswordHash {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Password,
        [Parameter(Mandatory)][string]$Stored
    )
    $parts = $Stored.Split('.')
    if ($parts.Count -ne 3) { return $false }

    $iter     = [int]$parts[0]
    $salt     = [Convert]::FromBase64String($parts[1])
    $expected = [Convert]::FromBase64String($parts[2])

    $deriver = [System.Security.Cryptography.Rfc2898DeriveBytes]::new(
        $Password, $salt, $iter, [System.Security.Cryptography.HashAlgorithmName]::SHA256)
    try { $actual = $deriver.GetBytes($expected.Length) } finally { $deriver.Dispose() }

    return [System.Security.Cryptography.CryptographicOperations]::FixedTimeEquals($actual, $expected)
}

function Write-AuditLog {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory)][string]$Root,
        [string]$User = '-',
        [Parameter(Mandatory)][string]$Action,
        [string]$Detail = ''
    )
    $line = '{0} | {1,-12} | {2,-8} | {3}' -f (Get-Date -Format 'yyyy-MM-dd HH:mm:ss'), $User, $Action, $Detail
    $path = Join-Path $Root 'logs/audit.log'
    Add-Content -Path $path -Value $line -Encoding UTF8
}

Export-ModuleMember -Function New-PasswordHash, Test-PasswordHash, Write-AuditLog
