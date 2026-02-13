$Url = "http://127.0.0.1:8000/analyze"
Write-Host "🚀 Lancement de l'audit de sécurité avancé..." -ForegroundColor Magenta

# 1. Scan Réseau (Arp-Scan simplifié)
$NetDevices = Get-NetNeighbor -AddressFamily IPv4 | Where-Object { $_.State -eq 'Reachable' }
$NetScore = if ($NetDevices.Count -gt 5) { 7.5 } else { 2.0 }

# 2. Audit de l'Antivirus (WMI)
$AV = Get-CimInstance -Namespace root/SecurityCenter2 -ClassName AntivirusProduct
$AVScore = if ($AV.productState -ne 266240) { 9.2 } else { 1.0 }

# 3. Envoi au Dashboard
$Payload = @{
    vulnerabilities = @(
        @{ cve_id = "NET-SCAN"; cvss = $NetScore; description = "Appareils actifs sur le réseau : $($NetDevices.Count)" },
        @{ cve_id = "AV-STATUS"; cvss = $AVScore; description = "Statut protection temps réel Antivirus" }
    )
}

if ($NetScore -ge 7 -or $AVScore -ge 7) { [System.Media.SystemSounds]::Exclamation.Play() }

Invoke-RestMethod -Uri $Url -Method Post -Body ($Payload | ConvertTo-Json) -ContentType "application/json"
Write-Host "✅ Audit terminé et envoyé au dashboard !" -ForegroundColor Green
