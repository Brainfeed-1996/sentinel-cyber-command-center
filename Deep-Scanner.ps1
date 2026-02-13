$Url = "http://127.0.0.1:8000/analyze"
Write-Host "🕵️ Analyse cyber-système en cours..." -ForegroundColor Cyan

# 1. Analyse des Tâches Planifiées (Souvent utilisées par les malwares)
$Tasks = Get-ScheduledTask | Where-Object { $_.TaskPath -notmatch "Microsoft" }
$TaskScore = if ($Tasks.Count -gt 10) { 7.8 } else { 1.5 }

# 2. Analyse des Connexions réseau établies
$Connections = Get-NetTCPConnection -State Established
$ConnScore = if ($Connections.Count -gt 50) { 8.2 } else { 3.0 }

# 3. Vérification du Mode Développeur / Debug (Risque d'exploitation)
$Debug = Get-Process | Where-Object { $_.Name -match "debug|wireshark|fiddler" }
$DebugScore = if ($Debug) { 9.5 } else { 0.5 }

$Payload = @{
    vulnerabilities = @(
        @{ cve_id = "TASK-AUDIT"; cvss = $TaskScore; description = "Audit des tâches tierces: $($Tasks.Count) détectées." },
        @{ cve_id = "CONN-EXCESS"; cvss = $ConnScore; description = "Analyse du trafic: $($Connections.Count) connexions actives." },
        @{ cve_id = "DEBUG-TOOL"; cvss = $DebugScore; description = "Outils d'analyse/debug détectés: $($Debug.Name)" }
    )
}

Invoke-RestMethod -Uri $Url -Method Post -Body ($Payload | ConvertTo-Json) -ContentType "application/json"
Write-Host "🚀 Analyse envoyée au Terminal !" -ForegroundColor Green
