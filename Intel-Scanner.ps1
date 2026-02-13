$Url = "http://127.0.0.1:8000/analyze"
Write-Host "🕵️ Extraction des artefacts système..." -ForegroundColor Cyan

# Diagnostic 1 : Détails des processus gourmands (potentiels mineurs ou malwares)
$TopProc = Get-Process | Sort-Object CPU -Descending | Select-Object -First 1
$ProcText = "Processus actif: $($TopProc.Name) (Utilisation CPU élevée détectée)"

# Diagnostic 2 : Scan des connexions distantes actives
$Conns = Get-NetTCPConnection -State Established | Select-Object -First 3
$ConnText = "Connexions actives vers: $(($Conns.RemoteAddress) -join ', ')"

$Payload = @{
    vulnerabilities = @(
        @{ cve_id = "INTEL-PROC-01"; cvss = 8.5; description = $ProcText },
        @{ cve_id = "INTEL-NET-02"; cvss = 6.0; description = $ConnText }
    )
}

Invoke-RestMethod -Uri $Url -Method Post -Body ($Payload | ConvertTo-Json) -ContentType "application/json"
Write-Host "🚀 Artefacts envoyés pour analyse textuelle !" -ForegroundColor Green
