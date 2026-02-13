$DashboardUrl = "http://127.0.0.1:8000/analyze"
Write-Host "🔍 Analyse du système en cours..." -ForegroundColor Yellow

# Diagnostic 1 : Recherche de processus suspects
$Suspect = Get-Process | Where-Object { $_.Description -match "Remote" }
$ScoreProc = if ($Suspect) { 8.5 } else { 1.2 }

# Diagnostic 2 : État du pare-feu
$Firewall = Get-NetFirewallProfile -Profile Domain,Public,Private
$Inactive = $Firewall | Where-Object { $_.Enabled -ne "True" }
$ScoreFW = if ($Inactive) { 9.5 } else { 0.5 }

$Payload = @{
    vulnerabilities = @(
        @{ cve_id = "DIAG-PROC"; cvss = $ScoreProc; description = "Processus suspects détectés: $($Suspect.Name)" },
        @{ cve_id = "DIAG-FIREWALL"; cvss = $ScoreFW; description = "Pare-feu désactivé sur certains profils" }
    )
}

if ($ScoreProc -ge 7 -or $ScoreFW -ge 7) { 
    Write-Host "🚨 MENACE CRITIQUE DÉTECTÉE !" -ForegroundColor Red
    [System.Media.SystemSounds]::Hand.Play() 
}

Invoke-RestMethod -Uri $DashboardUrl -Method Post -Body ($Payload | ConvertTo-Json) -ContentType "application/json"
Write-Host "🚀 Diagnostic envoyé au Dashboard !" -ForegroundColor Green
