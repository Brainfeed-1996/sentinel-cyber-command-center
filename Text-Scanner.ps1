$Url = "http://127.0.0.1:8000/analyze"
Write-Host "📜 Génération du rapport textuel..." -ForegroundColor Yellow

# 1. Analyse de la politique de mot de passe (via SecEdit ou simulation)
$PassPolicy = "Complexité requise : OUI / Longueur min : 8"

# 2. Vérification des partages réseau (Danger de mouvement latéral)
$Shares = Get-SmbShare | Where-Object { $_.Name -notmatch '\$' }
$ShareInfo = if ($Shares) { "Partages actifs détectés : $($Shares.Name -join ', ')" } else { "Aucun partage non-administratif" }

# 3. Envoi des données
$Payload = @{
    vulnerabilities = @(
        @{ cve_id = "SYS-POLICY"; cvss = 4.5; description = "Politique système actuelle : $PassPolicy" },
        @{ cve_id = "PORT-SHARE"; cvss = if ($Shares) { 7.2 } else { 1.0 }; description = $ShareInfo }
    )
}

Invoke-RestMethod -Uri $Url -Method Post -Body ($Payload | ConvertTo-Json) -ContentType "application/json"
Write-Host "🚀 Rapport envoyé !" -ForegroundColor Green
