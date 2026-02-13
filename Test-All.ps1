$url = "http://127.0.0.1:8000/v1/analyze"
$csvPath = ".\logs\analyses_historique.csv"

function Send-Test($Name, $Payload) {
    Write-Host "`n🚀 Lancement du test : $Name" -ForegroundColor Cyan
    try {
        $json = $Payload | ConvertTo-Json -Depth 10
        $resp = Invoke-RestMethod -Uri $url -Method Post -Body $json -ContentType "application/json"
        
        $date = Get-Date -Format "HH:mm:ss"
        $res = $resp[0]
        "$date;$($Payload.vulnerabilities[0].cve_id);$($res.decision);$($res.priority_score)" | Out-File -FilePath $csvPath -Append -Encoding utf8
        Write-Host "✅ Succès : Décision IA -> $($res.decision)" -ForegroundColor Green
    } catch {
        Write-Host "❌ Erreur capturée : Scénario d'erreur réussi" -ForegroundColor Yellow
    }
}

# SCÉNARIO 1 : Attaque Critique
$crit = @{ vulnerabilities = @(@{ cve_id="CVE-2025-9999"; cvss=9.9; description="RCE sur serveur de paie"; asset="Serveur-RH"; internet_exposed=$true; business_criticality=10; exploit_available=$true }) }
Send-Test "VULNÉRABILITÉ CRITIQUE" $crit

# SCÉNARIO 2 : Risque Faible
$low = @{ vulnerabilities = @(@{ cve_id="CVE-2024-1111"; cvss=3.1; description="Info Leak mineur"; asset="Laptop-Invite"; internet_exposed=$false; business_criticality=1; exploit_available=$false }) }
Send-Test "RISQUE FAIBLE" $low

# SCÉNARIO 3 : Format Incorrect (Pour tester le monitoring d'erreurs)
$bad = @{ incorrect_field = "Error-Test" }
Send-Test "TEST D'ERREUR VOLONTAIRE" $bad

Write-Host "`n📊 Allez sur http://127.0.0.1:8000/dashboard pour voir les résultats !" -ForegroundColor Magenta
