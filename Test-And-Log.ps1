$url = "http://127.0.0.1:8000"

# Payload aligné sur votre app/models.py
$payload = @{
    vulnerabilities = @(
        @{
            cve_id = "CVE-2024-1234"
            cvss = 9.8
            description = "Test de communication critique"
            asset = "Serveur-Web-Prod"
            internet_exposed = $true
            business_criticality = 5
            exploit_available = $true
        }
    )
} | ConvertTo-Json -Depth 10

try {
    Write-Host "📡 Tentative de connexion sur $url..." -ForegroundColor Cyan
    $response = Invoke-RestMethod -Uri "$url/v1/analyze" -Method Post -Body $payload -ContentType "application/json"
    
    Write-Host "✅ RÉUSSITE ! Réponse reçue de l'IA." -ForegroundColor Green
    
    # Enregistrement pour le Dashboard
    $date = Get-Date -Format "yyyy-MM-dd HH:mm:ss"
    $csvPath = ".\logs\analyses_historique.csv"
    if (-not (Test-Path ".\logs")) { New-Item -ItemType Directory -Path ".\logs" }
    
    # On extrait la décision du premier élément de la liste de réponse
    $verdict = $response[0].decision
    $score = $response[0].priority_score
    
    "{0};CVE-2024-1234;{1};{2}" -f $date, $verdict, $score | Out-File -FilePath $csvPath -Append -Encoding utf8
}
catch {
    Write-Host "❌ ÉCHEC : Impossible de joindre le serveur sur le port 8000." -ForegroundColor Red
    Write-Host "Vérifiez que la fenêtre du serveur affiche 'Uvicorn running on http://127.0.0.1:8000'" -ForegroundColor Yellow
}
