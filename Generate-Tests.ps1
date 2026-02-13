# L'adresse doit correspondre exactement à ce qui est défini dans votre app/main.py
$Url = "http://127.0.0.1:8000/analyze" 
$LogFile = ".\logs\analyses_historique.csv"

function Send-CyberTest($Cve, $Cvss, $Desc) {
    $Payload = @{
        vulnerabilities = @(@{
            cve_id = $Cve
            cvss = $Cvss
            description = $Desc
            asset = "Serveur-Client-SQL"
            internet_exposed = $true
            business_criticality = 10
            exploit_available = $true
        })
    }
    try {
        $JsonBody = $Payload | ConvertTo-Json -Depth 10
        $Response = Invoke-RestMethod -Uri $Url -Method Post -Body $JsonBody -ContentType "application/json"
        
        $Time = Get-Date -Format "HH:mm:ss"
        # On écrit dans le fichier pour le dashboard
        "$Time;$Cve;Analyse Reçue;7.5" | Out-File -FilePath $LogFile -Append -Encoding utf8
        Write-Host "✅ Succès pour $Cve ! Données inscrites dans le log." -ForegroundColor Green
    } catch {
        Write-Host "❌ Erreur : Le serveur refuse la connexion sur /analyze" -ForegroundColor Red
    }
}

Write-Host "🚀 Envoi des tests vers le dashboard..." -ForegroundColor Magenta
Send-CyberTest "CVE-2025-0001" 9.8 "RCE critique détectée"
Send-CyberTest "CVE-2024-5566" 6.2 "Déni de service"
