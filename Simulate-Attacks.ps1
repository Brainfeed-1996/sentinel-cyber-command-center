Write-Host "--- SENTINEL ATTACK SIMULATOR ---" -ForegroundColor Red
Write-Host "Injection de trafic suspect vers le noyau..." -ForegroundColor Gray

$ips = "192.168.1.10", "172.16.0.5", "10.0.0.1", "45.22.11.2", "8.8.8.8"
$types = "SQL Injection", "Brute Force", "Port Scan", "XSS Payload"

while($true) {
    $target = Get-Random -InputObject $ips
    $attack = Get-Random -InputObject $types
    $ts = Get-Date -Format "HH:mm:ss"

    Write-Host "[$ts] Simulating $attack from $target..." -ForegroundColor Yellow
    
    try {
        # Appelle ton API de scan pour générer une entrée en base de données
        $response = Invoke-RestMethod -Uri "http://127.0.0.1:8000/scan/$target" -Method Get
        Write-Host "[+] Data injected successfully." -ForegroundColor Green
    } catch {
        Write-Host "[-] Server unreachable. Check if FastAPI is running." -ForegroundColor Red
    }

    # Pause aléatoire entre 5 et 15 secondes
    $wait = Get-Random -Minimum 5 -Maximum 15
    Start-Sleep -Seconds $wait
}