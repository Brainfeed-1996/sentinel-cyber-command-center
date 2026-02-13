$OutputFile = ".\logs\dashboard.html"
$LogFile = ".\logs\analyses_historique.csv"

$HtmlContent = @"
<html><head><style>
    body { font-family: sans-serif; background: #1a1a1a; color: white; padding: 20px; }
    table { width: 100%; border-collapse: collapse; }
    th, td { border: 1px solid #444; padding: 10px; text-align: left; }
    th { background: #0078d4; }
</style></head><body>
    <h1>🛡️ Rapport d'Analyse Cyber_IA</h1>
    <table><tr><th>Date</th><th>CVE</th><th>Verdict</th><th>Score</th><th>Justification</th></tr>
"@

$data = Import-Csv $LogFile -Delimiter ";"
foreach ($row in $data) {
    $HtmlContent += "<tr><td>$($row.Date)</td><td>$($row.CVE)</td><td>$($row.Verdict)</td><td>$($row.Score)</td><td>$($row.Justification)</td></tr>"
}
$HtmlContent += "</table></body></html>"
$HtmlContent | Set-Content $OutputFile -Encoding UTF8
Start-Process $OutputFile
