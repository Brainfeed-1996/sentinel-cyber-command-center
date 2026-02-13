import asyncio
import random
import subprocess
from datetime import datetime

# --- AGENT IMPORTS (SAFE) ---
# Importe les agents de manière sécurisée. Si un agent est manquant ou a une erreur,
# le système bascule en mode simulé pour cet agent spécifique.
AGENTS = {}
try:
    from app.agents import strategist
    AGENTS['strategist'] = strategist
except ImportError:
    print("Avertissement : Agent 'strategist' non trouvé. Utilisation de la simulation.")
try:
    from app.agents import exploitability
    AGENTS['exploitability'] = exploitability
except ImportError:
    print("Avertissement : Agent 'exploitability' non trouvé. Utilisation de la simulation.")
try:
    from app.agents import exposure
    AGENTS['exposure'] = exposure
except ImportError:
    print("Avertissement : Agent 'exposure' non trouvé. Utilisation de la simulation.")
try:
    from app.agents import impact
    AGENTS['impact'] = impact
except ImportError:
    print("Avertissement : Agent 'impact' non trouvé.")
try:
    from app.agents import challenger
    AGENTS['challenger'] = challenger
except ImportError:
    print("Avertissement : Agent 'challenger' non trouvé.")

def send_alert(message):
    """Affiche une notification système sous Windows."""
    try:
        # Nettoyage du message pour éviter les erreurs de guillemets dans PowerShell
        clean_msg = message.replace('"', "'")
        ps_script = f'Add-Type -AssemblyName System.Windows.Forms; [System.Windows.Forms.MessageBox]::Show("{clean_msg}", "sentinel-cyber-command-center")'
        subprocess.Popen(["powershell", "-Command", ps_script], creationflags=subprocess.CREATE_NO_WINDOW)
    except:
        pass

def decide(vulnerability):
    """
    MOTEUR DE DÉCISION HYBRIDE.
    Orchestre les agents (IA et simulés) pour évaluer une vulnérabilité.
    """
    agents_involved = []
    justification_lines = ["ANALYSE HYBRIDE :"]
    agent_outputs = {'vulnerability': vulnerability}
    ai_summary = ""

    # 1. Agent Stratégique (Gemini)
    if 'strategist' in AGENTS:
        strat_bonus, tags, ai_summary = AGENTS['strategist'].analyze(vulnerability)
        agents_involved.extend(tags)
        justification_lines.append(f"- Facteur Stratégique : +{strat_bonus} (IA Gemini)")
        agent_outputs['strategist'] = (strat_bonus, tags, ai_summary)
    else:
        strat_bonus = random.randint(0, 15)
        agents_involved.append("Simulated-Strategist")
        justification_lines.append(f"- Facteur Stratégique : +{strat_bonus} (Simulé)")

    # 2. Agent d'Exploitabilité (Gemini ou Simulé)
    if 'exploitability' in AGENTS:
        exploit_malus, tags, exploit_reason = AGENTS['exploitability'].analyze(vulnerability)
        agents_involved.extend(tags)
        justification_lines.append(f"- Exploitabilité : +{exploit_malus} ({'Gemini' if 'Gemini' in tags[0] else 'Simulé'})")
        agent_outputs['exploitability'] = (exploit_malus, tags, exploit_reason)
    else:
        exploit_malus = random.randint(5, 20) if vulnerability.cvss_score > 6 else 0
        agents_involved.append("Simulated-Exploit")
        justification_lines.append(f"- Exploitabilité : +{exploit_malus} (Simulé)")

    # 3. Agent d'Exposition (Local ou Simulé)
    if 'exposure' in AGENTS:
        # L'agent d'exposition a besoin de l'IP et du port
        exposure_impact, tags, exposure_reason = AGENTS['exposure'].analyze(vulnerability)
        agents_involved.extend(tags)
        justification_lines.append(f"- Exposition : +{exposure_impact} ({tags[0]})")
        agent_outputs['exposure'] = (exposure_impact, tags, exposure_reason)
    else:
        exposure_impact = random.randint(0, 10)
        agents_involved.append("Simulated-Network")
        justification_lines.append(f"- Exposition : +{exposure_impact} (Simulé)")

    # 4. Agent d'Impact Métier (Business)
    if 'impact' in AGENTS:
        impact_score, tags, impact_reason = AGENTS['impact'].analyze(vulnerability)
        agents_involved.extend(tags)
        justification_lines.append(f"- Impact Métier : +{impact_score} ({tags[0]})")
        agent_outputs['impact'] = (impact_score, tags, impact_reason)
    else:
        impact_score = 0

    # 5. Calcul du score consolidé
    base_score = vulnerability.cvss_score * 10 # Base sur 100
    # Formule : (Technique + Stratégie + Exploit) + Impact Métier
    final_score = base_score + strat_bonus + exploit_malus + exposure_impact + impact_score
    final_score = max(0, min(final_score, 100))

    # 6. Agent Challenger (Contrôle Qualité)
    confidence = 1.0
    if 'challenger' in AGENTS:
        agent_outputs['all_tags'] = agents_involved
        confidence, challenge_msg = AGENTS['challenger'].analyze(final_score, agent_outputs)
        if confidence < 1.0:
            justification_lines.append(f"\n[⚠️ CHALLENGER] : {challenge_msg}")
            # On réduit légèrement le score si la confiance est basse pour éviter les faux positifs critiques
            if final_score > 80:
                final_score *= confidence

    # 7. Verdict et Alertes
    if final_score >= 85:
        decision = "CRITICAL: IMMEDIATE ACTION"
        send_alert(f"Menace CRITIQUE ! Score : {round(final_score)}/100\nCible : {vulnerability.asset}\nService : {vulnerability.port}")
    elif final_score >= 60:
        decision = "HIGH: PLAN PATCH"
    else:
        decision = "LOW/MEDIUM: MONITOR"
        
    # 6. Construction de la justification finale
    justification = "\n".join(justification_lines)
    if ai_summary:
        justification += f"\n\n[AVIS IA STRATEGIST] : {ai_summary}"

    return {
        "decision": decision,
        "priority_score": round(final_score, 2),
        "confidence": round(confidence * 100, 1),
        "justification": justification,
        "agents_involved": list(set(agents_involved)), # Dédoublonne les agents
        "agent_scores": {k: v[0] for k, v in agent_outputs.items() if k != 'vulnerability' and k != 'all_tags'}
    }


# --- MOTEUR DE SCAN OFFENSIF ---

async def scan_single_port(ip, port):
    """Tente de se connecter à un port et de lire la bannière."""
    try:
        # Tentative de connexion asynchrone
        conn = asyncio.open_connection(ip, port)
        reader, writer = await asyncio.wait_for(conn, timeout=1.0)
        
        banner = "Unknown Service"
        try:
            # On essaie de lire les 1024 premiers octets pour la bannière
            data = await asyncio.wait_for(reader.read(1024), timeout=1.5)
            if data:
                banner = data.decode().strip()
        except:
            pass # Pas de bannière, mais le port est ouvert
            
        writer.close()
        await writer.wait_closed()
        return port, True, banner
    except:
        # Port fermé ou filtré
        return port, False, None

async def run_port_scan(target_ip, port_range=[21, 22, 80, 443, 445, 3389, 8080]):
    """Lance le scan sur la plage de ports définie."""
    tasks = [scan_single_port(target_ip, port) for port in port_range]
    results = await asyncio.gather(*tasks)
    
    found_services = []
    for port, is_open, banner in results:
        if is_open:
            found_services.append({
                "port": port, 
                "banner": banner if banner else "Service Actif (No Banner)"
            })
            
    return {
        "target": target_ip,
        "services": found_services,
        "ts": datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    }
