def analyze(final_score, agent_outputs):
    """
    Analyse la cohérence des résultats des autres agents pour ajuster la confiance.
    Retourne un indice de confiance (0.0 - 1.0) et un message.
    """
    confidence = 1.0
    messages = []
    agents_involved = agent_outputs.get("all_tags", [])

    # Règle 1: Score critique basé uniquement sur des simulations ?
    if final_score > 80 and "Gemini-Strategist" not in agents_involved and "Gemini-Exploitability" not in agents_involved:
        confidence *= 0.8
        messages.append("Confiance réduite : score critique basé sur des simulations.")

    # Règle 2: Score élevé mais l'agent d'exposition confirme que le port est fermé ?
    exposure_result = agent_outputs.get('exposure')
    if exposure_result:
        exposure_tags = exposure_result[1]
        if "Exposure-Check (Offline)" in exposure_tags and final_score > 60:
            confidence *= 0.7
            messages.append("Confiance réduite : risque théorique, le port semble fermé.")

    # Règle 3: Exploit facile mais CVSS très bas ?
    exploit_result = agent_outputs.get('exploitability')
    vuln = agent_outputs.get('vulnerability')
    if exploit_result and vuln and exploit_result[0] > 20 and vuln.cvss_score < 4.0:
        messages.append("Note : Exploit disponible mais l'impact de base est faible.")
    
    return confidence, " ".join(messages)
