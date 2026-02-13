def analyze(vuln):
    """
    Calcule l'impact métier d'une vulnérabilité.
    Retourne un bonus de score basé sur la criticité de l'actif.
    """
    # Bonus de 0 à 20 points selon la criticité (1-5)
    score = (vuln.business_criticality - 1) * 5
    tags = ["Business-Impact"]
    justification = f"Actif de criticité niveau {vuln.business_criticality}/5. Impact potentiel sur les opérations."
    return score, tags, justification
