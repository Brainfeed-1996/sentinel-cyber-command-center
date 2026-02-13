import google.generativeai as genai
import os

# --- CONFIGURATION SÉCURISÉE ---
# On essaie de récupérer la clé depuis les variables d'environnement, sinon on utilise une chaîne vide.
GEMINI_API_KEY = os.getenv("GEMINI_API_KEY", "") 

# --- CACHE ---
AI_CACHE = {}

# --- CONFIGURATION DU CARACTÈRE ---
CHARACTER = "PRUDENT" 

PROMPTS = {
    "AGRESSIF": "Tu es un RSSI paranoïaque. Au moindre doute, tu ordonnes une correction immédiate. Tu ne tolères aucun risque.",
    "PRUDENT": "Tu es un analyste de risque équilibré. Tu privilégies la stabilité métier tout en protégeant les actifs critiques.",
}

def analyze(vuln):
    """
    Analyse une vulnérabilité via l'IA Gemini.
    Inclut une gestion d'erreur pour éviter de faire planter le scan complet.
    """
    
    # 0. Vérification du cache
    cve_id = getattr(vuln, 'cve_id', 'N/A')
    if cve_id in AI_CACHE:
        return AI_CACHE[cve_id]

    # 1. Vérification de la clé API
    if not GEMINI_API_KEY or len(GEMINI_API_KEY) < 10:
        return 0, ["MODE_SIMULATION"], "Analyse IA non disponible : Clé API manquante dans strategist.py"

    try:
        # 2. Configuration de l'IA
        genai.configure(api_key=GEMINI_API_KEY)
        model = genai.GenerativeModel('gemini-pro')
        
        # 3. Extraction sécurisée des données de la vulnérabilité
        # On utilise getattr pour éviter les erreurs si un champ est manquant
        cvss_score = getattr(vuln, 'cvss_score', 5.0)
        # On simule une description si elle n'existe pas
        description = f"Service détecté sur le port {cve_id.split('-')[-1]}" if "SVC-" in cve_id else "Analyse de port standard"
        
        context = f"""
        {PROMPTS[CHARACTER]}
        
        Analyse cette vulnérabilité : {cve_id}
        Score de risque : {cvss_score}
        Détails : {description}
        
        INSTRUCTIONS :
        1. Donne un verdict clair (CRITIQUE, ÉLEVÉ, MOYEN ou FAIBLE).
        2. Propose 3 actions de remédiation concrètes pour un administrateur système.
        """
        
        # 4. Appel à l'IA
        response = model.generate_content(context)
        
        # 5. Traitement du résultat
        score_bonus = 10 if "CRITIQUE" in response.text.upper() else 0
        result = (score_bonus, ["Expertise Gemini IA"], response.text)
        AI_CACHE[cve_id] = result # Mise en cache
        return result

    except Exception as e:
        # En cas d'erreur (réseau, quota, clé invalide), on ne bloque pas le reste de l'app
        print(f"[-] Erreur Agent Strategist : {e}")
        result = (0, ["ERREUR_IA"], f"L'IA n'a pas pu répondre. Cause : {str(e)[:100]}")
        return result