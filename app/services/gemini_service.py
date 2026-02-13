import os
import google.generativeai as genai

genai.configure(api_key=os.getenv('GEMINI_API_KEY'))

model = genai.GenerativeModel('gemini-1.5-flash')

def analyze_vulnerability(vuln):
    prompt = f'''
Tu es un expert cybersécurité senior.
Analyse la vulnérabilité suivante et explique pourquoi elle doit être priorisée ou non.

CVE: {vuln.cve_id}
CVSS: {vuln.cvss_score}
Description: {vuln.description}
Actif: {vuln.asset}
Exposé Internet: {vuln.internet_exposed}
Criticité métier: {vuln.business_criticality}
Exploit public: {vuln.exploit_available}

Donne une justification claire et professionnelle.
'''

    response = model.generate_content(prompt)
    return response.text.strip()
