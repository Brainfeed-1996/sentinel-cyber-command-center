# sentinel-cyber-command-center

Plateforme de cybersecurite defensive pour centraliser la surveillance, la priorisation des risques, la gestion des incidents, les integrations SIEM et le pilotage de la remediations.

## 1. Objectif

`sentinel-cyber-command-center` sert a:

- decouvrir les expositions reseau (scan de services/ports),
- ingerer des evenements de securite (SIEM, agents, Nmap),
- transformer ces signaux en findings exploitables,
- gerer un cycle de vie complet (owner, statut, notes, SLA),
- promouvoir les cas critiques en incidents,
- suivre les preuves et decisions via timeline,
- fournir une vue operationnelle et une vue direction.

Le projet est concu pour un usage defensif et de monitoring.

## 2. Fonctionnalites principales

- Dashboard operations en temps reel
- Case management complet (findings, notes, workflow)
- Incident management avec timeline (evidence, decisions, actions)
- SIEM Studio (connecteurs, mapping, test unitaire, simulation multi-events)
- Vue executive (KPI, posture, ROI)
- Archives scans + export PDF
- Exports CSV (findings, assets, audit)
- Multi-tenant (`x-tenant-id`)
- RBAC (`viewer`, `analyst`, `admin`)
- Enrichissement CVE (NVD) + KEV (CISA)
- SLA policy configurable par severite
- MTTR et indicateurs de posture

## 3. Pages de l application

### `/` Operations

- vue globale des risques et activite
- lancement de scan cible
- visualisation findings, incidents, assets et audit stream

### `/cases` Case Management

- tri et suivi du backlog
- update finding (status, severity, assignee)
- notes d investigation
- promotion finding vers incident
- timeline incident
- gestion SLA policy
- test connecteur/rules SIEM rapide

### `/siem-studio` SIEM Studio

- CRUD connecteurs SIEM
- mapping visuel des champs vers schema interne
- creation regles de detection
- test event unique
- simulation batch d evenements

### `/executive` Executive

- indicateurs synthetiques pour pilotage
- priorites business
- exports pour reporting

### `/archives` Archives

- historique des scans
- generation rapport PDF par scan

## 4. Endpoints API (resume)

### Sante

- `GET /api/health`

### Assets

- `GET /api/assets`
- `POST /api/assets`

### Findings

- `GET /api/findings?status=open|in_progress|resolved|all`
- `POST /api/findings`
- `PATCH /api/findings/{finding_id}`
- `POST /api/findings/{finding_id}/notes`
- `GET /api/findings/{finding_id}/notes`
- `POST /api/findings/{finding_id}/promote-incident`

### Incidents

- `GET /api/incidents`
- `POST /api/incidents`
- `GET /api/incidents/{incident_id}/timeline`
- `POST /api/incidents/{incident_id}/timeline`
- `POST /api/incidents/{incident_id}/evidence`
- `POST /api/incidents/{incident_id}/decision`

### SIEM

- `GET /api/siem/connectors`
- `POST /api/siem/connectors`
- `GET /api/detection-rules`
- `POST /api/detection-rules`
- `POST /api/siem/rules/test`
- `POST /api/siem/rules/simulate`

### SLA / Posture / KPI

- `GET /api/sla-policy`
- `PUT /api/sla-policy`
- `GET /api/posture`
- `GET /api/cases/summary`
- `GET /api/overview`

### Compliance / ROI / CVE

- `GET /api/compliance`
- `POST /api/compliance`
- `GET /api/roi`
- `POST /api/roi`
- `GET /api/enrich/cve/{cve_id}`

### Exports

- `GET /api/export/findings.csv`
- `GET /api/export/assets.csv`
- `GET /api/export/audit.csv`
- `GET /download-report/{scan_id}`

## 5. Architecture technique

- Backend: FastAPI (`app/main.py`)
- Base: SQLite (`sentinel_core.db`)
- Frontend: templates Jinja + JavaScript vanilla + Chart.js
- Realtime: WebSocket (`/ws`)
- Rapports PDF: `fpdf2`

### Tables principales

- `assets`
- `findings`
- `finding_notes`
- `incidents`
- `incident_timeline`
- `events`
- `scan_history`
- `siem_connectors`
- `detection_rules`
- `playbooks`
- `sla_policies`
- `compliance_controls`
- `cve_cache`
- `roi_config`
- `api_keys`

## 6. Prerequis

- Python 3.10+
- Windows (certaines actions firewall utilisent PowerShell)
- `pip`

## 7. Installation

```bash
python -m venv venv
venv\Scripts\activate
pip install -r requirements.txt
```

## 8. Configuration `.env`

Exemple:

```env
SENTINEL_API_KEY=<admin_key>
GEMINI_API_KEY=
NVD_API_KEY=
CISA_KEV_URL=https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json
SSO_MODE=off
SSO_HEADER_USER=x-ssouser
SSO_HEADER_ROLE=x-ssorole
SSO_HEADER_TENANT=x-ssotenant
ROI_COST_PER_INCIDENT=50000
ROI_INCIDENT_PROBABILITY=0.15
ROI_RISK_REDUCTION_FACTOR=0.35
ROI_COST_PER_HOUR=2500
ROI_AVG_DOWNTIME_HOURS=4
```

## 9. Lancement

```bash
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

Acces:

- `http://127.0.0.1:8000`
- `http://127.0.0.1:8000/cases`
- `http://127.0.0.1:8000/siem-studio`

## 10. Authentification et autorisations

### Headers utilises

- `x-api-key`: cle API (necessaire pour operations ecriture)
- `x-tenant-id`: contexte tenant

### Roles

- `viewer`: lecture
- `analyst`: lecture + operations metier
- `admin`: administration + actions sensibles

### Creation de cle API

```bash
curl -X POST http://127.0.0.1:8000/api/admin/keys ^
  -H "x-api-key: <SENTINEL_API_KEY>" ^
  -H "Content-Type: application/json" ^
  -d "{\"name\":\"team-a\",\"role\":\"analyst\",\"tenant_id\":\"default\"}"
```

## 11. SIEM Studio: format de regle

Syntaxe simple supportee:

- `field == 'value'`
- `field != 'value'`
- `field contains 'text'`
- `field > 10` (et variantes `<`, `>=`, `<=`)
- combinaison avec `and`

Exemple:

```text
event_type == 'auth_fail' and message contains 'admin'
```

Exemple simulation batch:

```json
{
  "connector_id": 1,
  "events": [
    {"event": {"type": "auth_fail"}, "message": "admin failed login"},
    {"event": {"type": "lateral_move"}, "message": "psexec detected"}
  ]
}
```

## 12. Workflow recommande (operations)

1. Ingestion scans/evenements
2. Triage des findings critiques
3. Assignation owner + statut
4. Notes d investigation
5. Promotion incident si impact eleve
6. Timeline evidence/decision
7. Remediation et cloture
8. Revue executive (KPI, SLA, MTTR, ROI)

## 13. Roadmap conseillee

- connecteurs SIEM natifs (Microsoft Sentinel, Splunk, Elastic)
- moteur de regles plus avance (fenetre temporelle, correlation multi-events)
- authentification SSO entreprise complete
- file de traitement asynchrone pour ingestion massive
- tests automatises backend/frontend

## 14. Limites connues

- SQLite convient au MVP, pas a un usage massif multi-noeuds
- parser de regles volontairement simple
- scan de ports basique, pas un scanner de vulnerabilites complet

## 15. Depannage rapide

- Si l UI ne se met pas a jour: faire un `Ctrl+F5`
- Si `Invalid API key`: verifier `x-api-key` et role
- Si `404` sur une nouvelle route: redemarrer `uvicorn`
- Si conflit port 8000: tuer le process puis relancer

## 16. Licence et usage

Ce projet est sous licence proprietaire: voir `LICENSE`.

Resume des points importants:

- usage autorise pour evaluation non commerciale uniquement;
- commercialisation, revente, SaaS, distribution et exploitation en entreprise a but lucratif interdites sans accord ecrit du proprietaire;
- toute utilisation commerciale requiert un contrat de licence commerciale separe.

Ce projet est destine a la cyberdefense, la surveillance et la remediations sur perimetre autorise.
