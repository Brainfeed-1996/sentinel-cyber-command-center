# ============================================================
# sentinel-cyber-command-center (orchestrator)
# ============================================================
import subprocess
import asyncio
import json
import psutil
import sqlite3
import os
import random
import ipaddress
import csv
import io
import secrets
import xml.etree.ElementTree as ET
import requests
from datetime import datetime, timedelta
from typing import List, Optional, Dict, Any, Tuple

from fastapi import FastAPI, WebSocket, WebSocketDisconnect, Request, HTTPException, UploadFile, File
from fastapi.responses import HTMLResponse, FileResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates

# Imports locaux
from app.decision_engine import run_port_scan, decide
from app.models import Vulnerability
from app.core.config import settings
from app.core.reports import generate_scan_pdf

# --- CONFIGURATION ---
APP_NAME = "sentinel-cyber-command-center"
VERSION = "6.0.0"
DB_NAME = "sentinel_core.db"
STATIC_VERSION = datetime.now().strftime("%Y%m%d%H%M%S")

app = FastAPI(title=APP_NAME, version=VERSION)
app.mount("/static", StaticFiles(directory="static"), name="static")
templates = Jinja2Templates(directory="templates")

# --- KNOWLEDGE BASE & HELPERS ---

# Petite base de connaissances pour simuler la criticité des ports
PORT_RISK_MAPPING = {
    21: {"name": "FTP", "cvss": 7.5, "criticality": 3},
    22: {"name": "SSH", "cvss": 6.8, "criticality": 5}, # Accès Admin = Critique
    23: {"name": "Telnet", "cvss": 9.8, "criticality": 2}, # Legacy
    80: {"name": "HTTP", "cvss": 7.5, "criticality": 4},
    443: {"name": "HTTPS", "cvss": 7.5, "criticality": 4},
    445: {"name": "SMB", "cvss": 9.8, "criticality": 5}, # Données = Critique
    1433: {"name": "MSSQL", "cvss": 8.8, "criticality": 5},
    3306: {"name": "MySQL", "cvss": 8.8, "criticality": 5},
    3389: {"name": "RDP", "cvss": 9.8, "criticality": 4},
    5900: {"name": "VNC", "cvss": 8.8, "criticality": 3},
    8080: {"name": "HTTP-Proxy", "cvss": 7.5, "criticality": 3},
}

SEVERITY_SLA_HOURS = {
    "critical": 24,
    "high": 72,
    "medium": 168,
    "low": 336,
}

MITRE_TECHNIQUES = [
    {"technique_id": "T1190", "name": "Exploit Public-Facing Application", "tactic": "Initial Access"},
    {"technique_id": "T1110", "name": "Brute Force", "tactic": "Credential Access"},
    {"technique_id": "T1021", "name": "Remote Services", "tactic": "Lateral Movement"},
    {"technique_id": "T1059", "name": "Command and Scripting Interpreter", "tactic": "Execution"},
    {"technique_id": "T1041", "name": "Exfiltration Over C2 Channel", "tactic": "Exfiltration"},
]

DEFAULT_SIEM_FIELD_MAPPING = {
    "src_ip": "src_ip",
    "dst_ip": "dst_ip",
    "username": "user",
    "event_type": "event_type",
    "message": "message",
    "host": "host",
}

# --- API AUTH / RBAC / TENANT ---
ROLE_LEVELS = {"viewer": 1, "analyst": 2, "admin": 3}

def get_tenant(request: Optional[Request] = None) -> str:
    if request is None:
        return "default"
    return (request.headers.get("x-tenant-id") or "default").strip()

def fetch_api_key_record(api_key: str) -> Optional[sqlite3.Row]:
    if not api_key:
        return None
    with get_db() as c:
        row = c.execute("SELECT * FROM api_keys WHERE api_key = ?", (api_key,)).fetchone()
    return row

def sso_identity(request: Request) -> Optional[Tuple[str, str]]:
    if settings.SSO_MODE.lower() != "proxy":
        return None
    user = request.headers.get(settings.SSO_HEADER_USER, "").strip()
    role = request.headers.get(settings.SSO_HEADER_ROLE, "").strip() or "viewer"
    tenant = request.headers.get(settings.SSO_HEADER_TENANT, "").strip() or get_tenant(request)
    if not user:
        return None
    return role, tenant

def require_role(request: Request, min_role: str = "viewer") -> Tuple[str, str]:
    expected = settings.SENTINEL_API_KEY.strip()
    provided = request.headers.get("x-api-key", "")
    tenant_header = get_tenant(request)
    client_host = request.client.host if request.client else ""

    sso = sso_identity(request)
    if sso:
        role, tenant = sso
        if ROLE_LEVELS.get(role, 0) < ROLE_LEVELS.get(min_role, 0):
            raise HTTPException(status_code=403, detail="Insufficient role")
        return role, tenant

    if expected and provided == expected:
        return "admin", tenant_header

    # Dev fallback: local-only admin when no key is configured and no API key exists yet.
    if not expected and not provided and client_host in ("127.0.0.1", "::1", "localhost"):
        with get_db() as c:
            key_count = c.execute("SELECT COUNT(*) as c FROM api_keys").fetchone()["c"]
        if key_count == 0:
            return "admin", tenant_header

    record = fetch_api_key_record(provided)
    if not record:
        raise HTTPException(status_code=401, detail="Invalid API key")

    role = record["role"] or "viewer"
    if ROLE_LEVELS.get(role, 0) < ROLE_LEVELS.get(min_role, 0):
        raise HTTPException(status_code=403, detail="Insufficient role")

    tenant = record["tenant_id"] or tenant_header
    return role, tenant

# --- DATABASE LAYER ---
def get_db():
    """Connexion sécurisée avec gestion des verrous SQLite."""
    conn = sqlite3.connect(DB_NAME, check_same_thread=False, timeout=15)
    conn.row_factory = sqlite3.Row
    # Le mode WAL permet de lire pendant que Simulate-Attacks écrit
    conn.execute("PRAGMA journal_mode=WAL;")
    return conn

def log_audit(level: str, category: str, message: str, tenant_id: str = "default"):
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    try:
        with get_db() as c:
            c.execute("INSERT INTO events (tenant_id, ts, level, category, message) VALUES (?,?,?,?,?)", 
                      (tenant_id, ts, level, category, message))
    except:
        pass

def init_db():
    with get_db() as c:
        # Table des logs
        c.execute("""CREATE TABLE IF NOT EXISTS events 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT DEFAULT 'default', ts TEXT, level TEXT, category TEXT, message TEXT)""")
        
        # Table des scans (Vérifiée pour les graphiques)
        c.execute("""CREATE TABLE IF NOT EXISTS scan_history 
                     (id INTEGER PRIMARY KEY AUTOINCREMENT, tenant_id TEXT DEFAULT 'default', target TEXT, ports TEXT, analysis TEXT, ts TEXT)""")

        # Inventaire d'actifs
        c.execute("""CREATE TABLE IF NOT EXISTS assets (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     name TEXT,
                     ip TEXT,
                     owner TEXT,
                     environment TEXT,
                     criticality INTEGER DEFAULT 3,
                     tags TEXT,
                     first_seen TEXT,
                     last_seen TEXT,
                     UNIQUE(tenant_id, ip)
                     )""")

        # Findings sécurité
        c.execute("""CREATE TABLE IF NOT EXISTS findings (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     asset_id INTEGER,
                     cve_id TEXT,
                     kev INTEGER DEFAULT 0,
                     title TEXT,
                     description TEXT,
                     severity TEXT,
                     cvss REAL,
                     status TEXT,
                     assignee TEXT,
                     source TEXT,
                     detected_at TEXT,
                     last_seen TEXT,
                     due_at TEXT,
                     resolved_at TEXT,
                     evidence TEXT,
                     remediation TEXT,
                     mitre_tactic TEXT,
                     mitre_technique TEXT,
                     risk_score REAL,
                     exploit_available INTEGER,
                     internet_exposed INTEGER,
                     port INTEGER,
                     FOREIGN KEY(asset_id) REFERENCES assets(id)
                     )""")

        # Incidents
        c.execute("""CREATE TABLE IF NOT EXISTS incidents (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     title TEXT,
                     status TEXT,
                     severity TEXT,
                     opened_at TEXT,
                     closed_at TEXT,
                     description TEXT,
                     root_cause TEXT,
                     impacted_assets TEXT
                     )""")

        # KPI journalier (ROI/Risque)
        c.execute("""CREATE TABLE IF NOT EXISTS kpi_daily (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     date TEXT UNIQUE,
                     scans INTEGER,
                     findings_open INTEGER,
                     incidents_open INTEGER,
                     risk_score REAL,
                     mttr_hours REAL,
                     roi_estimate REAL
                     )""")

        # API keys / RBAC
        c.execute("""CREATE TABLE IF NOT EXISTS api_keys (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     name TEXT,
                     api_key TEXT UNIQUE,
                     role TEXT,
                     tenant_id TEXT DEFAULT 'default'
                     )""")

        # CVE cache
        c.execute("""CREATE TABLE IF NOT EXISTS cve_cache (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     cve_id TEXT UNIQUE,
                     data TEXT,
                     last_fetched TEXT
                     )""")

        # Compliance controls
        c.execute("""CREATE TABLE IF NOT EXISTS compliance_controls (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     framework TEXT,
                     control_id TEXT,
                     title TEXT,
                     status TEXT,
                     owner TEXT,
                     evidence TEXT,
                     last_reviewed TEXT
                     )""")

        # ROI config
        c.execute("""CREATE TABLE IF NOT EXISTS roi_config (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     cost_per_incident REAL,
                     incident_probability REAL,
                     risk_reduction_factor REAL,
                     cost_per_hour REAL,
                     avg_downtime_hours REAL,
                     updated_at TEXT
                     )""")

        # Investigation notes
        c.execute("""CREATE TABLE IF NOT EXISTS finding_notes (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     finding_id INTEGER,
                     author TEXT,
                     note TEXT,
                     created_at TEXT,
                     FOREIGN KEY(finding_id) REFERENCES findings(id)
                     )""")

        # Detection content
        c.execute("""CREATE TABLE IF NOT EXISTS detection_rules (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     name TEXT,
                     source_type TEXT,
                     query TEXT,
                     severity TEXT,
                     enabled INTEGER DEFAULT 1,
                     created_at TEXT
                     )""")

        # Response playbooks
        c.execute("""CREATE TABLE IF NOT EXISTS playbooks (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     name TEXT,
                     trigger_condition TEXT,
                     steps TEXT,
                     owner TEXT,
                     updated_at TEXT
                     )""")

        # Incident timeline (evidence, decisions, actions)
        c.execute("""CREATE TABLE IF NOT EXISTS incident_timeline (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     incident_id INTEGER,
                     event_type TEXT,
                     author TEXT,
                     details TEXT,
                     created_at TEXT,
                     FOREIGN KEY(incident_id) REFERENCES incidents(id)
                     )""")

        # SLA policy per tenant/severity
        c.execute("""CREATE TABLE IF NOT EXISTS sla_policies (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     severity TEXT,
                     hours INTEGER,
                     updated_at TEXT,
                     UNIQUE(tenant_id, severity)
                     )""")

        # SIEM connectors and field mapping
        c.execute("""CREATE TABLE IF NOT EXISTS siem_connectors (
                     id INTEGER PRIMARY KEY AUTOINCREMENT,
                     tenant_id TEXT DEFAULT 'default',
                     name TEXT,
                     provider TEXT,
                     field_mapping TEXT,
                     enabled INTEGER DEFAULT 1,
                     updated_at TEXT
                     )""")

        # Migration légère pour colonnes manquantes
        def ensure_column(table: str, column: str, ddl: str):
            cols = [r["name"] for r in c.execute(f"PRAGMA table_info({table})").fetchall()]
            if column not in cols:
                c.execute(ddl)

        ensure_column("events", "tenant_id", "ALTER TABLE events ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("scan_history", "tenant_id", "ALTER TABLE scan_history ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("assets", "tenant_id", "ALTER TABLE assets ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("findings", "tenant_id", "ALTER TABLE findings ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("incidents", "tenant_id", "ALTER TABLE incidents ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("kpi_daily", "tenant_id", "ALTER TABLE kpi_daily ADD COLUMN tenant_id TEXT DEFAULT 'default'")
        ensure_column("findings", "cve_id", "ALTER TABLE findings ADD COLUMN cve_id TEXT")
        ensure_column("findings", "kev", "ALTER TABLE findings ADD COLUMN kev INTEGER DEFAULT 0")
        ensure_column("findings", "assignee", "ALTER TABLE findings ADD COLUMN assignee TEXT")
        ensure_column("findings", "due_at", "ALTER TABLE findings ADD COLUMN due_at TEXT")
        ensure_column("findings", "resolved_at", "ALTER TABLE findings ADD COLUMN resolved_at TEXT")
        ensure_column("findings", "mitre_tactic", "ALTER TABLE findings ADD COLUMN mitre_tactic TEXT")
        ensure_column("findings", "mitre_technique", "ALTER TABLE findings ADD COLUMN mitre_technique TEXT")

        # Migration multi-tenant si unique index sur ip uniquement
        try:
            indexes = c.execute("PRAGMA index_list(assets)").fetchall()
            ip_unique = False
            for idx in indexes:
                if idx["unique"]:
                    idx_name = idx["name"]
                    idx_cols = [r["name"] for r in c.execute(f"PRAGMA index_info({idx_name})").fetchall()]
                    if idx_cols == ["ip"]:
                        ip_unique = True
                        break
            if ip_unique:
                c.execute("ALTER TABLE assets RENAME TO assets_old")
                c.execute("""CREATE TABLE assets (
                             id INTEGER PRIMARY KEY AUTOINCREMENT,
                             tenant_id TEXT DEFAULT 'default',
                             name TEXT,
                             ip TEXT,
                             owner TEXT,
                             environment TEXT,
                             criticality INTEGER DEFAULT 3,
                             tags TEXT,
                             first_seen TEXT,
                             last_seen TEXT,
                             UNIQUE(tenant_id, ip)
                             )""")
                c.execute("""INSERT INTO assets (tenant_id, name, ip, owner, environment, criticality, tags, first_seen, last_seen)
                             SELECT COALESCE(tenant_id, 'default'), name, ip, owner, environment, criticality, tags, first_seen, last_seen
                             FROM assets_old""")
                c.execute("DROP TABLE assets_old")
        except Exception:
            pass
        
        # --- SEED DATA (Force l'affichage des graphiques au démarrage) ---
        count = c.execute("SELECT COUNT(*) FROM scan_history").fetchone()[0]
        if count == 0:
            print("Injection de données initiales pour les graphiques...")
            for i in range(7, -1, -1):
                date_str = (datetime.now() - timedelta(days=i)).strftime("%Y-%m-%d")
                scans_count = random.randint(5, 15)
                for _ in range(scans_count):
                    # On insère des données passées
                    c.execute("INSERT INTO scan_history (target, ports, analysis, ts) VALUES (?,?,?,?)",
                              (f"192.168.1.{random.randint(1,254)}", "80,443", "Seed Data", f"{date_str} 12:00:00"))

        # Seed minimal playbooks
        playbook_count = c.execute("SELECT COUNT(*) FROM playbooks WHERE tenant_id = 'default'").fetchone()[0]
        if playbook_count == 0:
            defaults = [
                ("Critical Vulnerability Response", "finding.severity = critical", "1) Validate impact\n2) Isolate host\n3) Patch\n4) Verify controls", "SOC"),
                ("Suspicious Lateral Movement", "siem.category = lateral_movement", "1) Triage alert\n2) Contain account\n3) Collect forensic evidence\n4) Rotate secrets", "IR Team"),
            ]
            for name, trigger, steps, owner in defaults:
                c.execute(
                    "INSERT INTO playbooks (tenant_id, name, trigger_condition, steps, owner, updated_at) VALUES (?,?,?,?,?,?)",
                    ("default", name, trigger, steps, owner, _now())
                )

        # Seed default SLA policy if absent
        sla_count = c.execute("SELECT COUNT(*) FROM sla_policies WHERE tenant_id = 'default'").fetchone()[0]
        if sla_count == 0:
            for severity, hours in SEVERITY_SLA_HOURS.items():
                c.execute(
                    "INSERT INTO sla_policies (tenant_id, severity, hours, updated_at) VALUES (?,?,?,?)",
                    ("default", severity, hours, _now())
                )

        # Seed default SIEM connector
        connector_count = c.execute("SELECT COUNT(*) FROM siem_connectors WHERE tenant_id = 'default'").fetchone()[0]
        if connector_count == 0:
            c.execute(
                "INSERT INTO siem_connectors (tenant_id, name, provider, field_mapping, enabled, updated_at) VALUES (?,?,?,?,?,?)",
                ("default", "Generic JSON Connector", "generic", json.dumps(DEFAULT_SIEM_FIELD_MAPPING), 1, _now())
            )
        
    log_audit("INFO", "DATABASE", "System tables ready. Seed data injected.")

def _now():
    return datetime.now().strftime("%Y-%m-%d %H:%M:%S")

def _today():
    return datetime.now().strftime("%Y-%m-%d")

def get_sla_policy(tenant_id: str = "default") -> Dict[str, int]:
    policy = dict(SEVERITY_SLA_HOURS)
    with get_db() as c:
        rows = c.execute(
            "SELECT severity, hours FROM sla_policies WHERE tenant_id = ?",
            (tenant_id,)
        ).fetchall()
    for row in rows:
        sev = (row["severity"] or "").lower()
        if sev:
            policy[sev] = int(row["hours"])
    return policy

def compute_due_at(severity: str, tenant_id: str = "default") -> str:
    sev = (severity or "medium").lower()
    policy = get_sla_policy(tenant_id)
    hours = policy.get(sev, policy.get("medium", 168))
    return (datetime.now() + timedelta(hours=hours)).strftime("%Y-%m-%d %H:%M:%S")

def map_mitre_from_finding(title: str, description: str, port: int) -> Tuple[str, str]:
    text = f"{title} {description}".lower()
    if "rdp" in text or port in [3389, 5900]:
        return "Lateral Movement", "T1021"
    if "ssh" in text or "brute" in text:
        return "Credential Access", "T1110"
    if "http" in text or "public-facing" in text or port in [80, 443, 8080]:
        return "Initial Access", "T1190"
    return "Execution", "T1059"

def get_nested_value(obj: Dict[str, Any], path: str) -> Any:
    current = obj
    for part in path.split("."):
        if not isinstance(current, dict):
            return None
        if part not in current:
            return None
        current = current[part]
    return current

def normalize_siem_event(event: Dict[str, Any], mapping: Dict[str, str]) -> Dict[str, Any]:
    normalized = {}
    for internal_field, source_path in mapping.items():
        value = get_nested_value(event, source_path) if "." in source_path else event.get(source_path)
        normalized[internal_field] = value
    normalized["raw"] = event
    return normalized

def evaluate_query_part(part: str, event: Dict[str, Any]) -> bool:
    for operator in [" contains ", " == ", " != ", " >= ", " <= ", " > ", " < "]:
        if operator in part:
            field, value = part.split(operator, 1)
            field = field.strip()
            value = value.strip().strip("'").strip('"')
            ev = event.get(field)
            if operator.strip() == "contains":
                return value.lower() in str(ev or "").lower()
            if ev is None:
                return False
            if operator.strip() in [">", "<", ">=", "<="]:
                try:
                    left = float(ev)
                    right = float(value)
                except Exception:
                    return False
                if operator.strip() == ">":
                    return left > right
                if operator.strip() == "<":
                    return left < right
                if operator.strip() == ">=":
                    return left >= right
                if operator.strip() == "<=":
                    return left <= right
            if operator.strip() == "==":
                return str(ev).lower() == value.lower()
            if operator.strip() == "!=":
                return str(ev).lower() != value.lower()
    return False

def evaluate_detection_query(query: str, event: Dict[str, Any]) -> bool:
    if not query.strip():
        return False
    parts = [p.strip() for p in query.split(" and ")]
    return all(evaluate_query_part(p, event) for p in parts if p)

def upsert_asset(ip: str, name: str = "", owner: str = "", environment: str = "prod", criticality: Optional[int] = None, tags: str = "", tenant_id: str = "default") -> int:
    with get_db() as c:
        row = c.execute("SELECT id FROM assets WHERE ip = ? AND tenant_id = ?", (ip, tenant_id)).fetchone()
        if row:
            c.execute("""UPDATE assets
                         SET name = COALESCE(NULLIF(?, ''), name),
                             owner = COALESCE(NULLIF(?, ''), owner),
                             environment = COALESCE(NULLIF(?, ''), environment),
                             criticality = COALESCE(?, criticality),
                             tags = COALESCE(NULLIF(?, ''), tags),
                             last_seen = ?
                         WHERE ip = ? AND tenant_id = ?""",
                      (name, owner, environment, criticality, tags, _now(), ip, tenant_id))
            return row["id"]
        if criticality is None:
            criticality = 3
        c.execute("""INSERT INTO assets (tenant_id, name, ip, owner, environment, criticality, tags, first_seen, last_seen)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                  (tenant_id, name, ip, owner, environment, criticality, tags, _now(), _now()))
        asset_id = c.execute("SELECT id FROM assets WHERE ip = ? AND tenant_id = ?", (ip, tenant_id)).fetchone()
        return asset_id["id"] if asset_id else 0

def create_finding(asset_id: int, title: str, description: str, severity: str, cvss: float, source: str,
                   risk_score: float, exploit_available: bool, internet_exposed: bool, port: int, remediation: str,
                   tenant_id: str = "default", cve_id: str = "", kev: bool = False):
    mitre_tactic, mitre_technique = map_mitre_from_finding(title, description, port)
    with get_db() as c:
        c.execute("""INSERT INTO findings 
                     (tenant_id, asset_id, cve_id, kev, title, description, severity, cvss, status, assignee, source, detected_at, last_seen, due_at, resolved_at, evidence, remediation, 
                      mitre_tactic, mitre_technique, risk_score, exploit_available, internet_exposed, port)
                     VALUES (?, ?, ?, ?, ?, ?, ?, ?, 'open', '', ?, ?, ?, ?, '', '', ?, ?, ?, ?, ?, ?, ?)""",
                  (tenant_id, asset_id, cve_id, 1 if kev else 0, title, description, severity, cvss, source, _now(), _now(), compute_due_at(severity, tenant_id), remediation,
                   mitre_tactic, mitre_technique, risk_score, 1 if exploit_available else 0, 1 if internet_exposed else 0, port))

def compute_kpis(tenant_id: str = "default") -> Dict[str, Any]:
    with get_db() as c:
        assets = c.execute("SELECT COUNT(*) as c FROM assets WHERE tenant_id = ?", (tenant_id,)).fetchone()["c"]
        findings_open = c.execute("SELECT COUNT(*) as c FROM findings WHERE status = 'open' AND tenant_id = ?", (tenant_id,)).fetchone()["c"]
        incidents_open = c.execute("SELECT COUNT(*) as c FROM incidents WHERE status = 'open' AND tenant_id = ?", (tenant_id,)).fetchone()["c"]
        risk_avg = c.execute("SELECT AVG(risk_score) as r FROM findings WHERE status = 'open' AND tenant_id = ?", (tenant_id,)).fetchone()["r"]
        risk_score = round(risk_avg or 0, 1)
    roi_estimate = round(calculate_roi(tenant_id, findings_open, risk_score), 2)
    return {
        "assets": assets,
        "findings_open": findings_open,
        "incidents_open": incidents_open,
        "risk_score": risk_score,
        "roi_estimate": roi_estimate
    }

def get_roi_config(tenant_id: str) -> Dict[str, float]:
    with get_db() as c:
        row = c.execute("SELECT * FROM roi_config WHERE tenant_id = ? ORDER BY id DESC LIMIT 1", (tenant_id,)).fetchone()
    if row:
        return {
            "cost_per_incident": float(row["cost_per_incident"]),
            "incident_probability": float(row["incident_probability"]),
            "risk_reduction_factor": float(row["risk_reduction_factor"]),
            "cost_per_hour": float(row["cost_per_hour"]),
            "avg_downtime_hours": float(row["avg_downtime_hours"]),
        }
    return {
        "cost_per_incident": float(settings.ROI_COST_PER_INCIDENT),
        "incident_probability": float(settings.ROI_INCIDENT_PROBABILITY),
        "risk_reduction_factor": float(settings.ROI_RISK_REDUCTION_FACTOR),
        "cost_per_hour": float(settings.ROI_COST_PER_HOUR),
        "avg_downtime_hours": float(settings.ROI_AVG_DOWNTIME_HOURS),
    }

def calculate_roi(tenant_id: str, findings_open: int, risk_score: float) -> float:
    cfg = get_roi_config(tenant_id)
    base_risk = (risk_score / 100.0) if risk_score else 0.0
    incident_cost = cfg["cost_per_incident"] + (cfg["avg_downtime_hours"] * cfg["cost_per_hour"])
    expected_loss = incident_cost * cfg["incident_probability"] * base_risk
    reduction = expected_loss * cfg["risk_reduction_factor"]
    scaler = max(1.0, min(10.0, findings_open / 10.0))
    return reduction * scaler

def compute_mttr_hours(tenant_id: str) -> float:
    with get_db() as c:
        rows = c.execute(
            "SELECT detected_at, resolved_at FROM findings WHERE tenant_id = ? AND status = 'resolved' AND resolved_at != ''",
            (tenant_id,)
        ).fetchall()
    if not rows:
        return 0.0
    durations = []
    for row in rows:
        try:
            start = datetime.strptime(row["detected_at"], "%Y-%m-%d %H:%M:%S")
            end = datetime.strptime(row["resolved_at"], "%Y-%m-%d %H:%M:%S")
            durations.append((end - start).total_seconds() / 3600.0)
        except Exception:
            continue
    if not durations:
        return 0.0
    return round(sum(durations) / len(durations), 2)

def compute_posture(tenant_id: str) -> Dict[str, Any]:
    now = datetime.now()
    with get_db() as c:
        open_rows = c.execute(
            "SELECT due_at, kev, severity FROM findings WHERE tenant_id = ? AND status = 'open'",
            (tenant_id,)
        ).fetchall()
        detection_enabled = c.execute(
            "SELECT COUNT(*) as c FROM detection_rules WHERE tenant_id = ? AND enabled = 1",
            (tenant_id,)
        ).fetchone()["c"]
        playbooks = c.execute(
            "SELECT COUNT(*) as c FROM playbooks WHERE tenant_id = ?",
            (tenant_id,)
        ).fetchone()["c"]

    sla_breach = 0
    kev_open = 0
    critical_open = 0
    for row in open_rows:
        if row["kev"] == 1:
            kev_open += 1
        if (row["severity"] or "").lower() == "critical":
            critical_open += 1
        due = row["due_at"] or ""
        if due:
            try:
                due_dt = datetime.strptime(due, "%Y-%m-%d %H:%M:%S")
                if due_dt < now:
                    sla_breach += 1
            except Exception:
                continue

    return {
        "sla_breach_open": sla_breach,
        "kev_open": kev_open,
        "critical_open": critical_open,
        "detection_rules_enabled": detection_enabled,
        "playbooks_count": playbooks,
        "mttr_hours": compute_mttr_hours(tenant_id),
    }

def score_to_severity(score: float) -> str:
    if score >= 85:
        return "critical"
    if score >= 60:
        return "high"
    if score >= 40:
        return "medium"
    return "low"

def cached_cve(cve_id: str) -> Optional[Dict[str, Any]]:
    with get_db() as c:
        row = c.execute("SELECT data FROM cve_cache WHERE cve_id = ?", (cve_id,)).fetchone()
    if not row:
        return None
    try:
        return json.loads(row["data"])
    except Exception:
        return None

def save_cve_cache(cve_id: str, data: Dict[str, Any]):
    with get_db() as c:
        existing = c.execute("SELECT id FROM cve_cache WHERE cve_id = ?", (cve_id,)).fetchone()
        payload = json.dumps(data)
        if existing:
            c.execute("UPDATE cve_cache SET data = ?, last_fetched = ? WHERE cve_id = ?", (payload, _now(), cve_id))
        else:
            c.execute("INSERT INTO cve_cache (cve_id, data, last_fetched) VALUES (?,?,?)", (cve_id, payload, _now()))

def fetch_nvd_cve(cve_id: str) -> Dict[str, Any]:
    api_key = settings.NVD_API_KEY.strip()
    headers = {"User-Agent": "SentinelUltimateX/1.0"}
    if api_key:
        headers["apiKey"] = api_key
    url = f"https://services.nvd.nist.gov/rest/json/cves/2.0?cveId={cve_id}"
    resp = requests.get(url, headers=headers, timeout=10)
    if resp.status_code != 200:
        return {"nvd_error": f"HTTP {resp.status_code}"}
    data = resp.json()
    try:
        cve = data["vulnerabilities"][0]["cve"]
        descriptions = cve.get("descriptions", [])
        desc = ""
        for d in descriptions:
            if d.get("lang") == "en":
                desc = d.get("value", "")
                break
        metrics = cve.get("metrics", {})
        cvss = None
        if "cvssMetricV31" in metrics:
            cvss = metrics["cvssMetricV31"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV30" in metrics:
            cvss = metrics["cvssMetricV30"][0]["cvssData"]["baseScore"]
        elif "cvssMetricV2" in metrics:
            cvss = metrics["cvssMetricV2"][0]["cvssData"]["baseScore"]
        refs = [r.get("url") for r in cve.get("references", []) if r.get("url")]
        return {"cve_id": cve_id, "description": desc, "cvss": cvss, "references": refs}
    except Exception:
        return {"nvd_error": "parse_error"}

def fetch_cisa_kev(cve_id: str) -> Dict[str, Any]:
    url = settings.CISA_KEV_URL.strip()
    if not url:
        return {"kev": False}
    try:
        resp = requests.get(url, timeout=12)
        if resp.status_code != 200:
            return {"kev_error": f"HTTP {resp.status_code}"}
        data = resp.json()
        for item in data.get("vulnerabilities", []):
            if item.get("cveID") == cve_id:
                return {
                    "kev": True,
                    "kev_due_date": item.get("dueDate", ""),
                    "kev_product": item.get("product", ""),
                    "kev_vendor": item.get("vendorProject", ""),
                    "kev_ransomware": item.get("knownRansomwareCampaignUse", "")
                }
    except Exception:
        return {"kev": False}
    return {"kev": False}

def get_cve_enrichment(cve_id: str) -> Dict[str, Any]:
    cached = cached_cve(cve_id)
    if cached:
        return cached
    nvd = fetch_nvd_cve(cve_id)
    kev = fetch_cisa_kev(cve_id)
    merged = {"cve_id": cve_id, **nvd, **kev}
    save_cve_cache(cve_id, merged)
    return merged

# --- CORE ENGINE ---
class SentinelEngine:
    def __init__(self):
        self.locked_down = False
        self.threat_level = "NORMAL"

    def telemetry(self):
        try:
            with get_db() as c:
                logs = c.execute("SELECT * FROM events ORDER BY id DESC LIMIT 15").fetchall()
                open_findings = c.execute("SELECT COUNT(*) as c FROM findings WHERE status='open'").fetchone()["c"]
                open_incidents = c.execute("SELECT COUNT(*) as c FROM incidents WHERE status='open'").fetchone()["c"]
            return {
                "cpu": psutil.cpu_percent(),
                "ram": psutil.virtual_memory().percent,
                "threat_score": max(2, min(95, int(open_findings * 2 + open_incidents * 8))) if not self.locked_down else 2,
                "open_findings": open_findings,
                "open_incidents": open_incidents,
                "logs": [dict(l) for l in logs]
            }
        except:
            return {"cpu": 0, "ram": 0, "threat_score": 0, "logs": []}

sentinel = SentinelEngine()

# --- WEBSOCKET MANAGER ---
class ConnectionManager:
    def __init__(self):
        self.active_connections: List[WebSocket] = []
    async def connect(self, ws: WebSocket):
        await ws.accept()
        self.active_connections.append(ws)
    def disconnect(self, ws: WebSocket):
        if ws in self.active_connections:
            self.active_connections.remove(ws)
    async def broadcast(self, message: dict):
        for connection in self.active_connections:
            try: await connection.send_json(message)
            except: pass

manager = ConnectionManager()

# --- TASKS ---
async def data_stream():
    while True:
        await manager.broadcast({"type": "UPDATE", "payload": sentinel.telemetry()})
        await asyncio.sleep(2)

@app.on_event("startup")
async def startup_event():
    init_db()
    asyncio.create_task(data_stream())

# --- ROUTES ---

@app.get("/", response_class=HTMLResponse)
async def get_dashboard(request: Request):
    return templates.TemplateResponse("index.html", {"request": request, "static_version": STATIC_VERSION})

@app.get("/executive", response_class=HTMLResponse)
async def get_executive(request: Request):
    return templates.TemplateResponse("executive.html", {"request": request, "static_version": STATIC_VERSION})

@app.get("/cases", response_class=HTMLResponse)
async def get_cases(request: Request):
    return templates.TemplateResponse("cases.html", {"request": request, "static_version": STATIC_VERSION})

@app.get("/siem-studio", response_class=HTMLResponse)
async def get_siem_studio(request: Request):
    return templates.TemplateResponse("siem_studio.html", {"request": request, "static_version": STATIC_VERSION})

@app.get("/scan/{ip}")
async def api_scan(ip: str, request: Request):
    # Validation de l'IP pour éviter les injections
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        return {"error": "Adresse IP invalide"}

    scan_data = await run_port_scan(ip)
    analysis_report = []

    tenant_id = get_tenant(request)
    asset_id = upsert_asset(ip=ip, tenant_id=tenant_id)
    
    for srv in scan_data["services"]:
        port_info = PORT_RISK_MAPPING.get(srv['port'], {"name": "Unknown", "cvss": 5.0, "criticality": 3})
        
        # Création d'un objet Vulnerability complet pour les agents
        vuln = Vulnerability(
            cve_id=f"SVC-{port_info['name']}-{srv['port']}",
            cvss_score=port_info['cvss'],
            description=f"Service {port_info['name']} détecté sur le port {srv['port']} avec la bannière : {srv['banner']}",
            asset=ip,
            port=srv['port'],
            internet_exposed=True, # Le scan vient de l'extérieur
            business_criticality=port_info['criticality']
        )
        
        decision = decide(vuln)
        analysis_report.append({
            "port": srv["port"],
            "banner": srv["banner"],
            "verdict": decision["decision"],
            "score": decision["priority_score"],
            "justification": decision["justification"],
            "agent_scores": decision["agent_scores"]
        })

        create_finding(
            asset_id=asset_id,
            title=f"{port_info['name']} service exposed on port {srv['port']}",
            description=f"Detected service {port_info['name']} on port {srv['port']} with banner: {srv['banner']}",
            severity=score_to_severity(decision["priority_score"]),
            cvss=port_info["cvss"],
            source="port_scan",
            risk_score=decision["priority_score"],
            exploit_available=decision["priority_score"] >= 85,
            internet_exposed=True,
            port=srv["port"],
            remediation="Review exposure, restrict network access, and patch or harden the service.",
            tenant_id=tenant_id
        )
    
    ts = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    ports_str = ",".join([str(s["port"]) for s in scan_data["services"]])
    
    # On stocke une version plus riche de l'analyse
    analysis_for_db = json.dumps([
        {"port": r["port"], "verdict": r["verdict"], "score": r["score"]} for r in analysis_report
    ])
    
    with get_db() as c:
        c.execute("INSERT INTO scan_history (tenant_id, target, ports, analysis, ts) VALUES (?,?,?,?,?)",
                  (tenant_id, ip, ports_str, analysis_for_db, ts))
        
    log_audit("INFO", "SCAN", f"Scan completed for {ip}", tenant_id=tenant_id)
    return {"target": ip, "scan": {"open_ports": [s["port"] for s in scan_data["services"]]}, "results": analysis_report}

# --- ROUTES API POUR LES GRAPHIQUES ---

@app.get("/api/stats")
async def get_stats(request: Request):
    """Fournit les données pour le graphique linéaire (Analyse temporelle)."""
    try:
        tenant_id = get_tenant(request)
        with get_db() as c:
            query = """
                SELECT date(ts) as d, COUNT(*) as c 
                FROM scan_history 
                WHERE ts IS NOT NULL AND tenant_id = ?
                GROUP BY d 
                ORDER BY d ASC 
                LIMIT 14
            """
            rows = c.execute(query, (tenant_id,)).fetchall()

        if not rows:
            return {"labels": ["No Data"], "data": [0]}

        return {
            "labels": [r["d"] for r in rows],
            "data": [r["c"] for r in rows]
        }
    except Exception as e:
        print(f"Erreur API Stats: {e}")
        return {"labels": ["Error"], "data": [0]}

@app.get("/api/overview")
async def get_overview(request: Request):
    tenant_id = get_tenant(request)
    kpis = compute_kpis(tenant_id)
    posture = compute_posture(tenant_id)
    return {
        "assets": kpis["assets"],
        "findings_open": kpis["findings_open"],
        "incidents_open": kpis["incidents_open"],
        "risk_score": kpis["risk_score"],
        "roi_estimate": kpis["roi_estimate"],
        "sla_breach_open": posture["sla_breach_open"],
        "kev_open": posture["kev_open"],
        "mttr_hours": posture["mttr_hours"]
    }

@app.get("/api/health")
async def health():
    return {"status": "ok", "service": APP_NAME, "version": VERSION, "ts": _now()}

@app.get("/api/posture")
async def posture(request: Request):
    tenant_id = get_tenant(request)
    return compute_posture(tenant_id)

@app.get("/api/cases/summary")
async def cases_summary(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        backlog = c.execute("SELECT COUNT(*) as c FROM findings WHERE tenant_id = ? AND status IN ('open','in_progress')", (tenant_id,)).fetchone()["c"]
        assigned = c.execute("SELECT COUNT(*) as c FROM findings WHERE tenant_id = ? AND assignee != '' AND status IN ('open','in_progress')", (tenant_id,)).fetchone()["c"]
        unresolved_critical = c.execute("SELECT COUNT(*) as c FROM findings WHERE tenant_id = ? AND severity = 'critical' AND status != 'resolved'", (tenant_id,)).fetchone()["c"]
    posture_data = compute_posture(tenant_id)
    return {
        "backlog": backlog,
        "assigned": assigned,
        "unresolved_critical": unresolved_critical,
        "sla_breach_open": posture_data["sla_breach_open"],
        "mttr_hours": posture_data["mttr_hours"],
    }

@app.get("/api/activity")
async def get_activity(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM events WHERE tenant_id = ? ORDER BY id DESC LIMIT 50", (tenant_id,)).fetchall()
    return {"events": [dict(r) for r in rows]}

@app.get("/api/assets")
async def list_assets(request: Request, q: Optional[str] = None):
    tenant_id = get_tenant(request)
    with get_db() as c:
        if q:
            rows = c.execute("SELECT * FROM assets WHERE tenant_id = ? AND (ip LIKE ? OR name LIKE ?) ORDER BY last_seen DESC", (tenant_id, f"%{q}%", f"%{q}%")).fetchall()
        else:
            rows = c.execute("SELECT * FROM assets WHERE tenant_id = ? ORDER BY last_seen DESC", (tenant_id,)).fetchall()
    return {"assets": [dict(r) for r in rows]}

@app.post("/api/assets")
async def create_asset(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    ip = payload.get("ip", "").strip()
    if not ip:
        raise HTTPException(status_code=400, detail="ip required")
    try:
        ipaddress.ip_address(ip)
    except ValueError:
        raise HTTPException(status_code=400, detail="invalid ip")
    asset_id = upsert_asset(
        ip=ip,
        name=payload.get("name", ""),
        owner=payload.get("owner", ""),
        environment=payload.get("environment", "prod"),
        criticality=payload.get("criticality"),
        tags=payload.get("tags", ""),
        tenant_id=tenant_id
    )
    return {"status": "ok", "asset_id": asset_id}

@app.get("/api/findings")
async def list_findings(request: Request, status: str = "open"):
    tenant_id = get_tenant(request)
    with get_db() as c:
        if status == "all":
            rows = c.execute(
                """SELECT f.*, a.ip as asset_ip, a.name as asset_name
                   FROM findings f LEFT JOIN assets a ON f.asset_id = a.id
                   WHERE f.tenant_id = ?
                   ORDER BY f.risk_score DESC LIMIT 400""",
                (tenant_id,),
            ).fetchall()
        else:
            rows = c.execute(
                """SELECT f.*, a.ip as asset_ip, a.name as asset_name
                   FROM findings f LEFT JOIN assets a ON f.asset_id = a.id
                   WHERE f.status = ? AND f.tenant_id = ?
                   ORDER BY f.risk_score DESC LIMIT 200""",
                (status, tenant_id),
            ).fetchall()
    findings = [dict(r) for r in rows]
    now = datetime.now()
    for f in findings:
        due = f.get("due_at") or ""
        breached = False
        if due:
            try:
                breached = datetime.strptime(due, "%Y-%m-%d %H:%M:%S") < now and f.get("status") != "resolved"
            except Exception:
                breached = False
        f["sla_breached"] = breached
    return {"findings": findings}

@app.post("/api/findings")
async def create_finding_api(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    asset_ip = payload.get("asset_ip", "").strip()
    if not asset_ip:
        raise HTTPException(status_code=400, detail="asset_ip required")
    cve_id = payload.get("cve_id", "").strip()
    kev = False
    if cve_id:
        enrichment = get_cve_enrichment(cve_id)
        if "cvss" in enrichment and enrichment["cvss"]:
            payload["cvss"] = enrichment["cvss"]
        kev = bool(enrichment.get("kev", False))
    asset_id = upsert_asset(ip=asset_ip, name=payload.get("asset_name", ""), criticality=payload.get("criticality"), tenant_id=tenant_id)
    create_finding(
        asset_id=asset_id,
        cve_id=cve_id,
        kev=kev,
        title=payload.get("title", "Unnamed finding"),
        description=payload.get("description", ""),
        severity=payload.get("severity", "medium"),
        cvss=float(payload.get("cvss", 5.0)),
        source=payload.get("source", "ingest"),
        risk_score=float(payload.get("risk_score", 50.0)),
        exploit_available=bool(payload.get("exploit_available", False)),
        internet_exposed=bool(payload.get("internet_exposed", False)),
        port=int(payload.get("port", 0)),
        remediation=payload.get("remediation", ""),
        tenant_id=tenant_id
    )
    return {"status": "ok"}

@app.patch("/api/findings/{finding_id}")
async def update_finding(finding_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    allowed = {"status", "severity", "assignee", "remediation", "risk_score"}
    updates = {k: payload[k] for k in allowed if k in payload}
    if not updates:
        raise HTTPException(status_code=400, detail="No updatable fields provided")

    values = []
    set_parts = []
    for key, value in updates.items():
        set_parts.append(f"{key} = ?")
        values.append(value)

    if "severity" in updates and "status" not in updates:
        set_parts.append("due_at = ?")
        values.append(compute_due_at(str(updates["severity"]), tenant_id))

    if updates.get("status") == "resolved":
        set_parts.append("resolved_at = ?")
        values.append(_now())
    elif "status" in updates and updates["status"] != "resolved":
        set_parts.append("resolved_at = ''")

    set_parts.append("last_seen = ?")
    values.append(_now())
    values.extend([finding_id, tenant_id])

    with get_db() as c:
        row = c.execute("SELECT id, title FROM findings WHERE id = ? AND tenant_id = ?", (finding_id, tenant_id)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        c.execute(f"UPDATE findings SET {', '.join(set_parts)} WHERE id = ? AND tenant_id = ?", tuple(values))
    log_audit("INFO", "FINDING", f"Finding updated #{finding_id}", tenant_id=tenant_id)
    return {"status": "ok", "finding_id": finding_id}

@app.post("/api/findings/{finding_id}/notes")
async def add_finding_note(finding_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    note = (payload.get("note") or "").strip()
    author = (payload.get("author") or "analyst").strip()
    if not note:
        raise HTTPException(status_code=400, detail="note required")
    with get_db() as c:
        row = c.execute("SELECT id FROM findings WHERE id = ? AND tenant_id = ?", (finding_id, tenant_id)).fetchone()
        if not row:
            raise HTTPException(status_code=404, detail="Finding not found")
        c.execute(
            "INSERT INTO finding_notes (tenant_id, finding_id, author, note, created_at) VALUES (?,?,?,?,?)",
            (tenant_id, finding_id, author, note, _now())
        )
    return {"status": "ok"}

@app.get("/api/findings/{finding_id}/notes")
async def list_finding_notes(finding_id: int, request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute(
            "SELECT id, author, note, created_at FROM finding_notes WHERE tenant_id = ? AND finding_id = ? ORDER BY id DESC",
            (tenant_id, finding_id)
        ).fetchall()
    return {"notes": [dict(r) for r in rows]}

@app.post("/api/findings/{finding_id}/promote-incident")
async def promote_finding_to_incident(finding_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    with get_db() as c:
        finding = c.execute(
            "SELECT * FROM findings WHERE id = ? AND tenant_id = ?",
            (finding_id, tenant_id)
        ).fetchone()
        if not finding:
            raise HTTPException(status_code=404, detail="Finding not found")
        title = f"Incident from finding #{finding_id}: {finding['title']}"
        c.execute(
            """INSERT INTO incidents (tenant_id, title, status, severity, opened_at, closed_at, description, root_cause, impacted_assets)
               VALUES (?, ?, 'open', ?, ?, '', ?, '', ?)""",
            (
                tenant_id,
                title,
                finding["severity"] or "medium",
                _now(),
                finding["description"] or "",
                str(finding["asset_id"]),
            )
        )
        c.execute("UPDATE findings SET status = 'in_progress', last_seen = ? WHERE id = ? AND tenant_id = ?", (_now(), finding_id, tenant_id))
        incident_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO incident_timeline (tenant_id, incident_id, event_type, author, details, created_at) VALUES (?,?,?,?,?,?)",
            (tenant_id, incident_id, "decision", "system", f"Promoted from finding #{finding_id}", _now())
        )
    log_audit("WARNING", "INCIDENT", f"Finding #{finding_id} promoted to incident #{incident_id}", tenant_id=tenant_id)
    return {"status": "ok", "incident_id": incident_id}

@app.get("/api/incidents")
async def list_incidents(request: Request, status: str = "open"):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM incidents WHERE status = ? AND tenant_id = ? ORDER BY opened_at DESC LIMIT 100", (status, tenant_id)).fetchall()
    return {"incidents": [dict(r) for r in rows]}

@app.post("/api/incidents")
async def create_incident(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    title = payload.get("title", "").strip()
    if not title:
        raise HTTPException(status_code=400, detail="title required")
    with get_db() as c:
        c.execute("""INSERT INTO incidents (tenant_id, title, status, severity, opened_at, closed_at, description, root_cause, impacted_assets)
                     VALUES (?, ?, 'open', ?, ?, '', ?, ?, ?)""",
                  (tenant_id, title, payload.get("severity", "medium"), _now(), payload.get("description", ""),
                   payload.get("root_cause", ""), payload.get("impacted_assets", "")))
        incident_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
        c.execute(
            "INSERT INTO incident_timeline (tenant_id, incident_id, event_type, author, details, created_at) VALUES (?,?,?,?,?,?)",
            (tenant_id, incident_id, "decision", payload.get("author", "analyst"), "Incident created", _now())
        )
    log_audit("WARNING", "INCIDENT", f"Incident opened: {title}", tenant_id=tenant_id)
    return {"status": "ok", "incident_id": incident_id}

@app.get("/api/incidents/{incident_id}/timeline")
async def get_incident_timeline(incident_id: int, request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute(
            "SELECT id, event_type, author, details, created_at FROM incident_timeline WHERE tenant_id = ? AND incident_id = ? ORDER BY id DESC",
            (tenant_id, incident_id)
        ).fetchall()
    return {"timeline": [dict(r) for r in rows]}

@app.post("/api/incidents/{incident_id}/timeline")
async def add_incident_timeline_event(incident_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    event_type = (payload.get("event_type") or "note").strip().lower()
    author = (payload.get("author") or "analyst").strip()
    details = (payload.get("details") or "").strip()
    if not details:
        raise HTTPException(status_code=400, detail="details required")
    with get_db() as c:
        incident = c.execute("SELECT id FROM incidents WHERE id = ? AND tenant_id = ?", (incident_id, tenant_id)).fetchone()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        c.execute(
            "INSERT INTO incident_timeline (tenant_id, incident_id, event_type, author, details, created_at) VALUES (?,?,?,?,?,?)",
            (tenant_id, incident_id, event_type, author, details, _now())
        )
    return {"status": "ok"}

@app.post("/api/incidents/{incident_id}/evidence")
async def add_incident_evidence(incident_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    details = (payload.get("details") or "").strip()
    if not details:
        raise HTTPException(status_code=400, detail="details required")
    with get_db() as c:
        incident = c.execute("SELECT id FROM incidents WHERE id = ? AND tenant_id = ?", (incident_id, tenant_id)).fetchone()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        c.execute(
            "INSERT INTO incident_timeline (tenant_id, incident_id, event_type, author, details, created_at) VALUES (?,?,?,?,?,?)",
            (tenant_id, incident_id, "evidence", payload.get("author", "analyst"), details, _now())
        )
    return {"status": "ok"}

@app.post("/api/incidents/{incident_id}/decision")
async def add_incident_decision(incident_id: int, request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    details = (payload.get("details") or "").strip()
    if not details:
        raise HTTPException(status_code=400, detail="details required")
    with get_db() as c:
        incident = c.execute("SELECT id FROM incidents WHERE id = ? AND tenant_id = ?", (incident_id, tenant_id)).fetchone()
        if not incident:
            raise HTTPException(status_code=404, detail="Incident not found")
        c.execute(
            "INSERT INTO incident_timeline (tenant_id, incident_id, event_type, author, details, created_at) VALUES (?,?,?,?,?,?)",
            (tenant_id, incident_id, "decision", payload.get("author", "analyst"), details, _now())
        )
    return {"status": "ok"}

@app.get("/api/compliance")
async def list_compliance(request: Request, framework: Optional[str] = None):
    tenant_id = get_tenant(request)
    with get_db() as c:
        if framework:
            rows = c.execute("SELECT * FROM compliance_controls WHERE tenant_id = ? AND framework = ? ORDER BY control_id ASC", (tenant_id, framework)).fetchall()
        else:
            rows = c.execute("SELECT * FROM compliance_controls WHERE tenant_id = ? ORDER BY framework, control_id", (tenant_id,)).fetchall()
    return {"controls": [dict(r) for r in rows]}

@app.post("/api/compliance")
async def upsert_compliance(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    framework = payload.get("framework", "").strip()
    control_id = payload.get("control_id", "").strip()
    if not framework or not control_id:
        raise HTTPException(status_code=400, detail="framework and control_id required")
    with get_db() as c:
        row = c.execute("SELECT id FROM compliance_controls WHERE tenant_id = ? AND framework = ? AND control_id = ?", (tenant_id, framework, control_id)).fetchone()
        if row:
            c.execute("""UPDATE compliance_controls
                         SET title = COALESCE(NULLIF(?, ''), title),
                             status = COALESCE(NULLIF(?, ''), status),
                             owner = COALESCE(NULLIF(?, ''), owner),
                             evidence = COALESCE(NULLIF(?, ''), evidence),
                             last_reviewed = ?
                         WHERE id = ?""",
                      (payload.get("title", ""), payload.get("status", ""), payload.get("owner", ""), payload.get("evidence", ""), _now(), row["id"]))
        else:
            c.execute("""INSERT INTO compliance_controls (tenant_id, framework, control_id, title, status, owner, evidence, last_reviewed)
                         VALUES (?, ?, ?, ?, ?, ?, ?, ?)""",
                      (tenant_id, framework, control_id, payload.get("title", ""), payload.get("status", "todo"), payload.get("owner", ""), payload.get("evidence", ""), _now()))
    log_audit("INFO", "COMPLIANCE", f"Control upserted: {framework} {control_id}", tenant_id=tenant_id)
    return {"status": "ok"}

@app.get("/api/sla-policy")
async def get_sla_policy_api(request: Request):
    tenant_id = get_tenant(request)
    return {"tenant_id": tenant_id, "policy": get_sla_policy(tenant_id)}

@app.put("/api/sla-policy")
async def update_sla_policy(request: Request):
    role, tenant_id = require_role(request, "admin")
    payload = await request.json()
    policy = payload.get("policy", {})
    if not isinstance(policy, dict):
        raise HTTPException(status_code=400, detail="policy must be an object")
    with get_db() as c:
        for severity, hours in policy.items():
            sev = str(severity).lower().strip()
            if sev not in SEVERITY_SLA_HOURS:
                continue
            h = int(hours)
            row = c.execute(
                "SELECT id FROM sla_policies WHERE tenant_id = ? AND severity = ?",
                (tenant_id, sev)
            ).fetchone()
            if row:
                c.execute(
                    "UPDATE sla_policies SET hours = ?, updated_at = ? WHERE id = ?",
                    (h, _now(), row["id"])
                )
            else:
                c.execute(
                    "INSERT INTO sla_policies (tenant_id, severity, hours, updated_at) VALUES (?,?,?,?)",
                    (tenant_id, sev, h, _now())
                )
    log_audit("INFO", "SLA", "SLA policy updated", tenant_id=tenant_id)
    return {"status": "ok", "policy": get_sla_policy(tenant_id)}

@app.get("/api/playbooks")
async def list_playbooks(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM playbooks WHERE tenant_id = ? ORDER BY id DESC", (tenant_id,)).fetchall()
    return {"playbooks": [dict(r) for r in rows]}

@app.post("/api/playbooks")
async def upsert_playbook(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name required")
    with get_db() as c:
        row = c.execute("SELECT id FROM playbooks WHERE tenant_id = ? AND name = ?", (tenant_id, name)).fetchone()
        if row:
            c.execute(
                """UPDATE playbooks
                   SET trigger_condition = ?, steps = ?, owner = ?, updated_at = ?
                   WHERE id = ?""",
                (
                    payload.get("trigger_condition", ""),
                    payload.get("steps", ""),
                    payload.get("owner", ""),
                    _now(),
                    row["id"],
                ),
            )
        else:
            c.execute(
                "INSERT INTO playbooks (tenant_id, name, trigger_condition, steps, owner, updated_at) VALUES (?,?,?,?,?,?)",
                (
                    tenant_id,
                    name,
                    payload.get("trigger_condition", ""),
                    payload.get("steps", ""),
                    payload.get("owner", ""),
                    _now(),
                ),
            )
    return {"status": "ok"}

@app.get("/api/detection-rules")
async def list_detection_rules(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM detection_rules WHERE tenant_id = ? ORDER BY id DESC", (tenant_id,)).fetchall()
    return {"rules": [dict(r) for r in rows]}

@app.post("/api/detection-rules")
async def create_detection_rule(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    name = (payload.get("name") or "").strip()
    query = (payload.get("query") or "").strip()
    if not name or not query:
        raise HTTPException(status_code=400, detail="name and query required")
    with get_db() as c:
        c.execute(
            """INSERT INTO detection_rules (tenant_id, name, source_type, query, severity, enabled, created_at)
               VALUES (?, ?, ?, ?, ?, ?, ?)""",
            (
                tenant_id,
                name,
                payload.get("source_type", "siem"),
                query,
                payload.get("severity", "medium"),
                1 if payload.get("enabled", True) else 0,
                _now(),
            ),
        )
    return {"status": "ok"}

@app.get("/api/siem/connectors")
async def list_siem_connectors(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM siem_connectors WHERE tenant_id = ? ORDER BY id DESC", (tenant_id,)).fetchall()
    connectors = []
    for row in rows:
        item = dict(row)
        try:
            item["field_mapping"] = json.loads(item.get("field_mapping") or "{}")
        except Exception:
            item["field_mapping"] = {}
        connectors.append(item)
    return {"connectors": connectors}

@app.post("/api/siem/connectors")
async def upsert_siem_connector(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    name = (payload.get("name") or "").strip()
    if not name:
        raise HTTPException(status_code=400, detail="name required")
    provider = (payload.get("provider") or "generic").strip()
    mapping = payload.get("field_mapping", DEFAULT_SIEM_FIELD_MAPPING)
    if not isinstance(mapping, dict):
        raise HTTPException(status_code=400, detail="field_mapping must be an object")
    connector_id = payload.get("id")
    with get_db() as c:
        if connector_id:
            c.execute(
                """UPDATE siem_connectors
                   SET name = ?, provider = ?, field_mapping = ?, enabled = ?, updated_at = ?
                   WHERE id = ? AND tenant_id = ?""",
                (name, provider, json.dumps(mapping), 1 if payload.get("enabled", True) else 0, _now(), int(connector_id), tenant_id)
            )
        else:
            c.execute(
                "INSERT INTO siem_connectors (tenant_id, name, provider, field_mapping, enabled, updated_at) VALUES (?,?,?,?,?,?)",
                (tenant_id, name, provider, json.dumps(mapping), 1 if payload.get("enabled", True) else 0, _now())
            )
            connector_id = c.execute("SELECT last_insert_rowid()").fetchone()[0]
    return {"status": "ok", "connector_id": connector_id}

@app.post("/api/siem/rules/test")
async def test_siem_rules(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    sample_event = payload.get("sample_event", {})
    if not isinstance(sample_event, dict):
        raise HTTPException(status_code=400, detail="sample_event must be an object")

    connector_id = payload.get("connector_id")
    mapping = payload.get("field_mapping")
    if mapping is None:
        if connector_id:
            with get_db() as c:
                row = c.execute(
                    "SELECT field_mapping FROM siem_connectors WHERE id = ? AND tenant_id = ?",
                    (int(connector_id), tenant_id)
                ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="connector not found")
            try:
                mapping = json.loads(row["field_mapping"] or "{}")
            except Exception:
                mapping = dict(DEFAULT_SIEM_FIELD_MAPPING)
        else:
            mapping = dict(DEFAULT_SIEM_FIELD_MAPPING)
    if not isinstance(mapping, dict):
        raise HTTPException(status_code=400, detail="field_mapping must be an object")

    normalized_event = normalize_siem_event(sample_event, mapping)
    rules = payload.get("rules")
    if rules is None:
        with get_db() as c:
            rows = c.execute(
                "SELECT id, name, severity, query FROM detection_rules WHERE tenant_id = ? AND enabled = 1",
                (tenant_id,)
            ).fetchall()
            rules = [dict(r) for r in rows]
    if not isinstance(rules, list):
        raise HTTPException(status_code=400, detail="rules must be a list")

    matched = []
    for rule in rules:
        query = str(rule.get("query", "")).strip()
        if query and evaluate_detection_query(query, normalized_event):
            matched.append({
                "id": rule.get("id"),
                "name": rule.get("name", "rule"),
                "severity": rule.get("severity", "medium"),
                "query": query,
            })
    return {
        "matched_count": len(matched),
        "matched_rules": matched,
        "normalized_event": normalized_event,
    }

@app.post("/api/siem/rules/simulate")
async def simulate_siem_rules(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    events = payload.get("events", [])
    if not isinstance(events, list) or not events:
        raise HTTPException(status_code=400, detail="events must be a non-empty list")

    connector_id = payload.get("connector_id")
    mapping = payload.get("field_mapping")
    if mapping is None:
        if connector_id:
            with get_db() as c:
                row = c.execute(
                    "SELECT field_mapping FROM siem_connectors WHERE id = ? AND tenant_id = ?",
                    (int(connector_id), tenant_id)
                ).fetchone()
            if not row:
                raise HTTPException(status_code=404, detail="connector not found")
            try:
                mapping = json.loads(row["field_mapping"] or "{}")
            except Exception:
                mapping = dict(DEFAULT_SIEM_FIELD_MAPPING)
        else:
            mapping = dict(DEFAULT_SIEM_FIELD_MAPPING)
    if not isinstance(mapping, dict):
        raise HTTPException(status_code=400, detail="field_mapping must be an object")

    rules = payload.get("rules")
    if rules is None:
        with get_db() as c:
            rows = c.execute(
                "SELECT id, name, severity, query FROM detection_rules WHERE tenant_id = ? AND enabled = 1",
                (tenant_id,)
            ).fetchall()
            rules = [dict(r) for r in rows]
    if not isinstance(rules, list):
        raise HTTPException(status_code=400, detail="rules must be a list")

    results = []
    total_matches = 0
    severity_counter = {"critical": 0, "high": 0, "medium": 0, "low": 0}

    for idx, raw_event in enumerate(events):
        if not isinstance(raw_event, dict):
            continue
        normalized_event = normalize_siem_event(raw_event, mapping)
        matched = []
        for rule in rules:
            query = str(rule.get("query", "")).strip()
            if query and evaluate_detection_query(query, normalized_event):
                sev = str(rule.get("severity", "medium")).lower()
                if sev in severity_counter:
                    severity_counter[sev] += 1
                matched.append({
                    "id": rule.get("id"),
                    "name": rule.get("name", "rule"),
                    "severity": rule.get("severity", "medium"),
                    "query": query,
                })
        total_matches += len(matched)
        results.append({
            "index": idx,
            "matched_count": len(matched),
            "matched_rules": matched,
            "normalized_event": normalized_event,
        })

    return {
        "events_count": len(events),
        "total_matches": total_matches,
        "severity_counter": severity_counter,
        "results": results,
    }

@app.get("/api/mitre/techniques")
async def list_mitre_techniques():
    return {"techniques": MITRE_TECHNIQUES}

@app.post("/api/ingest/siem")
async def ingest_siem(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    events = payload.get("events", [])
    if not isinstance(events, list):
        raise HTTPException(status_code=400, detail="events must be a list")
    with get_db() as c:
        for evt in events:
            ts = evt.get("ts", _now())
            level = evt.get("level", "INFO")
            category = evt.get("category", "SIEM")
            message = evt.get("message", "Event")
            c.execute("INSERT INTO events (tenant_id, ts, level, category, message) VALUES (?,?,?,?,?)", (tenant_id, ts, level, category, message))
    return {"status": "ok", "count": len(events)}

@app.post("/api/ingest/agent")
async def ingest_agent(request: Request):
    role, tenant_id = require_role(request, "analyst")
    payload = await request.json()
    findings = payload.get("findings", [])
    if not isinstance(findings, list):
        raise HTTPException(status_code=400, detail="findings must be a list")
    count = 0
    for item in findings:
        asset_ip = (item.get("asset_ip") or "").strip()
        if not asset_ip:
            continue
        cve_id = (item.get("cve_id") or "").strip()
        kev = False
        cvss = float(item.get("cvss", 5.0))
        if cve_id:
            enrichment = get_cve_enrichment(cve_id)
            if enrichment.get("cvss"):
                cvss = float(enrichment["cvss"])
            kev = bool(enrichment.get("kev", False))
        asset_id = upsert_asset(
            ip=asset_ip,
            name=item.get("asset_name", ""),
            owner=item.get("owner", ""),
            environment=item.get("environment", "prod"),
            criticality=item.get("criticality"),
            tags=item.get("tags", ""),
            tenant_id=tenant_id
        )
        create_finding(
            asset_id=asset_id,
            cve_id=cve_id,
            kev=kev,
            title=item.get("title", "Finding"),
            description=item.get("description", ""),
            severity=item.get("severity", "medium"),
            cvss=cvss,
            source=item.get("source", "agent"),
            risk_score=float(item.get("risk_score", 50.0)),
            exploit_available=bool(item.get("exploit_available", False)),
            internet_exposed=bool(item.get("internet_exposed", False)),
            port=int(item.get("port", 0)),
            remediation=item.get("remediation", ""),
            tenant_id=tenant_id
        )
        count += 1
    log_audit("INFO", "INGEST", f"Agent ingest completed: {count} findings", tenant_id=tenant_id)
    return {"status": "ok", "count": count}

@app.post("/api/ingest/nmap")
async def ingest_nmap(file: UploadFile = File(...), request: Request = None):
    role, tenant_id = require_role(request, "analyst")
    content = await file.read()
    try:
        root = ET.fromstring(content)
    except Exception:
        raise HTTPException(status_code=400, detail="Invalid XML")

    count = 0
    for host in root.findall("host"):
        addr = host.find("address[@addrtype='ipv4']")
        if addr is None:
            continue
        ip = addr.attrib.get("addr", "")
        if not ip:
            continue
        asset_id = upsert_asset(ip=ip, tenant_id=tenant_id)
        for port in host.findall(".//port"):
            state = port.find("state")
            if state is None or state.attrib.get("state") != "open":
                continue
            port_id = int(port.attrib.get("portid", "0"))
            service = port.find("service")
            svc_name = service.attrib.get("name", "unknown") if service is not None else "unknown"
            product = service.attrib.get("product", "") if service is not None else ""
            version = service.attrib.get("version", "") if service is not None else ""
            banner = " ".join([svc_name, product, version]).strip()
            title = f"Nmap open port {port_id} ({svc_name})"
            create_finding(
                asset_id=asset_id,
                title=title,
                description=f"Nmap detected open port {port_id}. Service: {banner}",
                severity="medium",
                cvss=5.0,
                source="nmap",
                risk_score=50.0,
                exploit_available=False,
                internet_exposed=True,
                port=port_id,
                remediation="Review exposure, restrict access, and harden the service.",
                tenant_id=tenant_id
            )
            count += 1
    log_audit("INFO", "INGEST", f"Nmap ingest completed: {count} findings", tenant_id=tenant_id)
    return {"status": "ok", "count": count}

@app.get("/api/enrich/cve/{cve_id}")
async def enrich_cve(cve_id: str, request: Request):
    role, tenant_id = require_role(request, "analyst")
    data = get_cve_enrichment(cve_id.strip().upper())
    log_audit("INFO", "ENRICH", f"CVE enrichment requested: {cve_id}", tenant_id=tenant_id)
    return data

@app.get("/api/export/findings.csv")
async def export_findings(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM findings WHERE tenant_id = ? ORDER BY risk_score DESC", (tenant_id,)).fetchall()
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
        writer.writeheader()
        for r in rows:
            writer.writerow(dict(r))
    buffer.seek(0)
    return StreamingResponse(iter([buffer.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=findings.csv"})

@app.get("/api/export/assets.csv")
async def export_assets(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM assets WHERE tenant_id = ? ORDER BY last_seen DESC", (tenant_id,)).fetchall()
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
        writer.writeheader()
        for r in rows:
            writer.writerow(dict(r))
    buffer.seek(0)
    return StreamingResponse(iter([buffer.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=assets.csv"})

@app.get("/api/export/audit.csv")
async def export_audit(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("SELECT * FROM events WHERE tenant_id = ? ORDER BY id DESC", (tenant_id,)).fetchall()
    buffer = io.StringIO()
    if rows:
        writer = csv.DictWriter(buffer, fieldnames=rows[0].keys())
        writer.writeheader()
        for r in rows:
            writer.writerow(dict(r))
    buffer.seek(0)
    return StreamingResponse(iter([buffer.getvalue()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=audit.csv"})

@app.get("/api/roi")
async def get_roi(request: Request):
    tenant_id = get_tenant(request)
    cfg = get_roi_config(tenant_id)
    kpis = compute_kpis(tenant_id)
    return {"config": cfg, "roi_estimate": kpis["roi_estimate"]}

@app.post("/api/roi")
async def update_roi(request: Request):
    role, tenant_id = require_role(request, "admin")
    payload = await request.json()
    cfg = {
        "cost_per_incident": float(payload.get("cost_per_incident", settings.ROI_COST_PER_INCIDENT)),
        "incident_probability": float(payload.get("incident_probability", settings.ROI_INCIDENT_PROBABILITY)),
        "risk_reduction_factor": float(payload.get("risk_reduction_factor", settings.ROI_RISK_REDUCTION_FACTOR)),
        "cost_per_hour": float(payload.get("cost_per_hour", settings.ROI_COST_PER_HOUR)),
        "avg_downtime_hours": float(payload.get("avg_downtime_hours", settings.ROI_AVG_DOWNTIME_HOURS)),
    }
    with get_db() as c:
        c.execute("""INSERT INTO roi_config (tenant_id, cost_per_incident, incident_probability, risk_reduction_factor, cost_per_hour, avg_downtime_hours, updated_at)
                     VALUES (?, ?, ?, ?, ?, ?, ?)""",
                  (tenant_id, cfg["cost_per_incident"], cfg["incident_probability"], cfg["risk_reduction_factor"], cfg["cost_per_hour"], cfg["avg_downtime_hours"], _now()))
    log_audit("INFO", "ROI", "ROI config updated", tenant_id=tenant_id)
    return {"status": "ok", "config": cfg}

@app.get("/api/admin/keys")
async def list_api_keys(request: Request):
    role, tenant_id = require_role(request, "admin")
    with get_db() as c:
        rows = c.execute("SELECT id, name, role, tenant_id FROM api_keys ORDER BY id DESC").fetchall()
    return {"keys": [dict(r) for r in rows]}

@app.post("/api/admin/keys")
async def create_api_key(request: Request):
    role, tenant_id = require_role(request, "admin")
    payload = await request.json()
    name = payload.get("name", "client")
    role = payload.get("role", "viewer")
    tenant = payload.get("tenant_id", tenant_id)
    if role not in ROLE_LEVELS:
        raise HTTPException(status_code=400, detail="invalid role")
    key = secrets.token_urlsafe(32)
    with get_db() as c:
        c.execute("INSERT INTO api_keys (name, api_key, role, tenant_id) VALUES (?,?,?,?)", (name, key, role, tenant))
    return {"status": "ok", "api_key": key, "role": role, "tenant_id": tenant}

@app.get("/api/risk-breakdown")
async def risk_breakdown(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        rows = c.execute("""SELECT severity, COUNT(*) as c 
                            FROM findings 
                            WHERE status = 'open' AND tenant_id = ?
                            GROUP BY severity""", (tenant_id,)).fetchall()
    breakdown = {r["severity"]: r["c"] for r in rows}
    return {"breakdown": breakdown}

@app.get("/archives", response_class=HTMLResponse)
async def get_archives(request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        scans = c.execute("SELECT * FROM scan_history WHERE tenant_id = ? ORDER BY id DESC", (tenant_id,)).fetchall()
        history = [dict(s) for s in scans]
    return templates.TemplateResponse("archives.html", {"request": request, "history": history, "static_version": STATIC_VERSION})

@app.get("/download-report/{scan_id}")
async def download_report(scan_id: int, request: Request):
    tenant_id = get_tenant(request)
    with get_db() as c:
        scan = c.execute("SELECT * FROM scan_history WHERE id = ? AND tenant_id = ?", (scan_id, tenant_id)).fetchone()
    if not scan:
        raise HTTPException(status_code=404, detail="Scan not found")
    scan_data = {
        "id": scan["id"],
        "target": scan["target"],
        "ports": scan["ports"],
        "analysis": scan["analysis"]
    }
    filename = generate_scan_pdf(scan_data)
    return FileResponse(filename, media_type="application/pdf", filename=filename)

@app.post("/api/block-ip/{ip}")
async def block_ip(ip: str, request: Request):
    try:
        role, tenant_id = require_role(request, "admin")
        # API key optionnel si configuré
        # On ne bloque que si l'API est sécurisée ou en local
        # Validation stricte de l'IP
        ip_obj = ipaddress.ip_address(ip)
        cmd = f"New-NetFirewallRule -DisplayName 'SCCC_BLOCK_{ip_obj}' -Direction Inbound -Action Block -RemoteAddress {ip_obj}"
        subprocess.run(["powershell", "-Command", cmd], check=True)
        log_audit("CRITICAL", "FIREWALL", f"Banned IP: {ip_obj}", tenant_id=tenant_id)
        return {"status": "success", "message": f"IP {ip} blocked."}
    except:
        return {"status": "error", "message": "Admin rights required"}

@app.websocket("/ws")
async def websocket_endpoint(websocket: WebSocket):
    await manager.connect(websocket)
    try:
        while True:
            data = await websocket.receive_json()
            if data.get('action') == "LOCKDOWN":
                sentinel.locked_down = not sentinel.locked_down
    except WebSocketDisconnect:
        manager.disconnect(websocket)
