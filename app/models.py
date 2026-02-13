from pydantic import BaseModel
from typing import List

class Vulnerability(BaseModel):
    cve_id: str = "N/A"
    cvss_score: float
    description: str = ""
    asset: str # IP address or hostname
    port: int = 0
    internet_exposed: bool = False
    business_criticality: int = 3 # 1-5 scale
    exploit_available: bool = False

class Decision(BaseModel):
    cve_id: str
    priority_score: float
    decision: str
    justification: str
    confidence: float
