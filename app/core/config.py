from pydantic_settings import BaseSettings

class Settings(BaseSettings):
    GEMINI_API_KEY: str = ""
    SENTINEL_API_KEY: str = ""
    NVD_API_KEY: str = ""
    CISA_KEV_URL: str = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
    SSO_MODE: str = "off"
    SSO_HEADER_USER: str = "x-ssouser"
    SSO_HEADER_ROLE: str = "x-ssorole"
    SSO_HEADER_TENANT: str = "x-ssotenant"
    ROI_COST_PER_INCIDENT: float = 50000.0
    ROI_INCIDENT_PROBABILITY: float = 0.15
    ROI_RISK_REDUCTION_FACTOR: float = 0.35
    ROI_COST_PER_HOUR: float = 2500.0
    ROI_AVG_DOWNTIME_HOURS: float = 4.0
    
    class Config:
        env_file = ".env"

settings = Settings()
