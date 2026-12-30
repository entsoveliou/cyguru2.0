from pydantic_settings import BaseSettings
from typing import List


class Settings(BaseSettings):
    # PostgreSQL — organisation data
    database_url: str
    # PostgreSQL — Cyguru proprietary knowledge (triage rules, playbooks)
    knowledge_database_url: str

    # Redis
    redis_url: str

    # JWT
    jwt_secret_key: str
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 15
    refresh_token_expire_days: int = 7

    # First-run super admin
    super_admin_email: str
    super_admin_password: str
    super_admin_full_name: str = "Cyguru Admin"

    # CORS — comma-separated in env, split to list
    cors_origins: str = "http://localhost:3000"

    @property
    def cors_origins_list(self) -> List[str]:
        return [o.strip() for o in self.cors_origins.split(",")]

    # Alert analysis
    analysis_mode: str = "EXCEL_ONLY"  # EXCEL_ONLY | EXCEL_LLM_FALLBACK | LLM_ONLY

    # Ollama
    ollama_url: str = "http://ollama:11434"
    ollama_model: str = "llama3"

    # Anthropic (optional — enables AI Analyst via Claude API instead of Ollama)
    anthropic_api_key: str = ""

    # SMTP — only kept for mailpit dev-mode detection; all relay credentials live in the DB
    smtp_host: str = "mailpit"

    # Internal services
    internal_api_key: str
    caching_service_url: str = "http://caching:8002"
    scheduler_service_url: str = "http://scheduler:8001"

    # Cyguru Cloud API (https://cyguru-api.savvel.com)
    cloud_api_url: str = "https://cyguru-api.savvel.com"
    cloud_api_key: str = ""  # Bearer token — set once generated in the cloud admin panel

    # Wazuh defaults (populated from env or wazuh compose)
    wazuh_manager_internal_ip: str = ""
    wazuh_manager_external_ip: str = ""
    wazuh_opensearch_ip: str = ""
    wazuh_api_port: int = 55000
    wazuh_opensearch_port: int = 9200
    wazuh_api_username: str = "wazuh-wui"
    wazuh_api_password: str = ""
    wazuh_opensearch_username: str = "admin"
    wazuh_opensearch_password: str = ""

    model_config = {"env_file": ".env", "case_sensitive": False, "extra": "ignore"}


settings = Settings()
