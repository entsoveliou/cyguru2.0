from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    database_url: str
    redis_url: str
    internal_api_key: str

    # SMTP
    smtp_host: str = "mailpit"
    smtp_port: int = 1025
    smtp_username: str = ""
    smtp_password: str = ""
    smtp_sender: str = "support@cyguru.io"
    smtp_tls: bool = False

    # Analysis mode
    analysis_mode: str = "EXCEL_ONLY"
    ollama_url: str = "http://ollama:11434"
    ollama_model: str = "llama3"

    # JWT (for decrypting Wazuh creds stored by backend)
    jwt_secret_key: str

    # Backend URL (for internal service calls)
    backend_url: str = "http://backend:8000"

    # Scheduler intervals (seconds)
    alert_bot_interval_seconds: int = 60
    delete_non_matched_agents_interval_seconds: int = 30
    check_expired_blacklists_interval_seconds: int = 400
    check_disconnected_never_interval_seconds: int = 86400
    refresh_wazuh_certs_interval_seconds: int = 120
    incident_sync_interval_seconds: int = 60

    model_config = {"env_file": ".env", "case_sensitive": False}


settings = Settings()
