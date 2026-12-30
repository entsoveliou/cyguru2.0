from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    redis_url: str
    internal_api_key: str
    cache_ttl_seconds: int = 300

    # Wazuh / OpenSearch connection (read from env, same as backend)
    jwt_secret_key: str

    model_config = {"env_file": ".env", "case_sensitive": False}


settings = Settings()
