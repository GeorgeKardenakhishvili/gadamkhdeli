from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "firewall"
    port: int = 8400
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = "dev-internal-token"  # noqa: S105
    # This service's OWN identity token for calls to control (control maps token -> service and
    # binds audit actors to it). Control does not accept the shared SERVICE_TOKEN.
    service_token_firewall: str = "dev-firewall-token"  # noqa: S105
    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    payments_url: str = "http://localhost:8500"
    postpurchase_url: str = "http://localhost:8600"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    http_timeout_s: float = 10.0

    # LLM judge (D4a). JUDGE_LLM_PROVIDER=mock uses MockLLM (clean, 0.95 unless scripted).
    judge_llm_provider: Literal["openai", "anthropic", "mock"] = "openai"
    judge_model: str = "gpt-5.4-mini"
    judge_enabled: bool = True  # false = rules only, the judge is skipped entirely
    judge_timeout_s: float = 8.0
    judge_min_confidence: float = 0.80
    judge_max_concurrency: int = 8
    openai_api_key: SecretStr | None = None
    openai_base_url: str | None = None
    anthropic_api_key: SecretStr | None = None

    verdict_cache_size: int = 4096
    judge_cache_ttl_s: float = 300.0  # judge-derived verdicts expire; rule/malicious do not
    audit_enabled: bool = True

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip() for u in self.merchant_urls.split(",") if u.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
