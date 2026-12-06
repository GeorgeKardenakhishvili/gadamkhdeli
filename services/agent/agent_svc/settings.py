"""Agent settings.

Deliberately has NO payments URL and NO payment/Flitt secrets: the agent can only *request*
purchases from control (ARCHITECTURE 2, trust boundary Zone 1 -> Zone 2). A test enforces this.
"""

from functools import lru_cache
from typing import Literal

from pydantic import Field, SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

LLMProvider = Literal["openai", "anthropic", "mock", "mock-policy"]


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "agent"
    port: int = 8200
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = "dev-internal-token"  # noqa: S105
    # This service's OWN identity token for calls to control (control maps token -> service and
    # binds audit actors to it). Control does not accept the shared SERVICE_TOKEN.
    service_token_agent: str = "dev-agent-token"  # noqa: S105
    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    # Positional shop_id pins for merchant_urls; a profile claiming another id is skipped.
    merchant_ids: str = "techno,gadget,bazari"
    http_timeout_s: float = 10.0
    mcp_timeout_s: float = 5.0

    # LLM port (D4a).
    agent_llm_provider: LLMProvider = "openai"
    agent_model: str = "gpt-5.5"
    openai_api_key: SecretStr | None = None
    anthropic_api_key: SecretStr | None = None
    llm_timeout_s: float = 60.0
    llm_max_retries: int = 3
    llm_backoff_base_s: float = 0.5

    # Loop safety (ARCHITECTURE 4.2).
    max_steps: int = 25
    max_tool_calls: int = 60
    max_calls_per_tool_shop: int = 8
    max_run_seconds: float = 180.0
    max_input_tokens: int = 200_000
    max_deny_retries: int = 2
    max_tool_result_chars: int = 12_000

    # Chat -> IntentDraft defaults.
    buy_now_expiry_h: int = 24
    # Categories the connected shops actually sell; chat refuses others honestly (JSON list in env).
    stocked_categories: list[str] = Field(default=["laptop", "accessory"], min_length=1)
    # Chat-intake sanity limits (control's policy remains the authority on spending).
    max_budget_minor: int = Field(default=5_000_000, gt=0)  # 50 000 ₾ per mandate
    installment_months_limit: int = Field(default=60, ge=1, le=120)
    watch_max_days: int = Field(default=90, ge=1, le=365)
    watch_default_days: int = 7
    watch_default_interval_s: int = 60

    # Watch scheduler (AG3).
    watch_enabled: bool = True
    watch_poll_s: float = 5.0
    watch_jitter_ratio: float = 0.1

    @property
    def merchant_id_list(self) -> list[str]:
        return [u.strip() for u in self.merchant_ids.split(",") if u.strip()]

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip().rstrip("/") for u in self.merchant_urls.split(",") if u.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
