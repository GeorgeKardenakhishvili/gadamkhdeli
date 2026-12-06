from functools import lru_cache

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "postpurchase"
    port: int = 8600
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = "dev-internal-token"  # noqa: S105
    # This service's OWN identity token for calls to control (control maps token -> service and
    # binds audit actors to it). Control does not accept the shared SERVICE_TOKEN.
    service_token_postpurchase: str = "dev-postpurchase-token"  # noqa: S105
    # Read only to refuse dev tokens at startup when real (Flitt test-mode) payments run.
    payment_provider: str = "mock"

    @property
    def uses_dev_tokens(self) -> bool:
        return self.service_token == "dev-internal-token" or (  # noqa: S105
            self.service_token_postpurchase == "dev-postpurchase-token"  # noqa: S105
        )

    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    payments_url: str = "http://localhost:8500"
    postpurchase_url: str = "http://localhost:8600"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    http_timeout_s: float = 10.0

    # Workers (lifespan tasks; tests disable them and call the ticks directly).
    workers_enabled: bool = True
    delivery_poll_interval_s: float = 30.0
    # shop_id=url pairs; both the arch ids (shop-N) and the env ids are accepted.
    shop_urls: str = (
        "shop-1=http://localhost:8101,shop-2=http://localhost:8102,shop-3=http://localhost:8103,"
        "techno=http://localhost:8101,gadget=http://localhost:8102,bazari=http://localhost:8103"
    )

    # Claims (D11): vision triage (advisory), control decides, the store reviews the rest.
    # VISION_PROVIDER=openai (live) | mock (VisionMOCK: unit tests and the deterministic e2e stack)
    vision_provider: str = "openai"
    vision_model: str = "gpt-5.5"
    vision_timeout_s: float = 45.0
    openai_api_key: SecretStr | None = None
    # How often awaiting_store / refunding / retryable needs_review claims are re-checked.
    claims_poll_interval_s: float = 5.0
    claim_max_attempts: int = 8
    # Control decides refunds synchronously (incl. the payments reverse): give it time.
    control_timeout_s: float = 30.0
    # received/assessing older than vision + control timeouts + this margin is re-routed.
    claim_stuck_margin_s: float = 60.0
    max_photo_bytes: int = 5_000_000
    multipart_overhead_bytes: int = 65_536
    audit_backoff_s: float = 0.1

    @property
    def claim_stuck_after_s(self) -> float:
        return self.vision_timeout_s + self.control_timeout_s + self.claim_stuck_margin_s

    @property
    def shop_url_map(self) -> dict[str, str]:
        out: dict[str, str] = {}
        for pair in self.shop_urls.split(","):
            k, _, v = pair.partition("=")
            if k.strip() and v.strip():
                out[k.strip()] = v.strip().rstrip("/")
        return out

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip() for u in self.merchant_urls.split(",") if u.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
