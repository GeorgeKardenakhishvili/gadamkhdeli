from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "merchant"
    port: int = 8101
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = "dev-internal-token"  # noqa: S105
    # MOCK store console credential (header x-store-console-token): shops + web server only.
    store_console_token: str = "dev-store-console-token"  # noqa: S105
    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    payments_url: str = "http://localhost:8500"
    postpurchase_url: str = "http://localhost:8600"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    http_timeout_s: float = 10.0
    # Merchant-specific.
    shop_id: str = "techno"  # techno | gadget | bazari (doubles as merchant_id)
    demo_mode: bool = False  # exposes /admin/mock/* only when true
    merchant_signing_key: str | None = None  # base64url Ed25519 seed; generated if unset
    public_url: str | None = None  # default http://localhost:{port}
    seed_poison: bool = True  # bazari serves its adversarial seeds (red-team) when true
    cart_ttl_s: int = 900
    courier_step_s: int = 60  # CourierMOCK time-based advance per status; 0 disables
    jwks_ttl_s: int = 300

    @property
    def base_url(self) -> str:
        return (self.public_url or f"http://localhost:{self.port}").rstrip("/")

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip() for u in self.merchant_urls.split(",") if u.strip()]


@lru_cache
def get_settings() -> Settings:
    return Settings()
