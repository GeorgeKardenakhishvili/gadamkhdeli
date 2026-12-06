from functools import lru_cache
from typing import Literal

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "payments"
    port: int = 8500
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = "dev-internal-token"  # noqa: S105
    # This service's OWN identity token for calls to control (control maps token -> service and
    # binds audit actors to it). Control does not accept the shared SERVICE_TOKEN.
    service_token_payments: str = "dev-payments-token"  # noqa: S105
    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    payments_url: str = "http://localhost:8500"
    postpurchase_url: str = "http://localhost:8600"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    http_timeout_s: float = 10.0

    # --- payments
    payment_provider: Literal["mock", "flitt"] = "mock"
    # MOCK only: the user saved a test card once (card on file), so signing a mandate is enough;
    # the hold is authorised from that card at once, with no hosted page. Off = page per hold.
    mock_card_on_file: bool = False
    flitt_merchant_id: str = ""
    flitt_payment_key: SecretStr = SecretStr("")  # SHA-1 signing secret
    flitt_credit_private_key: SecretStr = SecretStr("")  # accepted, unused (payouts)
    flitt_base_url: str = "https://pay.flitt.com/api"
    # Public base URL of this service (tunnel). Empty: no server_callback_url, rely on the poller.
    payments_public_url: str = ""
    payments_return_url: str = ""  # optional Flitt response_url (browser return)
    payments_signing_key: SecretStr | None = None
    payment_lifetime_s: int = 1800
    poll_interval_s: float = 10.0
    poller_enabled: bool = True
    flitt_retry_attempts: int = 3
    flitt_retry_wait_s: float = 0.5
    event_retry_attempts: int = 4
    event_retry_wait_s: float = 0.5
    control_key_id: str = ""  # optional pin: only this kid is accepted from control's JWKS
    mock_duplicate_callback: bool = False  # MOCK provider sends every callback twice

    @property
    def uses_dev_identity_token(self) -> bool:
        return self.service_token_payments == "dev-payments-token"  # noqa: S105

    @property
    def uses_dev_service_token(self) -> bool:
        return self.service_token == "dev-internal-token"  # noqa: S105

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip() for u in self.merchant_urls.split(",") if u.strip()]

    @property
    def public_base(self) -> str:
        return (self.payments_public_url or self.payments_url).rstrip("/")


@lru_cache
def get_settings() -> Settings:
    return Settings()
