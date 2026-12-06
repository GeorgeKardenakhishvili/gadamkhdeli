from functools import lru_cache
from pathlib import Path

from pydantic import SecretStr
from pydantic_settings import BaseSettings, SettingsConfigDict

from control_svc.auth import DEV_SERVICE_TOKENS, DEV_USER_SESSION_SECRET, ServiceIdentities

DEV_SERVICE_TOKEN = "dev-internal-token"  # noqa: S105 - documented dev default, not a secret


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", extra="ignore")

    service_name: str = "control"
    port: int = 8300
    log_level: str = "INFO"
    data_dir: str = "./.data"
    # SQLAlchemy URL; empty means sqlite:///{data_dir}/control.db
    db_url: str = ""
    # Shared internal bearer for service-to-service calls (header x-service-token).
    # The dev default is NOT a secret; production deployments override it via env.
    service_token: str = DEV_SERVICE_TOKEN
    # Per-service identity tokens for calls TO control (control_svc.auth.ServiceIdentities).
    # Control does not accept the shared SERVICE_TOKEN; each caller is identified by its own.
    service_token_agent: str = DEV_SERVICE_TOKENS["agent"]
    service_token_firewall: str = DEV_SERVICE_TOKENS["firewall"]
    service_token_payments: str = DEV_SERVICE_TOKENS["payments"]
    service_token_postpurchase: str = DEV_SERVICE_TOKENS["postpurchase"]
    service_token_web: str = DEV_SERVICE_TOKENS["web"]
    control_url: str = "http://localhost:8300"
    firewall_url: str = "http://localhost:8400"
    payments_url: str = "http://localhost:8500"
    postpurchase_url: str = "http://localhost:8600"
    agent_url: str = "http://localhost:8200"
    merchant_urls: str = "http://localhost:8101,http://localhost:8102,http://localhost:8103"
    # Expected shop_id at each MERCHANT_URLS position (same order). A profile that declares a
    # different shop_id is registered under the expected id as `flagged`.
    merchant_ids: str = "techno,gadget,bazari"
    http_timeout_s: float = 10.0
    mcp_timeout_s: float = 5.0

    # Demo hooks (/admin/mock/*, /v1/dev/sign) exist only when true.
    demo_mode: bool = False
    # Ed25519 seed, base64url. Unset: generated and persisted in {data_dir}/control_key.json.
    control_signing_key: str = ""
    demo_user_id: str = "demo-user"
    # HMAC key for x-user-session (AuthMOCK). Held only by control and the web proxy.
    user_session_secret: SecretStr = SecretStr(DEV_USER_SESSION_SECRET)
    # Read only to refuse the dev session secret when real (Flitt test-mode) payments run.
    payment_provider: str = "mock"

    # Policy (ARCHITECTURE section 6, D4). Values D4 did not fix are implementation defaults.
    policy_version: str = "2026-12-05.1"
    policy_over_budget_ceiling: float = 1.25
    trusted_merchants: str = "techno,gadget"
    firewall_min_confidence_pct: int = 80
    payment_mandate_ttl_s: int = 900
    refund_mandate_ttl_s: int = 900
    max_intent_lifetime_days: int = 90  # buy_now and watch mandates alike
    # D11 damage claims (R-REF-AUTO). Thresholds live here and in code, never in a prompt.
    # Automatic sandbox refund only at or below this amount (whole GEL): the demo mouse
    # (289-329 GEL) auto-refunds, a ~2000 GEL laptop goes to the store.
    auto_refund_cap: int = 500
    auto_refund_min_match_pct: int = 85
    auto_refund_min_damage_pct: int = 85
    # Days after delivery in which a damage claim may auto-refund. The default mirrors the
    # 14-day withdrawal period for distance sales in Georgian consumer-protection law; it is a
    # product setting for this demo, not legal advice or a statement of the law's scope.
    auto_refund_window_days: int = 14
    approval_ttl_s: int = 1800
    clock_leeway_s: int = 60
    # D12 holds. The hold expires at min(intent_expiry, now + hold_max_lifetime_s). 7 days is a
    # MOCK default, NOT a verified provider limit (Flitt preauth is unavailable in our sandbox).
    hold_max_lifetime_s: int = 7 * 24 * 3600
    hold_payee: str = "gadamkhdeli-platform"
    hold_mandate_ttl_s: int = 900
    # An authorised purchase waits this long for the user to authorise the hold, then falls
    # back to the D5 redirect checkout.
    hold_wait_s: int = 120
    hold_tick_interval_s: float = 2.0

    # Background loops (expiry sweeper, registry refresh). Tests switch them off.
    background_tasks: bool = True
    sweep_interval_s: float = 15.0

    @property
    def merchant_url_list(self) -> list[str]:
        return [u.strip().rstrip("/") for u in self.merchant_urls.split(",") if u.strip()]

    @property
    def merchant_id_list(self) -> list[str]:
        return [m.strip() for m in self.merchant_ids.split(",") if m.strip()]

    @property
    def uses_dev_service_token(self) -> bool:
        return self.service_token == DEV_SERVICE_TOKEN

    def service_identities(self) -> ServiceIdentities:
        """Raises ValueError on empty, duplicate or shared-token-equal identity tokens."""
        return ServiceIdentities(
            {
                "agent": self.service_token_agent,
                "firewall": self.service_token_firewall,
                "payments": self.service_token_payments,
                "postpurchase": self.service_token_postpurchase,
                "web": self.service_token_web,
            },
            shared_token=self.service_token,
        )

    @property
    def trusted_merchant_set(self) -> set[str]:
        return {m.strip() for m in self.trusted_merchants.split(",") if m.strip()}

    @property
    def auto_refund_cap_minor(self) -> int:
        return self.auto_refund_cap * 100

    @property
    def ceiling_bp(self) -> int:
        """Over-budget ceiling in basis points (1.25 -> 12500): integer math only."""
        return round(self.policy_over_budget_ceiling * 10_000)

    @property
    def uses_dev_session_secret(self) -> bool:
        return self.user_session_secret.get_secret_value() == DEV_USER_SESSION_SECRET

    @property
    def database_url(self) -> str:
        if self.db_url:
            return self.db_url
        Path(self.data_dir).mkdir(parents=True, exist_ok=True)
        return f"sqlite:///{Path(self.data_dir) / 'control.db'}"


@lru_cache
def get_settings() -> Settings:
    return Settings()
