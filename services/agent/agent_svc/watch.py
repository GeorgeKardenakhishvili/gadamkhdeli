"""Watch-mode scheduler (AG3, ARCHITECTURE 1.2).

Every tick lists active watch mandates from control. For each due mandate a deterministic
pre-filter runs (MCP search + ``true_cost()``, no LLM). The LLM agent is started only when some
offer has ``true_cost <= budget_max``. Over-budget offers are never escalated: we keep watching.
"""

from __future__ import annotations

import asyncio
import logging
import random
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import datetime, timedelta

from pydantic import ValidationError

from agent_svc.clients import ControlClient, ControlError
from agent_svc.platform import log_event
from agent_svc.ranking import Offer, best_within_budget, offers_for
from agent_svc.shops import ShopGateway, ShopToolError, ShopUnavailableError
from agent_svc.store import Store, WatchStateRow
from agent_svc.untrusted import product_ids_safe
from contracts.agent import RunStatus
from contracts.ap2 import IntentMandate
from contracts.policy import PurchaseStatus
from contracts.ucp import CatalogSearchResult, Product

logger = logging.getLogger("agent.watch")

# A purchase in one of these states no longer blocks the mandate from re-triggering.
RESOLVED_PURCHASE = {
    PurchaseStatus.DENIED,
    PurchaseStatus.PAYMENT_FAILED,
    PurchaseStatus.COMPLETED,
    PurchaseStatus.REFUNDING,
    PurchaseStatus.PARTIALLY_REFUNDED,
    PurchaseStatus.REFUNDED,
}

StartRun = Callable[[IntentMandate, str], Awaitable[str | None]]


@dataclass
class TickReport:
    checked: list[str]
    triggered: list[str]
    skipped: list[str]


async def prefilter(gateway: ShopGateway, intent: IntentMandate) -> Offer | None:
    """Cheapest in-budget, in-stock offer across shops, or None. Pure code, no LLM."""
    budget = intent.budget_max.amount_minor
    listing = await gateway.list_shops()
    offers: list[Offer] = []
    for shop in listing.shops:
        if intent.merchants and shop.shop_id not in intent.merchants:
            continue
        for category in intent.categories:
            try:
                data = await gateway.call(
                    shop.shop_id,
                    "search_catalog",
                    # sticker price <= budget is a sound gate: true cost is never below it
                    {"query": "", "category": category, "max_price_minor": budget, "limit": 20},
                )
                found = CatalogSearchResult.model_validate(data)
            except (ShopUnavailableError, ShopToolError, ValidationError):
                continue
            for item in found.items:
                if not item.in_stock or not product_ids_safe(item):
                    continue
                if intent.skus and item.sku not in intent.skus:
                    continue
                try:
                    product = Product.model_validate(
                        await gateway.call(shop.shop_id, "get_product", {"sku": item.sku})
                    )
                except (ShopUnavailableError, ShopToolError, ValidationError):
                    continue
                # Same identifier rules as screening; the shop must return what we asked for.
                if product.sku != item.sku or not product_ids_safe(product):
                    continue
                offers.extend(offers_for(product, shop.shop_id, intent))
    return best_within_budget(offers)


class WatchScheduler:
    def __init__(
        self,
        *,
        control: ControlClient,
        gateway: ShopGateway,
        store: Store,
        start_run: StartRun,
        now: Callable[[], datetime],
        jitter_ratio: float = 0.1,
        rng: random.Random | None = None,
    ) -> None:
        self.control = control
        self.gateway = gateway
        self.store = store
        self.start_run = start_run
        self.now = now
        self.jitter_ratio = jitter_ratio
        self.rng = rng or random.Random()  # noqa: S311 - jitter, not crypto

    async def tick_once(self, *, force: bool = False) -> TickReport:
        """force=True (manual demo tick) ignores the polling interval, nothing else."""
        report = TickReport([], [], [])
        try:
            records = await self.control.list_watch_intents()
        except ControlError as exc:
            log_event(logger, "watch_list_failed", error=str(exc))
            return report
        now = self.now()
        for rec in records:
            try:
                await self._tick_mandate(rec.mandate, now, report, force=force)
            except asyncio.CancelledError:
                raise
            except Exception:  # one bad mandate must not stop the others
                logger.exception("watch tick failed for a mandate")
        return report

    async def _pending_purchase(self, last_run_id: str | None) -> bool:
        """True while the last triggered run left a purchase that control has not resolved
        (awaiting approval, authorized, payment pending, paid). Fails safe: unknown = pending."""
        if not last_run_id:
            return False
        run = self.store.get_run(last_run_id)
        if run is None or run.status is RunStatus.RUNNING:
            return run is not None
        if run.purchase_id is None:
            return False
        try:
            view = await self.control.get_purchase(run.purchase_id)
        except ControlError:
            return True
        return view.status not in RESOLVED_PURCHASE

    async def _tick_mandate(
        self, intent: IntentMandate, now: datetime, report: TickReport, *, force: bool = False
    ) -> None:
        if intent.watch is None:
            return
        state = self.store.get_watch(intent.id) or WatchStateRow(mandate_id=intent.id)
        if state.done:
            report.skipped.append(intent.id)
            return
        if now >= intent.watch.watch_until or intent.is_expired(now):
            state.done = True
            self.store.save_watch(state)
            report.skipped.append(intent.id)
            return
        if not force and state.next_check_at and now < datetime.fromisoformat(state.next_check_at):
            report.skipped.append(intent.id)
            return
        interval = intent.watch.check_interval_s
        jitter = self.rng.uniform(0, interval * self.jitter_ratio)
        state.last_checked_at = now.isoformat()
        # Always advance first, so a failing pre-filter or run start cannot hot-loop.
        state.next_check_at = (now + timedelta(seconds=interval + jitter)).isoformat()
        self.store.save_watch(state)
        if self.store.active_run_for(intent.id) or await self._pending_purchase(state.last_run_id):
            report.skipped.append(intent.id)
            return
        report.checked.append(intent.id)
        best = await prefilter(self.gateway, intent)
        if best is None:
            return
        # Trusted line for the model: numbers computed in code only, no shop strings.
        trigger = (
            f"an offer with true_cost_minor={best.true_cost_minor} <= "
            f"budget_minor={best.budget_minor} is available; search and verify it"
        )
        run_id = await self.start_run(intent, trigger)
        state.last_run_id = run_id
        self.store.save_watch(state)
        report.triggered.append(intent.id)
        log_event(logger, "watch_triggered", mandate_id=intent.id, run_id=run_id)

    async def loop(self, poll_s: float) -> None:
        while True:
            try:
                await self.tick_once()
            except asyncio.CancelledError:
                raise
            except Exception:
                logger.exception("watch tick failed")
            await asyncio.sleep(poll_s)
