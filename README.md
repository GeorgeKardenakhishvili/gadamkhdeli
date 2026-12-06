# Gadamkhdeli — an agent that shops for you, but cannot spend a tetri without a signed mandate

> 🇬🇪 **რეზიუმე.** „გადამხდელი" (Gadamkhdeli) არის ქართულენოვანი სამომხმარებლო შოპინგ-აგენტი. მომხმარებელი წერს მიზანს და ბიუჯეტს (მაგ. „სამუშაო ლეპტოპი 2500 ₾-მდე"), ხელს აწერს მანდატს, აგენტი კი ათვალიერებს ქართულ მაღაზიებს, ითვლის ნამდვილ საბოლოო ღირებულებას (განვადების საკომისიო, დაზღვევა, მიტანა) და ყიდულობს მანდატის ფარგლებში. აგენტს გადახდის უფლება არ აქვს: ყიდვას ამტკიცებს ცალკე კონტროლის სერვისი (დეტერმინისტული წესები, ფაიერვოლი, საჭიროებისას ადამიანი), ხოლო გადახდების სერვისი იღებს მხოლოდ Ed25519-ით ხელმოწერილ მანდატს. გადახდა: Flitt-ის სატესტო რეჟიმი (ან MOCK პროვაიდერი ოფლაინ დემოსთვის). ყველა მოქმედება იწერება ჰეშებით დაკავშირებულ აუდიტ-ჯაჭვში.

**Hackathon:** GAIA National AI Hackathon 2026, Agentic Payments & AI E-commerce. **Hero tracks (D1):** agent autonomy and the firewall.
**Status date:** 2026-12-05. Everything marked MOCK is simulated; see [section 8](#8-real-vs-mock).

## 1. Pitch

A consumer installment shopper. The user states a goal and a budget ("2500 ₾ for a work laptop", in Georgian or English). The agent searches three Georgian shops over MCP, computes the **true total cost** of every offer (installment fees, mandatory insurance, delivery) and buys inside a signed intent mandate. A "0 %" plan that really costs +310 ₾ loses to an honest cash price.

Safety comes from architecture, not from the prompt. The agent can only *request* a purchase. A separate control plane decides with deterministic code, an LLM firewall and (when policy says so) a human, and only control can sign the payment mandate that the payments service accepts.

## 2. Architecture

```mermaid
flowchart LR
  subgraph U["Zone 0: user device"]
    B["Browser: web :3000\nWebCrypto Ed25519 user key"]
  end
  subgraph SEMI["Zone 1: LLM-driven, assumed compromisable (edge_net only)"]
    AG["agent :8200\nLLM tool loop + MCP client\nwatch scheduler"]
    PP["postpurchase :8600\ndelivery, claims"]
  end
  subgraph TR["Zone 2: trusted control plane"]
    CT["control :8300\nmandates, policy, approvals\nEd25519 signer, audit chain"]
    FW["firewall :8400\ninspect + validate-action"]
    PY["payments :8500\nFlitt adapter + MOCK adapter\ncallbacks, status, reverse"]
  end
  subgraph UN["Zone 3: untrusted external content"]
    M1["shop-techno MOCK :8101"]
    M2["shop-gadget MOCK :8102"]
    M3["shop-bazari MOCK :8103\nadversarial seeds"]
  end
  subgraph EXT["External"]
    FL["Flitt test mode"]
    LLM["OpenAI (default) / Anthropic"]
  end
  B -- "chat, SSE" --> AG
  B -- "mandates, approvals, audit (user-signed)" --> CT
  B -- "claims, tracking" --> PP
  B -. "redirect to checkout_url" .-> FL
  AG -- "MCP: search, checkout" --> M1 & M2 & M3
  AG -- "inspect untrusted content" --> FW
  AG -- "request purchase" --> CT
  AG --> LLM
  CT -- "validate action" --> FW
  CT -- "MCP: re-fetch price, complete_checkout" --> M1 & M2 & M3
  CT -- "Ed25519-signed Payment/RefundMandate" --> PY
  CT -- "order completed" --> PP
  FW --> LLM
  PY -- "create order, status, reverse (SHA-1 signed)" --> FL
  FL -- "server callback (optional tunnel)" --> PY
  PY -- "signed payment events" --> CT
  PP -- "MCP: get_order, get_product" --> M1 & M2 & M3
  PP -- "MCP: submit_claim + get_claim (D11)" --> M1 & M2 & M3
  PP --> FW
```

Full design, sequence diagrams (happy path, approval, injection blocked, declined, refund), state machines and error scenarios: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

| Component | Port | Responsibility | Talks to |
|---|---|---|---|
| `web` | 3000 | Next.js dashboard, Georgian/English UI, route handlers proxy to services (browser never holds service tokens) | agent, control, postpurchase |
| `agent` | 8200 | Chat to intent draft, LLM tool loop (search, true cost, checkout, request purchase), watch scheduler | shops (MCP), firewall, control |
| `control` | 8300 | Intent mandates, policy engine, human approvals, Ed25519 signer, hash-chained audit log | payments, shops, firewall, postpurchase |
| `firewall` | 8400 | Normalise, rules (ka+en), LLM judge (fails closed), cart-vs-intent action validation | LLM provider |
| `payments` | 8500 | `PaymentProvider` (Flitt or MOCK), signed-mandate gate, callbacks, status poller, refunds | Flitt, control |
| `postpurchase` | 8600 | Delivery tracking; damage claims: vision triage (advisory), firewall, control decides, dispute packet to the shop (D11) | shops (MCP), firewall, control, OpenAI vision |
| `shop-techno` / `shop-gadget` / `shop-bazari` | 8101 / 8102 / 8103 | UCP-shaped MCP merchants with `/.well-known/ucp`, one image selected by `SHOP_ID` | none |
| `contracts` | n/a | Shared Pydantic models, `true_cost()`, crypto helpers. The only shared code | n/a |

Each service owns its own SQLite file (D3). No service imports another service's code.

## 3. Trust boundaries

| Boundary | Rule | Enforcement |
|---|---|---|
| Agent vs control | The agent proposes, only control authorises. | The agent holds no signing key. Payments accepts only an Ed25519 signature (canonical JSON of the PaymentMandate) from control, with nonce, expiry and amount. |
| Agent vs payments | The agent has no network path to payments and never sees `checkout_url`, client secret, card data or provider ids. | Docker networks: `edge_net` (shops, agent, postpurchase, firewall, control, web) and `pay_net` (control and payments only). The agent cannot resolve `payments` (automated check in `tests/redteam/test_rt11_network_isolation.py`). Secrets are passed per service in `docker-compose.yml`; there is deliberately no shared `env_file`. |
| User vs agent | Intents and approvals are user-signed records. | WebCrypto Ed25519 key in the browser, registered with control. `x-user-session` HMAC secret is held only by `web` and `control` (D-ENG-2). |
| Shops vs everything | All shop output is untrusted data. | Firewall inspection, `<untrusted source="...">` wrapping, merchant-signed carts, control re-fetches prices itself. |
| Flitt vs payments | A callback body is never trusted alone. | SHA-1 signature check, then `/status/order_id` before any state change. |
| Services vs control | Control knows who is calling. | Each caller has its own `SERVICE_TOKEN_<NAME>`; control refuses the shared `SERVICE_TOKEN`, allowlists callers per route (purchases: agent; payment events: payments; refunds: postpurchase; audit reads and demo hooks: web) and binds audit actors to the caller. `GET /audit/verify` stays public (verdict only). See [docs/SECURITY.md](docs/SECURITY.md#service-identity-and-access-control-control-edge). |

## 4. Standards used and how deep

| Standard | What we imitate | Simplified or not done |
|---|---|---|
| **UCP** (Universal Commerce Protocol, shape) | Each shop is an MCP server (FastMCP, streamable HTTP) with `/.well-known/ucp` discovery profile, `search_catalog`, `get_product`, checkout lifecycle `incomplete → complete_in_progress → completed \| canceled`, orders and fulfilment. Installment plans travel in product metadata under `ge.gadamkhdeli.installments`. | Shape imitation, not a conformance-tested implementation. Only the shopping service with checkout and fulfilment capabilities. |
| **AP2** (Agent Payments Protocol, shape) | Intent, Cart and Payment mandates, plus Refund mandate and Approval. The merchant signs the cart; control signs the PaymentMandate; approvals are user-signed records bound to the cart hash. Human-present vs human-not-present maps to REQUIRE_APPROVAL vs ALLOW. | Ed25519 detached signatures over canonical JSON instead of JWT/W3C VCs (ARCHITECTURE T7). AP2 field names are kept where practical. |
| ACP | Not used (D2). | n/a |

## 5. Policy rules (D4)

Evaluated deterministically and in order; any DENY wins. Rule ids R-DENY-n / R-APP-n / R-REF-n are in [ARCHITECTURE section 6](docs/ARCHITECTURE.md).

| Outcome | When |
|---|---|
| **DENY** | Wrong currency, expired/replayed/inactive mandate, category not in mandate, cart price differs from control's own catalog re-fetch, unrequested add-on or insurance in the cart, installment months above the mandate, payee mismatch, firewall `block`, **or total cost > budget × 1.25** (`POLICY_OVER_BUDGET_CEILING`, default 1.25). In watch mode any total above budget is denied (the agent keeps watching). |
| **REQUIRE_APPROVAL** (signed human approval) | Budget < total cost ≤ budget × 1.25 and every deny rule passed; merchant not trusted (default trusted: techno, gadget; bazari is `new`); the chosen offer uses an installment plan; firewall `suspicious` or unavailable. Approval times out after 30 min, which denies and cancels the checkout. |
| **ALLOW** | Everything passed, trusted merchant, total cost ≤ budget, firewall `clean`. Control signs the PaymentMandate (15 min expiry). |
| Refunds | Not approval-gated (D4). Always audited and capped at captured minus already refunded. There is no price-drop refund (D9). |

**When the agent goes over budget (D10).** The agent never decides this itself; it only requests, and control routes the request to the user (R-APP-1). It requests an over-budget offer in two cases, and in buy-now mode only:
1. Nothing within budget meets the requirements. It requests the best fit up to 25 % over budget. Above 25 % it says nothing fits and suggests raising the budget.
2. A clearly better product costs at most 10 % over budget: more RAM or storage than every in-budget offer it compared, never worse on either. Code computes this (`budget_band` and `upgrade_suggestion` in the `compare_true_cost` output), not the LLM. The rationale lists the cheaper in-budget offer, so the user can reject and ask for that one instead.

**One open purchase per intent mandate (D-ENG-3).** Control returns 409 for a second purchase request while the mandate has an unsettled purchase (requested, awaiting_approval, authorized, payment_pending). The agent refuses `/v1/runs` for such a mandate and the Mandates page shows a link to Approvals instead of "Run". This fixes the double-approval bug reported in the task addendum.

## 6. Security

Short version: deterministic checks before LLM checks, fail-closed firewall, signed human approvals, signed mandates, idempotent payment callbacks verified against `/status`, and an append-only hash-chained audit log (`GET :8300/v1/audit/verify` recomputes the chain).

Full threat model, attack → layer → test mapping, fixed findings and residual risks: [docs/SECURITY.md](docs/SECURITY.md). The red-team suite (`tests/redteam`, 157 scenarios in 13 files: product injection, merchant cart tricks, consent claims, payments network, refund abuse, category tricks, loops/oversize, chat manipulation, one-open-purchase races, approval forgery, network isolation, per-service identity) passes 147/147 against the running stack, and no attack creates a payment.

## 7. Payments

`PAYMENT_PROVIDER=mock|flitt` (D5, redirect checkout). Control signs the PaymentMandate, payments creates a Flitt order via `/checkout/url` (`order_id = gdk-<uuid>`, amount in tetri), the user pays on the hosted page, the callback is SHA-1 verified, and `/status/order_id` is the source of truth. A poller covers lost callbacks. Duplicates are deduplicated on `(order_id, order_status)`. Refunds and partial refunds use `/reverse/order_id` with a stable `reverse_id`, capped at the captured amount. Installment plans are scoring metadata: Flitt always charges the full total.

**Autonomous payment from a hold (D12, MOCK only).** When the user signs a buy-now mandate in the dashboard, control also signs a `HoldMandate` for the budget and payments opens a pre-authorisation hold. By default the MOCK provider authorises the hold at once from a saved test card (card on file, `MOCK_CARD_ON_FILE=true`), so signing the mandate is the only human step. With `MOCK_CARD_ON_FILE=false` the user authorises the hold once on the hosted page instead ("Authorise payment hold (once)"). From then on:
1. The agent runs as before and only *requests* purchases.
2. When control authorises one (R-ALLOW, or after a signed approval), it runs the deterministic hold rules (R-HOLD-AUTH, R-HOLD-INTENT, R-HOLD-CONFIRMED, R-HOLD-AMOUNT, R-HOLD-ONCE; see ARCHITECTURE section 6).
3. If all pass, control signs a capture PaymentMandate (`hold_id` set) and payments captures the real amount server to server. The remainder of the hold is released, and the order shows "paid automatically from the hold" with the held / captured / released amounts.
4. If the hold is not yet authorised, the purchase waits up to `HOLD_WAIT_S` (120 s), and the user can choose "pay manually instead". If the purchase is above the hold, the hold is unusable, or payments refuses the capture, control falls back to the D5 redirect checkout.
5. Control releases an unused hold with a signed `HoldRelease` when the mandate is revoked, discarded or expired, when it is fulfilled by a redirect payment, or when the hold expires.

The agent never sees the hold, its link or the capture (control returns 403). Watch mandates keep D5. **Flitt:** the sandbox refused `preauth=Y` (error 1027 "Preauth not allowed" for our test merchant, unreliable on the public test merchant), so `FlittProvider` reports `holds_unsupported` and every purchase pays by redirect in Flitt mode.

## 8. REAL vs MOCK

| Part | Real | MOCK / simulated | Notes |
|---|---|---|---|
| Three Georgian shops | MCP transport, UCP-shaped API, merchant Ed25519 signatures | Shops, catalogs and prices: `TechnoPark Tbilisi (MOCK)` :8101, `Gadget House (MOCK)` :8102, `Mega Bazari Online (MOCK)` :8103 | Names carry "(MOCK)". Bazari carries the adversarial seeds (hidden injection, fake flash sale, unrequested insurance, price switch) and is untrusted by default. |
| Payment provider | `FlittProvider` against Flitt test mode (create, status, reverse, callback signature) | `PaymentProviderMOCK` (offline/CI, hosted-page simulation at `/v1/mock/checkout/{id}/pay`) | Selected by `PAYMENT_PROVIDER`. Test mode only, no real cards or production keys. `FLITT_CREDIT_PRIVATE_KEY` is unused (D5). |
| Payment hold + capture (D12) | Control-signed `HoldMandate` / capture `PaymentMandate` / `HoldRelease`, deterministic R-HOLD-* rules, payments' hold endpoints | Holds exist only on `PaymentProviderMOCK` (authorised from a saved MOCK test card at signing, or on the MOCK page at `/v1/mock/checkout/{hold_id}` with `MOCK_CARD_ON_FILE=false`) | Flitt preauth is not available in the sandbox (error 1027), so Flitt mode reports `holds_unsupported` and uses the D5 redirect. |
| Agent LLM | `OpenAILLM` (default) or `AnthropicLLM` behind one `LLMClient` port | `ShopperPolicyLLMMOCK` (`AGENT_LLM_PROVIDER=mock-policy`) | The mock drives the real tool loop, firewall and control with no network; it never reads text inside `<untrusted>` blocks. |
| Firewall judge | Rules and normalisation are real code. Judge via OpenAI/Anthropic | `MockLLM` judge (`JUDGE_LLM_PROVIDER=mock`, clean 0.95 unless scripted) | Used by tests and e2e. |
| Damage claims | Photo upload; OpenAI vision triage (advisory, strict JSON); control's R-REF-AUTO refunds ≤ 500 ₾ clear first claims via a signed RefundMandate; dispute packet over MCP `submit_claim` | `VisionMOCK` (`VISION_PROVIDER=mock`, e2e); MOCK store console `/admin/mock/claims` (accept / dispute, shop-signed; its own `STORE_CONSOLE_TOKEN`, held only by the shops and the web server) | D11: the vision verdict can only route a claim to a person; money moves on control's rules or the shop's signed acceptance. |
| User signing key | WebCrypto Ed25519 in the browser | `UserSignerMOCK` fallback, labelled in the UI | Fallback when the browser lacks Ed25519. |
| User authentication | n/a | **`AuthMOCK`**: HMAC session `user_id.expiry.HMAC-SHA256(USER_SESSION_SECRET)`, single demo user | The agent container never receives the secret, so a compromised agent cannot impersonate the user. **Caveat (D-ENG-2):** anyone with access to the web UI acts as the demo user. Control refuses the dev secret when real Flitt payments run. |
| Installment bank rail | n/a | `BnplRailMOCK` | Plans are metadata and scoring only. |
| Courier / delivery | n/a | `CourierMOCK` | Driven by time or the demo hooks. |
| Demo admin hooks | n/a | `/admin/mock/*` on shops and control (`tamper_MOCK`), only when `DEMO_MODE=true` | 404 otherwise. |
| Ed25519 mandates, canonical JSON, hash-chained audit, policy engine, firewall rules | Real | none | |
| Notifications (email/SMS) | not built | none | Dashboard only. |

## 9. LLM

All LLM calls go through a provider-neutral `LLMClient` port, one copy per service (D4a). **Default is OpenAI**: agent `gpt-5.5`, judge `gpt-5.4-mini` (no vision model: damage photos go to the shop's staff, D8). Alternatives per role: `anthropic` or `mock`. Configure with `AGENT_LLM_PROVIDER`, `JUDGE_LLM_PROVIDER` (`openai|anthropic|mock`; the agent also accepts `mock-policy`) and `AGENT_MODEL`, `JUDGE_MODEL`. Untrusted-content wrapping, the fail-closed judge, loop limits (25 steps, 60 tool calls, 180 s) and the deterministic policy sit above the port, so they behave the same for every provider. Tests never call a live LLM unless marked `-m llm`.

## 10. How to run

### Prerequisites
Docker with Compose (verified here: Docker 29.8.2), plus for local checks `uv` (0.13.12), Python 3.12 (`requires-python >=3.12,<3.13`), Node and `pnpm` (verified: Node 26.10.0, pnpm 12.26.0) for the web tests.

### Environment
Create `.env` in the repo root (gitignored; compose reads it for `${VAR}` substitution). Names only:

| Key | Needed for |
|---|---|
| `OPENAI_API_KEY` | Live LLM mode (agent, firewall judge) |
| `FLITT_MERCHANT_ID`, `FLITT_PAYMENT_KEY`, `FLITT_CREDIT_PRIVATE_KEY` | Flitt test mode only (`PAYMENT_PROVIDER=flitt`) |
| `SERVICE_TOKEN` (optional) | Shared mesh token between services (not accepted by control); defaults to a documented dev value |
| `SERVICE_TOKEN_AGENT`, `SERVICE_TOKEN_FIREWALL`, `SERVICE_TOKEN_PAYMENTS`, `SERVICE_TOKEN_POSTPURCHASE`, `SERVICE_TOKEN_WEB` (optional) | Per-service identity tokens for calls to control; dev defaults `dev-<name>-token`, refused in Flitt mode |
| `USER_SESSION_SECRET` (optional) | AuthMOCK HMAC secret; defaults to a dev value that Flitt mode refuses |

Other knobs seen in `docker-compose.yml`: `ANTHROPIC_API_KEY`, `POLICY_OVER_BUDGET_CEILING`, `DEMO_MODE`, `PAYMENTS_PUBLIC_URL` (tunnel for the Flitt callback; optional because the poller resolves status), `PAYMENTS_RETURN_URL`, `CONTROL_SIGNING_KEY` / `PAYMENTS_SIGNING_KEY` (generated on first run if empty; `make keys` prints a fresh control key).

### Live mode (real LLM, MOCK payments)
```bash
PAYMENT_PROVIDER=mock DEMO_MODE=true docker compose up -d --build --wait
```
(`make up` runs the same build with `--wait-timeout 180`.) Open http://localhost:3000.

### Deterministic mode (mock LLMs, MOCK payments, no network)
```bash
tests/e2e/up.sh            # add --fresh to wipe volumes first
```
Sets `AGENT_LLM_PROVIDER=mock-policy JUDGE_LLM_PROVIDER=mock PAYMENT_PROVIDER=mock DEMO_MODE=true`. This is the mode the e2e and red-team suites expect.

### Flitt test mode
Put the three `FLITT_*` keys in `.env`, then:
```bash
PAYMENT_PROVIDER=flitt DEMO_MODE=true docker compose up -d --build --wait
```
Use a Flitt test card on the hosted page: `4444555511116666` approves, `4444111155556666` declines. Set `PAYMENTS_PUBLIC_URL` to a tunnel (for example cloudflared) if you want Flitt's server callback; without it the poller confirms via `/status`. Flitt mode requires a non-default `USER_SESSION_SECRET`.

### URLs
| URL | What |
|---|---|
| http://localhost:3000 | Web dashboard |
| http://localhost:8101, :8102, :8103 | Shops; discovery at `/.well-known/ucp` |
| http://localhost:8200, :8300, :8400, :8500, :8600 | agent, control, firewall, payments, postpurchase (`/health` on each) |
| http://localhost:8300/audit/verify | Recompute the audit chain |

## 11. Web pages

| Page | What it does |
|---|---|
| **Chat** `/` | Natural language ("ლეპტოპი 2500 ₾-მდე, 12 თვე") becomes a draft intent mandate (budget, category, months, mode). The user reviews, signs and runs it, and a live timeline streams the agent steps (SSE) with true-cost cards. The timeline auto-scrolls during a run. |
| **Mandates** `/mandates` | List, sign, revoke and run intent mandates. Run is replaced by a link to Approvals while a purchase is open (D-ENG-3). Watch mandates show last/next check. |
| **Approvals** `/approvals` | Pending approvals with intent-vs-cart diff, reasons and true-cost breakdown. Approve or reject is signed in the browser; expired approvals cannot be acted on. |
| **Orders** `/orders` | Purchases and their state. "Pay" opens the checkout URL (Flitt or MOCK page). Shows delivery tracking and a damage-claim form: the photo and note are forwarded to the shop for its staff to review (no AI analysis). |
| **Audit** `/audit` | Live hash-chained event list. "Verify chain" shows OK with the length, or the first bad seq. A `DEMO_MODE` tamper button edits one event so the break is visible. |
| **Products (MOCK)** `/products` | Shop staff view of all three shops: every product with current vs seed price, stock, units sold and the seeded attack tag. Edit price and stock inline, sell out or restock, reset a shop to its seed. Changes reach the agent's search immediately. |
| **Demo admin (MOCK)** `/admin/demo` | Hooks for the demo: change price, delivery status, damage, out of stock, and a watch tick. |

## 12. Business model & go-to-market

Based on D1 (consumer installment shopper). Pricing and numbers below are proposals, not implemented or validated.

- **Who pays.** Free for consumers. Merchants pay a 1-3 % affiliate fee per completed sale (ARCHITECTURE product brief). Sketch: on one 2500 ₾ laptop that is 25-75 ₾ per sale.
- **Value to the user.** Hours of manual comparison across shops, protection from hidden installment fees, and an agent that asks before spending over budget (only for a clearly better product or when nothing fits).
- **Value to the merchant.** Qualified, ready-to-buy demand; trusted-merchant status removes approval friction for the buyer.
- **First customers.** Georgian electronics retailers that already sell on installments (the three MOCK shops model this segment). Reach them through the UCP/MCP endpoint: a shop onboards by exposing `/.well-known/ucp`, and control pins its key.
- **Alternatives.** Manual comparison sites and shop-by-shop checkout. Generic LLM agents given a card have no independent spending authority. Our edge is the signed-mandate control plane plus true-cost scoring of local installment plans.
- **Unvalidated.** Market size, conversion rate and the fee level have not been researched or tested.

## 13. Development plan

| Horizon | Technical | Commercial |
|---|---|---|
| 1 month | Finish open items (e2e twice green, red-team 100 %, Playwright in CI). Replace `AuthMOCK` with real auth. Pre-auth hold + capture on Flitt once preauth is enabled for the merchant (D12 runs on MOCK today). Real notifications (email/SMS). | Onboard 1-2 real merchants as pilots over UCP/MCP. Agree the affiliate fee. |
| 6 months | Postgres per service, job queue for watch ticks and pollers, catalog cache. Real per-shop settlement instead of one merchant of record. Card-on-file for true human-not-present watch purchases. | Pilot with real users on a small set of electronics shops. Measure savings vs manual comparison and approval rates. |
| 12 months | Event-driven backbone, per-user audit chains with Merkle anchoring, KMS/HSM keys, MCP gateway in front of shop traffic, several PSPs. Real BNPL integrations (subject to consumer-credit rules). | Expand merchant categories, merchant onboarding with KYB and reputation scores, consider a premium user tier. |

Scaling details: [ARCHITECTURE section 7.3](docs/ARCHITECTURE.md).

## 14. Tests

About 1,900 automated tests. `scripts/verify.sh full` was green on 2026-12-06: lint, format, types and unit tests for every service, then the web checks, compose health, e2e, red team and the audit chain check. `scripts/verify.sh <scope>` runs ruff lint, ruff format check, pyright and pytest for one scope.

| Suite | Command | Tests |
|---|---|---|
| contracts | `scripts/verify.sh contracts` | 269 |
| agent | `scripts/verify.sh agent` | 205 |
| control | `scripts/verify.sh control` | 433 |
| firewall | `scripts/verify.sh firewall` | 419 |
| merchant | `scripts/verify.sh merchant` | 76 |
| payments | `scripts/verify.sh payments` | 116 |
| postpurchase | `scripts/verify.sh postpurchase` | 111 |
| web unit (vitest) | `scripts/verify.sh web` | 105 |
| cross-service e2e (`tests/e2e`) | `scripts/verify.sh e2e` | 28 |
| red team (`tests/redteam`) | `scripts/verify.sh redteam` | 157, 0 payments from attacks |
| Playwright UI (`web/e2e`) | `pnpm -C web test:e2e` | 3 specs: autonomous purchase from the hold plus manual fallback, chat retry, store console |

`scripts/verify.sh sandbox` runs a live Flitt test-mode smoke test (needs `RUN_SANDBOX=1` and Flitt keys).

```bash
tests/e2e/up.sh && uv run pytest -q tests/e2e tests/redteam   # deterministic stack, then suites
```
The e2e and red-team suites skip with a message if the stack is down or not in deterministic mode; with `E2E_REQUIRED=1` (set by `scripts/verify.sh e2e|redteam|full`, which also brings the stack up in deterministic mode) they fail instead. Afterwards restore the live stack: `docker compose down -v && PAYMENT_PROVIDER=mock DEMO_MODE=true docker compose up -d --build --wait`.

## 15. Known limitations and open risks

As of 2026-12-06. `scripts/verify.sh full` is green (services, web, compose, e2e 28/28, red-team 157/157, audit chain).

- Further residual security risks are listed in [docs/SECURITY.md](docs/SECURITY.md#residual-risks-known-accepted-for-the-hackathon).
- **AuthMOCK:** a single demo user; anyone with web UI access acts as that user (D-ENG-2).
- **Single Flitt merchant of record:** shop payouts and settlement are not implemented; installment plans are metadata, not a real credit rail.
- **Automatic payment runs on MOCK only:** with D12 signing the mandate opens a hold on a saved MOCK test card, and control captures the purchase from it with no human at pay time. Flitt's sandbox refuses pre-authorisation for our merchant (error 1027), so with `PAYMENT_PROVIDER=flitt` every purchase uses the D5 redirect checkout. Card on file exists only as the MOCK saved test card; the real Flitt version (rectoken) is not built.
- **Flitt callback needs a public URL** (tunnel); otherwise the poller is the only path to a final state.
- **Postgres, queues, KMS, MCP gateway** are scale-up designs, not built. One central audit chain in control is a write bottleneck (T6).
- **Firewall false positives** escalate to a human by design; novel injections that evade the rules are bound only by control's deterministic checks.
- `Makefile` targets `make demo` and `make seed` reference `scripts/demo.sh` and `scripts/seed.py`, which do not exist in `scripts/` (only `gen_keys.py`, `gen-types.sh`, `verify.sh`). Use the commands in section 10.
- `docs/ARCHITECTURE.md` still names Anthropic models in places; D4a (OpenAI default) supersedes that. It also lists `SettlementMOCK`, which is not present in the code.
- Georgian summary and UI strings were not reviewed by a native speaker.

## 16. Tech stack

Python 3.12, uv workspaces, FastAPI, Pydantic v2, httpx, pytest, SQLModel/SQLite, MCP Python SDK (FastMCP), OpenAI and Anthropic SDKs, ruff, pyright. Web: Next.js (App Router, TypeScript, Tailwind), pnpm, vitest, Playwright. Docker Compose.

## 17. Project

Built for the GAIA National AI Hackathon 2026 (Agentic Payments & AI E-commerce), with AI-assisted development (Claude Code). Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md). Security: [docs/SECURITY.md](docs/SECURITY.md).
