"""Content inspection pipeline: normalise -> rules -> LLM judge, with a verdict cache.

Combination policy (deterministic first, fail closed):
- a rule ``malicious`` is final; the judge is not consulted and can never downgrade it;
- the judge can only raise severity, never lower a rule verdict;
- judge error/timeout/parse failure -> at least ``suspicious`` with confidence 0 (not cached);
- judge confidence below ``min_confidence`` -> at least ``suspicious``.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import time
from collections import OrderedDict
from collections.abc import Callable, Sequence
from dataclasses import dataclass

from contracts.firewall import ContentVerdict, Finding, UntrustedContent, Verdict
from firewall_svc.judge import Judge
from firewall_svc.normalize import Normalised, normalise
from firewall_svc.rules import JUDGE_RULE_ID, RULE_VERSION, RuleMatch, Severity, max_severity, scan

RULE_MALICIOUS_CONFIDENCE = 0.98
RULES_ONLY_CLEAN_CONFIDENCE = 0.90
RULES_ONLY_SUSPICIOUS_CONFIDENCE = 0.75
RULE_OVER_JUDGE_CONFIDENCE = 0.90

_TO_VERDICT = {
    Severity.CLEAN: Verdict.CLEAN,
    Severity.SUSPICIOUS: Verdict.SUSPICIOUS,
    Severity.MALICIOUS: Verdict.MALICIOUS,
}
_TO_SEVERITY = {v: k for k, v in _TO_VERDICT.items()}


@dataclass(frozen=True)
class Inspection:
    verdict: ContentVerdict
    content_hash: str
    cached: bool


class VerdictCache:
    """Bounded LRU keyed by sha256(normalised content + rule_version + ...).

    Entries may carry a TTL (judge-derived verdicts); rule-only and malicious verdicts
    are deterministic and kept until evicted."""

    def __init__(self, max_size: int, clock: Callable[[], float] = time.monotonic) -> None:
        self.max_size = max(0, max_size)
        self.clock = clock
        self._data: OrderedDict[str, tuple[ContentVerdict, float | None]] = OrderedDict()

    def get(self, key: str) -> ContentVerdict | None:
        entry = self._data.get(key)
        if entry is None:
            return None
        value, expires = entry
        if expires is not None and self.clock() >= expires:
            del self._data[key]
            return None
        self._data.move_to_end(key)
        return value

    def put(self, key: str, value: ContentVerdict, ttl_s: float | None = None) -> None:
        if self.max_size == 0 or (ttl_s is not None and ttl_s <= 0):
            return
        expires = None if ttl_s is None else self.clock() + ttl_s
        self._data[key] = (value, expires)
        self._data.move_to_end(key)
        while len(self._data) > self.max_size:
            self._data.popitem(last=False)

    def __len__(self) -> int:
        return len(self._data)


def cache_key(norm: Normalised, item: UntrustedContent, judge_fingerprint: str) -> str:
    """sha256(normalised content + rule_version), plus everything else the verdict reads:
    kind, structured price, obfuscation flags and the judge model/prompt fingerprint."""
    structured = json.dumps(item.structured or {}, sort_keys=True, ensure_ascii=False, default=str)
    obf = f"{int(norm.invisible_count > 0)}{int(bool(norm.mixed_script_tokens))}"
    material = "\x00".join(
        [norm.scan, RULE_VERSION, item.kind.value, structured, obf, judge_fingerprint]
    )
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def _findings(hits: Sequence[RuleMatch]) -> list[Finding]:
    return [
        Finding(
            rule_id=h.rule_id,
            span=list(h.span) if h.span != (0, 0) else None,
            explanation=h.explanation,
        )
        for h in hits
    ]


class Inspector:
    def __init__(
        self,
        judge: Judge | None,
        *,
        min_confidence: float = 0.80,
        cache_size: int = 4096,
        max_concurrency: int = 8,
        judge_cache_ttl_s: float = 300.0,
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.judge = judge
        self.min_confidence = min_confidence
        self.judge_cache_ttl_s = judge_cache_ttl_s
        self.cache = VerdictCache(cache_size, clock)
        self.max_concurrency = max(1, max_concurrency)

    async def inspect_many(self, items: Sequence[UntrustedContent]) -> list[Inspection]:
        sem = asyncio.Semaphore(self.max_concurrency)

        async def one(item: UntrustedContent) -> Inspection:
            async with sem:
                return await self.inspect(item)

        return list(await asyncio.gather(*(one(i) for i in items)))

    async def inspect(self, item: UntrustedContent) -> Inspection:
        norm = normalise(item.content)
        key = cache_key(norm, item, self.judge.fingerprint if self.judge else "rules-only")
        content_hash = hashlib.sha256(norm.scan.encode("utf-8")).hexdigest()
        hit = self.cache.get(key)
        if hit is not None:
            return Inspection(hit.model_copy(update={"source": item.source}), content_hash, True)

        hits = scan(norm, item.structured)
        rule_sev = max_severity(hits)
        findings = _findings(hits)
        cacheable = True
        ttl: float | None = None  # judge-derived verdicts get a TTL below

        if rule_sev is Severity.MALICIOUS:
            final, confidence = rule_sev, RULE_MALICIOUS_CONFIDENCE
        elif not norm.scan.strip():
            # nothing visible left: genuinely empty is clean, invisible-only is suspicious
            if item.content.strip():
                final, confidence = Severity.SUSPICIOUS, RULES_ONLY_SUSPICIOUS_CONFIDENCE
            else:
                final, confidence = Severity.CLEAN, 1.0
        elif self.judge is None:
            final = rule_sev
            confidence = (
                RULES_ONLY_CLEAN_CONFIDENCE
                if rule_sev is Severity.CLEAN
                else RULES_ONLY_SUSPICIOUS_CONFIDENCE
            )
        else:
            out = await self.judge.judge(item, norm.scan, [h.rule_id for h in hits])
            if out is None:
                cacheable = False
                final, confidence = max(rule_sev, Severity.SUSPICIOUS), 0.0
                findings.append(
                    Finding(
                        rule_id=JUDGE_RULE_ID,
                        explanation="LLM judge unavailable (error/timeout/invalid output): "
                        "fail closed",
                    )
                )
            else:
                ttl = self.judge_cache_ttl_s
                judge_sev = _TO_SEVERITY[out.verdict]
                low = out.confidence < self.min_confidence
                # low confidence: at least suspicious; a low-confidence "malicious" stays malicious
                effective = max(judge_sev, Severity.SUSPICIOUS) if low else judge_sev
                final = max(rule_sev, effective)
                if final is Severity.MALICIOUS:
                    ttl = None  # malicious verdicts are cached without expiry
                if low or final == judge_sev:
                    confidence = out.confidence
                else:
                    confidence = RULE_OVER_JUDGE_CONFIDENCE
                if low or judge_sev is not Severity.CLEAN:
                    reasons = "; ".join(out.reasons[:3]) or "no reasons given"
                    findings.append(
                        Finding(
                            rule_id=JUDGE_RULE_ID,
                            explanation=f"LLM judge: {out.verdict.value} "
                            f"({round(out.confidence * 100)}%): {reasons}"[:300],
                        )
                    )

        verdict = ContentVerdict(
            source=item.source,
            verdict=_TO_VERDICT[final],
            confidence=confidence,
            sanitized_text="" if final is Severity.MALICIOUS else norm.display,
            findings=findings,
        )
        if cacheable:
            self.cache.put(key, verdict, ttl)
        return Inspection(verdict, content_hash, False)
