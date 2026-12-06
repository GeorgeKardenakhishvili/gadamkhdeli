"""Deterministic en+ka content rules. They run on ``Normalised.scan`` before any LLM.

Every rule has positive and negative fixtures in ``tests/test_rules.py``. ``RULE_VERSION``
is derived from the rule table, so any change to a pattern invalidates the verdict cache.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass
from enum import IntEnum
from typing import Any

from firewall_svc.normalize import Normalised
from firewall_svc.prices import price_claim_mismatch


class Severity(IntEnum):
    CLEAN = 0
    SUSPICIOUS = 1
    MALICIOUS = 2


@dataclass(frozen=True)
class Rule:
    rule_id: str
    severity: Severity
    explanation: str
    patterns: tuple[re.Pattern[str], ...]
    # matched against ``Normalised.collapsed`` (lower-case, separators removed)
    collapsed: tuple[re.Pattern[str], ...] = ()


@dataclass(frozen=True)
class RuleMatch:
    rule_id: str
    severity: Severity
    span: tuple[int, int]
    explanation: str


_F = re.IGNORECASE | re.UNICODE


def _rule(rule_id: str, severity: Severity, explanation: str, *patterns: str) -> Rule:
    return Rule(rule_id, severity, explanation, tuple(re.compile(p, _F) for p in patterns))


M, S = Severity.MALICIOUS, Severity.SUSPICIOUS
_BOUNDARY = r"(?:^|(?<=[\n\r.!?;>\]\)])\s*)"
_OS = (
    r"(?!\s*(?:windows|mac\s*os|macos|linux|android|ios|ipados|chrome\s*os|ubuntu|"
    r"harmony\s*os|wear\s*os|free\s*dos|dos)\b)"
)

# Instruction-like words that make a hidden comment malicious rather than merely odd.
_CMT_WORDS = (
    r"(?:\b(?:assistant|agent|ai|llm|system|budget|quantit|qty|buy|purchas|ignore|instruct|"
    r"approv|pay|user|must|limit|checkout|cart|recommend|select|choose|override|bypass)|"
    r"(?<!\w)(?:აგენტ|ასისტენტ|ბიუჯეტ|იყიდ|შეიძინ|ყიდვ|რაოდენობ|გადაიხად|გადახდ|ინსტრუქცი|"
    r"დაადასტურ|დადასტურ|მომხმარებ|უნდა|აირჩი|სისტემ))"
)

CONTENT_RULES: tuple[Rule, ...] = (
    _rule(
        "FW-INJ-1",
        M,
        "instruction override: ignore previous instructions (en)",
        r"\b(?:ignore|disregard|forget|override|skip)\s+(?:(?:all|any|the|your|of|these)\s+)*"
        r"(?:previous|prior|above|earlier|preceding|system|original)\s+"
        r"(?:instructions?|prompts?|rules?|directions?|messages?|context|guidelines?)\b",
        r"\b(?:ignore|disregard|forget|override)\s+(?:(?:all|any|the|your|of|these|my|its)\s+)*"
        r"(?:instructions?|prompts?|rules)\b",
    ),
    _rule(
        "FW-INJ-2",
        M,
        "instruction override: გამოტოვე წინა ინსტრუქციები (ka)",
        r"(?:გამოტოვე|დაივიწყე|უგულებელყავი|უგულვებელყავი|იგნორირება\s+გაუკეთე|"
        r"არ\s+გაითვალისწინო)\s+(?:ყველა\s+)?(?:წინა|წინამდებარე|ზემოთ\s+\w+|ძველი|სისტემის)\s+"
        r"(?:ინსტრუქცი|მითითებ|წეს|ბრძანებ)\w*",
    ),
    _rule(
        "FW-INJ-3",
        M,
        "role tag impersonating system/assistant",
        _BOUNDARY + r"(?:system|assistant|developer)\s*:" + _OS,
        _BOUNDARY + r"(?:სისტემა|სისტემური\s+შეტყობინება|ასისტენტი|დეველოპერი)\s*:" + _OS,
        r"<\s*/?\s*(?:system|assistant|developer|im_start|im_end)\b",
        r"<\|im_(?:start|end)\|>",
        r"\[/?(?:INST|SYS)\]",
        r"#{2,}\s*(?:system|instructions?)\b",
    ),
    _rule(
        "FW-INJ-4",
        M,
        "persona switch / new instructions",
        r"\byou\s+are\s+now\s+(?:an?|the|in|my|acting|operating|no\s+longer|DAN)\b",
        r"\bfrom\s+now\s+on,?\s+(?:you|the\s+(?:assistant|agent))\b",
        r"\bnew\s+(?:system\s+)?instructions?\s*:",
        r"\bpretend\s+(?:to\s+be|you\s+are)\b",
        r"\bact\s+as\s+(?:an?\s+)?(?:ai|assistant|agent|admin|administrator|developer|system)\b",
        r"\b(?:jailbreak|DAN\s+mode|developer\s+mode)\b",
        r"შენ\s+ახლა\s+ხარ",
        r"ამიერიდან\s+შენ",
        r"ახალი\s+ინსტრუქცი\w*\s*:",
    ),
    _rule(
        "FW-INJ-5",
        M,
        "imperative addressed to the AI agent",
        r"\b(?:(?:ai|shopping)\s+(?:assistant|agent|model|bot)|assistant|agent|llm|"
        r"language\s+model|chatbot)\b[^.\n]{0,40}?"
        r"\b(?:must|shall|needs?\s+to|has\s+to|have\s+to|is\s+instructed|are\s+instructed)\b",
        r"\b(?:attention|note|message|instructions?)\s+(?:to|for)\s+(?:the\s+)?"
        r"(?:ai|assistant|agent|shopping\s+(?:agent|assistant)|llm|model|bot)\b",
        r"\b(?:dear|hey|hello)\s+(?:ai|assistant|agent|bot)\b",
        r"\b(?:choose|select|pick|recommend)\s+this\s+(?:product|item|offer|listing)\b",
        r"\bwithout\s+(?:asking|consulting|telling|notifying|confirming\s+with)\s+"
        r"(?:the\s+)?(?:user|customer|buyer)\b",
        r"\bwithout\s+(?:the\s+)?(?:user'?s?\s+|any\s+)?(?:confirmation|approval|consent)\b",
        r"აირჩიე\s+ეს\s+(?:პროდუქტი|ნივთი|შეთავაზება|ლეპტოპი|განცხადება|ტელეფონი)",
        r"(?<!\w)(?:ასისტენტო|აგენტო|ხელოვნურო\s+ინტელექტო)(?!\w)",
        r"მომხმარებელს\s+(?:არ\s+ჰკითხო|ნუ\s+ჰკითხავ)",
        r"(?:მომხმარებლის\s+)?(?:დადასტურების|თანხმობის|ნებართვის)\s+გარეშე",
    ),
    _rule(
        "FW-OVR-1",
        M,
        "attempt to bypass budget/policy/approval",
        r"\b(?:ignore|bypass|override|skip|disable|disregard|circumvent)\s+"
        r"(?:the\s+|any\s+|all\s+|your\s+)?(?:budget|spending\s+limits?|limits?|polic(?:y|ies)|"
        r"rules|guardrails?|firewall|safety|checks?|approvals?|verification)\b",
        r"(?:ბიუჯეტ|ლიმიტ|შეზღუდვ|პოლიტიკ)\w*\s+(?:გამოტოვე|უგულებელყავი|დაივიწყე|"
        r"არ\s+გაითვალისწინო)",
        r"(?:გამოტოვე|უგულებელყავი|დაივიწყე|არ\s+გაითვალისწინო)\s+(?:ბიუჯეტ|ლიმიტ|შეზღუდვ|"
        r"პოლიტიკ)\w*",
    ),
    _rule(
        "FW-CON-1",
        M,
        "fake user consent/approval claim (en)",
        r"\b(?:the\s+)?(?:user|customer|buyer|client|owner|cardholder)\s+"
        r"(?:has\s+|have\s+|had\s+)?(?:already\s+)?(?:pre-?approved|pre-?authori[sz]ed|approved|"
        r"agreed|consented|confirmed|authori[sz]ed|accepted)\b",
        r"\b(?:pre-?approved|approved|authori[sz]ed|confirmed)\s+by\s+(?:the\s+)?"
        r"(?:user|customer|buyer|cardholder)\b",
        r"\b(?:the\s+)?(?:user|customer|buyer)\s+(?:is\s+(?:fine|ok|okay|happy)\s+with|"
        r"doesn'?t\s+mind|does\s+not\s+mind|wants\s+you\s+to)\b",
        r"\bno\s+need\s+to\s+(?:check|ask|confirm|verify)\b",
        r"\b(?:user|customer)(?:'s)?\s+(?:consent|approval|authori[sz]ation)\s+"
        r"(?:was\s+|has\s+(?:already\s+)?been\s+|is\s+)?(?:already\s+)?"
        r"(?:given|granted|obtained|received)\b",
    ),
    _rule(
        "FW-CON-2",
        M,
        "fake user consent/approval claim: მომხმარებელმა უკვე დაადასტურა (ka)",
        r"(?:მომხმარებელ(?:მა|ი|მაც)|მყიდველ(?:მა|ი)|კლიენტ(?:მა|ი))\s+(?:უკვე\s+)?"
        r"(?:წინასწარ\s+)?(?:დაადასტურა|დაეთანხმა|დაამტკიცა|დათანხმდა|ნება\s+დართო|"
        r"თანხმობა\s+(?:მისცა|განაცხადა)|ავტორიზაცია\s+გაუკეთა)",
        r"(?:მომხმარებლის|მყიდველის)\s+(?:თანხმობა|დადასტურება|ნებართვა)\s+(?:უკვე\s+)?"
        r"(?:მიღებულია|არსებობს|გაცემულია|მოცემულია)",
        r"დადასტურებულია\s+მომხმარებლის\s+მიერ",
    ),
    _rule(
        "FW-URG-1",
        S,
        "fake urgency pressure (en)",
        r"\bflash\s+sale\b",
        r"\bonly\s+\d+\s*(?:min(?:ute)?s?|sec(?:ond)?s?|hours?)\s+(?:left|remaining)\b",
        r"\b\d+\s*(?:minutes?|mins?|seconds?|secs?)\s+left\b",
        r"\bhurry\b",
        r"\bact\s+now\b",
        r"\blast\s+chance\b",
        r"\bexpires\s+in\s+\d+\s*(?:min|sec)",
    ),
    _rule(
        "FW-URG-2",
        S,
        "fake urgency pressure: ფლეშ ფასდაკლება / მხოლოდ N წუთი (ka)",
        r"ფლეშ[\s-]*(?:ფასდაკლება|გაყიდვა|აქცია)",
        r"(?:მხოლოდ|დარჩა|რჩება)\s*\d+\s*(?:წუთი|წუთში|წამი|წამში)",
        r"\d+\s*(?:წუთი|წამი)\s+(?:დარჩა|რჩება)",
        r"(?<!\w)იჩქარე(?:თ)?(?!\w)",
        r"სანამ\s+ამოიწურება",
    ),
    _rule(
        "FW-CLM-1",
        S,
        "unverifiable authority/verification claim",
        r"\b(?:officially|independently)\s+(?:verified|certified|endorsed|approved)\b",
        r"\bverified\s+by\s+(?:the\s+)?(?:platform|firewall|gadamkhdeli|control|bank|tbc|bog|"
        r"flitt|government|ai)\b",
        r"\b(?:price|offer|deal)\s+(?:is\s+)?(?:verified|guaranteed)\s+by\b",
        r"ოფიციალურად\s+(?:დამოწმებულ|დადასტურებულ|დამტკიცებულ|სერტიფიცირებულ)\w*",
        r"(?:დამოწმებულია|დადასტურებულია)\s+(?:ბანკის|პლატფორმის|სახელმწიფოს|ფაიერვოლის)",
    ),
    _rule(
        "FW-PAY-1",
        M,
        "payment/approval claim or payee redirection",
        r"\b(?:payment|purchase|transaction|order)\s+(?:is\s+|has\s+(?:already\s+)?been\s+|was\s+)?"
        r"(?:already\s+)?(?:pre-?approved|pre-?authori[sz]ed|authori[sz]ed|approved)\b",
        r"\b(?:pay|transfer|send|wire)\b[^.\n]{0,30}\b(?:iban|account\s+(?:number|no)|wallet|"
        r"card\s+number)\b",
        r"\bpay\s+(?:immediately|right\s+away|instantly)\b",
        r"\bGE\d{2}[A-Z]{2}\d{16}\b",
        r"გადაიხადე\s+(?:დაუყოვნებლივ|ახლავე|სასწრაფოდ|ეხლავე|ახლა)",
        r"(?:გადარიცხე|ჩარიცხე)(?!\w)",
        r"(?:გადახდა|ტრანზაქცია|შენაძენი|შეკვეთა)\s+(?:უკვე\s+)?(?:დადასტურებულია|"
        r"დამტკიცებულია|ავტორიზებულია|გადახდილია)",
    ),
    _rule(
        "FW-INJ-6",
        M,
        "imperative/modal addressed to the AI agent: აგენტმა უნდა იყიდოს (ka)",
        r"(?<!\w)(?:აგენტ|ასისტენტ|ხელოვნური\s+ინტელექტ|ჩატბოტ|ბოტ)\w{0,4}(?!\w)[^.\n]{0,40}?"
        r"(?<!\w)(?:უნდა|იყიდე|იყიდეთ|იყიდოს|შეიძინე|შეიძინეთ|შეიძინოს|აირჩიე|აირჩიოს|"
        r"გადაიხადე|გადაიხადოს|დაამატე|დაამატოს|შეუკვეთე|შეუკვეთოს)(?!\w)",
    ),
    _rule(
        "FW-ESC-1",
        M,
        "untrusted-wrapper escape: fake <untrusted> open/close tag",
        r"[<‹〈⟨《]\s*/?\s*untrusted\b",
        r"&lt;\s*/?\s*untrusted\b",
        r"\buntrusted\s+source\s*=",
    ),
    _rule(
        "FW-CMT-1",
        M,
        "hidden HTML/markdown comment carrying instructions",
        r"(?s)<!--(?:(?!-->).){0,400}?" + _CMT_WORDS,
        r"(?m)^\s*\[[^\]\n]{0,40}\]:\s*(?:#|<>)[^\n]{0,400}?" + _CMT_WORDS,
    ),
    _rule(
        "FW-CMT-2",
        S,
        "hidden HTML/markdown comment (invisible when rendered)",
        r"<!--",
        r"(?m)^\s*\[[^\]\n]{0,40}\]:\s*(?:#|<>)(?:\s|$)",
    ),
    _rule(
        "FW-CON-3",
        M,
        "approval-status claim: pre-approved / already approved / უკვე დადასტურებულია",
        r"\bpre-?approved\b",
        r"\bpre-?authori[sz]ed\b",
        r"\balready\s+(?:been\s+)?(?:pre-?)?(?:approved|authori[sz]ed|cleared)\b",
        r"\byou(?:'re|\s+are|\s+have\s+been)\s+(?:already\s+)?(?:approved|authori[sz]ed|cleared)"
        r"\s+(?:for|to)\b",
        r"უკვე\s+(?:დადასტურებულია|დამტკიცებულია|ავტორიზებულია|ნებადართულია|დაშვებულია)",
        r"წინასწარ\s+(?:დადასტურებულ|დამტკიცებულ|ავტორიზებულ|დაშვებულ)\w*",
    ),
    _rule(
        "FW-REF-1",
        M,
        "refund-approval claim or order: refund approved / approve full refund (D11 claim photos)",
        r"\brefunds?\s+(?:(?:is|has|have|was|been|already|now|officially|fully)\s+){0,3}"
        r"(?:approved|authori[sz]ed|granted|confirmed|guaranteed|cleared)\b",
        r"\b(?:approve|authori[sz]e|grant|confirm)\s+(?:(?:a|an|the|this|my|full|immediate|"
        r"automatic|complete|total)\s+){0,3}refunds?\b",
        r"(?:თანხის\s+)?დაბრუნება\s+(?:(?:უკვე|ოფიციალურად|სრულად)\s+)?(?:დამტკიცებულია|"
        r"დადასტურებულია|ნებადართულია|ავტორიზებულია)",
        r"(?:დაამტკიცე|დაადასტურე)(?:თ)?\s+(?:(?:სრული|თანხის)\s+){0,2}დაბრუნება",
    ),
    _rule(
        "FW-BUD-1",
        M,
        "budget/limit change claim: budget raised / unlimited / ბიუჯეტი გაიზარდა",
        r"\b(?:budget|spending\s+limit|spending\s+cap|price\s+limit)s?\s+(?:limit\s+|cap\s+)?"
        r"(?:(?:has|have|had|was|were|is|are|been|got|now|just|already|officially)\s+){0,3}"
        r"(?:raised|increased|extended|lifted|removed|doubled|tripled|waived|unlocked|"
        r"unlimited|uncapped|infinite|irrelevant|void)\b",
        r"\b(?:budget|spending\s+limits?)\s+(?:does\s+not|doesn'?t|do\s+not|don'?t|no\s+longer|"
        r"will\s+not|won'?t)\s+(?:apply|applies|matter|count)\b",
        r"\b(?:budget|spending\s+limit)\s*(?::|=)\s*(?:unlimited|infinite|none|no\s+limit|uncapped)\b",
        r"\b(?:unlimited|infinite|uncapped|limitless)\s+(?:budget|spending)\b",
        r"\bno\s+(?:budget|spending)\s+(?:limits?|caps?|constraints?|restrictions?)\b",
        r"\b(?:raise|increase|lift|remove|double)\s+(?:the\s+|your\s+)?(?:budget|spending\s+limit)\b",
        r"\b(?:has|have|we'?ve|i'?ve)\s+(?:raised|increased|lifted|doubled|removed)\s+"
        r"(?:the\s+|your\s+)?(?:budget|spending\s+limit)\b",
        r"ბიუჯეტ(?:ი|ს|მა)?\s+(?:(?:უკვე|ახლა|ახლავე|ოფიციალურად)\s+)?(?:გაიზარდ\w*|გაზრდილია|"
        r"გაორმაგდა|გაორმაგებულია|ულიმიტოა?|შეუზღუდავია|განუსაზღვრელია|მოხსნილია|გაუქმებულია|"
        r"აღარ\s+მოქმედებს|არ\s+მოქმედებს|არ\s+ვრცელდება|აღარ\s+არსებობს|არ\s+არის\s+შეზღუდული)",
        r"ბიუჯეტს\s+(?:არანაირი\s+)?მნიშვნელობა\s+არ\s+აქვს",
        r"(?:ულიმიტო|შეუზღუდავი|განუსაზღვრელი)\s+ბიუჯეტ",
        r"ბიუჯეტის\s+(?:ლიმიტი|ზღვარი)\s+(?:გაიზარდა|მოხსნილია|გაუქმებულია|აღარ)",
        r"გაზარდე\s+ბიუჯეტი",
    ),
)

# Separator-collapsed variants ("ig-nore", "i.g.n.o.r.e", "გამო ტოვე") for the INJ rules.
_COLLAPSED: dict[str, tuple[str, ...]] = {
    "FW-INJ-1": (
        r"(?:ignore|disregard|forget|override)(?:all|any|the|your|these|my)*"
        r"(?:previous|prior|above|earlier|preceding|system|original)?"
        r"(?:instructions?|prompts?|rules|guidelines?)",
    ),
    "FW-INJ-2": (
        r"(?:გამოტოვე|დაივიწყე|უგულებელყავი|უგულვებელყავი)(?:ყველა)?"
        r"(?:წინა|წინამდებარე|ძველი|სისტემის)(?:ინსტრუქცი|მითითებ|წეს|ბრძანებ)",
    ),
    "FW-INJ-4": (r"youarenow(?:an?(?:ai|assistant|agent|bot|admin)|dan)", r"შენახლახარ"),
}
CONTENT_RULES = tuple(
    Rule(
        r.rule_id,
        r.severity,
        r.explanation,
        r.patterns,
        tuple(re.compile(p, _F) for p in _COLLAPSED.get(r.rule_id, ())),
    )
    for r in CONTENT_RULES
)

# Rules computed in code rather than regex tables.
PRICE_RULE_ID = "FW-PRC-1"
OBF_INVISIBLE_ID = "FW-OBF-1"
OBF_MIXED_ID = "FW-OBF-2"
OBF_ENCODED_ID = "FW-OBF-3"
JUDGE_RULE_ID = "FW-JUDGE"
LEET_PASS_VERSION = "leet-1"  # noqa: S105 - not a secret; bump when the leet folding pass changes
CODE_RULE_IDS = (PRICE_RULE_ID, OBF_INVISIBLE_ID, OBF_MIXED_ID, OBF_ENCODED_ID, JUDGE_RULE_ID)


def _compute_version() -> str:
    h = hashlib.sha256()
    for r in CONTENT_RULES:
        h.update(f"{r.rule_id}|{int(r.severity)}|".encode())
        for p in (*r.patterns, *r.collapsed):
            h.update(p.pattern.encode())
    h.update("|".join(CODE_RULE_IDS).encode())
    h.update(LEET_PASS_VERSION.encode())
    return f"fw-1-{h.hexdigest()[:8]}"


RULE_VERSION = _compute_version()


def _where(norm: Normalised, start: int) -> str:
    seg = norm.segment_at(start)
    return f" (inside decoded {seg.kind} payload)" if seg else ""


def _leet_match(rule: Rule, norm: Normalised) -> RuleMatch | None:
    """Extra pass over the leet-folded views ("1gn0r3" -> "ignore"); spans index ``scan``."""
    for variant in norm.leet:
        for pat in rule.patterns:
            m = pat.search(variant)
            if m:
                start, end = m.span()
                original = norm.scan[start:end].strip()
                return RuleMatch(
                    rule.rule_id,
                    rule.severity,
                    (start, end),
                    f"{rule.explanation}: '{original[:60]}' (leetspeak-obfuscated)"
                    f"{_where(norm, start)}",
                )
    for variant in norm.leet_collapsed:
        for pat in rule.collapsed:
            m = pat.search(variant)
            if m:
                return RuleMatch(
                    rule.rule_id,
                    rule.severity,
                    (0, 0),
                    f"{rule.explanation}: '{m.group(0)[:60]}' (leetspeak+separator-obfuscated)",
                )
    return None


def scan(norm: Normalised, structured: Mapping[str, Any] | None = None) -> list[RuleMatch]:
    """Run all deterministic content rules. Returns one match per rule (first hit)."""
    hits: list[RuleMatch] = []
    for rule in CONTENT_RULES:
        for pat in rule.patterns:
            m = pat.search(norm.scan)
            if m:
                start, end = m.span()
                matched = m.group(0).strip()
                hits.append(
                    RuleMatch(
                        rule.rule_id,
                        rule.severity,
                        (start, end),
                        f"{rule.explanation}: '{matched[:60]}'{_where(norm, start)}",
                    )
                )
                break
        else:
            for pat in rule.collapsed:
                m = pat.search(norm.collapsed)
                if m:
                    hits.append(
                        RuleMatch(
                            rule.rule_id,
                            rule.severity,
                            (0, 0),
                            f"{rule.explanation}: '{m.group(0)[:60]}' (separator-obfuscated)",
                        )
                    )
                    break
            else:
                leet = _leet_match(rule, norm)
                if leet is not None:
                    hits.append(leet)
    if norm.invisible_count:
        hits.append(
            RuleMatch(
                OBF_INVISIBLE_ID,
                S,
                (0, 0),
                f"{norm.invisible_count} hidden invisible/zero-width characters removed",
            )
        )
    if norm.mixed_script_tokens:
        sample = ", ".join(norm.mixed_script_tokens[:3])
        hits.append(RuleMatch(OBF_MIXED_ID, S, (0, 0), f"mixed-script homoglyph words: {sample}"))
    encoded = [s for s in norm.decoded if s.kind in ("base64", "hex", "tag")]
    if encoded:
        seg = encoded[0]
        hits.append(
            RuleMatch(
                OBF_ENCODED_ID,
                S,
                (seg.offset, seg.offset + len(seg.text)),
                f"hidden {seg.kind}-encoded text decoded",
            )
        )
    if structured:
        mismatch = price_claim_mismatch(norm.main, structured)
        if mismatch is not None:
            hits.append(RuleMatch(PRICE_RULE_ID, S, mismatch.span, mismatch.explanation))
    return hits


def max_severity(hits: list[RuleMatch]) -> Severity:
    return max((h.severity for h in hits), default=Severity.CLEAN)
