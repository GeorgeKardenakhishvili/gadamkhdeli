"""Chat intake: unsupported or out-of-stock items get an honest answer and an alternative."""

from __future__ import annotations

import itertools
from typing import Any

from agent_testkit import T0

from agent_svc.chat import IntentExtractor, handoff_slots
from agent_svc.llm import LLMError, MockLLM
from agent_svc.settings import Settings


def _llm(*outputs: dict[str, Any] | Exception) -> MockLLM:
    return MockLLM(json_outputs=list(outputs))


def _out(**kw: Any) -> dict[str, Any]:
    base: dict[str, Any] = {
        "category": None,
        "requested_item": None,
        "budget_gel": None,
        "max_installment_months": None,
        "mode": "buy_now",
        "watch_days": None,
    }
    return base | kw


def _ex(llm: MockLLM, **settings: Any) -> IntentExtractor:
    return IntentExtractor(llm, Settings(**settings))


async def test_desktop_request_says_not_stocked_lists_stock_and_offers_laptop() -> None:
    ex = _ex(_llm(LLMError("offline")))
    out = await ex.turn({}, "5000 ლარის ბიუჯეტში იპოვე დესკტოპ კომპიუტერი სათამაშოდ", T0)
    assert out.draft is None
    assert "დამიზუსტეთ" not in out.text_ka
    assert "არ იყიდება" in out.text_ka  # honest: the demo shops do not sell it
    assert "გნებავთ, მოგიძებნოთ სათამაშო ლეპტოპი" in out.text_ka  # offers the alternative
    assert "5000.00 ₾" in out.text_ka  # remembers the budget
    assert out.slots["suggested_category"] == "laptop"
    assert "category" not in out.slots


async def test_accepting_the_suggestion_produces_a_laptop_draft_with_kept_budget() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "5000 ლარის ბიუჯეტში იპოვე დესკტოპ კომპიუტერი სათამაშოდ", T0)
    second = await ex.turn(first.slots, "კი", T0)
    assert second.draft is not None
    assert second.draft.categories == ["laptop"]
    assert second.draft.budget_max.amount_minor == 500000
    # The user's original wording (gaming) stays in the mandate description.
    assert "სათამაშოდ" in second.draft.natural_language_description


async def test_bare_computer_reply_is_not_a_repeated_question() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "5000 ლარის ბიუჯეტში იპოვე დესკტოპ კომპიუტერი სათამაშოდ", T0)
    second = await ex.turn(first.slots, "კომპიუტერი", T0)
    assert second.draft is None
    assert "არ იყიდება" in second.text_ka
    assert "დამიზუსტეთ, გთხოვთ: რა ნივთი გსურთ" not in second.text_ka
    assert "ლეპტოპ" in second.text_ka


async def test_llm_free_text_item_outside_categories_is_reported_by_name() -> None:
    ex = _ex(_llm(_out(requested_item="ველოსიპედი", budget_gel="900")))
    out = await ex.turn({}, "მინდა ველოსიპედი 900 ლარად", T0)
    assert out.draft is None
    assert "ველოსიპედი" in out.text_ka
    assert "არ იყიდება" in out.text_ka


async def test_known_but_unstocked_category_is_not_drafted() -> None:
    ex = _ex(_llm(LLMError("offline")))
    out = await ex.turn({}, "ტელეფონი 1500 ₾-მდე", T0)
    assert out.draft is None
    assert "ტელეფონ" in out.text_ka
    assert "არ იყიდება" in out.text_ka


async def test_stocked_categories_are_configurable() -> None:
    ex = _ex(_llm(LLMError("offline")), stocked_categories=["laptop", "phone"])
    out = await ex.turn({}, "ტელეფონი 1500 ₾-მდე", T0)
    assert out.draft is not None
    assert out.draft.categories == ["phone"]


async def test_nothing_understood_lists_what_can_be_bought_and_escalates() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "2000 ₾ მაქვს", T0)
    assert "ლეპტოპ" in first.text_ka  # always lists the available categories
    second = await ex.turn(first.slots, "რამე კარგი", T0)
    assert second.draft is None
    assert second.text_ka != first.text_ka  # never the identical question twice in a row


async def test_switching_to_a_stocked_item_after_refusal_works() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "დესკტოპი 5000 ლარად", T0)
    second = await ex.turn(first.slots, "კარგი, მაშინ ლეპტოპი", T0)
    assert second.draft is not None
    assert second.draft.categories == ["laptop"]
    assert second.draft.budget_max.amount_minor == 500000


async def test_laptop_message_mentioning_computer_is_still_a_laptop() -> None:
    ex = _ex(_llm(LLMError("offline")))
    out = await ex.turn({}, "ლეპტოპი კომპიუტერი 2500 ₾-მდე", T0)
    assert out.draft is not None
    assert out.draft.categories == ["laptop"]


DESKTOP = "5000 ლარის ბიუჯეტში იპოვე დესკტოპ კომპიუტერი სათამაშოდ"


async def test_refusing_the_suggestion_never_creates_a_draft() -> None:
    for reply in ("არა, არ ვარ თანახმა", "არა, სხვა რამე მოძებნე", "რამე კარგი", "no thanks"):
        ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
        first = await ex.turn({}, DESKTOP, T0)
        second = await ex.turn(first.slots, reply, T0)
        assert second.draft is None, reply


async def test_yes_variants_accept() -> None:
    for reply in ("კი", "დიახ!", "ჰო, მოძებნე", "თანახმა ვარ", "ok"):
        ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
        first = await ex.turn({}, DESKTOP, T0)
        second = await ex.turn(first.slots, reply, T0)
        assert second.draft is not None, reply


async def test_yes_with_extra_noun_from_online_llm_still_accepts() -> None:
    ex = _ex(
        _llm(
            _out(requested_item="დესკტოპ კომპიუტერი", budget_gel="5000"),
            _out(requested_item="ვიდეობარათი"),
        )
    )
    first = await ex.turn({}, DESKTOP, T0)
    second = await ex.turn(first.slots, "კი, ოღონდ კარგი ვიდეობარათით", T0)
    assert second.draft is not None
    assert second.draft.categories == ["laptop"]


async def test_follow_up_answer_does_not_drop_agreed_category_with_online_llm() -> None:
    ex = _ex(
        _llm(
            _out(category="laptop", requested_item="ლეპტოპი"),
            _out(requested_item="განვადება", budget_gel="3000", max_installment_months=12),
        )
    )
    first = await ex.turn({}, "ლეპტოპი მინდა", T0)
    assert first.draft is None  # budget missing
    second = await ex.turn(first.slots, "3000 ლარი, განვადებით 12 თვე", T0)
    assert second.draft is not None
    assert second.draft.categories == ["laptop"]
    assert second.draft.max_installment_months == 12


async def test_pending_suggestion_is_re_offered_not_silently_kept() -> None:
    ex = _ex(_llm(*[LLMError("offline")] * 3))
    first = await ex.turn({}, "დესკტოპი მინდა", T0)
    second = await ex.turn(first.slots, "6000 ₾", T0)
    assert second.draft is None
    assert "გნებავთ, მოგიძებნოთ" in second.text_ka  # the offer is on screen again
    assert "6000.00 ₾" in second.text_ka
    third = await ex.turn(second.slots, "კი", T0)
    assert third.draft is not None
    assert third.draft.budget_max.amount_minor == 600000


async def test_consecutive_replies_never_identical_over_many_turns() -> None:
    for opener, follow in ((DESKTOP, "კომპიუტერი"), ("2000 ₾ მაქვს", "რამე")):
        ex = _ex(_llm(*[LLMError("offline")] * 5))
        out = await ex.turn({}, opener, T0)
        texts = [out.text_ka]
        for _ in range(4):
            out = await ex.turn(out.slots, follow, T0)
            texts.append(out.text_ka)
        assert all(a != b for a, b in itertools.pairwise(texts)), texts


async def test_keyword_matching_is_anchored() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    bag = await ex.turn({}, "კომპიუტერის ჩანთა 200 ₾-მდე", T0)
    assert bag.draft is not None
    assert bag.draft.categories == ["accessory"]
    pcs = await ex.turn({}, "pcie კაბელი", T0)
    assert "დესკტოპ" not in pcs.text_ka


# ---------------------------------------------- follow-up after a handed-off draft


async def test_retry_with_new_budget_reuses_the_previous_item() -> None:
    """'MacBook under 2500' found nothing; 'try again with 3400' must not ask 'which item?'."""
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "მინდა MacBook ლეპტოპი 2500 ლარამდე", T0)
    assert first.draft is not None
    second = await ex.turn(handoff_slots(first.slots), "სცადე ისევ, ბიუჯეტი 3400 ლარი", T0)
    assert second.draft is not None, second.text_ka
    assert second.draft.categories == ["laptop"]
    assert second.draft.budget_max.amount_minor == 340000
    assert "MacBook" in second.draft.natural_language_description


async def test_plain_retry_without_budget_repeats_the_previous_mandate() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
    second = await ex.turn(handoff_slots(first.slots), "კიდევ სცადე", T0)
    assert second.draft is not None
    assert second.draft.budget_max.amount_minor == 250000


async def test_a_new_item_after_a_draft_starts_fresh() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
    second = await ex.turn(handoff_slots(first.slots), "მაუსი 300 ლარამდე", T0)
    assert second.draft is not None
    assert second.draft.categories != ["laptop"]
    assert "ლეპტოპი" not in second.draft.natural_language_description


async def test_small_talk_after_a_draft_does_not_create_a_mandate() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
    second = await ex.turn(handoff_slots(first.slots), "გამარჯობა", T0)
    assert second.draft is None
    # ...and the previous request is still remembered for a later retry.
    third = await ex.turn(second.slots, "ბიუჯეტი 3000 ლარი", T0)
    assert third.draft is not None
    assert third.draft.budget_max.amount_minor == 300000


def test_handoff_keeps_only_the_previous_request() -> None:
    kept = handoff_slots(
        {"category": "laptop", "budget_minor": 1, "messages": ["x"], "refusals": 3}
    )
    assert kept == {"previous_draft": {"category": "laptop", "budget_minor": 1, "messages": ["x"]}}


async def test_chatter_with_retry_like_words_never_creates_a_mandate() -> None:
    for phrase in (
        "კიდევ ერთი კითხვა მაქვს",
        "რა არის ჩემი ბიუჯეტი?",
        "budget?",
        "thanks again",
        "2",
    ):
        ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
        first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
        out = await ex.turn(handoff_slots(first.slots), phrase, T0)
        assert out.draft is None, phrase
        assert "budget_minor" not in out.slots, phrase  # a bare "2" is not a new budget


async def test_bare_number_chatter_does_not_poison_a_later_retry() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
    second = await ex.turn(handoff_slots(first.slots), "2", T0)
    third = await ex.turn(second.slots, "სცადე ისევ", T0)
    assert third.draft is not None
    assert third.draft.budget_max.amount_minor == 250000


async def test_retry_budget_comes_from_the_users_words_not_the_llm() -> None:
    ex = _ex(_llm(LLMError("offline"), _out(category="laptop", budget_gel=9999)))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე", T0)
    out = await ex.turn(handoff_slots(first.slots), "სცადე ისევ", T0)
    assert out.draft is not None
    assert out.draft.budget_max.amount_minor == 250000


# ---------------------------------------------- "only from a trusted shop"


async def test_trusted_shop_request_is_parsed_from_the_users_words() -> None:
    ex = _ex(_llm(LLMError("offline")))
    out = await ex.turn({}, "იყიდე ლეპტოპი 2500 ლარამდე სანდო მაღაზიიდან, თვითონ დაასრულე", T0)
    assert out.draft is not None
    assert out.slots["trusted_only"] is True
    assert "მხოლოდ სანდო მაღაზიებიდან" in out.text_ka


async def test_untrusted_word_does_not_count_as_trusted_only() -> None:
    ex = _ex(_llm(LLMError("offline")))
    out = await ex.turn({}, "ლეპტოპი 2500 ლარამდე, არასანდო მაღაზიაც მისაღებია", T0)
    assert "trusted_only" not in out.slots


async def test_trusted_only_survives_a_retry_with_a_new_budget() -> None:
    ex = _ex(_llm(LLMError("offline"), LLMError("offline")))
    first = await ex.turn({}, "ლეპტოპი 2500 ლარამდე მხოლოდ სანდო მაღაზიიდან", T0)
    second = await ex.turn(handoff_slots(first.slots), "სცადე ისევ, ბიუჯეტი 3400 ლარი", T0)
    assert second.draft is not None
    assert second.slots["trusted_only"] is True


async def test_trusted_phrasings_in_georgian_and_english() -> None:
    from agent_svc.chat import wants_trusted_only

    for text in (
        "სანდო მაღაზიიდან",
        "ნდობით აღჭურვილი მაღაზია",
        "only from a trusted store",
        "a trustworthy shop",
        "verified shops only",
    ):
        assert wants_trusted_only(text), text
    for text in ("არასანდო მაღაზიაც კი", "untrusted is fine", "ლეპტოპი 2500 ლარამდე"):
        assert not wants_trusted_only(text), text
