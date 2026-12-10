"""Tests for the Claude triage step. These use a fake client, so they're free
and don't need an API key or internet."""

from types import SimpleNamespace

import anthropic
import httpx
import pytest

from vulnsift.context import CodeContext
from vulnsift.scanner import Finding
from vulnsift.triage import (
    FALLBACK_BETA,
    ClaudeVerdict,
    build_prompt,
    estimate_cost,
    triage_finding,
)

FINDING = Finding(
    path="app.py",
    start_line=26,
    end_line=26,
    rule_ids=["tainted-sql-string"],
    messages=["User input used to build a SQL string."],
    severity="ERROR",
)
CONTEXT = CodeContext(
    path="app.py",
    first_line=22,
    last_line=27,
    snippet='>>   26 |     rows = db.execute("SELECT ... " + name)',
    function_name="find_user",
    imports=["from flask import request"],
)


def fake_response(parsed=None, stop_reason="end_turn", model="claude-opus-5-5", category=None):
    """Something shaped like the SDK's response, with just the fields we read."""
    return SimpleNamespace(
        parsed_output=parsed,
        stop_reason=stop_reason,
        stop_details=SimpleNamespace(category=category) if category else None,
        model=model,
        usage=SimpleNamespace(input_tokens=1_000, output_tokens=200),
    )


class FakeClient:
    """Stands in for anthropic.Anthropic(). Records each request; returns
    `response`, or raises it if it's an exception."""

    def __init__(self, response):
        self.requests = []
        self._response = response
        self.beta = SimpleNamespace(messages=SimpleNamespace(parse=self._parse))

    def _parse(self, **request):
        self.requests.append(request)
        if isinstance(self._response, Exception):
            raise self._response
        return self._response


def api_error(error_class, status):
    request = httpx.Request("POST", "https://api.anthropic.com/v1/messages")
    return error_class("error", response=httpx.Response(status, request=request), body=None)


def test_prompt_includes_alert_and_code():
    prompt = build_prompt(FINDING, CONTEXT)
    assert "tainted-sql-string" in prompt
    assert "User input used to build a SQL string." in prompt
    assert 'function "find_user"' in prompt
    assert "from flask import request" in prompt
    assert CONTEXT.snippet in prompt


def test_real_verdict_with_cost():
    verdict = ClaudeVerdict(verdict="real", severity="high", explanation="Bad.", fix="Use ?.")
    client = FakeClient(fake_response(parsed=verdict))
    result = triage_finding(client, FINDING, CONTEXT)

    assert (result.verdict, result.severity) == ("real", "high")
    assert result.function_name == "find_user"
    assert result.cost_usd == pytest.approx((1_000 * 4 + 200 * 20) / 1_000_000)


def test_fallback_is_on_for_opus_and_off_for_haiku():
    verdict = ClaudeVerdict(verdict="real", severity="high", explanation="x", fix="y")

    opus = FakeClient(fake_response(parsed=verdict))
    triage_finding(opus, FINDING, CONTEXT, model="claude-opus-5-5")
    assert opus.requests[0]["fallbacks"] == "default"
    assert opus.requests[0]["betas"] == [FALLBACK_BETA]

    haiku = FakeClient(fake_response(parsed=verdict, model="claude-haiku-5-5"))
    triage_finding(haiku, FINDING, CONTEXT, model="claude-haiku-5-5")
    assert "fallbacks" not in haiku.requests[0]


def test_refusal_becomes_needs_review():
    client = FakeClient(fake_response(stop_reason="refusal", category="cyber"))
    result = triage_finding(client, FINDING, CONTEXT)

    assert result.verdict == "needs_review"
    assert "cyber" in result.explanation
    assert result.input_tokens == 1_000  # refusals can still cost tokens, so we count them


def test_incomplete_answer_becomes_needs_review():
    client = FakeClient(fake_response(parsed=None, stop_reason="max_tokens"))
    assert triage_finding(client, FINDING, CONTEXT).verdict == "needs_review"


def test_api_error_becomes_needs_review():
    client = FakeClient(api_error(anthropic.InternalServerError, 500))
    result = triage_finding(client, FINDING, CONTEXT)
    assert result.verdict == "needs_review"
    assert "failed" in result.explanation


def test_bad_api_key_stops_the_scan():
    client = FakeClient(api_error(anthropic.AuthenticationError, 401))
    with pytest.raises(anthropic.AuthenticationError):
        triage_finding(client, FINDING, CONTEXT)


def test_unknown_model_has_no_cost():
    assert estimate_cost("some-future-model", 1_000, 200) is None
