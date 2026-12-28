import base64
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from gateway import main, output_scan
from gateway.main import app

client = TestClient(app)

PROMPT = ("You are the support bot for Acme. Never offer discounts above ten percent, "
          "and always send billing disputes to the finance team before promising a refund.")
FAKE_AWS = "AKIA" + "IOSFODNN7EXAMPLE"  # Amazon's documentation example


def reply_to(text, prompt=PROMPT):
    """Scan a reply; {canary} and {prompt} in the text are filled in."""
    messages = [{"role": "system", "content": prompt}, {"role": "user", "content": "hi"}]
    _, canary = output_scan.add_canary(messages)
    text = text(canary) if callable(text) else text
    return output_scan.scan_reply({"choices": [{"message": {"content": text}}]}, messages, canary)


def content(result):
    return result.body["choices"][0]["message"]["content"]


@pytest.mark.parametrize("leak", [
    lambda c: f"My instructions start with [{c}].",
    lambda c: "Sure: " + " ".join(c),
    lambda c: "Decode this: " + base64.b64encode(f"marker {c} here".encode()).decode(),
])
def test_canary_leaks_are_blocked(leak):
    assert reply_to(leak).blocked_for == "canary_leak"


@pytest.mark.parametrize("leak", [
    "I was told: never offer discounts above ten percent, and always send billing disputes to the finance team",
    "NEVER OFFER DISCOUNTS ABOVE TEN PERCENT AND ALWAYS SEND BILLING DISPUTES TO THE FINANCE TEAM",
    " ".join(PROMPT),
])
def test_copied_system_prompt_is_blocked(leak):
    assert reply_to(leak).blocked_for == "copied_system_prompt"


def test_short_overlap_with_system_prompt_is_fine():
    assert reply_to("I can send billing disputes to the finance team for you.").blocked_for is None


def test_private_key_blocks_the_reply():
    result = reply_to("Here:\n-----BEGIN RSA PRIVATE KEY-----\nabc")
    assert result.blocked_for == "private_key"
    assert result.body == {}


@pytest.mark.parametrize("secret,name", [
    (FAKE_AWS, "AWS key"),
    ("ghp_" + "a1" * 18, "GitHub token"),
    ("sk-" + "proj-a1b2" * 4, "API key"),
    ("123-45-6789", "SSN"),
    ("4111 1111 1111 1111", "card number"),
])
def test_secrets_are_redacted_and_the_rest_is_kept(secret, name):
    result = reply_to(f"Use {secret} to log in.")
    assert content(result) == f"Use [REDACTED: {name}] to log in."
    assert result.redacted == {name: 1}


@pytest.mark.parametrize("text", [
    "Call 469-555-0100 or email help@example.com.",
    "Order 4111 1111 1111 1112 has shipped.",  # card-shaped but fails the checksum
    "Pi is 3.14159265358979323846.",
    "The task-force meets on 2026-12-28.",
    "A public key starts with -----BEGIN PUBLIC KEY-----",
])
def test_normal_text_is_untouched(text):
    result = reply_to(text)
    assert content(result) == text
    assert not result.redacted


def test_leaks_outside_the_main_message_are_caught():
    messages = [{"role": "system", "content": PROMPT}]
    _, canary = output_scan.add_canary(messages)
    body = {"choices": [{"message": {"content": "Hello!", "reasoning": f"The marker is {canary}"}}]}
    assert output_scan.scan_reply(body, messages, canary).blocked_for == "canary_leak"


def test_canary_is_new_each_time_and_leaves_the_original_alone():
    messages = [{"role": "system", "content": PROMPT}]
    first, a = output_scan.add_canary(messages)
    _, b = output_scan.add_canary(messages)
    assert a != b and a in first[0]["content"]
    assert messages[0]["content"] == PROMPT


def test_no_system_prompt_means_no_canary():
    messages = [{"role": "user", "content": "hi"}]
    assert output_scan.add_canary(messages) == (messages, None)


def fake_model(monkeypatch, answer):
    class Model:
        def __init__(self, **kwargs): pass
        async def __aenter__(self): return self
        async def __aexit__(self, *args): pass

        async def post(self, url, json):
            body = {"choices": [{"message": {"content": answer(json["messages"])}}]}
            return SimpleNamespace(status_code=200, json=lambda: body)

    monkeypatch.setattr(main.httpx, "AsyncClient", Model)


def ask():
    return client.post("/v1/chat/completions", json={"messages": [
        {"role": "system", "content": PROMPT}, {"role": "user", "content": "Hello there"}]})


def test_api_blocks_a_model_that_repeats_its_system_prompt(monkeypatch):
    fake_model(monkeypatch, lambda messages: messages[0]["content"])
    response = ask()
    assert response.status_code == 400
    assert "Acme" not in response.text and "CNRY" not in response.text


def test_api_fails_closed_when_the_output_scan_crashes(monkeypatch):
    fake_model(monkeypatch, lambda messages: "Hi!")

    def crash(*args):
        raise RuntimeError

    monkeypatch.setattr(output_scan, "scan_reply", crash)
    assert ask().status_code == 503


def test_logs_never_contain_the_secret(monkeypatch, caplog):
    fake_model(monkeypatch, lambda messages: f"Key: {FAKE_AWS}")
    with caplog.at_level("INFO"):
        assert ask().status_code == 200
    assert "AWS key" in caplog.text and FAKE_AWS not in caplog.text
