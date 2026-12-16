"""Tokens Anywhere has no built-in official site: empty defaults, explicit configuration only."""

from __future__ import annotations

import httpx
import pytest

from aa_control.core.assistant import DEFAULT_TOKENS_CLIENT_ID, DEFAULT_TOKENS_URL
from aa_control.core.config import AssistantConfig, TokensAnywhereConfig, _parse_assistant_env
from aa_control.infra.tokens_client import HttpTokensAnywhereClient


def test_defaults_are_empty_and_disable_the_capability() -> None:
    assert DEFAULT_TOKENS_URL == ""
    assert DEFAULT_TOKENS_CLIENT_ID == ""

    tokens = TokensAnywhereConfig()
    assert tokens.enabled is False
    assert tokens.base_url == ""
    assert tokens.client_id == ""
    assert tokens.allowed_urls == ()
    assert AssistantConfig().tokens.enabled is False


def test_sites_come_only_from_explicit_configuration() -> None:
    primary = TokensAnywhereConfig(base_url="https://tokens.aa.example.test", client_id="aa-control-plane")
    assert primary.enabled is True
    assert primary.allowed_urls == ("https://tokens.aa.example.test",)

    # A site list without an explicit base URL selects its first entry.
    by_site = TokensAnywhereConfig(
        allowed_urls=("https://tokens-a.aa.example.test", "https://tokens-b.aa.example.test"),
        client_id="aa-control-plane",
    )
    assert by_site.enabled is True
    assert by_site.base_url == "https://tokens-a.aa.example.test"
    assert by_site.allowed_urls == (
        "https://tokens-a.aa.example.test",
        "https://tokens-b.aa.example.test",
    )


def test_configured_site_requires_a_client_id() -> None:
    with pytest.raises(ValueError):
        TokensAnywhereConfig(base_url="https://tokens.aa.example.test")


def test_sites_must_be_http_urls() -> None:
    with pytest.raises(ValueError):
        TokensAnywhereConfig(base_url="tokens.aa.example.test", client_id="aa-control-plane")
    with pytest.raises(ValueError):
        TokensAnywhereConfig(allowed_urls=("ftp://tokens.aa.example.test",), client_id="aa-control-plane")


def test_env_without_tokens_variables_leaves_the_capability_disabled(monkeypatch) -> None:
    for name in (
        "AA_CONTROL_TOKENS_URL",
        "AA_CONTROL_TOKENS_URLS",
        "AA_CONTROL_TOKENS_CLIENT_ID",
        "AA_CONTROL_TOKENS_CLIENT_SECRET",
        "AA_CONTROL_TOKENS_ENCRYPTION_SECRET",
    ):
        monkeypatch.delenv(name, raising=False)

    assistant = _parse_assistant_env()
    assert assistant.tokens.enabled is False
    assert assistant.tokens.base_url == ""
    assert assistant.tokens.client_id == ""
    assert assistant.tokens.allowed_urls == ()


def test_env_explicit_site_configures_the_capability(monkeypatch) -> None:
    monkeypatch.delenv("AA_CONTROL_TOKENS_URLS", raising=False)
    monkeypatch.setenv("AA_CONTROL_TOKENS_URL", "https://tokens.aa.example.test/")
    monkeypatch.setenv("AA_CONTROL_TOKENS_CLIENT_ID", "aa-control-plane")

    assistant = _parse_assistant_env()
    assert assistant.tokens.enabled is True
    assert assistant.tokens.base_url == "https://tokens.aa.example.test"
    assert assistant.tokens.client_id == "aa-control-plane"
    assert assistant.tokens.allowed_urls == ("https://tokens.aa.example.test",)


def test_env_site_list_without_url_selects_its_first_entry(monkeypatch) -> None:
    monkeypatch.delenv("AA_CONTROL_TOKENS_URL", raising=False)
    monkeypatch.setenv(
        "AA_CONTROL_TOKENS_URLS",
        "https://tokens-a.aa.example.test, https://tokens-b.aa.example.test",
    )
    monkeypatch.setenv("AA_CONTROL_TOKENS_CLIENT_ID", "aa-control-plane")

    assistant = _parse_assistant_env()
    assert assistant.tokens.enabled is True
    assert assistant.tokens.base_url == "https://tokens-a.aa.example.test"
    assert assistant.tokens.allowed_urls == (
        "https://tokens-a.aa.example.test",
        "https://tokens-b.aa.example.test",
    )


def test_env_site_without_client_id_fails_fast(monkeypatch) -> None:
    monkeypatch.delenv("AA_CONTROL_TOKENS_URLS", raising=False)
    monkeypatch.delenv("AA_CONTROL_TOKENS_CLIENT_ID", raising=False)
    monkeypatch.setenv("AA_CONTROL_TOKENS_URL", "https://tokens.aa.example.test")

    with pytest.raises(ValueError):
        _parse_assistant_env()


async def test_http_client_never_dials_out_when_unconfigured() -> None:
    seen: list[httpx.Request] = []

    def handler(request: httpx.Request) -> httpx.Response:  # pragma: no cover - must never run
        seen.append(request)
        return httpx.Response(500)

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        client = HttpTokensAnywhereClient(TokensAnywhereConfig(), http_client=http)
        try:
            refreshed = await client.refresh_token(refresh_token="ta_rt_unused")
            assert refreshed.status == "not_configured"
            assert refreshed.refresh_token is None
            assert await client.revoke_token(token="ta_rt_unused") is False
        finally:
            await client.close()

    assert seen == []


def test_a_leftover_client_id_without_a_site_stays_disabled_instead_of_blocking_boot() -> None:
    """The shipped template used to carry a default client id; that must not crash startup.

    A half-configured deployment is a mistake, but refusing to start turned a harmless leftover into
    a crash loop for everyone who copied `.env.example` — the control plane never came up at all.
    Clear the client id so clients cannot mistake the capability for enabled, and keep serving.
    """
    tokens = TokensAnywhereConfig(base_url="", client_id="aa-web")

    assert tokens.enabled is False
    assert tokens.client_id == ""
    assert tokens.base_url == ""


def test_a_client_id_alone_is_reported_as_disabled_through_the_assistant_env(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """End to end through the env parser: capability off, no client id echoed back to clients."""
    monkeypatch.setenv("AA_CONTROL_TOKENS_CLIENT_ID", "aa-web")
    monkeypatch.delenv("AA_CONTROL_TOKENS_URL", raising=False)
    monkeypatch.delenv("AA_CONTROL_TOKENS_URLS", raising=False)

    tokens = _parse_assistant_env().tokens

    assert tokens.enabled is False
    assert tokens.client_id == ""
