"""Minimal client for an AI text model (Anthropic Messages API), called over HTTPS.

The API key is sent only in a header to the AI provider. It is never logged,
never returned by SentinelQA's API and never sent to the browser.
"""

from typing import Any, Protocol

import httpx

from app.config import Settings

ANTHROPIC_VERSION = "2023-06-01"


class LlmError(Exception):
    """The AI service could not produce an answer. The message is safe to show users."""


class LlmClient(Protocol):
    model: str

    def complete(self, system: str, prompt: str, max_tokens: int) -> str: ...


class AnthropicClient:
    def __init__(
        self,
        api_key: str,
        model: str,
        *,
        base_url: str = "https://api.anthropic.com",
        timeout_s: float = 60,
        transport: httpx.BaseTransport | None = None,
    ) -> None:
        self.model = model
        self._client = httpx.Client(
            base_url=base_url.rstrip("/"),
            headers={"x-api-key": api_key, "anthropic-version": ANTHROPIC_VERSION, "content-type": "application/json"},
            timeout=httpx.Timeout(timeout_s),
            transport=transport,
        )

    def complete(self, system: str, prompt: str, max_tokens: int) -> str:
        body: dict[str, Any] = {
            "model": self.model,
            "max_tokens": max_tokens,
            "system": system,
            "messages": [{"role": "user", "content": prompt}],
        }
        try:
            response = self._client.post("/v1/messages", json=body)
        except httpx.HTTPError as exc:
            raise LlmError(f"The AI service could not be reached ({exc.__class__.__name__}).") from exc
        if response.status_code in (401, 403):
            raise LlmError("The AI service refused the API key. Check LLM_API_KEY in .env.")
        if response.status_code == 429:
            raise LlmError("The AI service is busy or the usage limit was reached. Try again later.")
        if response.status_code != 200:
            raise LlmError(f"The AI service answered with an error (HTTP {response.status_code}).")
        try:
            data = response.json()
            text = "".join(block.get("text", "") for block in data.get("content", []) if block.get("type") == "text")
        except (ValueError, AttributeError, TypeError) as exc:
            raise LlmError("The AI service returned an answer SentinelQA could not read.") from exc
        if not text.strip():
            raise LlmError("The AI service returned an empty answer.")
        return text.strip()

    def close(self) -> None:
        self._client.close()


def make_llm_client(settings: Settings) -> LlmClient:
    """Replaced by a fake in tests, so no test ever calls a real AI service."""
    return AnthropicClient(
        settings.llm_api_key.get_secret_value(),
        settings.llm_model,
        base_url=settings.llm_base_url,
        timeout_s=settings.llm_timeout_s,
    )
