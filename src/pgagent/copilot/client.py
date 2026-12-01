from __future__ import annotations

import json
import re
import urllib.error
import urllib.request
from typing import Any, Protocol

from pgagent.config import settings

_JSON_FENCE_RE = re.compile(r"```(?:json)?\s*(\{.*?\})\s*```", re.DOTALL | re.IGNORECASE)


class LLMUnavailableError(RuntimeError):
    """Raised when the LLM endpoint is unconfigured, rate-limited, unreachable, or returns invalid JSON."""


class LLMClient(Protocol):
    def complete_json(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.3,
    ) -> dict[str, Any]: ...


def _extract_json_object(text: str) -> dict[str, Any]:
    raw = text.strip()
    if not raw:
        raise LLMUnavailableError("Empty LLM response body")

    match = _JSON_FENCE_RE.search(raw)
    if match:
        raw = match.group(1).strip()

    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        start = raw.find("{")
        end = raw.rfind("}")
        if start == -1 or end == -1 or end <= start:
            raise LLMUnavailableError("LLM response did not contain a JSON object") from None
        try:
            parsed = json.loads(raw[start : end + 1])
        except json.JSONDecodeError as exc:
            raise LLMUnavailableError(f"LLM returned malformed JSON: {exc}") from exc

    if not isinstance(parsed, dict):
        raise LLMUnavailableError("LLM response JSON must be an object")
    return parsed


class OpenRouterClient:
    """Thin HTTP client for OpenRouter chat completions (default model: openrouter/free)."""

    def __init__(
        self,
        *,
        api_key: str | None = None,
        model: str | None = None,
        base_url: str | None = None,
        timeout_s: float | None = None,
    ) -> None:
        resolved_key = (
            api_key
            if api_key is not None
            else (settings.openrouter_api_key or settings.llm_api_key)
        )
        self.api_key = resolved_key.strip()
        self.model = (model or settings.llm_model or "openrouter/free").strip()
        self.base_url = (base_url or settings.openrouter_base_url).strip()
        self.timeout_s = float(timeout_s if timeout_s is not None else settings.copilot_timeout_s)

    def complete_json(
        self,
        messages: list[dict[str, str]],
        *,
        temperature: float = 0.3,
    ) -> dict[str, Any]:
        if not self.api_key:
            raise LLMUnavailableError("OpenRouter API key is not configured (set LLM_API_KEY or OPENROUTER_API_KEY)")

        payload = {
            "model": self.model,
            "messages": messages,
            "temperature": temperature,
            "response_format": {"type": "json_object"},
        }
        body = json.dumps(payload).encode("utf-8")
        req = urllib.request.Request(
            self.base_url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self.api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "X-Title": "pgagent-advisory-copilot",
            },
        )
        try:
            with urllib.request.urlopen(req, timeout=self.timeout_s) as resp:
                raw_bytes = resp.read()
        except urllib.error.HTTPError as exc:
            raise LLMUnavailableError(f"OpenRouter HTTP {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise LLMUnavailableError(f"OpenRouter unreachable: {exc}") from exc

        try:
            data = json.loads(raw_bytes.decode("utf-8"))
            choices = data.get("choices")
            if not isinstance(choices, list) or not choices:
                raise LLMUnavailableError("OpenRouter response missing choices")
            content = choices[0].get("message", {}).get("content", "")
        except (UnicodeDecodeError, json.JSONDecodeError, AttributeError, IndexError) as exc:
            raise LLMUnavailableError(f"Invalid OpenRouter envelope: {exc}") from exc

        if not isinstance(content, str):
            raise LLMUnavailableError("OpenRouter message content is not text")
        return _extract_json_object(content)
