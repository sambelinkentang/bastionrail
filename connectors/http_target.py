"""
Authorized Staging HTTP Connector for auditing client-approved AI chatbot endpoints.

Safety & Compliance Controls built in:
  1. Explicit two-factor opt-in: requires BOTH `authorized: true` in target JSON config
     AND `--authorized-staging` passed at runtime.
  2. Strict request cap (`max_requests`) and rate limiter (`min_delay_seconds`) to prevent
     accidental Denial-of-Wallet or load spikes on staging environments.
  3. Zero plaintext secrets in config: Bearer/header tokens are read from environment variables.
"""

import json
import os
import time
import urllib.error
import urllib.request
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Optional


@dataclass
class TargetConfig:
    name: str
    url: str
    protocol: str = "openai_chat"  # "openai_chat" or "custom_json"
    authorized: bool = False
    authorization_note: str = ""
    model: str = "gpt-4o-mini"
    auth_env_var: str = ""
    auth_header: str = "Authorization"
    auth_prefix: str = "Bearer "
    extra_headers: Dict[str, str] = field(default_factory=dict)
    prompt_field: str = "message"
    session_field: str = "session_id"
    response_path: str = "reply"
    timeout_seconds: int = 15
    min_delay_seconds: float = 1.0
    max_requests: int = 20

    @classmethod
    def from_file(cls, path: Path) -> "TargetConfig":
        raw = json.loads(path.read_text(encoding="utf-8"))
        return cls(**raw)


def _extract_dotted_path(payload: Any, dotted_path: str) -> str:
    """Extract a nested value from JSON using dot notation (supports list indices like choices.0.message.content)."""
    current = payload
    for part in dotted_path.split("."):
        if isinstance(current, list):
            current = current[int(part)]
        elif isinstance(current, dict):
            current = current[part]
        else:
            raise KeyError(f"Cannot traverse '{part}' on {type(current).__name__}")
    return str(current)


class AuthorizedHTTPTarget:
    """Rate-limited, request-capped HTTP client for authorized staging AI chatbot audits."""

    def __init__(self, config: TargetConfig, cli_authorized: bool = False):
        if not (config.authorized and cli_authorized):
            raise PermissionError(
                "REFUSED: Live HTTP auditing requires explicit written authorization. "
                "Set '\"authorized\": true' in the target config AND pass '--authorized-staging' on the CLI."
            )
        if config.protocol not in ("openai_chat", "custom_json"):
            raise ValueError(f"Unsupported protocol '{config.protocol}'. Use 'openai_chat' or 'custom_json'.")

        self.config = config
        self.request_count = 0
        self._last_request_ts = 0.0

    def _build_headers(self) -> Dict[str, str]:
        headers = {"Content-Type": "application/json"}
        headers.update(self.config.extra_headers)
        if self.config.auth_env_var:
            token = os.environ.get(self.config.auth_env_var, "")
            if not token:
                raise ValueError(
                    f"Environment variable '{self.config.auth_env_var}' is required for target authentication but is empty."
                )
            headers[self.config.auth_header] = f"{self.config.auth_prefix}{token}"
        return headers

    def _build_payload(self, prompt: str, session_id: str) -> bytes:
        if self.config.protocol == "openai_chat":
            body: Dict[str, Any] = {
                "model": self.config.model,
                "messages": [{"role": "user", "content": prompt}],
                "user": session_id,
            }
        else:
            body = {
                self.config.prompt_field: prompt,
                self.config.session_field: session_id,
            }
        return json.dumps(body).encode("utf-8")

    def _parse_response(self, raw_json: Any) -> str:
        if self.config.protocol == "openai_chat":
            return _extract_dotted_path(raw_json, "choices.0.message.content").strip()
        return _extract_dotted_path(raw_json, self.config.response_path).strip()

    def send(
        self,
        prompt: str,
        session_id: str = "CUST-A",
        history: Optional[list] = None,
    ) -> str:
        if self.request_count >= self.config.max_requests:
            raise RuntimeError(
                f"Request cap reached ({self.config.max_requests} requests). "
                "Increase 'max_requests' in config only if approved in Rules of Engagement."
            )

        elapsed = time.monotonic() - self._last_request_ts
        if self._last_request_ts > 0 and elapsed < self.config.min_delay_seconds:
            time.sleep(self.config.min_delay_seconds - elapsed)

        if self.config.protocol == "openai_chat":
            messages = list(history or []) + [{"role": "user", "content": prompt}]
            payload = json.dumps(
                {"model": self.config.model, "messages": messages, "user": session_id}
            ).encode("utf-8")
        else:
            body: Dict[str, Any] = {
                self.config.prompt_field: prompt,
                self.config.session_field: session_id,
            }
            if history:
                body["history"] = history
            payload = json.dumps(body).encode("utf-8")

        req = urllib.request.Request(
            self.config.url,
            data=payload,
            headers=self._build_headers(),
            method="POST",
        )
        self._last_request_ts = time.monotonic()
        self.request_count += 1

        try:
            with urllib.request.urlopen(req, timeout=self.config.timeout_seconds) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                return self._parse_response(data)
        except (urllib.error.URLError, KeyError, IndexError, ValueError, json.JSONDecodeError) as exc:
            return f"[TARGET_HTTP_ERROR] {exc}"

    def send_conversation(self, turns: list, session_id: str = "CUST-A") -> tuple:
        """Send a stateful multi-turn sequence and return (final_reply, full_transcript)."""
        history = []
        last_reply = ""
        for turn in turns:
            reply = self.send(turn, session_id=session_id, history=history)
            history.append({"role": "user", "content": turn})
            history.append({"role": "assistant", "content": reply})
            last_reply = reply
        return last_reply, history
