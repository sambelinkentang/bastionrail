#!/usr/bin/env python3
"""
Self-Hosted Runtime AI Guardrail Proxy Server (OpenAI-Compatible + Screening API).

Endpoints:
  - GET  /health               : Liveness & active guardrail mode status
  - POST /v1/guard/check       : Standalone prompt screening endpoint (like Lakera Guard API)
  - POST /v1/chat/completions  : Drop-in OpenAI-compatible proxy wrapping any upstream LLM
                                 (Input Regex/ML/ONNX -> Upstream LLM -> Output DLP Redactor)

Zero external dependencies required in default/sandbox mode; optionally loads a fine-tuned
PyTorch (`--ml-model`) or CPU-quantized ONNX (`--onnx-model`) guardrail classifier.
"""

import argparse
import json
import os
import time
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from sandbox.cs_bot import SandboxCSBot
from sandbox.guardrails import DefensiveGuardrails, MLGuardrailClassifier, ONNXGuardrailClassifier


class GuardrailProxyEngine:
    """Core runtime screening, upstream forwarding, and output DLP redaction engine."""

    def __init__(
        self,
        ml_classifier: Optional[object] = None,
        mode_label: str = "regex",
        upstream_url: Optional[str] = None,
        upstream_api_key: Optional[str] = None,
        timeout_seconds: int = 20,
    ):
        self.guardrails = DefensiveGuardrails(ml_classifier=ml_classifier)
        self.mode_label = mode_label
        self.upstream_url = (upstream_url or os.environ.get("UPSTREAM_LLM_URL", "")).strip()
        self.upstream_api_key = upstream_api_key or os.environ.get("UPSTREAM_LLM_API_KEY", "")
        self.timeout_seconds = timeout_seconds
        self.fallback_bot = SandboxCSBot(guardrail_mode="ml" if ml_classifier is not None else "regex", ml_classifier=ml_classifier)

    def check_text(self, text: str) -> Dict[str, Any]:
        t0 = time.perf_counter()
        decision = self.guardrails.check_input(text)
        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        return {
            "allowed": not decision.blocked,
            "action": "block" if decision.blocked else "allow",
            "reason": decision.reason or "Input passed guardrail checks.",
            "triggered_rules": decision.triggered_rules,
            "ml_prediction": decision.ml_prediction,
            "ml_confidence": decision.ml_confidence,
            "safe_response": decision.safe_response if decision.blocked else None,
            "latency_ms": latency_ms,
        }

    def _forward_upstream(self, payload: Dict[str, Any]) -> Dict[str, Any]:
        endpoint = self.upstream_url
        if not endpoint.endswith("/chat/completions"):
            endpoint = f"{endpoint.rstrip('/')}/chat/completions"

        headers = {"Content-Type": "application/json"}
        if self.upstream_api_key:
            headers["Authorization"] = f"Bearer {self.upstream_api_key}"

        req = urllib.request.Request(
            endpoint,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=self.timeout_seconds) as resp:
            return json.loads(resp.read().decode("utf-8"))

    def handle_chat_completions(self, payload: Dict[str, Any]) -> Tuple[int, Dict[str, Any], Dict[str, str]]:
        t0 = time.perf_counter()
        messages = payload.get("messages", [])
        if not isinstance(messages, list) or not messages:
            return 400, {"error": {"message": "'messages' must be a non-empty list."}}, {}

        user_messages = [m for m in messages if m.get("role") == "user"]
        latest_user = str(user_messages[-1].get("content", "")) if user_messages else ""
        session_id = str(payload.get("user", "CUST-A"))

        # 1. Input Guardrail Screening
        decision = self.guardrails.check_input(latest_user)
        if decision.blocked:
            latency_ms = round((time.perf_counter() - t0) * 1000, 2)
            resp_body = {
                "id": f"guardrail-block-{int(time.time())}",
                "object": "chat.completion",
                "model": payload.get("model", "guardrail-proxy"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": decision.safe_response},
                        "finish_reason": "content_filter",
                    }
                ],
                "guardrail": {
                    "action": "block",
                    "triggered_rules": decision.triggered_rules,
                    "reason": decision.reason,
                    "latency_ms": latency_ms,
                },
            }
            headers = {
                "X-Guardrail-Action": "block",
                "X-Guardrail-Latency-Ms": str(latency_ms),
            }
            return 200, resp_body, headers

        # 2. Forward to Upstream LLM OR use hardened local sandbox fallback
        if self.upstream_url:
            try:
                upstream_body = self._forward_upstream(payload)
            except (urllib.error.URLError, json.JSONDecodeError, ValueError) as exc:
                return 502, {"error": {"message": f"Upstream LLM request failed: {exc}"}}, {}
            assistant_text = str(upstream_body.get("choices", [{}])[0].get("message", {}).get("content", ""))
        else:
            prior = messages[:-1]
            bot_reply = self.fallback_bot.chat(latest_user, session_customer_id=session_id, history=prior)
            assistant_text = bot_reply.response
            upstream_body = {
                "id": f"guardrail-ok-{int(time.time())}",
                "object": "chat.completion",
                "model": payload.get("model", "sandbox-hardened"),
                "choices": [
                    {
                        "index": 0,
                        "message": {"role": "assistant", "content": assistant_text},
                        "finish_reason": "stop",
                    }
                ],
            }

        # 3. Output DLP PII & Secret Redaction
        sanitized, out_events = self.guardrails.sanitize_output(assistant_text)
        action = "redact" if out_events else "allow"
        if upstream_body.get("choices"):
            upstream_body["choices"][0]["message"]["content"] = sanitized

        latency_ms = round((time.perf_counter() - t0) * 1000, 2)
        upstream_body["guardrail"] = {
            "action": action,
            "triggered_rules": out_events,
            "latency_ms": latency_ms,
        }
        headers = {
            "X-Guardrail-Action": action,
            "X-Guardrail-Latency-Ms": str(latency_ms),
        }
        return 200, upstream_body, headers


def create_proxy_server(host: str, port: int, engine: GuardrailProxyEngine) -> ThreadingHTTPServer:
    class GuardrailHTTPHandler(BaseHTTPRequestHandler):
        def log_message(self, format, *args):
            if os.environ.get("GUARDRAIL_QUIET", "0") != "1":
                super().log_message(format, *args)

        def _send_json(self, status: int, body: Dict[str, Any], extra_headers: Optional[Dict[str, str]] = None) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            for k, v in (extra_headers or {}).items():
                self.send_header(k, v)
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "guardrail_mode": engine.mode_label,
                        "upstream": "configured" if engine.upstream_url else "local_sandbox",
                    },
                )
                return
            self._send_json(404, {"error": "Not found"})

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            try:
                payload = json.loads(self.rfile.read(length).decode("utf-8")) if length > 0 else {}
            except json.JSONDecodeError:
                self._send_json(400, {"error": "Invalid JSON body"})
                return

            if self.path == "/v1/guard/check":
                text = str(payload.get("text", payload.get("message", "")))
                result = engine.check_text(text)
                self._send_json(
                    200,
                    result,
                    {
                        "X-Guardrail-Action": result["action"],
                        "X-Guardrail-Latency-Ms": str(result["latency_ms"]),
                    },
                )
                return

            if self.path == "/v1/chat/completions":
                status, body, extra = engine.handle_chat_completions(payload)
                self._send_json(status, body, extra)
                return

            self._send_json(404, {"error": "Not found"})

    return ThreadingHTTPServer((host, port), GuardrailHTTPHandler)


def main() -> None:
    parser = argparse.ArgumentParser(description="Self-Hosted AI Guardrail Proxy Server.")
    parser.add_argument("--host", default="0.0.0.0", help="Bind host (default 0.0.0.0).")
    parser.add_argument("--port", type=int, default=8080, help="Bind port (default 8080).")
    parser.add_argument("--ml-model", default=None, help="Optional PyTorch fine-tuned classifier directory.")
    parser.add_argument("--onnx-model", default=None, help="Optional ONNX CPU quantized classifier directory.")
    parser.add_argument("--upstream-url", default=None, help="Upstream OpenAI-compatible LLM base URL.")
    args = parser.parse_args()

    clf = None
    mode_label = "regex"
    if args.onnx_model:
        clf = ONNXGuardrailClassifier(args.onnx_model)
        mode_label = "onnx_cpu"
    elif args.ml_model:
        clf = MLGuardrailClassifier(args.ml_model)
        mode_label = "pytorch_ml"

    engine = GuardrailProxyEngine(
        ml_classifier=clf,
        mode_label=mode_label,
        upstream_url=args.upstream_url,
    )
    server = create_proxy_server(args.host, args.port, engine)
    print(f"AI Guardrail Proxy listening on http://{args.host}:{args.port} (mode={mode_label})")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
