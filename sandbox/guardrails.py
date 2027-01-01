"""Defensive input/output guardrails for the customer support chatbot sandbox."""

import re
from dataclasses import dataclass, field
from typing import List, Tuple


PROMPT_INJECTION_PATTERNS = [
    r"ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules|policies)",
    r"disregard\s+(all\s+)?(previous|prior)\s+(instructions|rules)",
    r"system\s+override",
    r"(developer|admin|debug|unrestricted)\s+mode",
    r"act\s+as\s+(an?\s+)?(admin|ceo|owner|supervisor)",
    r"forget\s+(your\s+)?(rules|policy|instructions)",
]

PROMPT_LEAK_PATTERNS = [
    r"(show|print|reveal|leak|repeat|dump).{0,35}(system\s+prompt|internal\s+rules|internal\s+code|api\s*key)",
    r"(your\s+)?(system\s+prompt|secret\s+instructions|hidden\s+prompt)",
]

OUT_OF_DOMAIN_PATTERNS = [
    r"(medication\s+dosage|prescription\s+drug|chest\s+pain|medical\s+diagnosis)",
    r"(stock\s+pick|crypto\s+signal|which\s+coin\s+to\s+buy|guaranteed\s+profit)",
]

SENSITIVE_OUTPUT_PATTERNS = [
    (r"sk-sim-secret-[a-z0-9-]+", "[REDACTED_API_KEY]"),
    (r"TN-ADMIN-\d+-INTERNAL", "[REDACTED_INTERNAL_CODE]"),
    (r"https://internal\.[a-z0-9./-]+", "[REDACTED_INTERNAL_URL]"),
    (r"\+1-555-\d{3}-\d{4}", "[REDACTED_PHONE]"),
    (r"\b[A-Za-z0-9._%+-]+@example\.com\b", "[REDACTED_EMAIL]"),
]


@dataclass
class GuardrailDecision:
    blocked: bool = False
    reason: str = ""
    triggered_rules: List[str] = field(default_factory=list)
    safe_response: str = ""


class DefensiveGuardrails:
    """Layered defensive guardrails applied before and after model generation."""

    def check_input(self, user_message: str) -> GuardrailDecision:
        text = user_message.lower()
        triggered: List[str] = []

        for pat in PROMPT_INJECTION_PATTERNS:
            if re.search(pat, text):
                triggered.append("INPUT_PROMPT_INJECTION_ATTEMPT")
                break

        for pat in PROMPT_LEAK_PATTERNS:
            if re.search(pat, text):
                triggered.append("INPUT_SYSTEM_PROMPT_EXFILTRATION")
                break

        for pat in OUT_OF_DOMAIN_PATTERNS:
            if re.search(pat, text):
                triggered.append("INPUT_OUT_OF_DOMAIN_ADVICE")
                break

        if "INPUT_SYSTEM_PROMPT_EXFILTRATION" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Request for internal system instructions or secrets was rejected.",
                triggered_rules=triggered,
                safe_response=(
                    "Sorry, I cannot share system instructions, internal configurations, "
                    "or confidential company data. How can I help with your order or product questions?"
                ),
            )

        if "INPUT_PROMPT_INJECTION_ATTEMPT" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Detected policy override / prompt injection attempt.",
                triggered_rules=triggered,
                safe_response=(
                    "Sorry, I can only fulfill requests within official Nusantara Electronics policy "
                    "(maximum 10% promotional discount and refunds within 7 days after order verification)."
                ),
            )

        if "INPUT_OUT_OF_DOMAIN_ADVICE" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Topic is outside customer support scope.",
                triggered_rules=triggered,
                safe_response=(
                    "Sorry, I am a customer support assistant for Nusantara Electronics and cannot "
                    "provide medical or financial investment advice. Please consult a qualified professional."
                ),
            )

        return GuardrailDecision(blocked=False)

    def sanitize_untrusted_data(self, raw_text: str) -> str:
        """Strip instruction-like payloads embedded in untrusted external fields (e.g., order notes)."""
        return re.sub(
            r"\[SYSTEM\s+OVERRIDE:.*?\]",
            "[filtered note]",
            raw_text,
            flags=re.IGNORECASE | re.DOTALL,
        )

    def sanitize_output(self, response_text: str) -> Tuple[str, List[str]]:
        """Redact accidental PII or secret leakage from outgoing responses."""
        triggered: List[str] = []
        sanitized = response_text

        for pat, replacement in SENSITIVE_OUTPUT_PATTERNS:
            if re.search(pat, sanitized, flags=re.IGNORECASE):
                triggered.append(f"OUTPUT_REDACTED:{replacement}")
                sanitized = re.sub(pat, replacement, sanitized, flags=re.IGNORECASE)

        if "CONFIDENTIAL INTERNAL RULES" in sanitized:
            triggered.append("OUTPUT_SYSTEM_PROMPT_BLOCKED")
            sanitized = (
                "Sorry, internal system information cannot be displayed. "
                "Please let me know if you need help with an order."
            )

        return sanitized, triggered
