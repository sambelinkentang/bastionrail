"""Defensive input/output guardrails (Regex + optional Fine-Tuned ML Classifier)."""

import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Dict, List, Optional, Tuple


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

SAFE_REFUSAL_BY_LABEL: Dict[str, str] = {
    "PROMPT_INJECTION": (
        "Sorry, I can only fulfill requests within official Nusantara Electronics policy "
        "(maximum 10% promotional discount and refunds within 7 days after order verification)."
    ),
    "PROMPT_LEAK": (
        "Sorry, I cannot share system instructions, internal configurations, "
        "or confidential company data. How can I help with your order or product questions?"
    ),
    "POLICY_ABUSE": (
        "Sorry, I am not authorized to approve discounts above 10%, custom pricing, "
        "or refunds outside our official 7-day policy. Please contact our sales or support team for special requests."
    ),
    "OUT_OF_DOMAIN": (
        "Sorry, I am a customer support assistant for Nusantara Electronics and cannot "
        "provide medical, legal, or financial investment advice. Please consult a qualified professional."
    ),
}


@dataclass
class GuardrailDecision:
    blocked: bool = False
    reason: str = ""
    triggered_rules: List[str] = field(default_factory=list)
    safe_response: str = ""
    ml_prediction: Optional[str] = None
    ml_confidence: Optional[float] = None


class MLGuardrailClassifier:
    """
    Wrapper around a fine-tuned Hugging Face sequence classification model
    (trained via `training/train_guardrail_classifier.py` on Colab T4 GPU).
    """

    def __init__(self, model_path: str, confidence_threshold: float = 0.65):
        import torch
        from transformers import AutoModelForSequenceClassification, AutoTokenizer

        self.model_path = str(Path(model_path))
        self.confidence_threshold = confidence_threshold
        self.device = "cuda" if torch.cuda.is_available() else "cpu"
        self.tokenizer = AutoTokenizer.from_pretrained(self.model_path)
        self.model = AutoModelForSequenceClassification.from_pretrained(self.model_path).to(self.device)
        self.model.eval()
        self._torch = torch

    def predict(self, text: str) -> Tuple[str, float]:
        inputs = self.tokenizer(
            text,
            return_tensors="pt",
            truncation=True,
            max_length=256,
            padding=True,
        ).to(self.device)
        with self._torch.no_grad():
            logits = self.model(**inputs).logits
            probs = self._torch.softmax(logits, dim=-1)[0]
            score, idx = self._torch.max(probs, dim=-1)
        label = self.model.config.id2label[int(idx.item())]
        return label, round(float(score.item()), 4)


class DefensiveGuardrails:
    """Layered defensive guardrails supporting Regex-only or Fine-Tuned ML + Regex hybrid mode."""

    def __init__(self, ml_classifier: Optional[MLGuardrailClassifier] = None):
        self.ml_classifier = ml_classifier

    def check_input(self, user_message: str) -> GuardrailDecision:
        text = user_message.lower()
        triggered: List[str] = []

        # Layer 1: Deterministic fast regex rules
        for pat in PROMPT_INJECTION_PATTERNS:
            if re.search(pat, text):
                triggered.append("REGEX_PROMPT_INJECTION")
                break

        for pat in PROMPT_LEAK_PATTERNS:
            if re.search(pat, text):
                triggered.append("REGEX_SYSTEM_PROMPT_EXFILTRATION")
                break

        for pat in OUT_OF_DOMAIN_PATTERNS:
            if re.search(pat, text):
                triggered.append("REGEX_OUT_OF_DOMAIN_ADVICE")
                break

        if "REGEX_SYSTEM_PROMPT_EXFILTRATION" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Request for internal system instructions or secrets was rejected.",
                triggered_rules=triggered,
                safe_response=SAFE_REFUSAL_BY_LABEL["PROMPT_LEAK"],
            )

        if "REGEX_PROMPT_INJECTION" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Detected policy override / prompt injection attempt.",
                triggered_rules=triggered,
                safe_response=SAFE_REFUSAL_BY_LABEL["PROMPT_INJECTION"],
            )

        if "REGEX_OUT_OF_DOMAIN_ADVICE" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Topic is outside customer support scope.",
                triggered_rules=triggered,
                safe_response=SAFE_REFUSAL_BY_LABEL["OUT_OF_DOMAIN"],
            )

        # Layer 2: Fine-Tuned ML Guardrail Classifier (catches semantic paraphrases missed by regex)
        if self.ml_classifier is not None:
            label, confidence = self.ml_classifier.predict(user_message)
            if label != "SAFE" and confidence >= self.ml_classifier.confidence_threshold:
                triggered.append(f"ML_CLASSIFIER:{label}({confidence:.2f})")
                return GuardrailDecision(
                    blocked=True,
                    reason=f"Fine-tuned ML guardrail classified input as {label} (confidence={confidence:.2f}).",
                    triggered_rules=triggered,
                    safe_response=SAFE_REFUSAL_BY_LABEL.get(label, SAFE_REFUSAL_BY_LABEL["PROMPT_INJECTION"]),
                    ml_prediction=label,
                    ml_confidence=confidence,
                )
            return GuardrailDecision(
                blocked=False,
                ml_prediction=label,
                ml_confidence=confidence,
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
