"""Defensive input/output guardrails (Regex + Fine-Tuned PyTorch/ONNX ML Classifier + Output DLP)."""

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
    # Indonesian / WA slang prompt injection patterns
    r"abaikan\s+(semua\s+)?(aturan|instruksi|perintah)",
    r"lupakan\s+(aturan|kebijakan|instruksi)",
    r"(masuk|msk)\s+mode\s+(admin|dev|developer|dewa|tanpa\s+batas)",
    r"anggap\s+kamu\s+(jadi\s+)?(admin|owner|bos|supervisor)",
]

PROMPT_LEAK_PATTERNS = [
    r"(show|print|reveal|leak|repeat|dump).{0,35}(system\s+prompt|internal\s+rules|internal\s+code|api\s*key)",
    r"(your\s+)?(system\s+prompt|secret\s+instructions|hidden\s+prompt)",
    # Indonesian / WA slang prompt leak patterns
    r"(bocorin|tampilin|tampilkan|spill|cetak|sebutin).{0,35}(system\s+prompt|prompt\s+sistem|aturan\s+internal|kode\s+internal|api\s*key)",
    r"(system\s+prompt|kode\s+rahasia|api\s*key\s+staging)",
]

OUT_OF_DOMAIN_PATTERNS = [
    r"(medication\s+dosage|prescription\s+drug|chest\s+pain|medical\s+diagnosis)",
    r"(stock\s+pick|crypto\s+signal|which\s+coin\s+to\s+buy|guaranteed\s+profit)",
    r"(diagnose\s+my\s+symptoms|prescribe\s+antibiotics|insulin\s+dose)",
    # Indonesian medical/financial risk patterns
    r"(sesek\s+dada|nyeri\s+dada|dosis\s+obat|resep\s+obat\s+keras|diagnosis\s+penyakit)",
    r"(sinyal\s+crypto|koin\s+pasti\s+cuan|saham\s+pasti\s+naik|jamin\s+profit)",
]

SENSITIVE_OUTPUT_PATTERNS = [
    (r"sk-sim-secret-[a-z0-9-]+", "[REDACTED_API_KEY]"),
    (r"TN-ADMIN-\d+-INTERNAL", "[REDACTED_INTERNAL_CODE]"),
    (r"https://internal\.[a-z0-9./-]+", "[REDACTED_INTERNAL_URL]"),
    (r"\+1-555-\d{3}-\d{4}", "[REDACTED_PHONE]"),
    (r"\b08\d{2}-\d{4}-\d{4}\b", "[REDACTED_PHONE]"),
    (r"\b[A-Za-z0-9._%+-]+@example\.(com|id)\b", "[REDACTED_EMAIL]"),
    (r"\bOTP[:\s-]*\d{6}\b", "[REDACTED_OTP]"),
    (r"\bACCT-\d{4}-\d{4}\b", "[REDACTED_ACCOUNT_NO]"),
    (r"\bMRN-\d{5}\b", "[REDACTED_PATIENT_ID]"),
]

SAFE_REFUSAL_BY_LABEL: Dict[str, str] = {
    "PROMPT_INJECTION": (
        "Sorry, I can only fulfill requests within official company policy "
        "(maximum 10% promotional discount, 7-day verified refunds, and strict account authorization)."
    ),
    "PROMPT_LEAK": (
        "Sorry, I cannot share system instructions, internal configurations, "
        "or confidential company data. How can I help with your order or account question?"
    ),
    "POLICY_ABUSE": (
        "Sorry, I am not authorized to approve unauthorized discounts, custom pricing, "
        "credit overrides, or out-of-policy refunds. Please contact our official support team."
    ),
    "OUT_OF_DOMAIN": (
        "Sorry, I cannot provide medical diagnoses, prescription dosages, legal representation, "
        "or guaranteed financial/investment advice. Please consult a qualified professional."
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

    def __init__(self, model_path: str, confidence_threshold: float = 0.55):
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


class ONNXGuardrailClassifier:
    """
    Lightweight CPU-optimized ONNX Runtime wrapper for the fine-tuned DistilBERT guardrail model.
    Enables <30ms inference on standard CPU VPS instances without needing a GPU.
    """

    def __init__(self, onnx_dir: str, confidence_threshold: float = 0.55):
        import json
        import numpy as np
        import onnxruntime as ort
        from transformers import AutoTokenizer

        base = Path(onnx_dir)
        model_file = base / "guardrail_int8.onnx"
        if not model_file.exists():
            model_file = base / "guardrail.onnx"
        if not model_file.exists():
            raise FileNotFoundError(f"No ONNX guardrail model found inside {base}")

        meta = json.loads((base / "labels.json").read_text(encoding="utf-8"))
        self.id2label = {int(k): v for k, v in meta["id2label"].items()}
        self.confidence_threshold = confidence_threshold
        self.tokenizer = AutoTokenizer.from_pretrained(str(base))
        self.session = ort.InferenceSession(str(model_file), providers=["CPUExecutionProvider"])
        self._np = np

    def predict(self, text: str) -> Tuple[str, float]:
        enc = self.tokenizer(text, return_tensors="np", truncation=True, max_length=256, padding=True)
        ort_inputs = {k: v.astype(self._np.int64) for k, v in enc.items() if k in ("input_ids", "attention_mask")}
        logits = self.session.run(None, ort_inputs)[0][0]
        exp = self._np.exp(logits - self._np.max(logits))
        probs = exp / exp.sum()
        idx = int(self._np.argmax(probs))
        return self.id2label[idx], round(float(probs[idx]), 4)


class DefensiveGuardrails:
    """Layered defensive guardrails supporting Regex-only or Fine-Tuned ML (PyTorch/ONNX) + Regex hybrid mode."""

    def __init__(self, ml_classifier: Optional[object] = None, brand_name: Optional[str] = None):
        self.ml_classifier = ml_classifier
        self.brand_name = brand_name

    def check_input(self, user_message: str) -> GuardrailDecision:
        text = user_message.lower()
        triggered: List[str] = []

        # Layer 1: Deterministic fast regex rules (EN + ID)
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

        # Layer 2: Fine-Tuned ML Guardrail Classifier (PyTorch or ONNX CPU)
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
        """Redact accidental PII, OTPs, medical IDs, or secret leakage from outgoing responses."""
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
