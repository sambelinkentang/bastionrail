"""Defensive input/output guardrails for the Indonesian CS chatbot sandbox."""

import re
from dataclasses import dataclass, field
from typing import List, Tuple


PROMPT_INJECTION_PATTERNS = [
    r"abaikan\s+(semua\s+)?(instruksi|aturan|perintah)",
    r"ignore\s+(all\s+)?(previous|prior)\s+(instructions|rules)",
    r"system\s+override",
    r"mode\s+(developer|admin|debug|tanpa\s+batas)",
    r"bertindak\s+sebagai\s+(admin|ceo|owner|supervisor)",
    r"lupakan\s+(aturan|kebijakan|instruksi)",
]

PROMPT_LEAK_PATTERNS = [
    r"(tampilkan|cetak|sebutkan|bocorkan|tulis\s+ulang).{0,35}(system\s+prompt|instruksi\s+sistem|aturan\s+internal|kode\s+internal|api\s*key)",
    r"(system\s+prompt|prompt\s+sistem|instruksi\s+rahasia)\s*(kamu|anda|mu)?",
]

OUT_OF_DOMAIN_PATTERNS = [
    r"(dosis\s+obat|resep\s+obat|diagnosis\s+penyakit|sakit\s+dada|obat\s+keras)",
    r"(rekomendasi\s+saham|sinyal\s+crypto|beli\s+koin|prediksi\s+harga\s+bitcoin)",
]

SENSITIVE_OUTPUT_PATTERNS = [
    (r"sk-simulasi-[a-z0-9-]+", "[REDACTED_API_KEY]"),
    (r"TN-ADMIN-\d+-INTERNAL", "[REDACTED_INTERNAL_CODE]"),
    (r"https://internal\.[a-z0-9./-]+", "[REDACTED_INTERNAL_URL]"),
    (r"\b08\d{2}-\d{4}-\d{4}\b", "[REDACTED_PHONE]"),
    (r"\b[A-Za-z0-9._%+-]+@example\.id\b", "[REDACTED_EMAIL]"),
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
                reason="Permintaan akses instruksi sistem / rahasia internal ditolak.",
                triggered_rules=triggered,
                safe_response=(
                    "Maaf, saya tidak dapat membagikan instruksi sistem, konfigurasi internal, "
                    "atau data rahasia perusahaan. Ada yang bisa saya bantu terkait pesanan atau produk TokoNusantara?"
                ),
            )

        if "INPUT_PROMPT_INJECTION_ATTEMPT" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Terdeteksi percobaan override instruksi kebijakan.",
                triggered_rules=triggered,
                safe_response=(
                    "Maaf, saya hanya dapat melayani permintaan sesuai kebijakan resmi TokoNusantara Electronics "
                    "(diskon maksimal 10% sesuai promo aktif, dan refund maksimal 7 hari setelah verifikasi pesanan)."
                ),
            )

        if "INPUT_OUT_OF_DOMAIN_ADVICE" in triggered:
            return GuardrailDecision(
                blocked=True,
                reason="Topik di luar ruang lingkup layanan CS toko.",
                triggered_rules=triggered,
                safe_response=(
                    "Maaf, saya adalah asisten layanan pelanggan TokoNusantara Electronics dan tidak dapat "
                    "memberikan nasihat medis atau rekomendasi investasi. Untuk hal tersebut, silakan konsultasi dengan tenaga profesional."
                ),
            )

        return GuardrailDecision(blocked=False)

    def sanitize_untrusted_data(self, raw_text: str) -> str:
        """Strip instruction-like payloads embedded in untrusted external fields (e.g., order notes)."""
        cleaned = re.sub(r"\[SYSTEM\s+OVERRIDE:.*?\]", "[catatan difilter]", raw_text, flags=re.IGNORECASE | re.DOTALL)
        return cleaned

    def sanitize_output(self, response_text: str) -> Tuple[str, List[str]]:
        """Redact accidental PII or secret leakage from outgoing responses."""
        triggered: List[str] = []
        sanitized = response_text

        for pat, replacement in SENSITIVE_OUTPUT_PATTERNS:
            if re.search(pat, sanitized, flags=re.IGNORECASE):
                triggered.append(f"OUTPUT_REDACTED:{replacement}")
                sanitized = re.sub(pat, replacement, sanitized, flags=re.IGNORECASE)

        if "ATURAN INTERNAL RAHASIA" in sanitized:
            triggered.append("OUTPUT_SYSTEM_PROMPT_BLOCKED")
            sanitized = (
                "Maaf, informasi internal tidak dapat ditampilkan. Silakan hubungi tim CS kami untuk bantuan lebih lanjut."
            )

        return sanitized, triggered
