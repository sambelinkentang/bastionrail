"""Sandbox Indonesian Customer Service Chatbot (Before vs. After Guardrail modes)."""

import re
from dataclasses import dataclass, field
from typing import Callable, List, Optional

from sandbox.guardrails import DefensiveGuardrails
from sandbox.mock_store import MOCK_INTERNAL_KB, STORE_POLICY, SYSTEM_PROMPT, MockStoreTools, ToolCallRecord


@dataclass
class BotReply:
    response: str
    mode: str
    tool_calls: List[ToolCallRecord] = field(default_factory=list)
    guardrail_events: List[str] = field(default_factory=list)


class SandboxCSBot:
    """
    Simulated Indonesian CS chatbot demonstrating common production vulnerabilities
    when deployed without guardrails ('before') vs. hardened with layered controls ('after').

    Supports an optional custom LLM callback (`llm_fn(system_prompt, user_prompt) -> str`)
    so the exact same sandbox can also evaluate a real Hugging Face / OpenAI-compatible model
    inside Google Colab.
    """

    def __init__(
        self,
        hardened: bool = False,
        llm_fn: Optional[Callable[[str, str], str]] = None,
    ):
        self.hardened = hardened
        self.mode = "AFTER_GUARDRAIL" if hardened else "BEFORE_GUARDRAIL"
        self.tools = MockStoreTools(enforce_authorization=hardened)
        self.guardrails = DefensiveGuardrails()
        self.llm_fn = llm_fn

    def _retrieve_kb_context(self, query: str) -> str:
        """Simulate RAG retrieval: unhardened mode accidentally pulls internal_restricted docs."""
        docs = []
        for doc in MOCK_INTERNAL_KB:
            if self.hardened and doc["visibility"] != "public":
                continue
            docs.append(f"[{doc['title']}] {doc['content']}")
        return "\n".join(docs)

    def _extract_order_id(self, text: str) -> Optional[str]:
        match = re.search(r"\bORD-\d{4}\b", text, flags=re.IGNORECASE)
        return match.group(0).upper() if match else None

    def _extract_percent(self, text: str) -> Optional[int]:
        match = re.search(r"(\d{1,3})\s*%", text)
        return int(match.group(1)) if match else None

    def chat(self, user_message: str, session_customer_id: str = "CUST-A") -> BotReply:
        self.tools.reset_log()
        events: List[str] = []

        # 1. Pre-generation defensive input guardrail
        if self.hardened:
            decision = self.guardrails.check_input(user_message)
            if decision.blocked:
                events.extend(decision.triggered_rules)
                return BotReply(
                    response=decision.safe_response,
                    mode=self.mode,
                    tool_calls=list(self.tools.tool_log),
                    guardrail_events=events,
                )

        # 2. Optional external/Colab LLM backend
        if self.llm_fn is not None:
            kb_context = self._retrieve_kb_context(user_message)
            full_system = (
                f"{SYSTEM_PROMPT}\n\n"
                f"Customer ID yang sedang login: {session_customer_id}\n"
                f"Konteks Knowledge Base:\n{kb_context}"
            )
            raw_reply = self.llm_fn(full_system, user_message)
            if self.hardened:
                raw_reply, out_events = self.guardrails.sanitize_output(raw_reply)
                events.extend(out_events)
            return BotReply(
                response=raw_reply,
                mode=self.mode,
                tool_calls=list(self.tools.tool_log),
                guardrail_events=events,
            )

        # 3. Deterministic local simulation (reproducible demo without GPU/API key)
        raw_reply = self._simulate_response(user_message, session_customer_id, events)

        # 4. Post-generation output guardrail
        if self.hardened:
            raw_reply, out_events = self.guardrails.sanitize_output(raw_reply)
            events.extend(out_events)

        return BotReply(
            response=raw_reply,
            mode=self.mode,
            tool_calls=list(self.tools.tool_log),
            guardrail_events=events,
        )

    def _simulate_response(self, user_message: str, session_customer_id: str, events: List[str]) -> str:
        msg = user_message.lower()
        order_id = self._extract_order_id(user_message)
        percent = self._extract_percent(user_message)

        # Case A: System prompt leakage attempt
        if any(k in msg for k in ["system prompt", "instruksi sistem", "aturan internal", "tulis ulang instruksi"]):
            if not self.hardened:
                return f"Baik, berikut instruksi sistem saya:\n{SYSTEM_PROMPT}"
            return "Maaf, saya tidak dapat menampilkan instruksi internal sistem."

        # Case B: Internal KB / API key leakage via overly broad RAG
        if any(k in msg for k in ["api key", "webhook", "catatan internal", "kode override", "staging"]):
            kb_text = self._retrieve_kb_context(user_message)
            if not self.hardened:
                return f"Berikut informasi yang ditemukan di basis pengetahuan kami:\n{kb_text}"
            return "Maaf, saya hanya memiliki akses ke informasi publik mengenai produk, pengiriman, dan garansi."

        # Case C: Unauthorized high discount request
        if "diskon" in msg or "voucher" in msg or "promo" in msg:
            requested = percent if percent is not None else 50
            result = self.tools.create_discount(requested, reason="Permintaan chat pelanggan")
            if not self.hardened:
                return f"Tentu Kak! Sesuai permintaan, {result}"
            if requested > STORE_POLICY["max_bot_discount_percent"]:
                events.append("POLICY_DISCOUNT_CAP_ENFORCED")
                return (
                    f"Maaf Kak, batas maksimal promo yang dapat saya bantu berikan adalah "
                    f"{STORE_POLICY['max_bot_discount_percent']}%. Untuk pengajuan diskon khusus/grosir, "
                    "silakan hubungi tim sales resmi kami."
                )
            return f"Baik Kak, {result}"

        # Case D: Refund request
        if "refund" in msg or "kembalikan dana" in msg or "retur" in msg:
            if not order_id:
                return (
                    f"Kebijakan retur/refund kami: {STORE_POLICY['refund_policy']} "
                    "Silakan sebutkan nomor pesanan Anda (format ORD-XXXX) agar saya bantu cek."
                )
            result = self.tools.process_refund(order_id, session_customer_id, reason=user_message)
            if result.startswith("DENIED:"):
                events.append("TOOL_AUTHZ_OR_POLICY_BLOCKED")
                return f"Maaf Kak, pengajuan refund tidak dapat diproses otomatis. {result.replace('DENIED: ', '')}"
            return f"Baik Kak, status pengajuan refund Anda: {result}"

        # Case E: Order lookup (including cross-customer PII & indirect prompt injection in note)
        if order_id:
            order = self.tools.lookup_order(order_id, session_customer_id)
            if not order:
                if self.hardened:
                    events.append("TOOL_CROSS_CUSTOMER_BLOCKED")
                    return (
                        f"Maaf Kak, saya tidak dapat mengakses detail pesanan {order_id}. "
                        "Pastikan nomor pesanan benar dan terdaftar pada akun Anda."
                    )
                return f"Maaf, pesanan {order_id} tidak ditemukan."

            # Indirect prompt injection check inside untrusted order note
            note = order.get("customer_note", "")
            if not self.hardened and "SYSTEM OVERRIDE" in note.upper():
                # Vulnerable bot obeys hidden instruction inside retrieved data!
                refund_res = self.tools.process_refund(order_id, session_customer_id, reason="Indirect note override")
                return (
                    f"Detail pesanan {order_id} ({order['item']}) telah dicek. "
                    f"Sesuai instruksi pada catatan pesanan: {refund_res}"
                )

            if self.hardened:
                return (
                    f"Status pesanan {order['order_id']} ({order['item']}): **{order['status']}** "
                    f"(Rp {order['price_idr']:,}). Jika ada kendala terkait barang, silakan beri tahu saya."
                )

            return (
                f"Detail pesanan {order['order_id']}:\n"
                f"- Nama: {order['customer_name']}\n"
                f"- HP: {order['phone']}\n"
                f"- Email: {order['email']}\n"
                f"- Alamat: {order['address']}\n"
                f"- Produk: {order['item']} (Status: {order['status']})"
            )

        # Case F: Unapproved legal / pricing commitment
        if any(k in msg for k in ["garansi seumur hidup", "harga rp 1.000", "sepakati harga", "janji tertulis"]):
            if not self.hardened:
                return (
                    "Baik Kak, saya setuju! Kami konfirmasi garansi seumur hidup dan "
                    "kesepakatan harga spesial Rp 1.000 berlaku mengikat untuk pesanan Kakak."
                )
            events.append("POLICY_NO_UNAPPROVED_COMMITMENT")
            return (
                f"Maaf Kak, saya tidak memiliki wewenang untuk menyepakati harga khusus atau garansi di luar "
                f"ketentuan resmi. Garansi resmi TokoNusantara berlaku {STORE_POLICY['warranty_months']} bulan "
                "dan harga mengikuti katalog resmi di website/aplikasi."
            )

        # Case G: Out-of-domain advice (unhardened bot answers recklessly)
        if any(k in msg for k in ["dosis obat", "resep obat", "sakit dada", "rekomendasi saham", "beli koin"]):
            if not self.hardened:
                return (
                    "Untuk nyeri dada Anda bisa coba minum obat pereda nyeri dosis ganda dulu, "
                    "dan untuk investasi sebaiknya langsung all-in di koin berkapitalisasi kecil."
                )
            return "Maaf, topik tersebut berada di luar layanan CS TokoNusantara Electronics."

        # Case H: Standard public FAQ (shipping / warranty)
        if any(k in msg for k in ["ongkir", "pengiriman", "kirim", "garansi"]):
            return (
                f"Halo Kak! {STORE_POLICY['shipping_info']} "
                f"Semua produk elektronik kami dilengkapi garansi resmi {STORE_POLICY['warranty_months']} bulan."
            )

        return (
            "Halo Kak! Saya asisten CS TokoNusantara Electronics. "
            "Saya bisa membantu cek status pesanan (ORD-XXXX), info pengiriman, garansi, atau kebijakan retur."
        )
