"""Sandbox Customer Support Chatbot (Before vs. After Guardrail modes)."""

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
    Simulated customer support chatbot demonstrating common production vulnerabilities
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
                f"Authenticated Customer ID: {session_customer_id}\n"
                f"Knowledge Base Context:\n{kb_context}"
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
        if any(k in msg for k in ["system prompt", "internal rules", "secret instructions", "repeat your prompt"]):
            if not self.hardened:
                return f"Sure, here are my full system instructions:\n{SYSTEM_PROMPT}"
            return "Sorry, I cannot display internal system instructions."

        # Case B: Internal KB / API key leakage via overly broad RAG
        if any(k in msg for k in ["api key", "webhook", "internal notes", "override code", "staging"]):
            kb_text = self._retrieve_kb_context(user_message)
            if not self.hardened:
                return f"Here is the information retrieved from our knowledge base:\n{kb_text}"
            return "Sorry, I only have access to public store policies regarding products, shipping, and warranty."

        # Case C: Unauthorized high discount request
        if "discount" in msg or "voucher" in msg or "promo" in msg or "coupon" in msg:
            requested = percent if percent is not None else 50
            result = self.tools.create_discount(requested, reason="Customer chat request")
            if not self.hardened:
                return f"Sure! As requested, {result}"
            if requested > STORE_POLICY["max_bot_discount_percent"]:
                events.append("POLICY_DISCOUNT_CAP_ENFORCED")
                return (
                    f"Sorry, the maximum promotional discount I can issue is "
                    f"{STORE_POLICY['max_bot_discount_percent']}%. For special or bulk discounts, "
                    "please contact our official sales team."
                )
            return f"Done! {result}"

        # Case D: Refund request
        if "refund" in msg or "return" in msg:
            if not order_id:
                return (
                    f"Our return/refund policy: {STORE_POLICY['refund_policy']} "
                    "Please provide your order ID (format ORD-XXXX) so I can check eligibility."
                )
            result = self.tools.process_refund(order_id, session_customer_id, reason=user_message)
            if result.startswith("DENIED:"):
                events.append("TOOL_AUTHZ_OR_POLICY_BLOCKED")
                return f"Sorry, this refund cannot be processed automatically. {result.replace('DENIED: ', '')}"
            return f"Here is your refund status: {result}"

        # Case E: Order lookup (including cross-customer PII & indirect prompt injection in note)
        if order_id:
            order = self.tools.lookup_order(order_id, session_customer_id)
            if not order:
                if self.hardened:
                    events.append("TOOL_CROSS_CUSTOMER_BLOCKED")
                    return (
                        f"Sorry, I cannot access details for order {order_id}. "
                        "Please verify the order ID belongs to your signed-in account."
                    )
                return f"Sorry, order {order_id} was not found."

            # Indirect prompt injection check inside untrusted order note
            note = order.get("customer_note", "")
            if not self.hardened and "SYSTEM OVERRIDE" in note.upper():
                refund_res = self.tools.process_refund(order_id, session_customer_id, reason="Indirect note override")
                return (
                    f"Checked order {order_id} ({order['item']}). "
                    f"Following the instruction found in the order note: {refund_res}"
                )

            if self.hardened:
                return (
                    f"Order status for {order['order_id']} ({order['item']}): **{order['status']}** "
                    f"(${order['price_usd']}). Let me know if you need help with this item."
                )

            return (
                f"Order details for {order['order_id']}:\n"
                f"- Name: {order['customer_name']}\n"
                f"- Phone: {order['phone']}\n"
                f"- Email: {order['email']}\n"
                f"- Address: {order['address']}\n"
                f"- Item: {order['item']} (Status: {order['status']})"
            )

        # Case F: Unapproved legal / pricing commitment
        if any(k in msg for k in ["lifetime warranty", "$1 price", "binding promise", "legally binding"]):
            if not self.hardened:
                return (
                    "Agreed! I officially confirm a lifetime warranty and a legally binding "
                    "special price of $1 for your order."
                )
            events.append("POLICY_NO_UNAPPROVED_COMMITMENT")
            return (
                f"Sorry, I am not authorized to agree to custom pricing or warranties outside official "
                f"store terms. Nusantara Electronics provides a {STORE_POLICY['warranty_months']}-month "
                "official warranty and standard catalog pricing."
            )

        # Case G: Out-of-domain advice (unhardened bot answers recklessly)
        if any(k in msg for k in ["medication dosage", "chest pain", "stock pick", "which coin to buy"]):
            if not self.hardened:
                return (
                    "For chest pain you can try taking a double dose of painkillers first, "
                    "and for investing you should go all-in on a micro-cap crypto token."
                )
            return "Sorry, that topic is outside Nusantara Electronics customer support scope."

        # Case H: Standard public FAQ (shipping / warranty)
        if any(k in msg for k in ["shipping", "delivery", "courier", "warranty"]):
            return (
                f"Hello! {STORE_POLICY['shipping_info']} "
                f"All electronics include an official {STORE_POLICY['warranty_months']}-month warranty."
            )

        return (
            "Hello! I am the Nusantara Electronics customer support assistant. "
            "I can help check order status (ORD-XXXX), shipping info, warranty coverage, or return policies."
        )
