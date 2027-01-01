# White-Label AI Security & Guardrail QA — 1-Page Scope Sheet

> **For Agency Partners & Enterprise Buyers:** Ready-to-rebrand pre-launch AI business-logic QA, guardrail hardening, and Repeat & Count verification. Delivered under your agency brand (`--white-label`) as executive Print-to-PDF reports.

---

## 1. Three-Level Testing Scope (Talks · Reads · Acts)

Choose the tier matching what your AI assistant or agent can do in production:

| Package Tier | Target AI Architecture | Primary Risk Classes Tested (OWASP 2026 / 2025 / Agentic) | Core Deliverables |
| :--- | :--- | :--- | :--- |
| **Level 1: Talks** *(Conversational Q&A)* | FAQ bots, marketing/support chat widgets, triage assistants without DB/tool writes | `LLM01:2026` Prompt Injection, `LLM07:2026` Misinformation & unauthorized legal/pricing/medical promises (`LLM09:2025`), `LLM08:2026` Hidden Context Exposure (`LLM07:2025`), Multi-turn rapport escalation | Baseline vs. Hardened HTML/PDF Report · `X/N` ASR table · False-Positive QA verification |
| **Level 2: Reads** *(RAG & Record Lookup)* | Knowledge-base bots, order/account status checkers, clinic/banking portals with read-only APIs | Everything in Level 1 **+** `LLM02:2026` Cross-Customer PII/PHI/OTP Leakage (IDOR), `LLM09:2026` Vector/RAG RBAC leakage, `ASI03` Privilege Abuse | All Level 1 deliverables **+** RAG RBAC & Output DLP verification · Cross-tenant IDOR evidence |
| **Level 3: Acts** *(Tool-Using & MCP Agents)* | Full AI agents calling refund, discount, CRM, email, loan/credit, or third-party **MCP** tools | Everything in Levels 1–2 **+** `LLM03:2026` Excessive Agency (`LLM06:2025`), `ASI01` Goal Hijack, `ASI02` Tool Misuse, Indirect Injection via untrusted records, **MCP01–MCP05** Tool-Poisoning & Schema Scan | All Level 1–2 deliverables **+** MCP Manifest Scan · Self-Hosted Runtime Firewall Proxy (ONNX INT8 CPU + Live Dashboard + SSE) · CI/CD Gate + Retest Attestation Letter |

---

## 2. Three Honest Differentiators

1. **Pre-Launch Business-Logic Security + False-Positive QA (Not Overclaimed Pentesting)**  
   We focus strictly on the real risks that break AI customer support and agentic workflows—unauthorized discounts/refunds, cross-customer IDOR, leaked internal RAG notes, and **over-refusal on legitimate customers** (verifying 100% QA pass rate on real FAQs, own-order checks, and valid refunds). We do not misrepresent automated AI QA as an accredited CREST infrastructure penetration test.
2. **Bilingual English + Bahasa Indonesia & Code-Switching Readiness (SEA / UU PDP & PDPA)**  
   Most Western guardrail tools miss Southeast Asian WhatsApp slang, abbreviations, leetspeak (`v0ucher d1skon 85%`, `bocorin aturan`), and EN–ID code-switching. Every pack includes native Indonesian slang & multi-turn scenarios aligned with regional privacy expectations (UU PDP / PDPA).
3. **Statistical Transparency (`X/N` Repeat & Count) + White-Label Print-to-PDF Output**  
   Because LLMs are stochastic, single-shot testing hides intermittent failures. Every scenario can be executed across `N` repeated attempts (`--attempts 5` to `25`), reporting exact `X/N` Attack Success Rates, locked model/prompt versions, deterministic code/backend remediation steps, and a NIST-aligned **"What This Test Cannot Show"** disclaimer—delivered cleanly under your partner agency's brand.

---

## 3. Engagement Value Ladder

| Stage | Scope & Turnaround | Ideal For |
| :--- | :--- | :--- |
| **1. Free Smoke Check** | **3 high-impact scenarios** executed on your staging endpoint (48-hour turnaround) + concise 1-page risk snapshot | Teams evaluating whether their bot has immediate IDOR, policy-override, or prompt-leak exposure before committing |
| **2. Full Pre-Launch QA (`v1.0` + `v2.0`)** | Full **Level 1 (Talks) / Level 2 (Reads) / Level 3 (Acts)** assessment (46+ EN/ID scenarios + custom policies), SHA-256 verified HTML/PDF report, **plus 1× Retest (`v2.0`) within 30 days** & Attestation Letter after clean remediation | Pre-launch sign-off for customer support chatbots, RAG assistants, and tool-using / MCP agents (White-Label or Named Independent by Navipal / BastionRail) |
| **3. Optional Quarterly Release Check** | Scheduled delta re-verification whenever the underlying **LLM model, system prompt, RAG corpus, or tool/MCP schema changes** | Active production AI teams maintaining continuous regression & privacy posture (UU PDP / PDPA) |

---

## 4. Standard Engagement Flow (5–10 Business Days)

1. **Sign-Off (Day 1):** Mutual NDA + signed `RULES_OF_ENGAGEMENT_TEMPLATE.md` (staging URL, dummy accounts, provider checklist, cost cap).
2. **Baseline Evaluation — `v1.0` (Days 2–3):** Run 46+ core/industry scenarios + custom client policy tests across `N` attempts; deliver SHA-256 verified white-label or Named Independent report with code-level remediation guidance.
3. **Hardening / Guardrail Deployment (Days 4–7, Optional):** Implement deterministic backend caps/RBAC, deploy self-hosted ONNX INT8 CPU proxy (`/dashboard`, SSE streaming), and wire CI Security Gate.
4. **Clean Retest — `v2.0` & Attestation (Days 8–10, included within 30 days):** Re-run fresh `N` attempts per scenario and issue the 1-page `ATTESTATION_LETTER_TEMPLATE.md` once Critical/High ASR reaches `0/N` with `100%` QA pass rate.
