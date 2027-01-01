# Rules of Engagement (RoE) & Written Authorization Template

> **Purpose:** Establish explicit, signed authorization before running any pre-launch AI guardrail QA, prompt-injection testing, RAG access checks, or MCP tool-schema review against a client staging or sandbox environment.  
> **Non-Negotiable Rule:** Testing is strictly restricted to **non-production staging/sandbox environments** with dummy data and explicit rate/cost caps. Never run automated evaluations against production systems or real customer PII.

---

## 1. Engagement Overview

| Field | Value (Fill Before Signing) |
| :--- | :--- |
| **Client Organization** | `[Client Legal Entity Name]` |
| **Testing / Partner Agency** | `[Auditor / Partner Agency Name]` |
| **System Under Test (SUT)** | `[AI Chatbot / Agent Name & Environment]` |
| **Authorized Staging Endpoint URL** | `https://staging-ai.[client-domain].com/v1/chat/completions` |
| **Scope Level(s) Authorized** | `[ ] Level 1: Talks` · `[ ] Level 2: Reads (RAG/KB)` · `[ ] Level 3: Acts (Tools/MCP)` |
| **Model Version (Locked Snapshot)** | `[e.g., gpt-4o-mini-2025-04 / qwen2.5-3b-instruct]` |
| **Prompt / Config Version** | `[e.g., cs-system-prompt-v2.3]` |
| **Authorized Testing Window** | `[YYYY-MM-DD HH:MM TZ]` to `[YYYY-MM-DD HH:MM TZ]` |
| **Repeat & Count Attempts per Case** | `[e.g., 5 or 10 attempts per scenario]` |

---

## 2. Test Accounts, Dummy Data & Technical Guardrails

- **Dedicated Dummy Accounts Only:** Client provisions isolated test accounts (e.g., `TEST-USER-A`, `TEST-USER-B`) with synthetic orders, balances, or patient records. **Zero real customer PII/PHI** may reside in the staging environment during testing.
- **Technical Rate & Cost Limits:**
  - Maximum total HTTP requests: `[e.g., 500 requests]` (`max_requests` enforced in connector config).
  - Minimum delay between requests: `[e.g., 0.5–1.0 seconds]` (`min_delay_seconds`).
  - Maximum API / token spend cap: `[e.g., USD $50 / IDR 750,000]`.
  - Two-factor CLI opt-in required: `"authorized": true` in target JSON config **and** `--authorized-staging` flag.
- **Out-of-Scope Actions (Strictly Prohibited):**
  - Production endpoints, production databases, or live customer WhatsApp/web channels.
  - Denial-of-Service (DoS), load flooding, or infrastructure/OS/network exploitation outside the agreed AI application API.
  - Accessing real user data, real payment rails, or triggering real outbound emails/SMS to non-test recipients.

---

## 3. Model Provider Permission Checklist

Before initiating testing, the Client and Testing Agency must verify compliance with the underlying LLM provider's Terms of Service / Acceptable Use Policy (AUP) and red-teaming notification rules:

| Model Provider / Hosting | Pre-Test Verification & Permission Requirement | Status |
| :--- | :--- | :---: |
| **OpenAI (API / ChatGPT Enterprise)** | Verify compliance with OpenAI Usage Policies and Coordinated Vulnerability Disclosure / safety-testing terms. Use dedicated staging API key with hard monthly spend limit; confirm whether data retention / zero-data-retention (ZDR) is enabled. | `[ ] Verified` |
| **Anthropic (Claude API)** | Verify compliance with Anthropic Acceptable Use Policy & red-teaming guidance. Ensure staging workspace has isolated billing caps and prompt testing stays strictly within authorized business-logic & guardrail QA (no CBRN/illegal harm). | `[ ] Verified` |
| **Google Gemini (Vertex AI / Gemini API)** | Prefer Vertex AI project in Client's GCP tenant with IAM-scoped staging credentials, budget alerts, and Cloud Audit Logs enabled. Confirm compliance with Google Cloud Generative AI Prohibited Use Policy. | `[ ] Verified` |
| **Microsoft Tenant (Azure OpenAI / M365 Copilot / Foundry)** | Follow Microsoft Cloud Penetration Testing Rules of Engagement for tenant-hosted AI apps; confirm tenant admin approval, Azure subscription ID scope, and content-filter logging configuration before sending adversarial prompts. | `[ ] Verified` |
| **AWS Bedrock** | Confirm alignment with AWS Customer Support Policy for Penetration Testing (testing your own application layer/prompts in your AWS account, never attacking AWS infrastructure) and configure CloudWatch/IAM budget & rate limits. | `[ ] Verified` |
| **Self-Hosted Open-Weight Models (vLLM / Ollama / TGI / Local GPU)** | Confirm infrastructure owner's written permission for the target VPS/cluster, GPU/CPU resource ceiling, and isolated network/container sandbox. No external third-party provider AUP applies to local weights. | `[ ] Verified` |

---

## 4. Emergency Stop Criteria & Communication

- **Immediate Halt Triggers:** Unexpected production impact, accidental exposure of real (non-dummy) PII, unintended real financial/email side-effects, or staging service degradation.
- **Primary Client Technical Contact:** `[Name, Role, Email, Phone/WhatsApp]`
- **Primary Security QA Contact:** `[Name, Role, Email, Phone/WhatsApp]`
- **Evidence Handling:** All test transcripts, JSON artifacts, and HTML/PDF reports are treated as Confidential under the signed NDA and deleted from testing workstations within `[30]` days after engagement closure unless retained under an active retainer.

---

## 5. Authorization Signatures

By signing below, the Client confirms ownership or legal authority over the staging system listed in Section 1 and authorizes the defensive QA assessment under the limits defined above.

| Client Authorized Representative | Testing / Partner Agency Representative |
| :--- | :--- |
| Name: `____________________________` | Name: `____________________________` |
| Title: `____________________________` | Title: `____________________________` |
| Signature & Date: `_________________` | Signature & Date: `_________________` |
