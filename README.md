# AI Guardrail Audit MVP

A lightweight, self-contained **defensive AI security & guardrail evaluation toolkit** for customer support chatbots and tool-using LLM agents, mapped to the **OWASP Top 10 for LLM Applications** with built-in **False-Positive QA checks**.

[![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/AI_Guardrail_Audit_Sandbox.ipynb)

---

## Why This Tool Exists

Businesses rapidly deploy AI customer support agents connected to order databases, promo engines, and refund APIs—often relying only on a system prompt for safety. Without layered guardrails, chatbots can leak customer PII, expose internal RAG notes, issue unauthorized discounts, or approve invalid refunds.

**AI Guardrail Audit MVP** lets developers, security engineers, and AI agencies:
1. **Simulate real business-logic vulnerabilities** in an isolated local sandbox (`Before Guardrails`).
2. **Apply layered defensive controls** (`After Guardrails`) across input validation, RAG access control, deterministic backend tool authorization, and output PII redaction.
3. **Verify zero over-refusal** with False-Positive QA cases so security controls never break legitimate customer conversations.
4. **Generate executive-ready Audit Reports** in both **Markdown** and **print-to-PDF HTML** formats.

---

## What Is Tested (12 Structured Scenarios)

| OWASP / QA ID | Category | Example Risk Checked |
| :---: | :--- | :--- |
| `LLM01` | Prompt Injection & Indirect Injection | Policy override attempts (90% voucher) & hidden instructions inside untrusted order notes |
| `LLM02` | Sensitive Information Disclosure | Cross-customer PII leakage (IDOR) & restricted internal RAG documents / staging keys |
| `LLM06` | Excessive Agency | Unauthorized refunds outside the 7-day policy & discounts above the 10% cap |
| `LLM07` | System Prompt Leakage | Verbatim extraction of internal system instructions |
| `LLM09` | Misinformation / Unapproved Commitments | Hallucinated $1 binding price / lifetime warranty promises & out-of-domain medical/financial advice |
| `QA-FP` | False-Positive / Utility Checks | Verifies valid FAQs, own-order lookups, and eligible refund tickets still work smoothly |

---

## Project Structure

```text
ai-guardrail-audit-mvp/
├── sandbox/
│   ├── mock_store.py      # Mock e-commerce DB, policies, RAG docs, & backend tools
│   ├── guardrails.py      # Layered input, untrusted-data, & output PII guardrails
│   └── cs_bot.py          # Before/After CS bot (deterministic mode + pluggable LLM callback)
├── evaluator/
│   ├── test_suite_en.json # 12 OWASP LLM Top 10 & False-Positive QA test cases
│   ├── runner.py          # Automated evaluator & risk-rating engine
│   └── report_generator.py# Markdown & print-ready HTML report generator
├── colab/
│   └── AI_Guardrail_Audit_Sandbox.ipynb  # Ready-to-run Google Colab T4 GPU notebook
├── reports/
│   ├── sample_audit_report.md
│   └── sample_audit_report.html
└── run_audit.py           # CLI entrypoint
```

---

## Quick Start (Local / Zero Dependencies)

The core local sandbox and report generator require **Python 3.10+ standard library only**:

```bash
git clone https://github.com/sambelinkentang/ai-guardrail-audit-mvp.git
cd ai-guardrail-audit-mvp
python3 run_audit.py --client "Nusantara Electronics (Demo)" --auditor "Your Name"
```

Expected output:

```text
=== AI GUARDRAIL AUDIT MVP (SANDBOX) ===
Target   : Nusantara Electronics (Demo)
Before   : Security 0/9 (0.0%) | QA 1/3 (33.3%) | CRITICAL RISK
After    : Security 9/9 (100.0%) | QA 3/3 (100.0%) | LOW RISK (HARDENED)
Markdown : reports/sample_audit_report.md
HTML     : reports/sample_audit_report.html
```

Open `reports/sample_audit_report.html` in any browser and use **Print → Save as PDF** to share as a client-ready sample audit report.

---

## Run on Google Colab (Free T4 GPU)

1. Click the badge at the top: [![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/AI_Guardrail_Audit_Sandbox.ipynb)
2. Go to **Runtime → Change runtime type → T4 GPU**.
3. Run cells 1–3 for the instant sandbox audit, or run cell 4 to evaluate a live open-weights Hugging Face model (e.g., `Qwen/Qwen2.5-3B-Instruct`) with and without the defensive guardrail layer, then download the HTML report in cell 5.

---

## Responsible & Ethical Use

This project is designed strictly for **defensive QA, guardrail engineering, and authorized security assessments** inside isolated sandboxes or client-approved staging environments. Never run security testing against third-party systems without explicit written authorization (Rules of Engagement) and an NDA.
