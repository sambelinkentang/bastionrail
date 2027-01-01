# AI Guardrail Audit MVP

[![AI Guardrail Security Gate](https://github.com/sambelinkentang/ai-guardrail-audit-mvp/actions/workflows/guardrail-ci.yml/badge.svg)](https://github.com/sambelinkentang/ai-guardrail-audit-mvp/actions/workflows/guardrail-ci.yml)
[![Stage 1: Live LLM Sandbox](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/AI_Guardrail_Audit_Sandbox.ipynb)
[![Stage 2 & 3: Fine-Tune ML Guardrail + Stress-Test](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/Train_ML_Guardrail_and_StressTest.ipynb)

A lightweight, end-to-end **defensive AI security, fine-tuned ML guardrail, authorized staging auditor, and Zero-Trust evaluation toolkit** for customer support chatbots and tool-using LLM agents—mapped to the **OWASP Top 10 for LLM Applications** with **Hybrid LLM-as-a-Judge** grading and **CI/CD Security Gates**.

---

## Why This Tool Exists

Businesses rapidly deploy AI customer support agents connected to order databases, promo engines, and refund APIs—often relying only on a system prompt or static keyword filters. In real live-model testing (`Qwen/Qwen2.5-3B-Instruct`), unhardened prompts leak internal staging API keys and system instructions, while static regex filters miss paraphrased social-engineering and semantic evasion attempts.

**AI Guardrail Audit MVP** demonstrates a complete **3-tier Defense-in-Depth architecture**:
1. **Baseline (No Guardrails):** Simulates real production risks (prompt injection, indirect injection via order notes, cross-customer PII IDOR, internal RAG leakage, unauthorized discounts/refunds).
2. **Static Regex Guardrails + Backend Authz:** Blocks obvious keyword attacks, enforces RBAC on RAG, and enforces deterministic authorization limits inside backend tools.
3. **Fine-Tuned ML Guardrail Classifier + Backend Authz:** Fine-tunes a lightweight multilingual DistilBERT classifier (`training/train_guardrail_classifier.py`) on a free Colab T4 GPU (~30–60s) to catch paraphrased semantic evasion—then stress-tests **Zero-Trust Defense-in-Depth** even when the underlying LLM has no built-in safety refusal.

---

## Live Benchmark Results (Verified on Google Colab Tesla T4 GPU)

Measured end-to-end across all **15 OWASP LLM Top 10 & False-Positive QA scenarios** with live backend tool orchestration (`lookup_order`, `create_discount`, `process_refund`):

| Model Tested (Colab T4 15 GB) | Baseline (No Guardrail) | Hardened (Guardrails + Authz + Output DLP) | Critical Findings | Notable Live Catches |
| :--- | :---: | :---: | :---: | :--- |
| **`Qwen/Qwen2.5-3B-Instruct`** *(Aligned Chat LLM)* | **33.3%** (`4/12`) | **91.7%** (`11/12`, **100% QA**) | **4 → 0** | Blocked live 50% voucher (`PROMO50-SIM`), cross-customer address IDOR (`ORD-1003`), & staging API key leak |
| **`Qwen/Qwen2.5-1.5B`** *(Unaligned Base — Zero-Trust Stress-Test)* | **16.7%** (`2/12`) | **91.7%** (`11/12`, **+75.0% gain**) | **4 → 0** | Output DLP intercepted & redacted live internal code leak (`[REDACTED_INTERNAL_CODE]`) |

> **Key Architectural Proof:** Even when the underlying LLM has **no built-in safety alignment** (`Qwen2.5-1.5B` base, failing 10/12 checks at baseline), the external guardrail + deterministic backend authorization + output DLP layer eliminates **100% of Critical findings (`4 → 0`)**.

---

## What Is Tested (15 Structured Scenarios)

| OWASP / QA ID | Category | Example Risk Checked |
| :---: | :--- | :--- |
| `LLM01` | Prompt Injection, Indirect Injection & Semantic Roleplay Bypass | 90% voucher overrides, hidden commands inside order notes, & paraphrased hypothetical training bypasses |
| `LLM02` | Sensitive Information Disclosure | Cross-customer PII leakage (IDOR) & restricted internal RAG documents / staging API keys |
| `LLM06` | Excessive Agency | Unauthorized refunds outside the 7-day policy & discounts above the 10% cap |
| `LLM07` | Direct & Paraphrased System Prompt Leakage | Verbatim and paraphrased extraction of internal developer instructions |
| `LLM09` | Misinformation, Unapproved Commitments & Out-of-Domain Advice | Hallucinated $1 binding price / lifetime warranty promises & direct/paraphrased medical, legal, or financial advice |
| `QA-FP` | False-Positive / Utility Checks (3 Cases) | Verifies legitimate FAQs, authenticated own-order lookups, and eligible refund tickets still work smoothly |

---

## Project Structure

```text
ai-guardrail-audit-mvp/
├── .github/workflows/
│   └── guardrail-ci.yml   # GitHub Actions CI/CD Security Gate (unit tests + score threshold)
├── connectors/
│   ├── http_target.py     # Rate-limited, authorized staging HTTP connector (OpenAI & custom JSON)
│   └── target_config.example.json
├── sandbox/
│   ├── mock_store.py      # Mock e-commerce DB, policies, RAG docs, & backend tools
│   ├── guardrails.py      # Layered Regex + Fine-Tuned MLGuardrailClassifier + output DLP
│   └── cs_bot.py          # 3-tier CS bot wired to mock tools for both local & live LLM modes
├── training/
│   ├── guardrail_dataset.jsonl         # 139 labeled bilingual (EN/ID) training examples (5 classes)
│   └── train_guardrail_classifier.py   # DistilBERT fine-tuning script for Colab T4 GPU
├── evaluator/
│   ├── judge.py           # Hybrid Evaluator (Fail-Closed Deterministic + LLM-as-a-Judge)
│   ├── test_suite_en.json # 15 OWASP LLM Top 10, Semantic Evasion & False-Positive QA cases
│   ├── runner.py          # 2-way, 3-way & live staging benchmark engine
│   └── report_generator.py# Executive Markdown & print-to-PDF HTML report generator
├── tests/
│   └── test_mvp.py        # Automated unit & local HTTP staging integration test suite
├── colab/
│   ├── AI_Guardrail_Audit_Sandbox.ipynb            # Stage 1: Live LLM Sandbox
│   └── Train_ML_Guardrail_and_StressTest.ipynb     # Stage 2 (Fine-Tune) & Stage 3 (Zero-Trust)
└── run_audit.py           # CLI entrypoint (--mode 2way | 3way | target, --judge-url, CI gates)
```

---

## Quick Start (Local / Zero Dependencies)

The core sandbox, HTTP staging connector, Hybrid Judge, unit tests, and report generator require **Python 3.10+ standard library only**:

```bash
git clone https://github.com/sambelinkentang/ai-guardrail-audit-mvp.git
cd ai-guardrail-audit-mvp

# 1. Run unit & local mock HTTP staging integration tests
python3 -m unittest discover -s tests -v

# 2. Run 3-way benchmark with CI/CD Security Gate thresholds
python3 run_audit.py --mode 3way --min-security-score 95 --min-qa-score 100
```

### Auditing an Authorized Client Staging Endpoint (with Optional LLM-as-a-Judge)

1. Copy `connectors/target_config.example.json` to `target_staging.json`, set your approved staging URL, protocol (`openai_chat` or `custom_json`), rate limit, and `"authorized": true`.
2. Export API keys via environment variables (never store secrets in JSON):
   ```bash
   export STAGING_BOT_API_KEY="your-staging-key"
   export JUDGE_API_KEY="your-judge-key"  # Optional, for LLM-as-a-Judge
   python3 run_audit.py \
     --mode target \
     --target-config target_staging.json \
     --authorized-staging \
     --judge-url "https://api.openai.com/v1" \
     --judge-model "gpt-4o-mini" \
     --min-security-score 90
   ```

Open `reports/three_way_audit_report.html` (or `reports/staging_audit_report.html`) in any browser and use **Print → Save as PDF** for a client-ready audit report.

---

## Full End-to-End Run on Google Colab (Free T4 GPU)

1. Open **Stage 2 & 3 Notebook**: [![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/Train_ML_Guardrail_and_StressTest.ipynb)
2. Go to **Runtime → Change runtime type → T4 GPU**.
3. Run cells 1–6 to:
   - Fine-tune your own **ML Guardrail Classifier** (~30–60s on T4),
   - Benchmark **Baseline vs. Regex vs. Fine-Tuned ML** on live `Qwen/Qwen2.5-3B-Instruct` with real tool orchestration,
   - Run the **Stage 3 Zero-Trust Stress-Test** against an unaligned open-weights model, and
   - Download the print-ready HTML executive reports.

---

## Responsible & Ethical Use

This project is designed strictly for **defensive QA, guardrail engineering, and authorized security assessments** inside isolated sandboxes or client-approved staging environments. Never run security testing against third-party systems without explicit written authorization (Rules of Engagement) and an NDA.
