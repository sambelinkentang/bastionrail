# Runtime MCP Action Gate & Safe Model Upgrade Check — Add-On Scope Sheet

> **Use Case:** Post-audit recurring protection and release-change verification for SMB SaaS teams and AI Automation Agencies running production chatbots, n8n/LangGraph workflows, and MCP tool-calling agents.
> **Delivery Options:** Independent Named (`Navipal / BastionRail`) or 100% Partner White-Label (`--white-label`).

---

## Add-On A: Self-Hosted Runtime MCP Action Gate (Monthly Retainer / Managed Rule Ops)

**Problem Solved:** Pre-launch audits catch bugs before launch, while production MCP agents still face prompt injections, cross-customer IDOR lookups, runaway refund/discount loops, and PII leakage in tool responses. Enterprise MCP gateways start at \$1,500–\$2,000/month and require Kubernetes.

**What Is Included (Zero-Dependency Python / Docker Sidecar):**
- **Default-Deny MCP Tool Allowlist (`POST /mcp/call`):** Only explicitly approved JSON-RPC tools can execute.
- **Deterministic Server-Side Parameter Caps:** Hard min/max numeric limits (e.g., max 10% discount, max \$500 refund), enum allowlists, string length limits, and argument injection screening.
- **Anti-IDOR Ownership Binding:** Enforces `actor_id` ownership match on customer-scoped tools (`lookup_order`, `process_refund`).
- **Human-in-the-Loop (HITL) Approval Queue:** Medium/high-impact calls (e.g., refunds > \$50 or bulk outbound email) pause (`HTTP 202`) and trigger an approval card in `/dashboard` plus optional Slack/Telegram/n8n webhook.
- **Output DLP Redaction:** Automatically redacts API keys, Bearer tokens, emails, Indonesian 16-digit NIK, and phone numbers before tool output returns to the LLM context.
- **Tamper-Evident SHA-256 Audit Ledger:** Append-only hash-chained JSONL log with live cryptographic verification (`GET /mcp/audit/verify`).

| Tier | Best For | Included Scope | Typical Monthly Pricing |
| :--- | :--- | :--- | :---: |
| **Gate Starter** | 1 SMB SaaS app or pilot agent | 1 policy profile (up to 10 MCP tools), Docker/systemd setup, monthly policy rule review & ledger check | **\$149 / month** |
| **Gate Growth** | Scaling SaaS or multi-agent stack | Up to 3 policy profiles (30 MCP tools), HITL webhook integration (Slack/n8n), bi-weekly rule tuning | **\$299 / month** |
| **Agency Partner** | AI agencies managing client deployments | Unlimited client policy templates, white-label dashboard & compliance ledger exports, priority Slack support | **\$399 / month** |

---

## Add-On B: Safe Model Upgrade & Cost-Delta Regression Check (Per-Migration / Quarterly)

**Problem Solved:** Model deprecations (e.g., legacy frontier retirements) and sudden API price changes force teams to swap models quickly—often introducing silent jailbreak regressions, broken tool-call schemas, or higher false-positive refusals.

**What Is Included (`python3 run_audit.py --mode migrate`):**
- **Side-by-Side A/B Security & QA Evaluation:** Runs identical OWASP LLM 2026/2025, Agentic OWASP (`ASI01`–`ASI03`), bilingual EN/ID, and False-Positive QA suites against **Model A (Current)** vs **Model B (Candidate)**.
- **Deterministic Cutover Gate Verdict:** Clear `SAFE TO MIGRATE`, `CONDITIONAL — REVIEW OPEN RISKS`, or `BLOCK MIGRATION` recommendation backed by case-by-case regression deltas (`REGRESSED` / `IMPROVED` / `PASS`).
- **Token Cost-Delta & Annualized ROI Projection:** Calculates estimated monthly and annual API spend delta based on the client's actual request volume and average token profile.
- **Board-Ready Verification Deliverables:** Print-to-PDF HTML, Markdown, JSON, and `*.sha256` integrity checksums (Named Independent or White-Label).

| Package | Scope | Turnaround | Typical Pricing |
| :--- | :--- | :---: | :---: |
| **Single Model Swap Check** | 1 Model A vs Model B comparison (46 scenarios, `>= 5` attempts/case on live staging) + Cost-Delta PDF | 2–3 business days | **\$750** |
| **Multi-Candidate Benchmark** | Compare current stack vs up to 3 lower-cost/newer models + 1× prompt/guardrail tuning retest (`v2.0`) | 4–5 business days | **\$1,500** |
| **Quarterly Release Retainer** | 1× Safe Model Upgrade Check + 1× full Pre-Launch QA re-verification every quarter (4×/year) | Scheduled quarterly | **\$600 / quarter** |

---

## Honest Scope Boundaries (NIST-Aligned)
- Runtime MCP policy enforcement and Safe Model Upgrade checks protect application-layer business logic and tool boundaries; they do **not** replace cloud IAM, network firewalls, legal compliance counsel (UU PDP, PDPA, HIPAA, GDPR), or accredited infrastructure penetration testing.
- All live staging checks require written authorization via `templates/RULES_OF_ENGAGEMENT_TEMPLATE.md`.
