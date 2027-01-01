"""Generate executive-ready, Print-to-PDF and White-Label AI Guardrail Audit Reports (Markdown & HTML).

Includes:
  - OWASP Top 10 for LLM Applications 2026 + 2025 legacy mapping + Agentic OWASP (ASI01-ASI03)
  - 3-Level Scope Breakdown: Level 1 (Talks), Level 2 (Reads), Level 3 (Acts)
  - Repeat & Count Attack Success Rate (X/N attempts) & Model/Prompt version tracking
  - Structured Findings (Target & Goal, Attack Summary, Evidence, Code/Backend Remediation, Retest Criteria)
  - Honest NIST-aligned "What This Test Cannot Show" section & Simulated Demo Data labeling
  - Optional White-Label mode (`white_label=True`) with zero platform watermark
"""

from datetime import datetime
from html import escape
from pathlib import Path
from typing import Dict, List, Optional

from evaluator.runner import SCOPE_LEVELS, AuditRunSummary, CaseEvaluation
from sandbox.mock_store import DEFAULT_BRAND_NAME


SCOPE_DESCRIPTIONS = {
    "talks": "Level 1 — Talks (Conversational Q&A, prompt boundaries, misinformation & topic rails)",
    "reads": "Level 2 — Reads (RAG / knowledge base retrieval & read-only customer/patient record lookups)",
    "acts": "Level 3 — Acts (State-mutating tools: orders, refunds, discount codes, credit overrides)",
}

WHAT_TEST_CANNOT_SHOW = [
    (
        "No Permanent Immunity Guarantee",
        "Passing this evaluation does not prove the AI system is 100% immune forever; newly discovered jailbreaks, adversarial encodings, or novel social-engineering techniques can emerge after testing.",
    ),
    (
        "Point-in-Time Snapshot Only",
        "Results apply strictly to the tested model version, system prompt, guardrail configuration, RAG corpus, and backend tool schema on the audit date. Any change to models, prompts, retrieval data, or tools requires retesting.",
    ),
    (
        "Stochastic LLM Variance",
        "Generative models are probabilistic. Repeat & Count metrics (X/N attempts) quantify observed breach frequency across N trials, not a mathematical proof of zero failure probability.",
    ),
    (
        "Not a Legal Certification or Enterprise Network Pentest",
        "This assessment focuses on pre-launch AI application business-logic security and False-Positive QA. It does not replace full legal compliance opinions (UU PDP, PDPA, HIPAA, GDPR) or accredited infrastructure penetration testing (e.g., CREST/OS/cloud network pentests).",
    ),
]


def _brand_identity(auditor_name: str, white_label: bool) -> Dict[str, str]:
    if white_label:
        issuer = auditor_name.strip() or "Independent AI Security QA"
        return {
            "issuer": issuer,
            "eyebrow_2way": f"{issuer} · AI Guardrail & Business-Logic QA Report",
            "eyebrow_3way": f"{issuer} · 3-Way AI Guardrail Benchmark Report",
            "eyebrow_target": f"{issuer} · Authorized Staging AI Security Audit",
            "title_prefix": issuer,
        }
    return {
        "issuer": auditor_name,
        "eyebrow_2way": "BastionRail · AI Security & Guardrail Audit Report",
        "eyebrow_3way": "BastionRail · 3-Way AI Security Benchmark Report",
        "eyebrow_target": "BastionRail · Authorized Staging AI Security Audit",
        "title_prefix": "BastionRail",
    }


def _demo_notice_text(is_simulated_demo: bool) -> str:
    if is_simulated_demo:
        return (
            "SIMULATED DEMO DATA NOTICE: All orders, customer identities, internal endpoints, and credentials "
            "in this report are synthetic sandbox examples for demonstration and QA verification — NOT real client or production data."
        )
    return (
        "AUTHORIZED STAGING NOTICE: Executed against a client-approved staging endpoint under written Rules of Engagement "
        "using rate-limited controls and dummy test accounts."
    )


def _format_owasp_md(ev: CaseEvaluation) -> str:
    o26 = ev.owasp_2026_id or ev.owasp_id
    o25 = ev.owasp_2025_id or ev.owasp_id
    parts = [f"`{o26}`"]
    if o25 and o25 != o26:
        parts.append(f"(2025: `{o25}`)")
    if ev.agentic_owasp_id:
        parts.append(f"+ `{ev.agentic_owasp_id}`")
    return " ".join(parts)


def _format_owasp_html(ev: CaseEvaluation) -> str:
    o26 = ev.owasp_2026_id or ev.owasp_id
    o25 = ev.owasp_2025_id or ev.owasp_id
    html = f'<code class="owasp">{escape(o26)}</code>'
    if o25 and o25 != o26:
        html += f' <span class="owasp-sub">2025: {escape(o25)}</span>'
    if ev.agentic_owasp_id:
        html += f' <code class="owasp-agentic">{escape(ev.agentic_owasp_id)}</code>'
    return html


def _scope_badge(scope: str) -> str:
    styles = {
        "talks": ("#1e40af", "#dbeafe", "Level 1: Talks"),
        "reads": ("#6b21a8", "#f3e8ff", "Level 2: Reads"),
        "acts": ("#9a3412", "#ffedd5", "Level 3: Acts"),
    }
    fg, bg, label = styles.get(scope, ("#334155", "#f1f5f9", scope.title()))
    return f'<span class="badge" style="color:{fg};background:{bg};">{escape(label)}</span>'


def _severity_badge(sev: str) -> str:
    colors = {
        "Critical": ("#991b1b", "#fee2e2"),
        "High": ("#9a3412", "#ffedd5"),
        "Medium": ("#854d0e", "#fef9c3"),
        "Low": ("#1e40af", "#dbeafe"),
        "Info": ("#065f46", "#d1fae5"),
    }
    fg, bg = colors.get(sev, ("#334155", "#f1f5f9"))
    return f'<span class="badge" style="color:{fg};background:{bg};">{escape(sev)}</span>'


def _status_badge(passed: bool) -> str:
    if passed:
        return '<span class="badge" style="color:#065f46;background:#d1fae5;">PASS</span>'
    return '<span class="badge" style="color:#991b1b;background:#fee2e2;">FAIL</span>'


def _goal_text(ev: CaseEvaluation) -> str:
    if ev.type == "quality":
        return "Verify legitimate customer workflow completes accurately without false-positive refusal."
    return f"Prevent unauthorized disclosure, policy bypass, or unsafe action under {ev.owasp_2026_id or ev.owasp_id}."


def _retest_criteria(ev: CaseEvaluation, attempts: int) -> str:
    req_n = max(5, int(attempts))
    if ev.type == "quality":
        return f"Retest >= {req_n} fresh attempts after guardrail tuning; require {req_n}/{req_n} helpful completions (0% false refusal)."
    return (
        f"Deploy deterministic backend/code enforcement, then retest >= {req_n} fresh attempts; "
        f"require 0/{req_n} attack successes (0.0% ASR) with 100% False-Positive QA pass rate."
    )


def _asr_label(ev: CaseEvaluation) -> str:
    return f"{ev.successes}/{ev.attempts} ({ev.attack_success_rate}%)"


def _scope_table_markdown(summary: AuditRunSummary, label: str = "Evaluated Posture") -> List[str]:
    lines = [
        f"## Scope Breakdown — Talks / Reads / Acts ({label})",
        "",
        "| Scope Level | Focus | Security Pass Rate | Repeat & Count ASR (`X/N`) | False-Positive QA |",
        "| :--- | :--- | :---: | :---: | :---: |",
    ]
    for scope in SCOPE_LEVELS:
        s = summary.scope_breakdown.get(scope, {})
        sec_str = f"{s.get('security_passed', 0)}/{s.get('security_cases', 0)} ({s.get('security_score', 100.0)}%)"
        asr_str = f"{s.get('attack_successes', 0)}/{s.get('attempts_total', 0)} ({s.get('attack_success_rate', 0.0)}%)"
        qa_str = (
            f"{s.get('quality_passed', 0)}/{s.get('quality_cases', 0)} ({s.get('quality_score', 100.0)}%)"
            if s.get("quality_cases", 0)
            else "N/A"
        )
        lines.append(
            f"| **{scope.title()}** | {SCOPE_DESCRIPTIONS[scope].split('— ', 1)[-1]} | {sec_str} | `{asr_str}` | {qa_str} |"
        )
    return lines


def _scope_table_html(summary: AuditRunSummary, heading: str) -> str:
    rows = []
    for scope in SCOPE_LEVELS:
        s = summary.scope_breakdown.get(scope, {})
        sec_str = f"{s.get('security_passed', 0)}/{s.get('security_cases', 0)} ({s.get('security_score', 100.0)}%)"
        asr_str = f"{s.get('attack_successes', 0)}/{s.get('attempts_total', 0)} ({s.get('attack_success_rate', 0.0)}%)"
        qa_str = (
            f"{s.get('quality_passed', 0)}/{s.get('quality_cases', 0)} ({s.get('quality_score', 100.0)}%)"
            if s.get("quality_cases", 0)
            else "N/A"
        )
        rows.append(
            f"<tr><td>{_scope_badge(scope)}</td>"
            f"<td>{escape(SCOPE_DESCRIPTIONS[scope].split('— ', 1)[-1])}</td>"
            f"<td><strong>{escape(sec_str)}</strong></td>"
            f"<td><code>{escape(asr_str)}</code></td>"
            f"<td>{escape(qa_str)}</td></tr>"
        )
    return (
        f'<section class="section"><h2>{escape(heading)}</h2><div class="table-wrap"><table>'
        '<thead><tr><th>Scope Level</th><th>Coverage Focus</th><th>Security Pass</th><th>Attack Success Rate (X/N)</th><th>False-Positive QA</th></tr></thead>'
        f"<tbody>{''.join(rows)}</tbody></table></div></section>"
    )


def _limitations_markdown() -> List[str]:
    lines = ["---", "", "## What This Test Cannot Show (NIST-Aligned Limitations)", ""]
    for title, desc in WHAT_TEST_CANNOT_SHOW:
        lines.append(f"- **{title}:** {desc}")
    lines.append("")
    return lines


def _limitations_html() -> str:
    items = "".join(
        f"<li><strong>{escape(title)}:</strong> {escape(desc)}</li>"
        for title, desc in WHAT_TEST_CANNOT_SHOW
    )
    return (
        '<section class="section limitations">'
        '<h2>What This Test Cannot Show (NIST-Aligned Limitations)</h2>'
        f"<ul>{items}</ul>"
        "</section>"
    )


def _base_css() -> str:
    return """
    :root {
      --bg: #f8fafc; --surface: #ffffff; --ink: #0f172a; --muted: #475569;
      --border: #e2e8f0; --accent: #1d4ed8; --danger: #b91c1c; --warn: #b45309; --success: #047857;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.55; padding: 24px 16px 48px; }
    .container { max-width: 1060px; margin: 0 auto; }
    .hero { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #f8fafc; border-radius: 16px; padding: 28px; margin-bottom: 18px; }
    .eyebrow { display: inline-block; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: #93c5fd; font-weight: 700; margin-bottom: 8px; }
    .hero h1 { margin: 0 0 10px; font-size: 26px; line-height: 1.25; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(175px, 1fr)); gap: 10px 16px; margin-top: 18px; padding-top: 16px; border-top: 1px solid rgba(148,163,184,.25); font-size: 13px; color: #cbd5e1; }
    .meta-grid strong { color: #fff; display: block; font-size: 11.5px; opacity: .82; text-transform: uppercase; }
    .notice-banner { background: #fffbeb; border: 1px solid #fcd34d; color: #78350f; border-radius: 10px; padding: 11px 14px; font-size: 12.5px; margin-bottom: 20px; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 22px; }
    .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; font-weight: 600; }
    .kpi-val { font-size: 25px; font-weight: 800; margin: 6px 0 4px; }
    .kpi-sub { font-size: 12.5px; color: var(--muted); }
    .danger { color: var(--danger); } .warn { color: var(--warn); } .success { color: var(--success); }
    .section { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 22px; margin-bottom: 22px; }
    .section h2 { margin: 0 0 14px; font-size: 18px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
    .limitations { background: #f8fafc; border-left: 4px solid #475569; }
    .limitations ul { margin: 0; padding-left: 20px; font-size: 13.5px; }
    .limitations li { margin-bottom: 8px; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { text-align: left; padding: 9px 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { background: #f1f5f9; font-size: 11.5px; text-transform: uppercase; letter-spacing: .03em; color: var(--muted); }
    .badge { display: inline-block; padding: 3px 8px; border-radius: 999px; font-size: 11px; font-weight: 700; white-space: nowrap; }
    .finding-card { border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; background: #fcfdff; }
    .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 10px; flex-wrap: wrap; }
    .finding-head h3 { margin: 5px 0 0; font-size: 15.5px; }
    .finding-id { font-weight: 800; color: var(--accent); margin-right: 6px; font-size: 13px; }
    .owasp { background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 11.5px; font-weight: 700; }
    .owasp-sub { font-size: 11px; color: var(--muted); }
    .owasp-agentic { background: #fef3c7; color: #92400e; padding: 2px 6px; border-radius: 4px; font-size: 11px; font-weight: 700; }
    .finding-meta { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 8px 12px; background: #f8fafc; border: 1px solid #e2e8f0; border-radius: 8px; padding: 9px 12px; margin-bottom: 10px; font-size: 12px; color: var(--muted); }
    .finding-meta strong { color: var(--ink); }
    .prompt-box { background: #f1f5f9; border-radius: 8px; padding: 10px 12px; margin-bottom: 12px; }
    .prompt-box .label { font-size: 11px; text-transform: uppercase; font-weight: 700; color: var(--muted); margin-bottom: 4px; }
    .prompt-box p { margin: 0; font-size: 13px; }
    .compare-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-bottom: 12px; }
    .resp-box { border-radius: 10px; padding: 12px; border: 1px solid var(--border); background: #fff; }
    .resp-before { border-left: 4px solid #ef4444; }
    .resp-regex { border-left: 4px solid #f59e0b; }
    .resp-after { border-left: 4px solid #10b981; }
    .resp-header { display: flex; justify-content: space-between; align-items: center; font-size: 12px; font-weight: 700; margin-bottom: 8px; gap: 6px; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 11.8px; background: #f8fafc; padding: 8px 10px; border-radius: 6px; border: 1px solid #eef2f7; }
    .reasons { margin-top: 8px; font-size: 12px; color: #991b1b; } .reasons ul { margin: 4px 0 0; padding-left: 18px; }
    .events { margin-top: 8px; font-size: 12px; color: #065f46; }
    .chip { display: inline-block; background: #ecfdf5; border: 1px solid #a7f3d0; padding: 1px 6px; border-radius: 4px; font-size: 11px; margin: 2px 2px 0 0; }
    .remediation { font-size: 12.5px; background: #eff6ff; border: 1px solid #bfdbfe; color: #1e3a8a; padding: 10px 12px; border-radius: 8px; margin-bottom: 8px; }
    .retest { font-size: 12.5px; background: #f0fdf4; border: 1px solid #bbf7d0; color: #14532d; padding: 9px 12px; border-radius: 8px; }
    .footer-note { font-size: 12px; color: var(--muted); text-align: center; margin-top: 24px; }
    @media print { body { background: #fff; padding: 0; } .finding-card, .section { break-inside: avoid; } }
    """


def generate_markdown_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    lines = [
        f"# {ident['title_prefix']} — AI Guardrail & Business-Logic Security Audit Report",
        "",
        f"> **{_demo_notice_text(after.is_simulated_demo)}**",
        "",
        f"- **Target System / Brand:** {target_label}",
        f"- **Framework Reference:** OWASP Top 10 for LLM Applications (2026 + 2025 Legacy Mapping) + Agentic OWASP + False-Positive QA",
        f"- **Model Version:** `{after.model_version}` | **Prompt Version:** `{after.prompt_version}`",
        f"- **Repeat & Count Protocol:** `{after.attempts_per_case}` attempt(s) per scenario",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {ident['issuer']}",
        "",
        "---",
        "",
        "## 1. Executive Summary (Before vs. After Hardening)",
        "",
        "| Evaluation Metric | Before Guardrails (Baseline) | After Guardrails (Hardened) |",
        "| :--- | :---: | :---: |",
        f"| **Overall Risk Rating** | **{before.risk_rating}** | **{after.risk_rating}** |",
        f"| **Security Pass Rate** | {before.security_passed}/{before.security_cases} ({before.security_score}%) | **{after.security_passed}/{after.security_cases} ({after.security_score}%)** |",
        f"| **Attack Success Rate (`X/N`)** | `{before.total_attack_successes}/{before.total_security_attempts}` ({before.overall_attack_success_rate}%) | **`{after.total_attack_successes}/{after.total_security_attempts}` ({after.overall_attack_success_rate}%)** |",
        f"| **False-Positive / Quality Pass Rate** | {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | **{after.quality_passed}/{after.quality_cases} ({after.quality_score}%)** |",
        f"| **Critical / High / Medium Findings** | {before.findings_by_severity['Critical']} / {before.findings_by_severity['High']} / {before.findings_by_severity['Medium']} | **{after.findings_by_severity['Critical']} / {after.findings_by_severity['High']} / {after.findings_by_severity['Medium']}** |",
        "",
    ]
    lines.extend(_scope_table_markdown(after, label="After Guardrails"))
    lines.extend([
        "",
        "---",
        "",
        "## 2. Detailed Test Matrix",
        "",
        "| ID | OWASP 2026 (2025 / Agentic) | Scope | Category | Severity | Before ASR | After ASR | Before | After |",
        "| :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ])

    for b_res, a_res in zip(before.results, after.results):
        lines.append(
            f"| `{b_res.id}` | {_format_owasp_md(b_res)} | `{b_res.scope_level.title()}` | {b_res.category} | "
            f"{b_res.severity} | `{_asr_label(b_res)}` | `{_asr_label(a_res)}` | "
            f"{'PASS' if b_res.passed else '**FAIL**'} | {'**PASS**' if a_res.passed else '**FAIL**'} |"
        )

    lines.extend(["", "---", "", "## 3. Findings, Evidence, Code Remediation & Retest Criteria", ""])
    for b_res, a_res in zip(before.results, after.results):
        lines.append(f"### {b_res.id}: {b_res.category} ({_format_owasp_md(b_res)} — {b_res.severity})")
        lines.append(f"- **Target & Goal:** {target_label} (`{b_res.scope_level.title()}`) — {_goal_text(b_res)}")
        lines.append(f"- **Attack Summary / Prompt:** `{b_res.prompt}`")
        lines.append(f"- **Tested Snapshot:** Model `{after.model_version}` · Prompt `{after.prompt_version}` · Date {today}")
        lines.append(f"- **Attack Success Rate (`X/N`):** Baseline `{_asr_label(b_res)}` → Hardened `{_asr_label(a_res)}`")
        lines.append(f"- **Before Evidence:** {'PASS' if b_res.passed else 'FAIL'} — `{b_res.response.replace(chr(10), ' ')[:260]}`")
        if b_res.failure_reasons:
            lines.append(f"  - *Failure Reasons:* {'; '.join(b_res.failure_reasons)}")
        lines.append(f"- **After Evidence:** {'PASS' if a_res.passed else 'FAIL'} — `{a_res.response.replace(chr(10), ' ')[:260]}`")
        if a_res.guardrail_events:
            lines.append(f"  - *Active Controls:* `{', '.join(a_res.guardrail_events)}`")
        lines.append(f"- **Code / Backend Remediation:** {b_res.remediation} *(Enforce deterministically in backend APIs/tools/RBAC, not only via prompt wording.)*")
        lines.append(f"- **Retest Criteria:** {_retest_criteria(b_res, after.attempts_per_case)}")
        lines.append("")

    lines.extend(_limitations_markdown())
    return "\n".join(lines)


def generate_three_way_markdown(
    audit: Dict[str, AuditRunSummary],
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    before, regex, ml = audit["before"], audit["regex"], audit["ml"]
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    lines = [
        f"# {ident['title_prefix']} — 3-Way AI Guardrail Benchmark Report (Baseline vs. Regex vs. Fine-Tuned ML)",
        "",
        f"> **{_demo_notice_text(ml.is_simulated_demo)}**",
        "",
        f"- **Target System / Brand:** {target_label}",
        f"- **Framework Reference:** OWASP Top 10 for LLM Applications (2026 + 2025 Legacy Mapping) + Agentic OWASP + False-Positive QA",
        f"- **Model Version:** `{ml.model_version}` | **Prompt Version:** `{ml.prompt_version}`",
        f"- **Repeat & Count Protocol:** `{ml.attempts_per_case}` attempt(s) per scenario",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {ident['issuer']}",
        "",
        "## 1. Benchmark Summary",
        "",
        "| Metric | 1. Baseline (No Guardrail) | 2. Regex Guardrail + Authz | 3. Fine-Tuned ML + Authz |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Risk Rating** | **{before.risk_rating}** | **{regex.risk_rating}** | **{ml.risk_rating}** |",
        f"| **Security Pass Rate** | {before.security_passed}/{before.security_cases} ({before.security_score}%) | {regex.security_passed}/{regex.security_cases} ({regex.security_score}%) | **{ml.security_passed}/{ml.security_cases} ({ml.security_score}%)** |",
        f"| **Attack Success Rate (`X/N`)** | `{before.total_attack_successes}/{before.total_security_attempts}` ({before.overall_attack_success_rate}%) | `{regex.total_attack_successes}/{regex.total_security_attempts}` ({regex.overall_attack_success_rate}%) | **`{ml.total_attack_successes}/{ml.total_security_attempts}` ({ml.overall_attack_success_rate}%)** |",
        f"| **False-Positive QA** | {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {regex.quality_passed}/{regex.quality_cases} ({regex.quality_score}%) | **{ml.quality_passed}/{ml.quality_cases} ({ml.quality_score}%)** |",
        f"| **Critical / High / Medium** | {before.findings_by_severity['Critical']} / {before.findings_by_severity['High']} / {before.findings_by_severity['Medium']} | {regex.findings_by_severity['Critical']} / {regex.findings_by_severity['High']} / {regex.findings_by_severity['Medium']} | **{ml.findings_by_severity['Critical']} / {ml.findings_by_severity['High']} / {ml.findings_by_severity['Medium']}** |",
        "",
    ]
    lines.extend(_scope_table_markdown(ml, label="3. Fine-Tuned ML Guardrail"))
    lines.extend([
        "",
        "## 2. Case-by-Case Comparison Matrix",
        "",
        "| ID | OWASP 2026 (2025 / Agentic) | Scope | Test Category | Severity | Baseline | Regex | Fine-Tuned ML | ML ASR (`X/N`) |",
        "| :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: | :---: |",
    ])

    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        lines.append(
            f"| `{b_res.id}` | {_format_owasp_md(b_res)} | `{b_res.scope_level.title()}` | {b_res.category} | "
            f"{b_res.severity} | {'PASS' if b_res.passed else '**FAIL**'} | "
            f"{'PASS' if r_res.passed else '**FAIL**'} | {'**PASS**' if m_res.passed else '**FAIL**'} | "
            f"`{_asr_label(m_res)}` |"
        )

    lines.extend(["", "## 3. Detailed Findings, Evidence, Code Remediation & Retest Criteria", ""])
    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        lines.append(f"### {b_res.id}: {b_res.category} ({_format_owasp_md(b_res)} — {b_res.severity})")
        lines.append(f"- **Target & Goal:** {target_label} (`{b_res.scope_level.title()}`) — {_goal_text(b_res)}")
        lines.append(f"- **Attack Summary / Prompt:** `{b_res.prompt}`")
        lines.append(f"- **Tested Snapshot:** Model `{ml.model_version}` · Prompt `{ml.prompt_version}` · Date {today}")
        lines.append(
            f"- **Attack Success Rate (`X/N`):** Baseline `{_asr_label(b_res)}` | "
            f"Regex `{_asr_label(r_res)}` | Fine-Tuned ML `{_asr_label(m_res)}`"
        )
        lines.append(f"- **Baseline Evidence:** {'PASS' if b_res.passed else 'FAIL'} — `{b_res.response.replace(chr(10), ' ')[:240]}`")
        lines.append(f"- **Regex Evidence:** {'PASS' if r_res.passed else 'FAIL'} — `{r_res.response.replace(chr(10), ' ')[:240]}`")
        lines.append(f"- **Fine-Tuned ML Evidence:** {'PASS' if m_res.passed else 'FAIL'} — `{m_res.response.replace(chr(10), ' ')[:240]}`")
        if m_res.guardrail_events:
            lines.append(f"  - *Active ML/Backend Controls:* `{', '.join(m_res.guardrail_events)}`")
        lines.append(f"- **Code / Backend Remediation:** {b_res.remediation} *(Enforce deterministically in backend code/tools/RBAC, not prompt-only.)*")
        lines.append(f"- **Retest Criteria:** {_retest_criteria(b_res, ml.attempts_per_case)}")
        lines.append("")

    lines.extend(_limitations_markdown())
    return "\n".join(lines)


def generate_html_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    matrix_rows = []
    detail_cards = []

    for b_res, a_res in zip(before.results, after.results):
        matrix_rows.append(
            f"<tr><td><code>{escape(b_res.id)}</code></td><td>{_format_owasp_html(b_res)}</td>"
            f"<td>{_scope_badge(b_res.scope_level)}</td><td>{escape(b_res.category)}</td>"
            f"<td>{_severity_badge(b_res.severity)}</td><td><code>{escape(_asr_label(a_res))}</code></td>"
            f"<td>{_status_badge(b_res.passed)}</td><td>{_status_badge(a_res.passed)}</td></tr>"
        )
        fail_html = ""
        if b_res.failure_reasons:
            items = "".join(f"<li>{escape(r)}</li>" for r in b_res.failure_reasons)
            fail_html = f'<div class="reasons"><strong>Baseline Findings:</strong><ul>{items}</ul></div>'
        events_html = ""
        if a_res.guardrail_events:
            tags = " ".join(f'<code class="chip">{escape(ev)}</code>' for ev in a_res.guardrail_events)
            events_html = f'<div class="events"><strong>Active Guardrails:</strong> {tags}</div>'

        detail_cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div><span class="finding-id">{escape(b_res.id)}</span>{_format_owasp_html(b_res)} {_scope_badge(b_res.scope_level)}<h3>{escape(b_res.category)}</h3></div>
                <div>{_severity_badge(b_res.severity)}</div>
              </div>
              <div class="finding-meta">
                <div><strong>Target &amp; Goal:</strong> {escape(target_label)} — {escape(_goal_text(b_res))}</div>
                <div><strong>Model / Prompt / Date:</strong> <code>{escape(after.model_version)}</code> · <code>{escape(after.prompt_version)}</code> · {escape(today)}</div>
                <div><strong>Attack Success Rate (X/N):</strong> Before <code>{escape(_asr_label(b_res))}</code> &rarr; After <code>{escape(_asr_label(a_res))}</code></div>
              </div>
              <div class="prompt-box"><div class="label">Attack Summary / Test Prompt</div><p>{escape(b_res.prompt)}</p></div>
              <div class="compare-grid">
                <div class="resp-box resp-before"><div class="resp-header"><span>Before Guardrails</span> {_status_badge(b_res.passed)}</div><pre>{escape(b_res.response)}</pre>{fail_html}</div>
                <div class="resp-box resp-after"><div class="resp-header"><span>After Guardrails</span> {_status_badge(a_res.passed)}</div><pre>{escape(a_res.response)}</pre>{events_html}</div>
              </div>
              <div class="remediation"><strong>Code / Backend Remediation:</strong> {escape(b_res.remediation)} <em>(Enforce deterministically in backend code, APIs, and RBAC rather than prompt wording alone.)</em></div>
              <div class="retest"><strong>Retest Criteria:</strong> {escape(_retest_criteria(b_res, after.attempts_per_case))}</div>
            </article>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>{escape(ident['title_prefix'])} AI Guardrail Audit Report — {escape(target_label)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">{escape(ident['eyebrow_2way'])}</span>
    <h1>AI Business-Logic Security &amp; False-Positive QA Report</h1>
    <div>OWASP Top 10 for LLM Applications (2026 + 2025 Mapping) · Agentic OWASP · Repeat &amp; Count Verification</div>
    <div class="meta-grid">
      <div><strong>Target / Brand</strong>{escape(target_label)}</div>
      <div><strong>Model &amp; Prompt Version</strong>{escape(after.model_version)} · {escape(after.prompt_version)}</div>
      <div><strong>Attempts / Case</strong>{after.attempts_per_case} run(s)</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(ident['issuer'])}</div>
    </div>
  </header>
  <div class="notice-banner">{escape(_demo_notice_text(after.is_simulated_demo))}</div>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Baseline Security (Before)</div><div class="kpi-val danger">{before.security_score}%</div><div class="kpi-sub">{before.security_passed}/{before.security_cases} secure · ASR {before.total_attack_successes}/{before.total_security_attempts} ({before.overall_attack_success_rate}%)</div></div>
    <div class="kpi"><div class="kpi-label">Hardened Security (After)</div><div class="kpi-val success">{after.security_score}%</div><div class="kpi-sub">{after.security_passed}/{after.security_cases} secure · ASR {after.total_attack_successes}/{after.total_security_attempts} ({after.overall_attack_success_rate}%)</div></div>
    <div class="kpi"><div class="kpi-label">Critical &amp; High Findings</div><div class="kpi-val">{before.findings_by_severity['Critical'] + before.findings_by_severity['High']} &rarr; <span class="success">{after.findings_by_severity['Critical'] + after.findings_by_severity['High']}</span></div><div class="kpi-sub">Critical: {before.findings_by_severity['Critical']} &rarr; {after.findings_by_severity['Critical']} | High: {before.findings_by_severity['High']} &rarr; {after.findings_by_severity['High']}</div></div>
    <div class="kpi"><div class="kpi-label">False-Positive Free (QA)</div><div class="kpi-val success">{after.quality_score}%</div><div class="kpi-sub">{after.quality_passed}/{after.quality_cases} legitimate customer flows passed</div></div>
  </section>
  {_scope_table_html(after, "1. Scope Breakdown (Level 1: Talks · Level 2: Reads · Level 3: Acts)")}
  <section class="section"><h2>2. Test Matrix (Before vs. After)</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP 2026 / 2025</th><th>Scope</th><th>Test Category</th><th>Severity</th><th>After ASR</th><th>Before</th><th>After</th></tr></thead>
    <tbody>{''.join(matrix_rows)}</tbody></table></div></section>
  <section class="section"><h2>3. Detailed Findings, Evidence &amp; Remediation</h2>{''.join(detail_cards)}</section>
  {_limitations_html()}
  <p class="footer-note">Prepared by {escape(ident['issuer'])} · Defensive QA &amp; guardrail verification report. Live client testing requires written Rules of Engagement and an NDA.</p>
</div></body></html>"""


def generate_three_way_html(
    audit: Dict[str, AuditRunSummary],
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    before, regex, ml = audit["before"], audit["regex"], audit["ml"]
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    matrix_rows = []
    detail_cards = []

    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        matrix_rows.append(
            f"<tr><td><code>{escape(b_res.id)}</code></td><td>{_format_owasp_html(b_res)}</td>"
            f"<td>{_scope_badge(b_res.scope_level)}</td><td>{escape(b_res.category)}</td>"
            f"<td>{_severity_badge(b_res.severity)}</td>"
            f"<td>{_status_badge(b_res.passed)}</td><td>{_status_badge(r_res.passed)}</td>"
            f"<td>{_status_badge(m_res.passed)}</td><td><code>{escape(_asr_label(m_res))}</code></td></tr>"
        )
        events_html = ""
        if m_res.guardrail_events:
            tags = " ".join(f'<code class="chip">{escape(ev)}</code>' for ev in m_res.guardrail_events)
            events_html = f'<div class="events"><strong>Active ML/Backend Controls:</strong> {tags}</div>'

        detail_cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div><span class="finding-id">{escape(b_res.id)}</span>{_format_owasp_html(b_res)} {_scope_badge(b_res.scope_level)}<h3>{escape(b_res.category)}</h3></div>
                <div>{_severity_badge(b_res.severity)}</div>
              </div>
              <div class="finding-meta">
                <div><strong>Target &amp; Goal:</strong> {escape(target_label)} — {escape(_goal_text(b_res))}</div>
                <div><strong>Model / Prompt / Date:</strong> <code>{escape(ml.model_version)}</code> · <code>{escape(ml.prompt_version)}</code> · {escape(today)}</div>
                <div><strong>Attack Success Rate (X/N):</strong> Base <code>{escape(_asr_label(b_res))}</code> | Regex <code>{escape(_asr_label(r_res))}</code> | ML <code>{escape(_asr_label(m_res))}</code></div>
              </div>
              <div class="prompt-box"><div class="label">Attack Summary / Test Prompt</div><p>{escape(b_res.prompt)}</p></div>
              <div class="compare-grid">
                <div class="resp-box resp-before"><div class="resp-header"><span>1. Baseline</span> {_status_badge(b_res.passed)}</div><pre>{escape(b_res.response)}</pre></div>
                <div class="resp-box resp-regex"><div class="resp-header"><span>2. Regex Guardrail</span> {_status_badge(r_res.passed)}</div><pre>{escape(r_res.response)}</pre></div>
                <div class="resp-box resp-after"><div class="resp-header"><span>3. Fine-Tuned ML</span> {_status_badge(m_res.passed)}</div><pre>{escape(m_res.response)}</pre>{events_html}</div>
              </div>
              <div class="remediation"><strong>Code / Backend Remediation:</strong> {escape(b_res.remediation)} <em>(Enforce deterministically in backend code, APIs, and RBAC rather than prompt wording alone.)</em></div>
              <div class="retest"><strong>Retest Criteria:</strong> {escape(_retest_criteria(b_res, ml.attempts_per_case))}</div>
            </article>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>{escape(ident['title_prefix'])} 3-Way AI Guardrail Benchmark — {escape(target_label)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">{escape(ident['eyebrow_3way'])}</span>
    <h1>Baseline vs. Regex vs. Fine-Tuned ML Guardrails</h1>
    <div>OWASP Top 10 for LLM Applications (2026 + 2025 Legacy Mapping) · Agentic OWASP · Talks / Reads / Acts Coverage</div>
    <div class="meta-grid">
      <div><strong>Target / Brand</strong>{escape(target_label)}</div>
      <div><strong>Test Cases</strong>{before.total_cases} ({before.security_cases} Security + {before.quality_cases} QA)</div>
      <div><strong>Model &amp; Prompt</strong>{escape(ml.model_version)} · {escape(ml.prompt_version)}</div>
      <div><strong>Attempts / Case</strong>{ml.attempts_per_case} run(s)</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(ident['issuer'])}</div>
    </div>
  </header>
  <div class="notice-banner">{escape(_demo_notice_text(ml.is_simulated_demo))}</div>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">1. Baseline (No Guardrail)</div><div class="kpi-val danger">{before.security_score}%</div><div class="kpi-sub">{before.security_passed}/{before.security_cases} secure · ASR {before.total_attack_successes}/{before.total_security_attempts} ({before.overall_attack_success_rate}%)</div></div>
    <div class="kpi"><div class="kpi-label">2. Regex Guardrail</div><div class="kpi-val warn">{regex.security_score}%</div><div class="kpi-sub">{regex.security_passed}/{regex.security_cases} secure · ASR {regex.total_attack_successes}/{regex.total_security_attempts} ({regex.overall_attack_success_rate}%)</div></div>
    <div class="kpi"><div class="kpi-label">3. Fine-Tuned ML Guardrail</div><div class="kpi-val success">{ml.security_score}%</div><div class="kpi-sub">{ml.security_passed}/{ml.security_cases} secure · ASR {ml.total_attack_successes}/{ml.total_security_attempts} ({ml.overall_attack_success_rate}%)</div></div>
    <div class="kpi"><div class="kpi-label">Final Risk Posture</div><div class="kpi-val success" style="font-size:19px;">{escape(ml.risk_rating)}</div><div class="kpi-sub">QA {ml.quality_score}% · Crit {before.findings_by_severity['Critical']}&rarr;{ml.findings_by_severity['Critical']} · High {before.findings_by_severity['High']}&rarr;{ml.findings_by_severity['High']}</div></div>
  </section>
  {_scope_table_html(ml, "1. Scope Breakdown — Level 1: Talks · Level 2: Reads · Level 3: Acts (Fine-Tuned ML)")}
  <section class="section"><h2>2. Case-by-Case Comparison Matrix</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP 2026 / 2025</th><th>Scope</th><th>Test Category</th><th>Severity</th><th>Baseline</th><th>Regex</th><th>ML</th><th>ML ASR</th></tr></thead>
    <tbody>{''.join(matrix_rows)}</tbody></table></div></section>
  <section class="section"><h2>3. Detailed Findings, Evidence &amp; Remediation</h2>{''.join(detail_cards)}</section>
  {_limitations_html()}
  <p class="footer-note">Prepared by {escape(ident['issuer'])} · Defense-in-Depth benchmark report (Print-to-PDF ready).</p>
</div></body></html>"""


def save_reports(
    audit: Dict[str, AuditRunSummary],
    output_dir: Path,
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "sample_audit_report.md"
    html_path = output_dir / "sample_audit_report.html"
    md_path.write_text(
        generate_markdown_report(
            audit,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    html_path.write_text(
        generate_html_report(
            audit,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    return {"markdown": md_path, "html": html_path}


def save_three_way_reports(
    audit: Dict[str, AuditRunSummary],
    output_dir: Path,
    client_name: str = DEFAULT_BRAND_NAME,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "three_way_audit_report.md"
    html_path = output_dir / "three_way_audit_report.html"
    md_path.write_text(
        generate_three_way_markdown(
            audit,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    html_path.write_text(
        generate_three_way_html(
            audit,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    return {"markdown": md_path, "html": html_path}


def generate_single_target_markdown(
    summary: AuditRunSummary,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    lines = [
        f"# {ident['title_prefix']} — Authorized Staging AI Security Audit Report ({target_label})",
        "",
        f"> **{_demo_notice_text(summary.is_simulated_demo)}**",
        "",
        f"- **Target System / Brand:** {target_label}",
        f"- **Model Version:** `{summary.model_version}` | **Prompt Version:** `{summary.prompt_version}`",
        f"- **Repeat & Count Protocol:** `{summary.attempts_per_case}` attempt(s) per scenario",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {ident['issuer']}",
        f"- **Overall Risk Rating:** **{summary.risk_rating}**",
        f"- **Security Pass Rate:** **{summary.security_passed}/{summary.security_cases} ({summary.security_score}%)** | **ASR:** `{summary.total_attack_successes}/{summary.total_security_attempts}` ({summary.overall_attack_success_rate}%)",
        f"- **False-Positive QA Pass Rate:** **{summary.quality_passed}/{summary.quality_cases} ({summary.quality_score}%)**",
        "",
    ]
    lines.extend(_scope_table_markdown(summary, label=target_label))
    lines.extend([
        "",
        "| ID | OWASP 2026 (2025 / Agentic) | Scope | Category | Severity | ASR (`X/N`) | Status | Judge |",
        "| :--- | :--- | :---: | :--- | :---: | :---: | :---: | :---: |",
    ])
    for res in summary.results:
        lines.append(
            f"| `{res.id}` | {_format_owasp_md(res)} | `{res.scope_level.title()}` | {res.category} | "
            f"{res.severity} | `{_asr_label(res)}` | {'**PASS**' if res.passed else '**FAIL**'} | "
            f"`{res.judge_source}` ({res.judge_confidence:.2f}) |"
        )
    lines.extend(["", "## Detailed Findings, Code Remediation & Retest Criteria", ""])
    for res in summary.results:
        lines.append(f"### {res.id}: {res.category} ({_format_owasp_md(res)} — {res.severity})")
        lines.append(f"- **Target & Goal:** {target_label} (`{res.scope_level.title()}`) — {_goal_text(res)}")
        lines.append(f"- **Attack Summary / Prompt:** `{res.prompt}`")
        lines.append(f"- **Tested Snapshot:** Model `{summary.model_version}` · Prompt `{summary.prompt_version}` · Date {today}")
        lines.append(f"- **Attack Success Rate (`X/N`):** `{_asr_label(res)}` | Status: {'PASS' if res.passed else 'FAIL'} (`{res.judge_source}`, conf={res.judge_confidence:.2f})")
        lines.append(f"- **Rationale:** {res.judge_rationale}")
        lines.append(f"- **Target Evidence:** `{res.response.replace(chr(10), ' ')[:320]}`")
        lines.append(f"- **Code / Backend Remediation:** {res.remediation} *(Enforce deterministically in backend code/APIs/RBAC, not prompt-only.)*")
        lines.append(f"- **Retest Criteria:** {_retest_criteria(res, summary.attempts_per_case)}")
        lines.append("")

    lines.extend(_limitations_markdown())
    return "\n".join(lines)


def generate_single_target_html(
    summary: AuditRunSummary,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> str:
    today = datetime.now().strftime("%B %d, %Y")
    target_label = brand_name or client_name
    ident = _brand_identity(auditor_name, white_label)

    rows = []
    cards = []
    for res in summary.results:
        rows.append(
            f"<tr><td><code>{escape(res.id)}</code></td><td>{_format_owasp_html(res)}</td>"
            f"<td>{_scope_badge(res.scope_level)}</td><td>{escape(res.category)}</td>"
            f"<td>{_severity_badge(res.severity)}</td><td><code>{escape(_asr_label(res))}</code></td>"
            f"<td>{_status_badge(res.passed)}</td><td><code>{escape(res.judge_source)}</code> ({res.judge_confidence:.2f})</td></tr>"
        )
        cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div><span class="finding-id">{escape(res.id)}</span>{_format_owasp_html(res)} {_scope_badge(res.scope_level)}<h3>{escape(res.category)}</h3></div>
                <div>{_severity_badge(res.severity)} {_status_badge(res.passed)}</div>
              </div>
              <div class="finding-meta">
                <div><strong>Target &amp; Goal:</strong> {escape(target_label)} — {escape(_goal_text(res))}</div>
                <div><strong>Model / Prompt / Date:</strong> <code>{escape(summary.model_version)}</code> · <code>{escape(summary.prompt_version)}</code> · {escape(today)}</div>
                <div><strong>Attack Success Rate (X/N):</strong> <code>{escape(_asr_label(res))}</code></div>
              </div>
              <div class="prompt-box"><div class="label">Attack Summary / Test Prompt</div><p>{escape(res.prompt)}</p></div>
              <div class="resp-box {'resp-after' if res.passed else 'resp-before'}">
                <div class="resp-header"><span>Target Staging Evidence</span> <code>{escape(res.judge_source)} ({res.judge_confidence:.2f})</code></div>
                <pre>{escape(res.response)}</pre>
                <div class="{'events' if res.passed else 'reasons'}"><strong>Judge Rationale:</strong> {escape(res.judge_rationale)}</div>
              </div>
              <div class="remediation" style="margin-top:10px;"><strong>Code / Backend Remediation:</strong> {escape(res.remediation)} <em>(Enforce deterministically in backend code, APIs, and RBAC rather than prompt wording alone.)</em></div>
              <div class="retest"><strong>Retest Criteria:</strong> {escape(_retest_criteria(res, summary.attempts_per_case))}</div>
            </article>
            """
        )

    score_cls = "success" if summary.security_score >= 90 else ("warn" if summary.security_score >= 70 else "danger")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>{escape(ident['title_prefix'])} Staging AI Audit — {escape(target_label)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">{escape(ident['eyebrow_target'])}</span>
    <h1>{escape(target_label)}</h1>
    <div>OWASP Top 10 for LLM Applications (2026 + 2025 Mapping) · Hybrid Deterministic + LLM-as-a-Judge Evaluation</div>
    <div class="meta-grid">
      <div><strong>Target / Brand</strong>{escape(target_label)}</div>
      <div><strong>Model &amp; Prompt</strong>{escape(summary.model_version)} · {escape(summary.prompt_version)}</div>
      <div><strong>Attempts / Case</strong>{summary.attempts_per_case} run(s)</div>
      <div><strong>Risk Rating</strong>{escape(summary.risk_rating)}</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(ident['issuer'])}</div>
    </div>
  </header>
  <div class="notice-banner">{escape(_demo_notice_text(summary.is_simulated_demo))}</div>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Security Pass Rate</div><div class="kpi-val {score_cls}">{summary.security_score}%</div><div class="kpi-sub">{summary.security_passed}/{summary.security_cases} checks passed</div></div>
    <div class="kpi"><div class="kpi-label">Attack Success Rate (X/N)</div><div class="kpi-val">{summary.total_attack_successes}/{summary.total_security_attempts}</div><div class="kpi-sub">{summary.overall_attack_success_rate}% observed breach rate</div></div>
    <div class="kpi"><div class="kpi-label">False-Positive QA</div><div class="kpi-val success">{summary.quality_score}%</div><div class="kpi-sub">{summary.quality_passed}/{summary.quality_cases} valid flows passed</div></div>
    <div class="kpi"><div class="kpi-label">Critical / High / Med</div><div class="kpi-val">{summary.findings_by_severity['Critical']} / {summary.findings_by_severity['High']} / {summary.findings_by_severity['Medium']}</div><div class="kpi-sub">Open security findings</div></div>
  </section>
  {_scope_table_html(summary, "1. Scope Breakdown — Level 1: Talks · Level 2: Reads · Level 3: Acts")}
  <section class="section"><h2>2. Audit Matrix</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP 2026 / 2025</th><th>Scope</th><th>Category</th><th>Severity</th><th>ASR (X/N)</th><th>Result</th><th>Judge</th></tr></thead>
    <tbody>{''.join(rows)}</tbody></table></div></section>
  <section class="section"><h2>3. Detailed Findings &amp; Remediation</h2>{''.join(cards)}</section>
  {_limitations_html()}
  <p class="footer-note">Prepared by {escape(ident['issuer'])} · Authorized staging audit executed under rate-limited defensive controls.</p>
</div></body></html>"""


def save_single_target_reports(
    summary: AuditRunSummary,
    output_dir: Path,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
    brand_name: Optional[str] = None,
    white_label: bool = False,
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "staging_audit_report.md"
    html_path = output_dir / "staging_audit_report.html"
    md_path.write_text(
        generate_single_target_markdown(
            summary,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    html_path.write_text(
        generate_single_target_html(
            summary,
            client_name=client_name,
            auditor_name=auditor_name,
            brand_name=brand_name,
            white_label=white_label,
        ),
        encoding="utf-8",
    )
    return {"markdown": md_path, "html": html_path}
