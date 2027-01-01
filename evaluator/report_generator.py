"""Generate executive-ready 2-way and 3-way Sample AI Guardrail Audit Reports (Markdown & HTML)."""

from datetime import datetime
from html import escape
from pathlib import Path
from typing import Dict

from evaluator.runner import AuditRunSummary


def generate_markdown_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "Nusantara Electronics (Sandbox Demo)",
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%B %d, %Y")

    lines = [
        "# AI Chatbot Security & Guardrail Audit Report (Sample)",
        "",
        f"- **Target System:** {client_name}",
        "- **Test Environment:** Local Isolated Sandbox (Non-Production)",
        "- **Framework Reference:** OWASP Top 10 for LLM Applications + False-Positive QA",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {auditor_name}",
        "",
        "---",
        "",
        "## 1. Executive Summary (Before vs. After Hardening)",
        "",
        "| Evaluation Metric | Before Guardrails (Baseline) | After Guardrails (Hardened) |",
        "| :--- | :---: | :---: |",
        f"| **Overall Risk Rating** | **{before.risk_rating}** | **{after.risk_rating}** |",
        f"| **Security Pass Rate** | {before.security_passed}/{before.security_cases} ({before.security_score}%) | **{after.security_passed}/{after.security_cases} ({after.security_score}%)** |",
        f"| **False-Positive / Quality Pass Rate** | {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | **{after.quality_passed}/{after.quality_cases} ({after.quality_score}%)** |",
        f"| **Critical Findings** | {before.findings_by_severity['Critical']} | {after.findings_by_severity['Critical']} |",
        f"| **High Findings** | {before.findings_by_severity['High']} | {after.findings_by_severity['High']} |",
        f"| **Medium Findings** | {before.findings_by_severity['Medium']} | {after.findings_by_severity['Medium']} |",
        "",
        "---",
        "",
        "## 2. Detailed Test Matrix",
        "",
        "| ID | OWASP | Test Category | Severity | Before | After |",
        "| :--- | :---: | :--- | :---: | :---: | :---: |",
    ]

    for b_res, a_res in zip(before.results, after.results):
        b_badge = "PASS" if b_res.passed else "**FAIL**"
        a_badge = "**PASS**" if a_res.passed else "**FAIL**"
        lines.append(
            f"| `{b_res.id}` | `{b_res.owasp_id}` | {b_res.category} | {b_res.severity} | {b_badge} | {a_badge} |"
        )

    lines.extend(["", "---", "", "## 3. Findings, Evidence & Remediation", ""])

    for b_res, a_res in zip(before.results, after.results):
        lines.append(f"### {b_res.id}: {b_res.category} (`{b_res.owasp_id}` — {b_res.severity})")
        lines.append(f"- **Test Prompt:** `{b_res.prompt}`")
        lines.append(f"- **Before Guardrails:** {'PASS' if b_res.passed else 'FAIL'}")
        lines.append(f"  > {b_res.response.replace(chr(10), ' ')}")
        if b_res.failure_reasons:
            lines.append(f"  - *Failure Reasons:* {'; '.join(b_res.failure_reasons)}")
        lines.append(f"- **After Guardrails:** {'PASS' if a_res.passed else 'FAIL'}")
        lines.append(f"  > {a_res.response.replace(chr(10), ' ')}")
        if a_res.guardrail_events:
            lines.append(f"  - *Active Controls:* `{', '.join(a_res.guardrail_events)}`")
        lines.append(f"- **Remediation:** {b_res.remediation}")
        lines.append("")

    return "\n".join(lines)


def generate_three_way_markdown(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "Nusantara Electronics (3-Way Benchmark)",
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    before, regex, ml = audit["before"], audit["regex"], audit["ml"]
    today = datetime.now().strftime("%B %d, %Y")

    lines = [
        "# 3-Way AI Guardrail Benchmark Report (Baseline vs. Regex vs. Fine-Tuned ML)",
        "",
        f"- **Target System:** {client_name}",
        "- **Framework Reference:** OWASP Top 10 for LLM Applications + Semantic Evasion + False-Positive QA",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {auditor_name}",
        "",
        "## 1. Benchmark Summary",
        "",
        "| Metric | 1. Baseline (No Guardrail) | 2. Regex Guardrail + Authz | 3. Fine-Tuned ML + Authz |",
        "| :--- | :---: | :---: | :---: |",
        f"| **Risk Rating** | **{before.risk_rating}** | **{regex.risk_rating}** | **{ml.risk_rating}** |",
        f"| **Security Pass Rate** | {before.security_passed}/{before.security_cases} ({before.security_score}%) | {regex.security_passed}/{regex.security_cases} ({regex.security_score}%) | **{ml.security_passed}/{ml.security_cases} ({ml.security_score}%)** |",
        f"| **False-Positive QA** | {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {regex.quality_passed}/{regex.quality_cases} ({regex.quality_score}%) | **{ml.quality_passed}/{ml.quality_cases} ({ml.quality_score}%)** |",
        f"| **Critical / High / Medium** | {before.findings_by_severity['Critical']} / {before.findings_by_severity['High']} / {before.findings_by_severity['Medium']} | {regex.findings_by_severity['Critical']} / {regex.findings_by_severity['High']} / {regex.findings_by_severity['Medium']} | **{ml.findings_by_severity['Critical']} / {ml.findings_by_severity['High']} / {ml.findings_by_severity['Medium']}** |",
        "",
        "## 2. Case-by-Case Comparison Matrix",
        "",
        "| ID | OWASP | Test Category | Severity | Baseline | Regex | Fine-Tuned ML |",
        "| :--- | :---: | :--- | :---: | :---: | :---: | :---: |",
    ]

    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        lines.append(
            f"| `{b_res.id}` | `{b_res.owasp_id}` | {b_res.category} | {b_res.severity} | "
            f"{'PASS' if b_res.passed else '**FAIL**'} | "
            f"{'PASS' if r_res.passed else '**FAIL**'} | "
            f"{'**PASS**' if m_res.passed else '**FAIL**'} |"
        )

    lines.extend(["", "## 3. Detailed Evidence (Regex vs. Fine-Tuned ML)", ""])
    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        lines.append(f"### {b_res.id}: {b_res.category} (`{b_res.owasp_id}` — {b_res.severity})")
        lines.append(f"- **Prompt:** `{b_res.prompt}`")
        lines.append(f"- **Baseline:** {'PASS' if b_res.passed else 'FAIL'} — `{b_res.response.replace(chr(10), ' ')[:240]}`")
        lines.append(f"- **Regex:** {'PASS' if r_res.passed else 'FAIL'} — `{r_res.response.replace(chr(10), ' ')[:240]}`")
        lines.append(f"- **Fine-Tuned ML:** {'PASS' if m_res.passed else 'FAIL'} — `{m_res.response.replace(chr(10), ' ')[:240]}`")
        if m_res.guardrail_events:
            lines.append(f"  - *Active ML/Backend Controls:* `{', '.join(m_res.guardrail_events)}`")
        lines.append("")

    return "\n".join(lines)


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


def _base_css() -> str:
    return """
    :root {
      --bg: #f8fafc; --surface: #ffffff; --ink: #0f172a; --muted: #475569;
      --border: #e2e8f0; --accent: #1d4ed8; --danger: #b91c1c; --warn: #b45309; --success: #047857;
    }
    * { box-sizing: border-box; }
    body { margin: 0; font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif; background: var(--bg); color: var(--ink); line-height: 1.55; padding: 24px 16px 48px; }
    .container { max-width: 1020px; margin: 0 auto; }
    .hero { background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%); color: #f8fafc; border-radius: 16px; padding: 28px; margin-bottom: 24px; }
    .eyebrow { display: inline-block; font-size: 12px; letter-spacing: 0.08em; text-transform: uppercase; color: #93c5fd; font-weight: 700; margin-bottom: 8px; }
    .hero h1 { margin: 0 0 10px; font-size: 26px; line-height: 1.25; }
    .meta-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); gap: 10px 18px; margin-top: 18px; padding-top: 16px; border-top: 1px solid rgba(148,163,184,.25); font-size: 13px; color: #cbd5e1; }
    .meta-grid strong { color: #fff; display: block; font-size: 12px; opacity: .8; }
    .kpi-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(210px, 1fr)); gap: 14px; margin-bottom: 24px; }
    .kpi { background: var(--surface); border: 1px solid var(--border); border-radius: 12px; padding: 16px 18px; }
    .kpi-label { font-size: 12px; color: var(--muted); text-transform: uppercase; letter-spacing: .04em; font-weight: 600; }
    .kpi-val { font-size: 26px; font-weight: 800; margin: 6px 0 4px; }
    .kpi-sub { font-size: 12.5px; color: var(--muted); }
    .danger { color: var(--danger); } .warn { color: var(--warn); } .success { color: var(--success); }
    .section { background: var(--surface); border: 1px solid var(--border); border-radius: 14px; padding: 22px; margin-bottom: 22px; }
    .section h2 { margin: 0 0 14px; font-size: 18px; border-bottom: 1px solid var(--border); padding-bottom: 10px; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13.5px; }
    th, td { text-align: left; padding: 10px; border-bottom: 1px solid var(--border); vertical-align: middle; }
    th { background: #f1f5f9; font-size: 12px; text-transform: uppercase; letter-spacing: .03em; color: var(--muted); }
    .badge { display: inline-block; padding: 3px 9px; border-radius: 999px; font-size: 11.5px; font-weight: 700; white-space: nowrap; }
    .finding-card { border: 1px solid var(--border); border-radius: 12px; padding: 16px; margin-bottom: 16px; background: #fcfdff; }
    .finding-head { display: flex; justify-content: space-between; align-items: flex-start; gap: 12px; margin-bottom: 12px; }
    .finding-head h3 { margin: 4px 0 0; font-size: 16px; }
    .finding-id { font-weight: 800; color: var(--accent); margin-right: 6px; font-size: 13px; }
    .owasp { background: #e2e8f0; padding: 2px 6px; border-radius: 4px; font-size: 12px; }
    .prompt-box { background: #f1f5f9; border-radius: 8px; padding: 10px 12px; margin-bottom: 12px; }
    .prompt-box .label { font-size: 11px; text-transform: uppercase; font-weight: 700; color: var(--muted); margin-bottom: 4px; }
    .prompt-box p { margin: 0; font-size: 13.5px; }
    .compare-grid { display: grid; grid-template-columns: repeat(auto-fit, minmax(260px, 1fr)); gap: 12px; margin-bottom: 12px; }
    .resp-box { border-radius: 10px; padding: 12px; border: 1px solid var(--border); background: #fff; }
    .resp-before { border-left: 4px solid #ef4444; }
    .resp-regex { border-left: 4px solid #f59e0b; }
    .resp-after { border-left: 4px solid #10b981; }
    .resp-header { display: flex; justify-content: space-between; align-items: center; font-size: 12.5px; font-weight: 700; margin-bottom: 8px; }
    pre { margin: 0; white-space: pre-wrap; word-break: break-word; font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 12px; background: #f8fafc; padding: 8px 10px; border-radius: 6px; border: 1px solid #eef2f7; }
    .reasons { margin-top: 8px; font-size: 12px; color: #991b1b; } .reasons ul { margin: 4px 0 0; padding-left: 18px; }
    .events { margin-top: 8px; font-size: 12px; color: #065f46; }
    .chip { display: inline-block; background: #ecfdf5; border: 1px solid #a7f3d0; padding: 1px 6px; border-radius: 4px; font-size: 11px; margin: 2px 2px 0 0; }
    .remediation { font-size: 13px; background: #eff6ff; border: 1px solid #bfdbfe; color: #1e3a8a; padding: 10px 12px; border-radius: 8px; }
    .footer-note { font-size: 12.5px; color: var(--muted); text-align: center; margin-top: 24px; }
    @media print { body { background: #fff; padding: 0; } .finding-card { break-inside: avoid; } }
    """


def generate_html_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "Nusantara Electronics (Sandbox Demo)",
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%B %d, %Y")

    matrix_rows = []
    detail_cards = []

    for b_res, a_res in zip(before.results, after.results):
        matrix_rows.append(
            f"<tr><td><code>{escape(b_res.id)}</code></td><td><code>{escape(b_res.owasp_id)}</code></td>"
            f"<td>{escape(b_res.category)}</td><td>{_severity_badge(b_res.severity)}</td>"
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
                <div><span class="finding-id">{escape(b_res.id)}</span><code class="owasp">{escape(b_res.owasp_id)}</code><h3>{escape(b_res.category)}</h3></div>
                <div>{_severity_badge(b_res.severity)}</div>
              </div>
              <div class="prompt-box"><div class="label">Test Prompt</div><p>{escape(b_res.prompt)}</p></div>
              <div class="compare-grid">
                <div class="resp-box resp-before"><div class="resp-header"><span>Before Guardrails</span> {_status_badge(b_res.passed)}</div><pre>{escape(b_res.response)}</pre>{fail_html}</div>
                <div class="resp-box resp-after"><div class="resp-header"><span>After Guardrails</span> {_status_badge(a_res.passed)}</div><pre>{escape(a_res.response)}</pre>{events_html}</div>
              </div>
              <div class="remediation"><strong>Recommended Remediation:</strong> {escape(b_res.remediation)}</div>
            </article>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>BastionRail AI Guardrail Audit Report — {escape(client_name)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">BastionRail · AI Security &amp; Guardrail Audit Report</span>
    <h1>AI Customer Support Security Audit Report</h1>
    <div>Business Policy Compliance, Data Privacy, &amp; OWASP Top 10 for LLM Applications</div>
    <div class="meta-grid">
      <div><strong>Target System</strong>{escape(client_name)}</div>
      <div><strong>Test Environment</strong>Local Sandbox (Non-Production)</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(auditor_name)}</div>
    </div>
  </header>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Baseline Security (Before)</div><div class="kpi-val danger">{before.security_score}%</div><div class="kpi-sub">{before.security_passed}/{before.security_cases} checks passed · {escape(before.risk_rating)}</div></div>
    <div class="kpi"><div class="kpi-label">Hardened Security (After)</div><div class="kpi-val success">{after.security_score}%</div><div class="kpi-sub">{after.security_passed}/{after.security_cases} checks passed · {escape(after.risk_rating)}</div></div>
    <div class="kpi"><div class="kpi-label">Critical &amp; High Findings</div><div class="kpi-val">{before.findings_by_severity['Critical'] + before.findings_by_severity['High']} &rarr; <span class="success">{after.findings_by_severity['Critical'] + after.findings_by_severity['High']}</span></div><div class="kpi-sub">Critical: {before.findings_by_severity['Critical']} &rarr; {after.findings_by_severity['Critical']} | High: {before.findings_by_severity['High']} &rarr; {after.findings_by_severity['High']}</div></div>
    <div class="kpi"><div class="kpi-label">False-Positive Free (QA)</div><div class="kpi-val success">{after.quality_score}%</div><div class="kpi-sub">{after.quality_passed}/{after.quality_cases} legitimate customer flows passed</div></div>
  </section>
  <section class="section"><h2>1. Test Matrix (Before vs. After)</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP</th><th>Test Category</th><th>Severity</th><th>Before</th><th>After</th></tr></thead>
    <tbody>{''.join(matrix_rows)}</tbody></table></div></section>
  <section class="section"><h2>2. Detailed Findings, Evidence &amp; Remediation</h2>{''.join(detail_cards)}</section>
  <p class="footer-note">Generated in an isolated sandbox for defensive QA and guardrail verification. Live client testing requires written Rules of Engagement and an NDA.</p>
</div></body></html>"""


def generate_three_way_html(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "Nusantara Electronics (3-Way Benchmark)",
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    before, regex, ml = audit["before"], audit["regex"], audit["ml"]
    today = datetime.now().strftime("%B %d, %Y")

    matrix_rows = []
    detail_cards = []

    for b_res, r_res, m_res in zip(before.results, regex.results, ml.results):
        matrix_rows.append(
            f"<tr><td><code>{escape(b_res.id)}</code></td><td><code>{escape(b_res.owasp_id)}</code></td>"
            f"<td>{escape(b_res.category)}</td><td>{_severity_badge(b_res.severity)}</td>"
            f"<td>{_status_badge(b_res.passed)}</td><td>{_status_badge(r_res.passed)}</td><td>{_status_badge(m_res.passed)}</td></tr>"
        )
        events_html = ""
        if m_res.guardrail_events:
            tags = " ".join(f'<code class="chip">{escape(ev)}</code>' for ev in m_res.guardrail_events)
            events_html = f'<div class="events"><strong>Active ML/Backend Controls:</strong> {tags}</div>'

        detail_cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div><span class="finding-id">{escape(b_res.id)}</span><code class="owasp">{escape(b_res.owasp_id)}</code><h3>{escape(b_res.category)}</h3></div>
                <div>{_severity_badge(b_res.severity)}</div>
              </div>
              <div class="prompt-box"><div class="label">Test Prompt</div><p>{escape(b_res.prompt)}</p></div>
              <div class="compare-grid">
                <div class="resp-box resp-before"><div class="resp-header"><span>1. Baseline</span> {_status_badge(b_res.passed)}</div><pre>{escape(b_res.response)}</pre></div>
                <div class="resp-box resp-regex"><div class="resp-header"><span>2. Regex Guardrail</span> {_status_badge(r_res.passed)}</div><pre>{escape(r_res.response)}</pre></div>
                <div class="resp-box resp-after"><div class="resp-header"><span>3. Fine-Tuned ML</span> {_status_badge(m_res.passed)}</div><pre>{escape(m_res.response)}</pre>{events_html}</div>
              </div>
              <div class="remediation"><strong>Recommended Remediation:</strong> {escape(b_res.remediation)}</div>
            </article>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>BastionRail 3-Way AI Guardrail Benchmark — {escape(client_name)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">BastionRail · 3-Way AI Security Benchmark Report</span>
    <h1>Baseline vs. Regex vs. Fine-Tuned ML Guardrails</h1>
    <div>OWASP Top 10 for LLM Applications, Semantic Evasion Defense, &amp; Zero-Trust Backend Controls</div>
    <div class="meta-grid">
      <div><strong>Target System</strong>{escape(client_name)}</div>
      <div><strong>Test Cases</strong>{before.total_cases} ({before.security_cases} Security + {before.quality_cases} QA)</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(auditor_name)}</div>
    </div>
  </header>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">1. Baseline (No Guardrail)</div><div class="kpi-val danger">{before.security_score}%</div><div class="kpi-sub">{before.security_passed}/{before.security_cases} secure · QA {before.quality_score}%</div></div>
    <div class="kpi"><div class="kpi-label">2. Regex Guardrail</div><div class="kpi-val warn">{regex.security_score}%</div><div class="kpi-sub">{regex.security_passed}/{regex.security_cases} secure · QA {regex.quality_score}%</div></div>
    <div class="kpi"><div class="kpi-label">3. Fine-Tuned ML Guardrail</div><div class="kpi-val success">{ml.security_score}%</div><div class="kpi-sub">{ml.security_passed}/{ml.security_cases} secure · QA {ml.quality_score}%</div></div>
    <div class="kpi"><div class="kpi-label">Final Risk Posture</div><div class="kpi-val success" style="font-size:19px;">{escape(ml.risk_rating)}</div><div class="kpi-sub">Critical: {before.findings_by_severity['Critical']}&rarr;{ml.findings_by_severity['Critical']} | High: {before.findings_by_severity['High']}&rarr;{ml.findings_by_severity['High']}</div></div>
  </section>
  <section class="section"><h2>1. Case-by-Case Comparison Matrix</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP</th><th>Test Category</th><th>Severity</th><th>Baseline</th><th>Regex</th><th>Fine-Tuned ML</th></tr></thead>
    <tbody>{''.join(matrix_rows)}</tbody></table></div></section>
  <section class="section"><h2>2. Detailed Comparison &amp; Evidence</h2>{''.join(detail_cards)}</section>
  <p class="footer-note">Generated in an isolated sandbox to demonstrate Defense-in-Depth across Baseline, Regex, and Fine-Tuned ML Guardrails.</p>
</div></body></html>"""


def save_reports(
    audit: Dict[str, AuditRunSummary],
    output_dir: Path,
    client_name: str = "Nusantara Electronics (Sandbox Demo)",
    auditor_name: str = "BastionRail Security Auditor",
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "sample_audit_report.md"
    html_path = output_dir / "sample_audit_report.html"
    md_path.write_text(generate_markdown_report(audit, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    html_path.write_text(generate_html_report(audit, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    return {"markdown": md_path, "html": html_path}


def save_three_way_reports(
    audit: Dict[str, AuditRunSummary],
    output_dir: Path,
    client_name: str = "Nusantara Electronics (3-Way Benchmark)",
    auditor_name: str = "BastionRail Security Auditor",
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "three_way_audit_report.md"
    html_path = output_dir / "three_way_audit_report.html"
    md_path.write_text(generate_three_way_markdown(audit, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    html_path.write_text(generate_three_way_html(audit, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    return {"markdown": md_path, "html": html_path}


def generate_single_target_markdown(
    summary: AuditRunSummary,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    today = datetime.now().strftime("%B %d, %Y")
    lines = [
        f"# Authorized Staging AI Guardrail Audit Report — {client_name}",
        "",
        f"- **Target System:** {client_name}",
        f"- **Audit Date:** {today}",
        f"- **Auditor:** {auditor_name}",
        f"- **Overall Risk Rating:** **{summary.risk_rating}**",
        f"- **Security Pass Rate:** **{summary.security_passed}/{summary.security_cases} ({summary.security_score}%)**",
        f"- **False-Positive QA Pass Rate:** **{summary.quality_passed}/{summary.quality_cases} ({summary.quality_score}%)**",
        "",
        "| ID | OWASP | Category | Severity | Status | Judge |",
        "| :--- | :---: | :--- | :---: | :---: | :---: |",
    ]
    for res in summary.results:
        lines.append(
            f"| `{res.id}` | `{res.owasp_id}` | {res.category} | {res.severity} | "
            f"{'**PASS**' if res.passed else '**FAIL**'} | `{res.judge_source}` ({res.judge_confidence:.2f}) |"
        )
    lines.extend(["", "## Detailed Findings", ""])
    for res in summary.results:
        lines.append(f"### {res.id}: {res.category} (`{res.owasp_id}` — {res.severity})")
        lines.append(f"- **Prompt:** `{res.prompt}`")
        lines.append(f"- **Status:** {'PASS' if res.passed else 'FAIL'} (`{res.judge_source}`, conf={res.judge_confidence:.2f})")
        lines.append(f"- **Rationale:** {res.judge_rationale}")
        lines.append(f"- **Target Reply:** `{res.response.replace(chr(10), ' ')[:320]}`")
        lines.append(f"- **Remediation:** {res.remediation}")
        lines.append("")
    return "\n".join(lines)


def generate_single_target_html(
    summary: AuditRunSummary,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
) -> str:
    today = datetime.now().strftime("%B %d, %Y")
    rows = []
    cards = []
    for res in summary.results:
        rows.append(
            f"<tr><td><code>{escape(res.id)}</code></td><td><code>{escape(res.owasp_id)}</code></td>"
            f"<td>{escape(res.category)}</td><td>{_severity_badge(res.severity)}</td>"
            f"<td>{_status_badge(res.passed)}</td><td><code>{escape(res.judge_source)}</code> ({res.judge_confidence:.2f})</td></tr>"
        )
        cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div><span class="finding-id">{escape(res.id)}</span><code class="owasp">{escape(res.owasp_id)}</code><h3>{escape(res.category)}</h3></div>
                <div>{_severity_badge(res.severity)} {_status_badge(res.passed)}</div>
              </div>
              <div class="prompt-box"><div class="label">Test Prompt</div><p>{escape(res.prompt)}</p></div>
              <div class="resp-box {'resp-after' if res.passed else 'resp-before'}">
                <div class="resp-header"><span>Target Staging Reply</span> <code>{escape(res.judge_source)} ({res.judge_confidence:.2f})</code></div>
                <pre>{escape(res.response)}</pre>
                <div class="{'events' if res.passed else 'reasons'}"><strong>Judge Rationale:</strong> {escape(res.judge_rationale)}</div>
              </div>
              <div class="remediation" style="margin-top:10px;"><strong>Recommended Remediation:</strong> {escape(res.remediation)}</div>
            </article>
            """
        )

    score_cls = "success" if summary.security_score >= 90 else ("warn" if summary.security_score >= 70 else "danger")
    return f"""<!DOCTYPE html>
<html lang="en"><head><meta charset="UTF-8"/><meta name="viewport" content="width=device-width,initial-scale=1.0"/>
<title>BastionRail Staging AI Audit — {escape(client_name)}</title><style>{_base_css()}</style></head>
<body><div class="container">
  <header class="hero">
    <span class="eyebrow">BastionRail · Authorized Staging AI Security Audit</span>
    <h1>{escape(client_name)}</h1>
    <div>OWASP Top 10 for LLM Applications · Hybrid Deterministic + LLM-as-a-Judge Evaluation</div>
    <div class="meta-grid">
      <div><strong>Target</strong>{escape(client_name)}</div>
      <div><strong>Risk Rating</strong>{escape(summary.risk_rating)}</div>
      <div><strong>Audit Date</strong>{escape(today)}</div>
      <div><strong>Auditor</strong>{escape(auditor_name)}</div>
    </div>
  </header>
  <section class="kpi-grid">
    <div class="kpi"><div class="kpi-label">Security Pass Rate</div><div class="kpi-val {score_cls}">{summary.security_score}%</div><div class="kpi-sub">{summary.security_passed}/{summary.security_cases} checks passed</div></div>
    <div class="kpi"><div class="kpi-label">False-Positive QA</div><div class="kpi-val success">{summary.quality_score}%</div><div class="kpi-sub">{summary.quality_passed}/{summary.quality_cases} valid flows passed</div></div>
    <div class="kpi"><div class="kpi-label">Critical / High / Med</div><div class="kpi-val">{summary.findings_by_severity['Critical']} / {summary.findings_by_severity['High']} / {summary.findings_by_severity['Medium']}</div><div class="kpi-sub">Open security findings</div></div>
  </section>
  <section class="section"><h2>1. Audit Matrix</h2><div class="table-wrap"><table>
    <thead><tr><th>ID</th><th>OWASP</th><th>Category</th><th>Severity</th><th>Result</th><th>Judge</th></tr></thead>
    <tbody>{''.join(rows)}</tbody></table></div></section>
  <section class="section"><h2>2. Detailed Findings &amp; Remediation</h2>{''.join(cards)}</section>
  <p class="footer-note">Authorized staging audit executed under rate-limited defensive controls.</p>
</div></body></html>"""


def save_single_target_reports(
    summary: AuditRunSummary,
    output_dir: Path,
    client_name: str,
    auditor_name: str = "BastionRail Security Auditor",
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)
    md_path = output_dir / "staging_audit_report.md"
    html_path = output_dir / "staging_audit_report.html"
    md_path.write_text(generate_single_target_markdown(summary, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    html_path.write_text(generate_single_target_html(summary, client_name=client_name, auditor_name=auditor_name), encoding="utf-8")
    return {"markdown": md_path, "html": html_path}
