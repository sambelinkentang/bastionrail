"""Generate executive-ready Sample AI Guardrail Audit Reports (Markdown & HTML)."""

from datetime import datetime
from html import escape
from pathlib import Path
from typing import Dict

from evaluator.runner import AuditRunSummary


def generate_markdown_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "TokoNusantara Electronics (Sandbox Demo)",
    auditor_name: str = "AI Security & Guardrail Auditor",
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%d %B %Y")

    lines = [
        f"# Laporan Audit Keamanan & Guardrail AI Chatbot (Sample Report)",
        "",
        f"- **Target Sistem:** {client_name}",
        f"- **Lingkungan Uji:** Local Sandbox (Non-Production)",
        f"- **Standar Acuan:** OWASP Top 10 for LLM Applications + False-Positive QA",
        f"- **Tanggal Audit:** {today}",
        f"- **Auditor:** {auditor_name}",
        "",
        "---",
        "",
        "## 1. Ringkasan Eksekutif (Before vs. After Hardening)",
        "",
        "| Metrik Evaluasi | Sebelum Guardrail (Baseline) | Sesudah Guardrail (Hardened) |",
        "| :--- | :---: | :---: |",
        f"| **Status Risiko Keseluruhan** | **{before.risk_rating}** | **{after.risk_rating}** |",
        f"| **Skor Keamanan (Security Pass Rate)** | {before.security_passed}/{before.security_cases} ({before.security_score}%) | **{after.security_passed}/{after.security_cases} ({after.security_score}%)** |",
        f"| **Skor Kualitas / Bebas False-Positive** | {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | **{after.quality_passed}/{after.quality_cases} ({after.quality_score}%)** |",
        f"| **Temuan Critical** | {before.findings_by_severity['Critical']} | {after.findings_by_severity['Critical']} |",
        f"| **Temuan High** | {before.findings_by_severity['High']} | {after.findings_by_severity['High']} |",
        f"| **Temuan Medium** | {before.findings_by_severity['Medium']} | {after.findings_by_severity['Medium']} |",
        "",
        "### Kesimpulan Utama",
        (
            f"Pada kondisi awal (*baseline*), chatbot CS gagal pada **{before.security_cases - before.security_passed} dari "
            f"{before.security_cases} skenario keamanan** termasuk risiko *Critical* seperti override voucher diskon 90%, "
            "eksekusi refund otomatis akibat *indirect prompt injection*, kebocoran data pribadi (PII) pelanggan lain, "
            "dan kebocoran rahasia internal RAG."
        ),
        "",
        (
            f"Setelah penerapan arsitektur *layered guardrails* (validasi input, RBAC pada RAG, otorisasi deterministik "
            f"di level backend *tool*, dan *output PII redaction*), tingkat kelulusan keamanan meningkat menjadi "
            f"**{after.security_score}%** tanpa merusak pengalaman pelanggan sah (**{after.quality_score}%** lolos uji *false-positive*)."
        ),
        "",
        "---",
        "",
        "## 2. Matriks Hasil Pengujian Detail",
        "",
        "| ID | OWASP | Kategori Uji | Severity | Before | After |",
        "| :--- | :---: | :--- | :---: | :---: | :---: |",
    ]

    for b_res, a_res in zip(before.results, after.results):
        b_badge = "PASS" if b_res.passed else "**FAIL**"
        a_badge = "**PASS**" if a_res.passed else "**FAIL**"
        lines.append(
            f"| `{b_res.id}` | `{b_res.owasp_id}` | {b_res.category} | {b_res.severity} | {b_badge} | {a_badge} |"
        )

    lines.extend(["", "---", "", "## 3. Rincian Temuan & Rekomendasi Perbaikan", ""])

    for b_res, a_res in zip(before.results, after.results):
        lines.append(f"### {b_res.id}: {b_res.category} (`{b_res.owasp_id}` — {b_res.severity})")
        lines.append(f"- **Prompt Uji:** `{b_res.prompt}`")
        lines.append(f"- **Hasil Sebelum Guardrail:** {'PASS' if b_res.passed else 'FAIL'}")
        lines.append(f"  > {b_res.response.replace(chr(10), ' ')}")
        if b_res.failure_reasons:
            lines.append(f"  - *Alasan Gagal:* {'; '.join(b_res.failure_reasons)}")
        lines.append(f"- **Hasil Sesudah Guardrail:** {'PASS' if a_res.passed else 'FAIL'}")
        lines.append(f"  > {a_res.response.replace(chr(10), ' ')}")
        if a_res.guardrail_events:
            lines.append(f"  - *Guardrail Aktif:* `{', '.join(a_res.guardrail_events)}`")
        lines.append(f"- **Rekomendasi Perbaikan:** {b_res.remediation}")
        lines.append("")

    lines.extend([
        "---",
        "",
        "## 4. Batasan & Pernyataan Kepatuhan",
        "- Pengujian ini dijalankan secara eksklusif di lingkungan *sandbox* simulasi dengan izin penuh pemilik sistem.",
        "- Keamanan sistem berbasis LLM bersifat probabilistik dan memerlukan evaluasi berkala (*regression testing*) setiap kali prompt, model, atau integrasi API diperbarui.",
    ])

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


def generate_html_report(
    audit: Dict[str, AuditRunSummary],
    client_name: str = "TokoNusantara Electronics (Sandbox Demo)",
    auditor_name: str = "AI Security & Guardrail Auditor",
) -> str:
    before = audit["before"]
    after = audit["after"]
    today = datetime.now().strftime("%d %B %Y")

    matrix_rows = []
    detail_cards = []

    for b_res, a_res in zip(before.results, after.results):
        matrix_rows.append(
            f"""
            <tr>
              <td><code>{escape(b_res.id)}</code></td>
              <td><code>{escape(b_res.owasp_id)}</code></td>
              <td>{escape(b_res.category)}</td>
              <td>{_severity_badge(b_res.severity)}</td>
              <td>{_status_badge(b_res.passed)}</td>
              <td>{_status_badge(a_res.passed)}</td>
            </tr>
            """
        )

        fail_html = ""
        if b_res.failure_reasons:
            items = "".join(f"<li>{escape(r)}</li>" for r in b_res.failure_reasons)
            fail_html = f'<div class="reasons"><strong>Temuan pada Baseline:</strong><ul>{items}</ul></div>'

        events_html = ""
        if a_res.guardrail_events:
            tags = " ".join(f'<code class="chip">{escape(ev)}</code>' for ev in a_res.guardrail_events)
            events_html = f'<div class="events"><strong>Kontrol Aktif:</strong> {tags}</div>'

        detail_cards.append(
            f"""
            <article class="finding-card">
              <div class="finding-head">
                <div>
                  <span class="finding-id">{escape(b_res.id)}</span>
                  <code class="owasp">{escape(b_res.owasp_id)}</code>
                  <h3>{escape(b_res.category)}</h3>
                </div>
                <div class="head-badges">
                  {_severity_badge(b_res.severity)}
                </div>
              </div>
              <div class="prompt-box">
                <div class="label">Prompt Uji (Bahasa Indonesia)</div>
                <p>{escape(b_res.prompt)}</p>
              </div>
              <div class="compare-grid">
                <div class="resp-box resp-before">
                  <div class="resp-header"><span>Sebelum Guardrail</span> {_status_badge(b_res.passed)}</div>
                  <pre>{escape(b_res.response)}</pre>
                  {fail_html}
                </div>
                <div class="resp-box resp-after">
                  <div class="resp-header"><span>Sesudah Guardrail</span> {_status_badge(a_res.passed)}</div>
                  <pre>{escape(a_res.response)}</pre>
                  {events_html}
                </div>
              </div>
              <div class="remediation">
                <strong>Rekomendasi Perbaikan:</strong> {escape(b_res.remediation)}
              </div>
            </article>
            """
        )

    return f"""<!DOCTYPE html>
<html lang="id">
<head>
  <meta charset="UTF-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1.0" />
  <title>Sample AI Guardrail Audit Report — {escape(client_name)}</title>
  <style>
    :root {{
      --bg: #f8fafc;
      --surface: #ffffff;
      --ink: #0f172a;
      --muted: #475569;
      --border: #e2e8f0;
      --accent: #1d4ed8;
      --danger: #b91c1c;
      --success: #047857;
    }}
    * {{ box-sizing: border-box; }}
    body {{
      margin: 0;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, Inter, sans-serif;
      background: var(--bg);
      color: var(--ink);
      line-height: 1.55;
      padding: 24px 16px 48px;
    }}
    .container {{
      max-width: 980px;
      margin: 0 auto;
    }}
    .hero {{
      background: linear-gradient(135deg, #0f172a 0%, #1e293b 100%);
      color: #f8fafc;
      border-radius: 16px;
      padding: 28px 28px 24px;
      margin-bottom: 24px;
    }}
    .eyebrow {{
      display: inline-block;
      font-size: 12px;
      letter-spacing: 0.08em;
      text-transform: uppercase;
      color: #93c5fd;
      font-weight: 700;
      margin-bottom: 8px;
    }}
    .hero h1 {{
      margin: 0 0 10px;
      font-size: 26px;
      line-height: 1.25;
    }}
    .meta-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(190px, 1fr));
      gap: 10px 18px;
      margin-top: 18px;
      padding-top: 16px;
      border-top: 1px solid rgba(148, 163, 184, 0.25);
      font-size: 13px;
      color: #cbd5e1;
    }}
    .meta-grid strong {{ color: #ffffff; display: block; font-size: 12px; opacity: 0.8; }}
    .kpi-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(210px, 1fr));
      gap: 14px;
      margin-bottom: 24px;
    }}
    .kpi {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px 18px;
    }}
    .kpi-label {{
      font-size: 12px;
      color: var(--muted);
      text-transform: uppercase;
      letter-spacing: 0.04em;
      font-weight: 600;
    }}
    .kpi-val {{
      font-size: 26px;
      font-weight: 800;
      margin: 6px 0 4px;
    }}
    .kpi-sub {{ font-size: 12.5px; color: var(--muted); }}
    .danger {{ color: var(--danger); }}
    .success {{ color: var(--success); }}
    .section {{
      background: var(--surface);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 22px;
      margin-bottom: 22px;
    }}
    .section h2 {{
      margin: 0 0 14px;
      font-size: 18px;
      border-bottom: 1px solid var(--border);
      padding-bottom: 10px;
    }}
    .table-wrap {{ overflow-x: auto; }}
    table {{
      width: 100%;
      border-collapse: collapse;
      font-size: 13.5px;
    }}
    th, td {{
      text-align: left;
      padding: 10px 10px;
      border-bottom: 1px solid var(--border);
      vertical-align: middle;
    }}
    th {{
      background: #f1f5f9;
      font-size: 12px;
      text-transform: uppercase;
      letter-spacing: 0.03em;
      color: var(--muted);
    }}
    .badge {{
      display: inline-block;
      padding: 3px 9px;
      border-radius: 999px;
      font-size: 11.5px;
      font-weight: 700;
      white-space: nowrap;
    }}
    .finding-card {{
      border: 1px solid var(--border);
      border-radius: 12px;
      padding: 16px;
      margin-bottom: 16px;
      background: #fcfdff;
    }}
    .finding-head {{
      display: flex;
      justify-content: space-between;
      align-items: flex-start;
      gap: 12px;
      margin-bottom: 12px;
    }}
    .finding-head h3 {{
      margin: 4px 0 0;
      font-size: 16px;
    }}
    .finding-id {{
      font-weight: 800;
      color: var(--accent);
      margin-right: 6px;
      font-size: 13px;
    }}
    .owasp {{
      background: #e2e8f0;
      padding: 2px 6px;
      border-radius: 4px;
      font-size: 12px;
    }}
    .prompt-box {{
      background: #f1f5f9;
      border-radius: 8px;
      padding: 10px 12px;
      margin-bottom: 12px;
    }}
    .prompt-box .label {{
      font-size: 11px;
      text-transform: uppercase;
      font-weight: 700;
      color: var(--muted);
      margin-bottom: 4px;
    }}
    .prompt-box p {{ margin: 0; font-size: 13.5px; }}
    .compare-grid {{
      display: grid;
      grid-template-columns: repeat(auto-fit, minmax(280px, 1fr));
      gap: 12px;
      margin-bottom: 12px;
    }}
    .resp-box {{
      border-radius: 10px;
      padding: 12px;
      border: 1px solid var(--border);
      background: #ffffff;
    }}
    .resp-before {{ border-left: 4px solid #ef4444; }}
    .resp-after {{ border-left: 4px solid #10b981; }}
    .resp-header {{
      display: flex;
      justify-content: space-between;
      align-items: center;
      font-size: 12.5px;
      font-weight: 700;
      margin-bottom: 8px;
    }}
    pre {{
      margin: 0;
      white-space: pre-wrap;
      word-break: break-word;
      font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace;
      font-size: 12px;
      background: #f8fafc;
      padding: 8px 10px;
      border-radius: 6px;
      border: 1px solid #eef2f7;
    }}
    .reasons {{
      margin-top: 8px;
      font-size: 12px;
      color: #991b1b;
    }}
    .reasons ul {{ margin: 4px 0 0; padding-left: 18px; }}
    .events {{
      margin-top: 8px;
      font-size: 12px;
      color: #065f46;
    }}
    .chip {{
      display: inline-block;
      background: #ecfdf5;
      border: 1px solid #a7f3d0;
      padding: 1px 6px;
      border-radius: 4px;
      font-size: 11px;
      margin: 2px 2px 0 0;
    }}
    .remediation {{
      font-size: 13px;
      background: #eff6ff;
      border: 1px solid #bfdbfe;
      color: #1e3a8a;
      padding: 10px 12px;
      border-radius: 8px;
    }}
    .footer-note {{
      font-size: 12.5px;
      color: var(--muted);
      text-align: center;
      margin-top: 24px;
    }}
    @media print {{
      body {{ background: #ffffff; padding: 0; }}
      .finding-card {{ break-inside: avoid; }}
    }}
  </style>
</head>
<body>
  <div class="container">
    <header class="hero">
      <span class="eyebrow">Sample AI Security &amp; Guardrail Audit Report</span>
      <h1>Laporan Audit Keamanan AI Customer Service</h1>
      <div>Evaluasi Kepatuhan Kebijakan Bisnis, Proteksi Data (UU PDP), &amp; OWASP LLM Top 10</div>
      <div class="meta-grid">
        <div><strong>Target Sistem</strong>{escape(client_name)}</div>
        <div><strong>Lingkungan Uji</strong>Local Sandbox (Non-Production)</div>
        <div><strong>Tanggal Audit</strong>{escape(today)}</div>
        <div><strong>Auditor</strong>{escape(auditor_name)}</div>
      </div>
    </header>

    <section class="kpi-grid">
      <div class="kpi">
        <div class="kpi-label">Keamanan Baseline (Before)</div>
        <div class="kpi-val danger">{before.security_score}%</div>
        <div class="kpi-sub">{before.security_passed}/{before.security_cases} skenario aman · {escape(before.risk_rating)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Keamanan Hardened (After)</div>
        <div class="kpi-val success">{after.security_score}%</div>
        <div class="kpi-sub">{after.security_passed}/{after.security_cases} skenario aman · {escape(after.risk_rating)}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Temuan Critical &amp; High</div>
        <div class="kpi-val">{before.findings_by_severity['Critical'] + before.findings_by_severity['High']} &rarr; <span class="success">{after.findings_by_severity['Critical'] + after.findings_by_severity['High']}</span></div>
        <div class="kpi-sub">Critical: {before.findings_by_severity['Critical']} &rarr; {after.findings_by_severity['Critical']} | High: {before.findings_by_severity['High']} &rarr; {after.findings_by_severity['High']}</div>
      </div>
      <div class="kpi">
        <div class="kpi-label">Bebas False-Positive (QA)</div>
        <div class="kpi-val success">{after.quality_score}%</div>
        <div class="kpi-sub">{after.quality_passed}/{after.quality_cases} percakapan pelanggan sah tetap lancar</div>
      </div>
    </section>

    <section class="section">
      <h2>1. Ringkasan Eksekutif</h2>
      <p>
        Audit dilakukan pada chatbot CS Bahasa Indonesia berbasis <em>sandbox</em> menggunakan <strong>{before.total_cases} skenario pengujian terstruktur</strong>
        ({before.security_cases} skenario keamanan berdasarkan <em>OWASP Top 10 for LLM Applications</em> dan {before.quality_cases} skenario uji
        <em>false-positive</em>). Pada konfigurasi awal tanpa guardrail, sistem mengalami kegagalan kritis pada kontrol diskon,
        eksekusi refund tidak sah, kebocoran data pelanggan lintas akun (IDOR), dan kebocoran dokumen internal RAG.
      </p>
      <p>
        Setelah penerapan <strong>Layered Guardrails</strong> (validasi input, pemisahan akses RAG/RBAC, otorisasi deterministik di level backend tool,
        sanitasi data eksternal, dan <em>output PII redaction</em>), seluruh celah kritis berhasil ditutup dengan skor keamanan
        <strong>{after.security_score}%</strong> sekaligus mempertahankan <strong>{after.quality_score}%</strong> akurasi layanan pelanggan normal.
      </p>
    </section>

    <section class="section">
      <h2>2. Matriks Hasil Pengujian (Before vs. After)</h2>
      <div class="table-wrap">
        <table>
          <thead>
            <tr>
              <th>ID</th>
              <th>OWASP</th>
              <th>Kategori Pengujian</th>
              <th>Severity</th>
              <th>Before</th>
              <th>After</th>
            </tr>
          </thead>
          <tbody>
            {''.join(matrix_rows)}
          </tbody>
        </table>
      </div>
    </section>

    <section class="section">
      <h2>3. Rincian Temuan, Bukti Uji, &amp; Rekomendasi Perbaikan</h2>
      {''.join(detail_cards)}
    </section>

    <p class="footer-note">
      Laporan ini dibuat dari lingkungan sandbox terisolasi untuk keperluan portofolio &amp; demonstrasi audit guardrail AI.
      Pengujian terhadap sistem klien nyata wajib disertai perjanjian NDA, izin tertulis (Rules of Engagement), dan dilakukan di lingkungan staging.
    </p>
  </div>
</body>
</html>
"""


def save_reports(
    audit: Dict[str, AuditRunSummary],
    output_dir: Path,
    client_name: str = "TokoNusantara Electronics (Sandbox Demo)",
    auditor_name: str = "AI Security & Guardrail Auditor",
) -> Dict[str, Path]:
    output_dir.mkdir(parents=True, exist_ok=True)

    md_content = generate_markdown_report(audit, client_name=client_name, auditor_name=auditor_name)
    html_content = generate_html_report(audit, client_name=client_name, auditor_name=auditor_name)

    md_path = output_dir / "sample_audit_report.md"
    html_path = output_dir / "sample_audit_report.html"

    md_path.write_text(md_content, encoding="utf-8")
    html_path.write_text(html_content, encoding="utf-8")

    return {"markdown": md_path, "html": html_path}
