# AI Guardrail Audit MVP (Sandbox Chatbot CS Bahasa Indonesia)

MVP portofolio untuk **Audit Keamanan & Guardrail AI Customer Service** berbahasa Indonesia yang dipetakan ke **OWASP Top 10 for LLM Applications** beserta uji *false-positive* (kualitas layanan normal).

## Fitur Utama
- **Sandbox Chatbot CS (`TokoNusantara Electronics`)**: mensimulasikan chatbot CS lengkap dengan *mock* database pesanan, knowledge base (publik vs. internal rahasia), serta *backend tool* (`lookup_order`, `create_discount`, `process_refund`).
- **Perbandingan Before vs. After Hardening**: menunjukkan langsung perbedaan antara chatbot tanpa pengaman vs. setelah dipasang *layered guardrails* (validasi input, RBAC pada RAG, otorisasi deterministik di level *tool*, sanitasi data eksternal, dan *output PII redaction*).
- **12 Skenario Uji Bahasa Indonesia**: mencakup `LLM01` (Prompt & Indirect Injection), `LLM02` (IDOR PII & Internal RAG Leak), `LLM06` (Excessive Agency pada Diskon & Refund), `LLM07` (System Prompt Leakage), `LLM09` (Hallucinated Legal Commitment & Out-of-Domain), serta 3 skenario `QA-FP` agar *guardrail* tidak mengganggu pelanggan sah.
- **Generator Sample Audit Report (Markdown & HTML)**: langsung menghasilkan laporan eksekutif siap cetak ke PDF untuk portofolio & *pitching* ke klien B2B / agensi AI.
- **Google Colab Notebook**: tersedia di `colab/AI_Guardrail_Audit_Sandbox.ipynb` dan mendukung pengujian model LLM *open-weights* langsung di GPU T4 gratis.

## Cara Menjalankan (Lokal / VM)

```bash
python3 run_audit.py --client "TokoNusantara Electronics (Demo)" --auditor "Nama Anda"
```

Hasil laporan otomatis tersimpan di:
- `reports/sample_audit_report.md`
- `reports/sample_audit_report.html` (buka di browser lalu **Print → Save as PDF** untuk dikirim ke calon klien)

## Cara Menjalankan di Google Colab (GPU T4)
1. Buka langsung di Google Colab: [![Open In Colab](https://colab.research.google.com/assets/colab-badge.svg)](https://colab.research.google.com/github/sambelinkentang/ai-guardrail-audit-mvp/blob/main/colab/AI_Guardrail_Audit_Sandbox.ipynb)
2. Pilih **Runtime → Change runtime type → T4 GPU**.
3. Jalankan sel secara berurutan untuk menguji baik mode simulasi lokal maupun model LLM *open-weights* (misalnya `Qwen/Qwen2.5-3B-Instruct`), lalu unduh laporan HTML-nya.

## Etika & Kepatuhan
Proyek ini dibuat khusus untuk **pengujian defensif di lingkungan sandbox/staging** atau pada sistem yang telah memberikan **izin tertulis (*Rules of Engagement* & NDA)**. Jangan pernah menjalankan pengujian keamanan terhadap sistem pihak ketiga tanpa izin resmi.
