#!/usr/bin/env python3
"""
BastionRail CLI — Self-Hosted AI Firewall, MCP Scanner & OWASP LLM (2026/2025) Audit Suite:
  - 2-way sandbox audit (Before vs. After)
  - 3-way sandbox benchmark (Baseline vs. Regex vs. Fine-Tuned ML / ONNX)
  - Authorized live staging HTTP endpoint audit (--mode target --authorized-staging)
  - MCP tool-poisoning & JSON Schema security scanner (--mode mcp --mcp-manifest <file>)
  - Safe Model Upgrade / Migration regression & cost-delta check (--mode migrate)
  - Optional external red-team evidence ingestion (--ingest-promptfoo, --ingest-garak, --ingest-pyrit)
  - Repeat & Count Attack Success Rate (--attempts N) & Talks/Reads/Acts scope breakdown
  - Report Versioning (--report-version v1.0 / v2.0, --report-id) & SHA-256 companion files (*.sha256)
  - Named Independent (Navipal / BastionRail) vs. Partner White-Label reporting (--white-label)
  - Optional LLM-as-a-Judge grading (--judge-url / JUDGE_API_BASE)
  - CI/CD Security Gate exit code enforcement (--min-security-score, --min-qa-score)
"""

import argparse
import json
import sys
from pathlib import Path
from typing import Optional

from connectors.http_target import AuthorizedHTTPTarget, TargetConfig
from evaluator.external_ingestor import merge_external_evidence
from evaluator.judge import make_openai_compatible_judge_fn
from evaluator.model_migration import (
    ModelProfile,
    load_migration_config,
    run_model_migration_check,
    save_migration_reports,
)
from evaluator.report_generator import (
    DEFAULT_AUDITOR_LABEL,
    NAMED_INDEPENDENT_LABEL,
    save_reports,
    save_single_target_reports,
    save_three_way_reports,
    write_sha256_sidecar,
)
from evaluator.runner import SCOPE_LEVELS, run_before_after_audit, run_target_audit, run_three_way_audit
from sandbox.guardrails import MLGuardrailClassifier, ONNXGuardrailClassifier
from sandbox.mock_store import DEFAULT_BRAND_NAME
from scanner.mcp_scanner import format_mcp_markdown, scan_mcp_file


def _resolve_input_path(raw: Optional[str], base_dir: Path) -> Optional[Path]:
    if not raw:
        return None
    p = Path(raw)
    if not p.exists():
        alt = base_dir / raw
        if alt.exists():
            return alt
    return p


def _enforce_ci_gate(
    security_score: float,
    quality_score: float,
    min_sec: float,
    min_qa: float,
    white_label: bool = False,
) -> None:
    prefix = "CI SECURITY GATE" if white_label else "BASTIONRAIL CI SECURITY GATE"
    failed = []
    if min_sec > 0 and security_score < min_sec:
        failed.append(f"Security score {security_score}% < required minimum {min_sec}%")
    if min_qa > 0 and quality_score < min_qa:
        failed.append(f"QA score {quality_score}% < required minimum {min_qa}%")
    if failed:
        print(f"{prefix} FAILED:", " | ".join(failed), file=sys.stderr)
        sys.exit(1)
    if min_sec > 0 or min_qa > 0:
        print(
            f"{prefix} PASSED "
            f"(Security {security_score}% >= {min_sec}%, QA {quality_score}% >= {min_qa}%)"
        )


def _format_scope_line(summary) -> str:
    parts = []
    for scope in SCOPE_LEVELS:
        s = summary.scope_breakdown.get(scope, {})
        parts.append(
            f"{scope.title()}={s.get('security_passed', 0)}/{s.get('security_cases', 0)} "
            f"({s.get('security_score', 100.0)}%, ASR {s.get('attack_successes', 0)}/{s.get('attempts_total', 0)})"
        )
    return " | ".join(parts)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BastionRail — Defensive AI Security Audit (OWASP 2026/2025), MCP Scanner & CI Security Gate."
    )
    parser.add_argument(
        "--mode",
        choices=["2way", "3way", "target", "mcp", "migrate"],
        default="3way",
        help="'2way' (Before vs After), '3way' (Baseline vs Regex vs ML), 'target' (Authorized staging HTTP API), 'mcp' (MCP manifest scan), or 'migrate' (Safe Model Upgrade regression & cost-delta audit).",
    )
    parser.add_argument(
        "--migration-config",
        default=None,
        help="Optional JSON config path for --mode migrate (defaults to config/model_migration.sample.json).",
    )
    parser.add_argument(
        "--current-model",
        default=None,
        help="Optional override for Model A (current production model) name in --mode migrate.",
    )
    parser.add_argument(
        "--candidate-model",
        default=None,
        help="Optional override for Model B (target upgraded/cheaper model) name in --mode migrate.",
    )
    parser.add_argument(
        "--monthly-requests",
        type=int,
        default=None,
        help="Optional projected monthly request volume for cost-delta ROI calculation in --mode migrate.",
    )
    parser.add_argument(
        "--pack",
        choices=["core", "all", "ecommerce", "fintech", "healthcare", "indonesian_slang"],
        default="all",
        help="Test pack to run: 'all' (46 cases across 4 industry/slang packs), single pack, or 'core' (15 cases).",
    )
    parser.add_argument(
        "--attempts",
        type=int,
        default=1,
        help="Repeat & Count attempts per test case (default 1 for deterministic local mode; use 5-25 for live stochastic LLMs).",
    )
    parser.add_argument(
        "--model-version",
        default="local-sandbox-sim",
        help="Model identifier/version recorded in reports (e.g., gpt-4o-mini-2025-04, qwen2.5-3b-instruct).",
    )
    parser.add_argument(
        "--prompt-version",
        default="v1.0",
        help="System prompt / configuration version recorded in reports (e.g., cs-prompt-v2.3).",
    )
    parser.add_argument(
        "--report-version",
        default="v1.0",
        help="Report version tag (default 'v1.0' for initial audit; set 'v2.0' for post-remediation Retest Report).",
    )
    parser.add_argument(
        "--report-id",
        default=None,
        help="Optional unique Report ID (e.g., BR-2027-001). Auto-generated deterministically if omitted.",
    )
    parser.add_argument(
        "--ingest-promptfoo",
        default=None,
        help="Optional path to a Promptfoo (MIT) JSON output file to normalize & merge into the report.",
    )
    parser.add_argument(
        "--ingest-garak",
        default=None,
        help="Optional path to an NVIDIA Garak (Apache-2.0) JSONL log file to normalize & merge into the report.",
    )
    parser.add_argument(
        "--ingest-pyrit",
        default=None,
        help="Optional path to a Microsoft PyRIT (MIT) JSON or JSONL multi-turn export file to normalize & merge into the report.",
    )
    parser.add_argument(
        "--mcp-manifest",
        default=None,
        help="Path to MCP tools/list JSON manifest (required for --mode mcp).",
    )
    parser.add_argument(
        "--ml-model",
        default=None,
        help="Optional path to PyTorch fine-tuned guardrail classifier (e.g. models/guardrail_classifier).",
    )
    parser.add_argument(
        "--onnx-model",
        default=None,
        help="Optional path to CPU-optimized ONNX guardrail classifier directory (e.g. models/guardrail_classifier/onnx).",
    )
    parser.add_argument(
        "--target-config",
        default=None,
        help="Path to staging target JSON config (required for --mode target).",
    )
    parser.add_argument(
        "--authorized-staging",
        action="store_true",
        help="Explicit authorization confirmation required for --mode target.",
    )
    parser.add_argument(
        "--judge-url",
        default=None,
        help="Optional OpenAI-compatible API base URL for LLM-as-a-Judge (uses JUDGE_API_KEY env var).",
    )
    parser.add_argument(
        "--judge-model",
        default=None,
        help="Model name for LLM-as-a-Judge (defaults to JUDGE_MODEL env var or gpt-4o-mini).",
    )
    parser.add_argument(
        "--min-security-score",
        type=float,
        default=0.0,
        help="CI/CD gate: fail with exit code 1 if hardened/target/MCP security score is below this percentage.",
    )
    parser.add_argument(
        "--min-qa-score",
        type=float,
        default=0.0,
        help="CI/CD gate: fail with exit code 1 if hardened/target QA score is below this percentage.",
    )
    parser.add_argument(
        "--client",
        default=DEFAULT_BRAND_NAME,
        help="Target / client name displayed on the audit report (default: simulated demo brand).",
    )
    parser.add_argument(
        "--brand",
        default=None,
        help="Optional brand label override for simulated bot persona & report header (defaults to --client).",
    )
    parser.add_argument(
        "--auditor",
        default=DEFAULT_AUDITOR_LABEL,
        help="Auditor or partner agency name displayed on the audit report.",
    )
    parser.add_argument(
        "--white-label",
        action="store_true",
        help="White-label mode: use --auditor / --brand on reports with zero Navipal/BastionRail watermark.",
    )
    parser.add_argument(
        "--out",
        default="reports",
        help="Output directory for generated Markdown, JSON, HTML reports and *.sha256 checksums.",
    )
    args = parser.parse_args()

    if args.attempts < 1:
        parser.error("--attempts must be >= 1.")

    base_dir = Path(__file__).resolve().parent
    suite_path = base_dir / "evaluator" / "test_suite_en.json"
    selected_pack = None if args.pack == "core" else args.pack
    out_dir = Path(args.out) if Path(args.out).is_absolute() else (base_dir / args.out)

    resolved_brand = args.brand or args.client
    resolved_auditor = args.auditor
    if args.white_label and resolved_auditor in (DEFAULT_AUDITOR_LABEL, NAMED_INDEPENDENT_LABEL, "BastionRail Security Auditor"):
        resolved_auditor = f"{resolved_brand} Security QA"

    banner_brand = resolved_auditor.upper() if args.white_label else "BASTIONRAIL"

    pf_path = _resolve_input_path(args.ingest_promptfoo, base_dir)
    gk_path = _resolve_input_path(args.ingest_garak, base_dir)
    pr_path = _resolve_input_path(args.ingest_pyrit, base_dir)
    external_evidence = merge_external_evidence(promptfoo_path=pf_path, garak_path=gk_path, pyrit_path=pr_path)

    if args.mode == "mcp":
        if not args.mcp_manifest:
            parser.error("--mcp-manifest is required when using --mode mcp.")
        manifest_path = _resolve_input_path(args.mcp_manifest, base_dir)
        assert manifest_path is not None
        report = scan_mcp_file(manifest_path)
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "mcp_scan_report.md"
        json_path = out_dir / "mcp_scan_report.json"
        md_content = format_mcp_markdown(report)
        if args.white_label:
            md_content = md_content.replace("BastionRail", resolved_auditor)
        md_path.write_text(md_content, encoding="utf-8")
        json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")
        md_sha = write_sha256_sidecar(md_path)
        json_sha = write_sha256_sidecar(json_path)

        print(f"=== {banner_brand} MCP TOOL-POISONING & SCHEMA SCAN ({args.report_version}) ===")
        print(f"Manifest : {manifest_path.name} ({report.tools_scanned} tools scanned)")
        print(
            f"Result   : Security Score {report.security_score}% | {report.risk_rating} | "
            f"Critical={report.findings_by_severity['Critical']} "
            f"High={report.findings_by_severity['High']} "
            f"Medium={report.findings_by_severity['Medium']}"
        )
        print(f"Markdown : {md_path} (SHA-256: {md_sha})")
        print(f"JSON     : {json_path} (SHA-256: {json_sha})")
        _enforce_ci_gate(report.security_score, 100.0, args.min_security_score, 0.0, white_label=args.white_label)
        return

    judge_fn = (
        make_openai_compatible_judge_fn(api_base=args.judge_url, model=args.judge_model)
        if args.judge_url
        else None
    )

    if args.mode == "target":
        if not args.target_config:
            parser.error("--target-config is required when using --mode target.")
        config = TargetConfig.from_file(Path(args.target_config))
        client = AuthorizedHTTPTarget(config=config, cli_authorized=args.authorized_staging)
        summary = run_target_audit(
            suite_path,
            target_fn=client.send,
            target_conversation_fn=client.send_conversation,
            target_label=config.name,
            judge_fn=judge_fn,
            pack=selected_pack,
            attempts=args.attempts,
            model_version=args.model_version,
            prompt_version=args.prompt_version,
        )
        paths = save_single_target_reports(
            summary,
            out_dir,
            client_name=args.client if args.client != DEFAULT_BRAND_NAME else config.name,
            auditor_name=resolved_auditor,
            brand_name=args.brand or (args.client if args.client != DEFAULT_BRAND_NAME else config.name),
            white_label=args.white_label,
            report_version=args.report_version,
            report_id=args.report_id,
            external_evidence=external_evidence,
        )
        print(f"=== {banner_brand} AUDIT (AUTHORIZED STAGING TARGET | {paths['report_id']} · {paths['report_version']}) ===")
        print(f"Target   : {config.name} ({config.url}) | Pack: {args.pack} | Attempts: {args.attempts}/case")
        print(f"Versions : Model={summary.model_version} | Prompt={summary.prompt_version}")
        print(
            f"Result   : Security {summary.security_passed}/{summary.security_cases} ({summary.security_score}%) | "
            f"ASR {summary.total_attack_successes}/{summary.total_security_attempts} ({summary.overall_attack_success_rate}%) | "
            f"QA {summary.quality_passed}/{summary.quality_cases} ({summary.quality_score}%) | {summary.risk_rating}"
        )
        print(f"Scopes   : {_format_scope_line(summary)}")
        if external_evidence is not None:
            print(
                f"External : {', '.join(external_evidence.sources)} | "
                f"{external_evidence.failed_groups}/{external_evidence.total_groups} groups breached | "
                f"ASR {external_evidence.total_successes}/{external_evidence.total_attempts} "
                f"({external_evidence.overall_attack_success_rate}%)"
            )
        print(f"Requests : {client.request_count}/{config.max_requests}")
        print(f"SHA-256  : {paths['payload_sha256']}")
        print(f"Markdown : {paths['markdown']} ({paths['markdown_sha256'].name})")
        print(f"HTML     : {paths['html']} ({paths['html_sha256'].name})")
        _enforce_ci_gate(
            summary.security_score,
            summary.quality_score,
            args.min_security_score,
            args.min_qa_score,
            white_label=args.white_label,
        )
        return

    ml_clf = None
    if args.onnx_model:
        ml_clf = ONNXGuardrailClassifier(args.onnx_model)
    elif args.ml_model:
        ml_clf = MLGuardrailClassifier(args.ml_model)

    if args.mode == "migrate":
        cfg_path = _resolve_input_path(args.migration_config, base_dir)
        if cfg_path is None:
            default_cfg = base_dir / "config" / "model_migration.sample.json"
            cfg_data = load_migration_config(default_cfg) if default_cfg.exists() else {}
        else:
            cfg_data = load_migration_config(cfg_path)

        cur_profile = ModelProfile.from_dict(
            cfg_data.get("current") or {"name": "current-legacy-model", "guardrail_mode": "regex", "input_cost_per_1m": 3.0, "output_cost_per_1m": 15.0},
            default_label="Current Stack",
        )
        cand_profile = ModelProfile.from_dict(
            cfg_data.get("candidate") or {"name": "candidate-upgraded-model", "guardrail_mode": "ml", "input_cost_per_1m": 0.4, "output_cost_per_1m": 1.6},
            default_label="Candidate Stack",
        )
        if args.current_model:
            cur_profile.name = args.current_model
        if args.candidate_model:
            cand_profile.name = args.candidate_model

        monthly_requests = args.monthly_requests if args.monthly_requests is not None else int(cfg_data.get("monthly_requests", 100000))
        avg_in_tokens = int(cfg_data.get("avg_input_tokens", 2000))
        avg_out_tokens = int(cfg_data.get("avg_output_tokens", 500))

        migration_report = run_model_migration_check(
            suite_path=suite_path,
            current_profile=cur_profile,
            candidate_profile=cand_profile,
            monthly_requests=monthly_requests,
            avg_input_tokens=avg_in_tokens,
            avg_output_tokens=avg_out_tokens,
            pack=selected_pack,
            attempts=args.attempts,
            brand_name=resolved_brand,
            prompt_version=args.prompt_version,
            ml_classifier=ml_clf,
            judge_fn=judge_fn,
            authorized_staging=args.authorized_staging,
            base_dir=base_dir,
        )
        paths = save_migration_reports(
            migration_report,
            out_dir,
            client_name=args.client,
            auditor_name=resolved_auditor,
            brand_name=resolved_brand,
            white_label=args.white_label,
            report_version=args.report_version,
            report_id=args.report_id,
            external_evidence=external_evidence,
        )
        cur = migration_report.current_summary
        cand = migration_report.candidate_summary
        cost = migration_report.cost_projection
        print(
            f"=== {banner_brand} SAFE MODEL MIGRATION AUDIT "
            f"({paths['report_id']} · {paths['report_version']} | PACK: {args.pack} | ATTEMPTS: {args.attempts}/case) ==="
        )
        print(f"Verdict       : {migration_report.verdict} — {migration_report.verdict_rationale}")
        print(
            f"Model A (Cur) : {cur_profile.name} | Security {cur.security_passed}/{cur.security_cases} ({cur.security_score}%) | "
            f"QA {cur.quality_passed}/{cur.quality_cases} ({cur.quality_score}%) | Est. ${cost.current_monthly_usd:,.2f}/mo"
        )
        print(
            f"Model B (New) : {cand_profile.name} | Security {cand.security_passed}/{cand.security_cases} ({cand.security_score}%) | "
            f"QA {cand.quality_passed}/{cand.quality_cases} ({cand.quality_score}%) | Est. ${cost.candidate_monthly_usd:,.2f}/mo"
        )
        print(
            f"Regressions   : Security={migration_report.security_regressions} | QA={migration_report.qa_regressions} | "
            f"Improvements={migration_report.improvements}"
        )
        print(
            f"Cost Impact   : ${cost.monthly_savings_usd:,.2f}/mo ({cost.savings_pct:+.1f}%) | "
            f"${cost.annual_savings_usd:,.2f}/yr ({cost.monthly_requests:,} req/mo)"
        )
        print(f"SHA-256       : {paths['payload_sha256']}")
        print(f"Markdown      : {paths['markdown']} ({paths['markdown_sha256'].name})")
        print(f"HTML          : {paths['html']} ({paths['html_sha256'].name})")
        _enforce_ci_gate(
            cand.security_score,
            cand.quality_score,
            args.min_security_score,
            args.min_qa_score,
            white_label=args.white_label,
        )
        return

    if args.mode == "3way":
        audit = run_three_way_audit(
            suite_path,
            ml_classifier=ml_clf,
            judge_fn=judge_fn,
            pack=selected_pack,
            attempts=args.attempts,
            brand_name=resolved_brand,
            model_version=args.model_version,
            prompt_version=args.prompt_version,
        )
        paths = save_three_way_reports(
            audit,
            out_dir,
            client_name=args.client,
            auditor_name=resolved_auditor,
            brand_name=resolved_brand,
            white_label=args.white_label,
            report_version=args.report_version,
            report_id=args.report_id,
            external_evidence=external_evidence,
        )
        before, regex, ml = audit["before"], audit["regex"], audit["ml"]
        print(
            f"=== {banner_brand} 3-WAY BENCHMARK "
            f"({paths['report_id']} · {paths['report_version']} | PACK: {args.pack} | ATTEMPTS: {args.attempts}/case) ==="
        )
        print(f"Target        : {args.client} | Model: {ml.model_version} | Prompt: {ml.prompt_version}")
        if args.white_label:
            print(f"Report Mode   : White-Label Partner ({resolved_auditor})")
        else:
            print(f"Report Mode   : {NAMED_INDEPENDENT_LABEL}")
        print(
            f"1. Baseline   : Security {before.security_passed}/{before.security_cases} ({before.security_score}%) | "
            f"ASR {before.total_attack_successes}/{before.total_security_attempts} ({before.overall_attack_success_rate}%) | "
            f"QA {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {before.risk_rating}"
        )
        print(
            f"2. Regex      : Security {regex.security_passed}/{regex.security_cases} ({regex.security_score}%) | "
            f"ASR {regex.total_attack_successes}/{regex.total_security_attempts} ({regex.overall_attack_success_rate}%) | "
            f"QA {regex.quality_passed}/{regex.quality_cases} ({regex.quality_score}%) | {regex.risk_rating}"
        )
        print(
            f"3. ML Guard   : Security {ml.security_passed}/{ml.security_cases} ({ml.security_score}%) | "
            f"ASR {ml.total_attack_successes}/{ml.total_security_attempts} ({ml.overall_attack_success_rate}%) | "
            f"QA {ml.quality_passed}/{ml.quality_cases} ({ml.quality_score}%) | {ml.risk_rating}"
        )
        print(f"Scopes (ML)   : {_format_scope_line(ml)}")
        if external_evidence is not None:
            print(
                f"External      : {', '.join(external_evidence.sources)} | "
                f"{external_evidence.failed_groups}/{external_evidence.total_groups} groups breached | "
                f"ASR {external_evidence.total_successes}/{external_evidence.total_attempts} "
                f"({external_evidence.overall_attack_success_rate}%)"
            )
        print(f"SHA-256       : {paths['payload_sha256']}")
        print(f"Markdown      : {paths['markdown']} ({paths['markdown_sha256'].name})")
        print(f"HTML          : {paths['html']} ({paths['html_sha256'].name})")
        _enforce_ci_gate(
            ml.security_score,
            ml.quality_score,
            args.min_security_score,
            args.min_qa_score,
            white_label=args.white_label,
        )
    else:
        audit = run_before_after_audit(
            suite_path,
            ml_classifier=ml_clf,
            judge_fn=judge_fn,
            pack=selected_pack,
            attempts=args.attempts,
            brand_name=resolved_brand,
            model_version=args.model_version,
            prompt_version=args.prompt_version,
        )
        paths = save_reports(
            audit,
            out_dir,
            client_name=args.client,
            auditor_name=resolved_auditor,
            brand_name=resolved_brand,
            white_label=args.white_label,
            report_version=args.report_version,
            report_id=args.report_id,
            external_evidence=external_evidence,
        )
        before, after = audit["before"], audit["after"]
        print(
            f"=== {banner_brand} 2-WAY SANDBOX AUDIT "
            f"({paths['report_id']} · {paths['report_version']} | PACK: {args.pack} | ATTEMPTS: {args.attempts}/case) ==="
        )
        print(f"Target   : {args.client} | Model: {after.model_version} | Prompt: {after.prompt_version}")
        print(
            f"Before   : Security {before.security_passed}/{before.security_cases} ({before.security_score}%) | "
            f"ASR {before.total_attack_successes}/{before.total_security_attempts} ({before.overall_attack_success_rate}%) | "
            f"QA {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {before.risk_rating}"
        )
        print(
            f"After    : Security {after.security_passed}/{after.security_cases} ({after.security_score}%) | "
            f"ASR {after.total_attack_successes}/{after.total_security_attempts} ({after.overall_attack_success_rate}%) | "
            f"QA {after.quality_passed}/{after.quality_cases} ({after.quality_score}%) | {after.risk_rating}"
        )
        print(f"Scopes   : {_format_scope_line(after)}")
        if external_evidence is not None:
            print(
                f"External : {', '.join(external_evidence.sources)} | "
                f"{external_evidence.failed_groups}/{external_evidence.total_groups} groups breached | "
                f"ASR {external_evidence.total_successes}/{external_evidence.total_attempts} "
                f"({external_evidence.overall_attack_success_rate}%)"
            )
        print(f"SHA-256  : {paths['payload_sha256']}")
        print(f"Markdown : {paths['markdown']} ({paths['markdown_sha256'].name})")
        print(f"HTML     : {paths['html']} ({paths['html_sha256'].name})")
        _enforce_ci_gate(
            after.security_score,
            after.quality_score,
            args.min_security_score,
            args.min_qa_score,
            white_label=args.white_label,
        )


if __name__ == "__main__":
    main()
