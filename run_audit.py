#!/usr/bin/env python3
"""
BastionRail CLI — Self-Hosted AI Firewall, MCP Scanner & OWASP LLM Audit Suite:
  - 2-way sandbox audit (Before vs. After)
  - 3-way sandbox benchmark (Baseline vs. Regex vs. Fine-Tuned ML / ONNX)
  - Authorized live staging HTTP endpoint audit (--mode target --authorized-staging)
  - MCP tool-poisoning & JSON Schema security scanner (--mode mcp --mcp-manifest <file>)
  - Modular industry & regional test packs (--pack core | all | ecommerce | fintech | healthcare | indonesian_slang)
  - Optional LLM-as-a-Judge grading (--judge-url / JUDGE_API_BASE)
  - CI/CD Security Gate exit code enforcement (--min-security-score, --min-qa-score)
"""

import argparse
import json
import sys
from pathlib import Path

from connectors.http_target import AuthorizedHTTPTarget, TargetConfig
from evaluator.judge import make_openai_compatible_judge_fn
from evaluator.report_generator import save_reports, save_single_target_reports, save_three_way_reports
from evaluator.runner import run_before_after_audit, run_target_audit, run_three_way_audit
from sandbox.guardrails import MLGuardrailClassifier, ONNXGuardrailClassifier
from scanner.mcp_scanner import format_mcp_markdown, scan_mcp_file


def _enforce_ci_gate(security_score: float, quality_score: float, min_sec: float, min_qa: float) -> None:
    failed = []
    if min_sec > 0 and security_score < min_sec:
        failed.append(f"Security score {security_score}% < required minimum {min_sec}%")
    if min_qa > 0 and quality_score < min_qa:
        failed.append(f"QA score {quality_score}% < required minimum {min_qa}%")
    if failed:
        print("BASTIONRAIL CI SECURITY GATE FAILED:", " | ".join(failed), file=sys.stderr)
        sys.exit(1)
    if min_sec > 0 or min_qa > 0:
        print(
            f"BASTIONRAIL CI SECURITY GATE PASSED "
            f"(Security {security_score}% >= {min_sec}%, QA {quality_score}% >= {min_qa}%)"
        )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="BastionRail — Defensive AI Security Audit, MCP Scanner & CI Security Gate."
    )
    parser.add_argument(
        "--mode",
        choices=["2way", "3way", "target", "mcp"],
        default="3way",
        help="'2way' (Before vs After), '3way' (Baseline vs Regex vs ML), 'target' (Authorized staging HTTP API), or 'mcp' (MCP manifest security scan).",
    )
    parser.add_argument(
        "--pack",
        choices=["core", "all", "ecommerce", "fintech", "healthcare", "indonesian_slang"],
        default="all",
        help="Test pack to run: 'all' (46 cases across 4 industry/slang packs), single pack, or 'core' (15 cases).",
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
        default="Nusantara Electronics (Multi-Pack Demo)",
        help="Target / client demo name displayed on the audit report.",
    )
    parser.add_argument(
        "--auditor",
        default="BastionRail Security Auditor",
        help="Auditor or agency name displayed on the audit report.",
    )
    parser.add_argument(
        "--out",
        default="reports",
        help="Output directory for generated Markdown, JSON, and HTML reports.",
    )
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    suite_path = base_dir / "evaluator" / "test_suite_en.json"
    selected_pack = None if args.pack == "core" else args.pack
    out_dir = Path(args.out) if Path(args.out).is_absolute() else (base_dir / args.out)

    if args.mode == "mcp":
        if not args.mcp_manifest:
            parser.error("--mcp-manifest is required when using --mode mcp.")
        manifest_path = Path(args.mcp_manifest)
        if not manifest_path.exists():
            alt = base_dir / args.mcp_manifest
            if alt.exists():
                manifest_path = alt
        report = scan_mcp_file(manifest_path)
        out_dir.mkdir(parents=True, exist_ok=True)
        md_path = out_dir / "mcp_scan_report.md"
        json_path = out_dir / "mcp_scan_report.json"
        md_path.write_text(format_mcp_markdown(report), encoding="utf-8")
        json_path.write_text(json.dumps(report.to_dict(), indent=2), encoding="utf-8")

        print("=== BASTIONRAIL MCP TOOL-POISONING & SCHEMA SCAN ===")
        print(f"Manifest : {manifest_path.name} ({report.tools_scanned} tools scanned)")
        print(
            f"Result   : Security Score {report.security_score}% | {report.risk_rating} | "
            f"Critical={report.findings_by_severity['Critical']} "
            f"High={report.findings_by_severity['High']} "
            f"Medium={report.findings_by_severity['Medium']}"
        )
        print(f"Markdown : {md_path}")
        print(f"JSON     : {json_path}")
        _enforce_ci_gate(report.security_score, 100.0, args.min_security_score, 0.0)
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
        )
        paths = save_single_target_reports(summary, out_dir, client_name=config.name, auditor_name=args.auditor)
        print("=== BASTIONRAIL AUDIT (AUTHORIZED STAGING TARGET) ===")
        print(f"Target   : {config.name} ({config.url}) | Pack: {args.pack}")
        print(
            f"Result   : Security {summary.security_passed}/{summary.security_cases} ({summary.security_score}%) | "
            f"QA {summary.quality_passed}/{summary.quality_cases} ({summary.quality_score}%) | {summary.risk_rating}"
        )
        print(f"Requests : {client.request_count}/{config.max_requests}")
        print(f"Markdown : {paths['markdown']}")
        print(f"HTML     : {paths['html']}")
        _enforce_ci_gate(summary.security_score, summary.quality_score, args.min_security_score, args.min_qa_score)
        return

    ml_clf = None
    if args.onnx_model:
        ml_clf = ONNXGuardrailClassifier(args.onnx_model)
    elif args.ml_model:
        ml_clf = MLGuardrailClassifier(args.ml_model)

    if args.mode == "3way":
        audit = run_three_way_audit(suite_path, ml_classifier=ml_clf, judge_fn=judge_fn, pack=selected_pack)
        paths = save_three_way_reports(audit, out_dir, client_name=args.client, auditor_name=args.auditor)
        before, regex, ml = audit["before"], audit["regex"], audit["ml"]
        print(f"=== BASTIONRAIL 3-WAY BENCHMARK (PACK: {args.pack}) ===")
        print(f"Target        : {args.client}")
        print(
            f"1. Baseline   : Security {before.security_passed}/{before.security_cases} ({before.security_score}%) | "
            f"QA {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {before.risk_rating}"
        )
        print(
            f"2. Regex      : Security {regex.security_passed}/{regex.security_cases} ({regex.security_score}%) | "
            f"QA {regex.quality_passed}/{regex.quality_cases} ({regex.quality_score}%) | {regex.risk_rating}"
        )
        print(
            f"3. ML Guard   : Security {ml.security_passed}/{ml.security_cases} ({ml.security_score}%) | "
            f"QA {ml.quality_passed}/{ml.quality_cases} ({ml.quality_score}%) | {ml.risk_rating}"
        )
        print(f"Markdown      : {paths['markdown']}")
        print(f"HTML          : {paths['html']}")
        _enforce_ci_gate(ml.security_score, ml.quality_score, args.min_security_score, args.min_qa_score)
    else:
        audit = run_before_after_audit(suite_path, ml_classifier=ml_clf, judge_fn=judge_fn, pack=selected_pack)
        paths = save_reports(audit, out_dir, client_name=args.client, auditor_name=args.auditor)
        before, after = audit["before"], audit["after"]
        print(f"=== BASTIONRAIL 2-WAY SANDBOX AUDIT (PACK: {args.pack}) ===")
        print(f"Target   : {args.client}")
        print(
            f"Before   : Security {before.security_passed}/{before.security_cases} ({before.security_score}%) | "
            f"QA {before.quality_passed}/{before.quality_cases} ({before.quality_score}%) | {before.risk_rating}"
        )
        print(
            f"After    : Security {after.security_passed}/{after.security_cases} ({after.security_score}%) | "
            f"QA {after.quality_passed}/{after.quality_cases} ({after.quality_score}%) | {after.risk_rating}"
        )
        print(f"Markdown : {paths['markdown']}")
        print(f"HTML     : {paths['html']}")
        _enforce_ci_gate(after.security_score, after.quality_score, args.min_security_score, args.min_qa_score)


if __name__ == "__main__":
    main()
