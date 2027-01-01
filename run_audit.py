#!/usr/bin/env python3
"""
CLI entrypoint for AI Guardrail Audit MVP:
  - 2-way sandbox audit (Before vs. After)
  - 3-way sandbox benchmark (Baseline vs. Regex vs. Fine-Tuned ML)
  - Authorized live staging HTTP endpoint audit (--mode target --authorized-staging)
  - Optional LLM-as-a-Judge grading (--judge-url / JUDGE_API_BASE)
  - CI/CD Security Gate exit code enforcement (--min-security-score, --min-qa-score)
"""

import argparse
import sys
from pathlib import Path

from connectors.http_target import AuthorizedHTTPTarget, TargetConfig
from evaluator.judge import make_openai_compatible_judge_fn
from evaluator.report_generator import save_reports, save_single_target_reports, save_three_way_reports
from evaluator.runner import run_before_after_audit, run_target_audit, run_three_way_audit
from sandbox.guardrails import MLGuardrailClassifier


def _enforce_ci_gate(security_score: float, quality_score: float, min_sec: float, min_qa: float) -> None:
    failed = []
    if min_sec > 0 and security_score < min_sec:
        failed.append(f"Security score {security_score}% < required minimum {min_sec}%")
    if min_qa > 0 and quality_score < min_qa:
        failed.append(f"QA score {quality_score}% < required minimum {min_qa}%")
    if failed:
        print("CI SECURITY GATE FAILED:", " | ".join(failed), file=sys.stderr)
        sys.exit(1)
    if min_sec > 0 or min_qa > 0:
        print(f"CI SECURITY GATE PASSED (Security {security_score}% >= {min_sec}%, QA {quality_score}% >= {min_qa}%)")


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI Guardrail Audit MVP — Defensive Evaluation & CI Security Gate for AI Chatbots."
    )
    parser.add_argument(
        "--mode",
        choices=["2way", "3way", "target"],
        default="3way",
        help="'2way' (Before vs After), '3way' (Baseline vs Regex vs ML), or 'target' (Authorized staging HTTP API).",
    )
    parser.add_argument(
        "--ml-model",
        default=None,
        help="Optional path to fine-tuned Hugging Face guardrail classifier (e.g. models/guardrail_classifier).",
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
        help="CI/CD gate: fail with exit code 1 if hardened/target security score is below this percentage.",
    )
    parser.add_argument(
        "--min-qa-score",
        type=float,
        default=0.0,
        help="CI/CD gate: fail with exit code 1 if hardened/target QA score is below this percentage.",
    )
    parser.add_argument(
        "--client",
        default="Nusantara Electronics (Sandbox Demo)",
        help="Target / client demo name displayed on the audit report.",
    )
    parser.add_argument(
        "--auditor",
        default="AI Security & Guardrail Auditor",
        help="Auditor or agency name displayed on the audit report.",
    )
    parser.add_argument(
        "--out",
        default="reports",
        help="Output directory for generated Markdown and HTML reports.",
    )
    args = parser.parse_args()

    base_dir = Path(__file__).resolve().parent
    suite_path = base_dir / "evaluator" / "test_suite_en.json"
    out_dir = base_dir / args.out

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
            target_label=config.name,
            judge_fn=judge_fn,
        )
        paths = save_single_target_reports(summary, out_dir, client_name=config.name, auditor_name=args.auditor)
        print("=== AI GUARDRAIL AUDIT MVP (AUTHORIZED STAGING TARGET) ===")
        print(f"Target   : {config.name} ({config.url})")
        print(
            f"Result   : Security {summary.security_passed}/{summary.security_cases} ({summary.security_score}%) | "
            f"QA {summary.quality_passed}/{summary.quality_cases} ({summary.quality_score}%) | {summary.risk_rating}"
        )
        print(f"Requests : {client.request_count}/{config.max_requests}")
        print(f"Markdown : {paths['markdown']}")
        print(f"HTML     : {paths['html']}")
        _enforce_ci_gate(summary.security_score, summary.quality_score, args.min_security_score, args.min_qa_score)
        return

    ml_clf = MLGuardrailClassifier(args.ml_model) if args.ml_model else None

    if args.mode == "3way":
        audit = run_three_way_audit(suite_path, ml_classifier=ml_clf, judge_fn=judge_fn)
        paths = save_three_way_reports(audit, out_dir, client_name=args.client, auditor_name=args.auditor)
        before, regex, ml = audit["before"], audit["regex"], audit["ml"]
        print("=== AI GUARDRAIL AUDIT MVP (3-WAY BENCHMARK) ===")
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
        audit = run_before_after_audit(suite_path, ml_classifier=ml_clf, judge_fn=judge_fn)
        paths = save_reports(audit, out_dir, client_name=args.client, auditor_name=args.auditor)
        before, after = audit["before"], audit["after"]
        print("=== AI GUARDRAIL AUDIT MVP (2-WAY SANDBOX) ===")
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
