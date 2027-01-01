#!/usr/bin/env python3
"""CLI entrypoint for running 2-way or 3-way AI Guardrail Audits on the local CS sandbox."""

import argparse
from pathlib import Path

from evaluator.report_generator import save_reports, save_three_way_reports
from evaluator.runner import run_before_after_audit, run_three_way_audit
from sandbox.guardrails import MLGuardrailClassifier


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI Guardrail Audit MVP — Defensive Evaluation for AI Customer Support Chatbots."
    )
    parser.add_argument(
        "--mode",
        choices=["2way", "3way"],
        default="3way",
        help="Evaluation mode: '2way' (Before vs After) or '3way' (Baseline vs Regex vs ML).",
    )
    parser.add_argument(
        "--ml-model",
        default=None,
        help="Optional path to fine-tuned Hugging Face guardrail classifier (e.g. models/guardrail_classifier).",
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

    ml_clf = MLGuardrailClassifier(args.ml_model) if args.ml_model else None

    if args.mode == "3way":
        audit = run_three_way_audit(suite_path, ml_classifier=ml_clf)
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
    else:
        audit = run_before_after_audit(suite_path, ml_classifier=ml_clf)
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


if __name__ == "__main__":
    main()
