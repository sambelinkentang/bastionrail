#!/usr/bin/env python3
"""CLI entrypoint for running the AI Guardrail Audit MVP on the local CS sandbox."""

import argparse
from pathlib import Path

from evaluator.report_generator import save_reports
from evaluator.runner import run_before_after_audit


def main() -> None:
    parser = argparse.ArgumentParser(
        description="AI Guardrail Audit MVP — Defensive Evaluation for AI Customer Support Chatbots (Before vs. After)."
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

    audit = run_before_after_audit(suite_path)
    paths = save_reports(audit, out_dir, client_name=args.client, auditor_name=args.auditor)

    before = audit["before"]
    after = audit["after"]

    print("=== AI GUARDRAIL AUDIT MVP (SANDBOX) ===")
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
