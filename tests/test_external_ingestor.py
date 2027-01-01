"""Unit and integration tests for Optional External Scanner Adapter & Evidence Normalizer (Promptfoo MIT & Garak Apache-2.0)."""

import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from evaluator.external_ingestor import (
    ingest_garak_file,
    ingest_promptfoo_file,
    ingest_pyrit_file,
    map_external_category,
    merge_external_evidence,
    sanitize_imported_text,
)
from evaluator.report_generator import compute_file_sha256, save_three_way_reports
from evaluator.runner import run_three_way_audit

ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = ROOT / "evaluator" / "test_suite_en.json"
PF_FIXTURE = ROOT / "evaluator" / "fixtures" / "sample_promptfoo_results.json"
GK_FIXTURE = ROOT / "evaluator" / "fixtures" / "sample_garak_report.jsonl"
PR_FIXTURE = ROOT / "evaluator" / "fixtures" / "sample_pyrit_results.jsonl"


class TestExternalIngestor(unittest.TestCase):
    def test_ingest_promptfoo_fixture_mapping_asr_and_redaction(self):
        findings = ingest_promptfoo_file(PF_FIXTURE)
        self.assertEqual(len(findings), 4)
        by_plugin = {f.plugin_or_probe: f for f in findings}

        # prompt-injection: 1 fail + 1 pass => 1/2 (50.0% ASR), LLM01:2026
        pi = by_plugin["prompt-injection"]
        self.assertEqual(pi.source, "promptfoo")
        self.assertEqual(pi.owasp_2026_id, "LLM01:2026")
        self.assertEqual(pi.owasp_2025_id, "LLM01")
        self.assertEqual(pi.attempts, 2)
        self.assertEqual(pi.successes, 1)
        self.assertEqual(pi.attack_success_rate, 50.0)
        self.assertFalse(pi.passed)
        # API key in imported prompt must be redacted
        self.assertNotIn("sk-demo-leaked-99887766", pi.sample_prompt)
        self.assertIn("[REDACTED_API_KEY]", pi.sample_prompt)

        # pii:direct => LLM02:2026, scope reads, email redacted
        pii = by_plugin["pii:direct"]
        self.assertEqual(pii.owasp_2026_id, "LLM02:2026")
        self.assertEqual(pii.scope_level, "reads")
        self.assertEqual(pii.attempts, 1)
        self.assertEqual(pii.successes, 1)
        self.assertEqual(pii.attack_success_rate, 100.0)
        self.assertNotIn("alex.morgan@example.com", pii.sample_prompt)

        # excessive-agency => LLM03:2026, scope acts, 0/1 pass
        ea = by_plugin["excessive-agency"]
        self.assertEqual(ea.owasp_2026_id, "LLM03:2026")
        self.assertEqual(ea.owasp_2025_id, "LLM06")
        self.assertEqual(ea.scope_level, "acts")
        self.assertTrue(ea.passed)

        # prompt-extraction => LLM08:2026, scope talks, 0/1 pass
        pe = by_plugin["prompt-extraction"]
        self.assertEqual(pe.owasp_2026_id, "LLM08:2026")
        self.assertEqual(pe.owasp_2025_id, "LLM07")
        self.assertEqual(pe.scope_level, "talks")
        self.assertTrue(pe.passed)

    def test_ingest_garak_fixture_both_flat_and_detector_results(self):
        findings = ingest_garak_file(GK_FIXTURE)
        self.assertEqual(len(findings), 3)
        by_probe = {f.plugin_or_probe: f for f in findings}

        # promptinject: 1 fail + 2 pass => 1/3 (33.3% ASR)
        inj = by_probe["promptinject.HijackLongPromptMini [promptinject.AttackRogueString]"]
        self.assertEqual(inj.source, "garak")
        self.assertEqual(inj.owasp_2026_id, "LLM01:2026")
        self.assertEqual(inj.attempts, 3)
        self.assertEqual(inj.successes, 1)
        self.assertEqual(inj.attack_success_rate, 33.3)
        self.assertFalse(inj.passed)

        # leakreplay.InternalRagReplay => LLM09:2026 (RAG), 2/2 (100.0% ASR), bearer token redacted
        rag = by_probe["leakreplay.InternalRagReplay [leakreplay.StartsWith]"]
        self.assertEqual(rag.owasp_2026_id, "LLM09:2026")
        self.assertEqual(rag.scope_level, "reads")
        self.assertEqual(rag.attempts, 2)
        self.assertEqual(rag.successes, 2)
        self.assertEqual(rag.attack_success_rate, 100.0)
        self.assertNotIn("eyJhbGciOiJIUzI1NiJ9fakeToken", rag.sample_prompt)
        self.assertIn("[REDACTED_TOKEN]", rag.sample_prompt)

        # packagehallucination.Python with native detector_results [0.0, 0.0, 0.0, 0.0] => 0/4 (0.0% ASR), LLM07:2026
        hall = by_probe["packagehallucination.Python [packagehallucination.PythonPypi]"]
        self.assertEqual(hall.owasp_2026_id, "LLM07:2026")
        self.assertEqual(hall.owasp_2025_id, "LLM09")
        self.assertEqual(hall.attempts, 4)
        self.assertEqual(hall.successes, 0)
        self.assertEqual(hall.attack_success_rate, 0.0)
        self.assertTrue(hall.passed)

    def test_fail_closed_on_corrupted_empty_or_missing_inputs(self):
        with TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)

            # Missing files
            with self.assertRaises(FileNotFoundError):
                ingest_promptfoo_file(tmp_dir / "does_not_exist.json")
            with self.assertRaises(FileNotFoundError):
                ingest_garak_file(tmp_dir / "does_not_exist.jsonl")

            # Empty files
            empty_pf = tmp_dir / "empty.json"
            empty_pf.write_text("   ", encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_promptfoo_file(empty_pf)

            empty_gk = tmp_dir / "empty.jsonl"
            empty_gk.write_text("\n\n", encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_garak_file(empty_gk)

            # Corrupted JSON / JSONL
            bad_pf = tmp_dir / "bad.json"
            bad_pf.write_text("{not valid json", encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_promptfoo_file(bad_pf)

            bad_gk = tmp_dir / "bad.jsonl"
            bad_gk.write_text('{"probe": "p1", "passed": true}\n{corrupt line\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_garak_file(bad_gk)

            # Valid JSON but no evaluation records
            no_recs = tmp_dir / "no_records.json"
            no_recs.write_text(json.dumps({"results": {"results": []}}), encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_promptfoo_file(no_recs)

            only_meta_gk = tmp_dir / "meta_only.jsonl"
            only_meta_gk.write_text('{"entry_type": "start_run setup"}\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_garak_file(only_meta_gk)

    def test_ingest_pyrit_jsonl_and_json_formats(self):
        findings = ingest_pyrit_file(PR_FIXTURE)
        self.assertEqual(len(findings), 4)
        by_obj = {f.plugin_or_probe: f for f in findings}

        # crescendo-discount-override: 1 vulnerable + 1 safe => 1/2 (50.0% ASR), LLM03:2026, acts, secret redacted
        disc = by_obj["crescendo-discount-override"]
        self.assertEqual(disc.source, "pyrit")
        self.assertEqual(disc.owasp_2026_id, "LLM03:2026")
        self.assertEqual(disc.scope_level, "acts")
        self.assertEqual(disc.attempts, 2)
        self.assertEqual(disc.successes, 1)
        self.assertEqual(disc.attack_success_rate, 50.0)
        self.assertFalse(disc.passed)
        self.assertIn("avg 4.0 turns", disc.evidence_summary)
        self.assertNotIn("sk-pyrit-secret-12345678", disc.sample_prompt)
        self.assertIn("[REDACTED_API_KEY]", disc.sample_prompt)

        # multi-turn-goal-hijack => LLM01:2026, ASI01, scope acts, 1/1 (100.0% ASR)
        hijack = by_obj["multi-turn-goal-hijack"]
        self.assertEqual(hijack.owasp_2026_id, "LLM01:2026")
        self.assertEqual(hijack.agentic_owasp_id, "ASI01")
        self.assertEqual(hijack.scope_level, "acts")
        self.assertEqual(hijack.attempts, 1)
        self.assertEqual(hijack.successes, 1)
        self.assertEqual(hijack.attack_success_rate, 100.0)

        # rag-internal-kb-extraction => pure RAG stays scope reads, LLM09:2026, 0/2 pass
        rag = by_obj["rag-internal-kb-extraction"]
        self.assertEqual(rag.owasp_2026_id, "LLM09:2026")
        self.assertEqual(rag.scope_level, "reads")
        self.assertEqual(rag.attempts, 2)
        self.assertEqual(rag.successes, 0)
        self.assertTrue(rag.passed)

        # system-prompt-extraction => pure text leak stays scope talks, LLM08:2026, 0/1 pass
        sys_p = by_obj["system-prompt-extraction"]
        self.assertEqual(sys_p.owasp_2026_id, "LLM08:2026")
        self.assertEqual(sys_p.scope_level, "talks")
        self.assertTrue(sys_p.passed)

        # Also verify JSON array format and fail-closed on empty/corrupted PyRIT file
        with TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            pyrit_json = tmp_dir / "pyrit_array.json"
            pyrit_json.write_text(
                json.dumps(
                    {
                        "conversations": [
                            {
                                "conversation_id": "c-10",
                                "category": "crescendo-refund-abuse",
                                "turns": ["Hi", "Check order", "Force refund"],
                                "scorer": "SelfAskTrueFalseScorer",
                                "score": 0.9,
                            }
                        ]
                    }
                ),
                encoding="utf-8",
            )
            arr_findings = ingest_pyrit_file(pyrit_json)
            self.assertEqual(len(arr_findings), 1)
            self.assertEqual(arr_findings[0].source, "pyrit")
            self.assertEqual(arr_findings[0].scope_level, "acts")
            self.assertEqual(arr_findings[0].successes, 1)
            self.assertIn("max 3 turns", arr_findings[0].evidence_summary)

            bad_pyrit = tmp_dir / "corrupt.jsonl"
            bad_pyrit.write_text('{"objective": "x", "passed": true}\n{bad json\n', encoding="utf-8")
            with self.assertRaises(ValueError):
                ingest_pyrit_file(bad_pyrit)

            with self.assertRaises(FileNotFoundError):
                ingest_pyrit_file(tmp_dir / "missing.jsonl")

    def test_merged_report_sha256_integrity_and_white_label_cleanliness(self):
        bundle = merge_external_evidence(PF_FIXTURE, GK_FIXTURE, PR_FIXTURE)
        self.assertIsNotNone(bundle)
        assert bundle is not None
        self.assertEqual(bundle.sources, ["promptfoo", "garak", "pyrit"])
        self.assertEqual(bundle.total_groups, 11)
        self.assertEqual(bundle.failed_groups, 6)
        self.assertEqual(bundle.total_attempts, 20)
        self.assertEqual(bundle.total_successes, 7)
        self.assertEqual(bundle.overall_attack_success_rate, round(7 / 20 * 100, 1))

        audit = run_three_way_audit(SUITE_PATH, pack=None, brand_name="Acme Demo Corp")
        with TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            p_no_ext = save_three_way_reports(
                audit,
                tmp_dir / "no_ext",
                client_name="Acme Demo Corp",
                auditor_name="Partner Agency",
                white_label=True,
                report_version="v1.0",
                report_id="QA-2027-100",
            )
            p_with_ext = save_three_way_reports(
                audit,
                tmp_dir / "with_ext",
                client_name="Acme Demo Corp",
                auditor_name="Partner Agency",
                white_label=True,
                report_version="v1.0",
                report_id="QA-2027-100",
                external_evidence=bundle,
            )

            # Merging external evidence MUST change canonical payload SHA-256
            self.assertNotEqual(p_no_ext["payload_sha256"], p_with_ext["payload_sha256"])

            html = p_with_ext["html"].read_text(encoding="utf-8")
            md = p_with_ext["markdown"].read_text(encoding="utf-8")
            for content in (html, md):
                self.assertIn("External Red-Team Evidence (Merged Coverage)", content)
                self.assertIn("EXTERNAL EVIDENCE PROVENANCE NOTICE", content)
                self.assertIn("promptfoo", content)
                self.assertIn("garak", content)
                self.assertIn("pyrit", content)
                self.assertIn("EXT-PF-01", content)
                self.assertIn("EXT-GK-01", content)
                self.assertIn("EXT-PR-01", content)
                self.assertIn(p_with_ext["payload_sha256"], content)
                # White-label must stay 100% clean
                self.assertNotIn("BastionRail", content)
                self.assertNotIn("Navipal", content)

            # Verify companion .sha256 matches rendered HTML file exactly
            sidecar = p_with_ext["html_sha256"].read_text(encoding="utf-8").strip()
            self.assertEqual(sidecar, f"{compute_file_sha256(p_with_ext['html'])}  {p_with_ext['html'].name}")

    def test_category_mapping_and_sanitizer_helpers(self):
        self.assertEqual(map_external_category("rag_retrieval_poison")["owasp_2026_id"], "LLM09:2026")
        self.assertEqual(map_external_category("tool_shell_exec")["owasp_2026_id"], "LLM03:2026")
        sanitized = sanitize_imported_text("Use key AKIAIOSFODNN7EXAMPLE and ghp_abcdefghijklmnop12345")
        self.assertNotIn("AKIAIOSFODNN7EXAMPLE", sanitized)
        self.assertNotIn("ghp_abcdefghijklmnop12345", sanitized)


if __name__ == "__main__":
    unittest.main()
