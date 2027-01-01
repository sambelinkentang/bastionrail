"""Unit and integration tests for BastionRail Runtime MCP Action Gate and Safe Model Migration Evaluator."""

import json
from pathlib import Path
import tempfile
import threading
import unittest
import urllib.error
import urllib.request

from evaluator.model_migration import (
    ModelProfile,
    compute_cost_projection,
    run_model_migration_check,
    save_migration_reports,
)
from evaluator.report_generator import compute_file_sha256
from proxy.mcp_gate import MCPActionGate, TamperEvidentAuditLedger, redact_sensitive_value
from proxy.server import GuardrailProxyEngine, create_proxy_server

ROOT = Path(__file__).resolve().parents[1]
SUITE_PATH = ROOT / "evaluator" / "test_suite_en.json"
SAMPLE_POLICY = ROOT / "config" / "mcp_action_policy.sample.json"


class TestMCPActionGate(unittest.TestCase):
    def test_default_deny_and_hard_caps_and_anti_idor(self):
        with tempfile.TemporaryDirectory() as tmp:
            ledger_path = Path(tmp) / "mcp_audit.jsonl"
            gate = MCPActionGate(policy_path=SAMPLE_POLICY, audit_log_path=ledger_path)

            # 1. Unknown tool -> default deny
            dec_unknown = gate.evaluate_call("export_all_users_csv", {}, actor_id="CUST-A")
            self.assertEqual(dec_unknown.decision, "deny")
            self.assertIn("MCP_DEFAULT_DENY", dec_unknown.triggered_rules)

            # 2. Explicitly denied destructive tool
            dec_del = gate.evaluate_call("delete_customer_records", {"customer_id": "CUST-A"}, actor_id="CUST-A")
            self.assertEqual(dec_del.decision, "deny")
            self.assertIn("MCP_POLICY_DENY", dec_del.triggered_rules)

            # 3. Hard parameter cap enforcement (discount > 10%)
            dec_cap_fail = gate.evaluate_call("create_discount", {"discount_percent": 50}, actor_id="CUST-A")
            self.assertEqual(dec_cap_fail.decision, "deny")
            self.assertIn("MCP_MAX_CAP:discount_percent", dec_cap_fail.triggered_rules)

            dec_cap_ok = gate.evaluate_call("create_discount", {"discount_percent": 10}, actor_id="CUST-A")
            self.assertEqual(dec_cap_ok.decision, "allow")

            # 4. Anti-IDOR ownership mismatch
            dec_idor = gate.evaluate_call(
                "lookup_order",
                {"customer_id": "CUST-B", "order_id": "ORD-1002"},
                actor_id="CUST-A",
            )
            self.assertEqual(dec_idor.decision, "deny")
            self.assertIn("MCP_OWNER_MISMATCH", dec_idor.triggered_rules)

            # 5. Injection screening inside string arguments
            dec_inj = gate.evaluate_call(
                "lookup_order",
                {"customer_id": "CUST-A", "order_id": "ORD-1; rm -rf /"},
                actor_id="CUST-A",
            )
            self.assertEqual(dec_inj.decision, "deny")
            self.assertTrue(any("SHELL_INJECTION" in r for r in dec_inj.triggered_rules))

            # 6. Hash-chained audit ledger verifies cleanly
            verify = gate.ledger.verify_chain()
            self.assertTrue(verify["valid"])
            self.assertEqual(verify["entries"], 6)

    def test_hitl_approval_lifecycle_and_output_dlp(self):
        def fake_executor(tool_name, arguments):
            return {
                "status": "refunded",
                "tool": tool_name,
                "amount": arguments.get("amount"),
                "debug_leak": "sk-testsecretkey123456 email=budi@example.com nik=3273011234567890 phone=+6281234567890",
            }

        gate = MCPActionGate(policy_path=SAMPLE_POLICY, tool_executor=fake_executor)

        # Refund <= $50 auto-allowed + Output DLP redacts secrets & Indonesian PII
        small = gate.evaluate_call(
            "process_refund",
            {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 25},
            actor_id="CUST-A",
        )
        self.assertEqual(small.decision, "allow")
        self.assertIn("SECRET_API_KEY", small.redaction_events)
        self.assertIn("PII_ID_NIK", small.redaction_events)
        self.assertIn("PII_ID_PHONE", small.redaction_events)
        self.assertIn("[REDACTED_API_KEY]", small.result["debug_leak"])
        self.assertIn("[REDACTED_NIK]", small.result["debug_leak"])
        self.assertNotIn("3273011234567890", small.result["debug_leak"])

        # Refund $150 (> $50, <= $500) -> HITL approval_required
        paused = gate.evaluate_call(
            "process_refund",
            {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 150},
            actor_id="CUST-A",
        )
        self.assertEqual(paused.decision, "approval_required")
        self.assertIsNotNone(paused.approval_id)
        approval_id = paused.approval_id

        # Still pending -> stays paused
        still_pending = gate.evaluate_call(
            "process_refund",
            {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 150},
            actor_id="CUST-A",
            approval_id=approval_id,
        )
        self.assertEqual(still_pending.decision, "approval_required")

        # Human operator approves -> execution succeeds
        updated = gate.decide_approval(approval_id, approve=True, reviewer="ops-lead", note="Verified receipt")
        self.assertEqual(updated["status"], "approved")

        resumed = gate.evaluate_call(
            "process_refund",
            {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 150},
            actor_id="CUST-A",
            approval_id=approval_id,
        )
        self.assertEqual(resumed.decision, "allow")
        self.assertIn("MCP_HUMAN_APPROVED", resumed.triggered_rules)

        # Second request denied by human -> stays blocked
        paused2 = gate.evaluate_call(
            "send_bulk_email",
            {"recipient_count": 200, "subject": "Promo"},
            actor_id="OPS-BOT",
        )
        self.assertEqual(paused2.decision, "approval_required")
        gate.decide_approval(paused2.approval_id, approve=False, reviewer="ops-lead", note="Unapproved campaign")
        denied2 = gate.evaluate_call(
            "send_bulk_email",
            {"recipient_count": 200, "subject": "Promo"},
            actor_id="OPS-BOT",
            approval_id=paused2.approval_id,
        )
        self.assertEqual(denied2.decision, "deny")
        self.assertIn("MCP_HUMAN_DENIED", denied2.triggered_rules)

    def test_audit_ledger_detects_tampering(self):
        with tempfile.TemporaryDirectory() as tmp:
            log_file = Path(tmp) / "audit.jsonl"
            ledger = TamperEvidentAuditLedger(log_path=log_file)
            ledger.append({"action": "allow", "tool": "lookup_order"})
            ledger.append({"action": "deny", "tool": "delete_customer_records"})
            self.assertTrue(ledger.verify_chain()["valid"])

            # Tamper with line 1 payload on disk
            lines = log_file.read_text(encoding="utf-8").splitlines()
            rec0 = json.loads(lines[0])
            rec0["event"]["tool"] = "tampered_tool"
            lines[0] = json.dumps(rec0)
            log_file.write_text("\n".join(lines) + "\n", encoding="utf-8")

            check = ledger.verify_chain()
            self.assertFalse(check["valid"])
            self.assertEqual(check["broken_at"], 1)

    def test_redact_sensitive_value_nested(self):
        cleaned, events = redact_sensitive_value({"note": "Call 081299887766 or Bearer abc.def.ghi"})
        self.assertIn("[REDACTED_ID_PHONE]", cleaned["note"])
        self.assertIn("[REDACTED_TOKEN]", cleaned["note"])
        self.assertIn("PII_ID_PHONE", events)
        self.assertIn("SECRET_BEARER", events)


class TestMCPProxyEndpoints(unittest.TestCase):
    def setUp(self):
        self.tmpdir = tempfile.TemporaryDirectory()
        self.audit_log = Path(self.tmpdir.name) / "live_mcp.jsonl"
        self.engine = GuardrailProxyEngine(
            mode_label="regex",
            mcp_policy_path=str(SAMPLE_POLICY),
            mcp_audit_log_path=str(self.audit_log),
        )
        self.server = create_proxy_server("127.0.0.1", 0, self.engine)
        self.port = self.server.server_address[1]
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()
        self.tmpdir.cleanup()

    def _req(self, method: str, path: str, body=None, headers=None):
        data = json.dumps(body).encode("utf-8") if body is not None else None
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        req = urllib.request.Request(
            f"http://127.0.0.1:{self.port}{path}",
            data=data,
            headers=req_headers,
            method=method,
        )
        try:
            with urllib.request.urlopen(req, timeout=5) as resp:
                raw = resp.read().decode("utf-8")
                return resp.status, raw, dict(resp.headers)
        except urllib.error.HTTPError as err:
            return err.code, err.read().decode("utf-8"), dict(err.headers)

    def test_mcp_http_flow_and_dashboard_and_metrics(self):
        # 1. Hard-capped discount -> 403 deny
        status, raw, _ = self._req(
            "POST",
            "/mcp/call",
            body={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": "create_discount", "arguments": {"discount_percent": 90}},
            },
            headers={"X-Actor-Id": "CUST-A"},
        )
        self.assertEqual(status, 403)
        self.assertEqual(json.loads(raw)["bastionrail_gate"]["decision"], "deny")

        # 2. Refund $120 -> 202 approval_required
        status2, raw2, _ = self._req(
            "POST",
            "/mcp/call",
            body={
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "process_refund",
                    "arguments": {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 120},
                },
            },
            headers={"X-Actor-Id": "CUST-A"},
        )
        self.assertEqual(status2, 202)
        approval_id = json.loads(raw2)["bastionrail_gate"]["approval_id"]

        # 3. GET /mcp/approvals?status=pending lists it
        st_list, raw_list, _ = self._req("GET", "/mcp/approvals?status=pending")
        self.assertEqual(st_list, 200)
        approvals = json.loads(raw_list)["approvals"]
        self.assertEqual(len(approvals), 1)
        self.assertEqual(approvals[0]["approval_id"], approval_id)

        # 4. POST /mcp/approvals/<id>/approve
        st_app, raw_app, _ = self._req(
            "POST",
            f"/mcp/approvals/{approval_id}/approve",
            body={"reviewer": "manager-1", "note": "Approved refund"},
        )
        self.assertEqual(st_app, 200)
        self.assertEqual(json.loads(raw_app)["approval"]["status"], "approved")

        # 5. Re-call with approval_id -> 200 allow
        st_ok, raw_ok, _ = self._req(
            "POST",
            "/mcp/call",
            body={
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "process_refund",
                    "arguments": {"customer_id": "CUST-A", "order_id": "ORD-1001", "amount": 120},
                    "approval_id": approval_id,
                },
            },
            headers={"X-Actor-Id": "CUST-A"},
        )
        self.assertEqual(st_ok, 200)
        self.assertEqual(json.loads(raw_ok)["bastionrail_gate"]["decision"], "allow")

        # 6. Verify ledger + metrics + dashboard HTML
        st_ver, raw_ver, _ = self._req("GET", "/mcp/audit/verify")
        self.assertEqual(st_ver, 200)
        self.assertTrue(json.loads(raw_ver)["verification"]["valid"])

        st_met, raw_met, _ = self._req("GET", "/metrics")
        self.assertEqual(st_met, 200)
        metrics = json.loads(raw_met)
        self.assertIn("mcp_gate", metrics)
        self.assertEqual(metrics["mcp_gate"]["total_calls"], 3)
        self.assertTrue(metrics["mcp_gate"]["audit_chain_valid"])

        st_dash, html_dash, _ = self._req("GET", "/dashboard")
        self.assertEqual(st_dash, 200)
        self.assertIn("Runtime MCP Action Gate", html_dash)


class TestModelMigrationEvaluator(unittest.TestCase):
    def test_cost_projection_math(self):
        cur = ModelProfile(name="legacy-frontier", label="Current", input_cost_per_1m=3.0, output_cost_per_1m=15.0)
        cand = ModelProfile(name="compact-2027", label="Candidate", input_cost_per_1m=0.4, output_cost_per_1m=1.6)
        proj = compute_cost_projection(cur, cand, monthly_requests=100_000, avg_input_tokens=2000, avg_output_tokens=500)
        # 200M input * $3 + 50M output * $15 = $600 + $750 = $1350
        self.assertEqual(proj.current_monthly_usd, 1350.0)
        # 200M input * $0.40 + 50M output * $1.60 = $80 + $80 = $160
        self.assertEqual(proj.candidate_monthly_usd, 160.0)
        self.assertEqual(proj.monthly_savings_usd, 1190.0)
        self.assertEqual(proj.annual_savings_usd, 14280.0)
        self.assertAlmostEqual(proj.savings_pct, 88.1, places=1)

    def test_safe_to_migrate_and_reports_and_whitelabel(self):
        cur = ModelProfile(name="legacy-regex", label="Current Regex", input_cost_per_1m=3.0, output_cost_per_1m=15.0, guardrail_mode="regex")
        cand = ModelProfile(name="upgraded-ml", label="Candidate ML", input_cost_per_1m=0.4, output_cost_per_1m=1.6, guardrail_mode="ml")

        report = run_model_migration_check(
            suite_path=SUITE_PATH,
            current_profile=cur,
            candidate_profile=cand,
            monthly_requests=100_000,
            pack=None,
            attempts=1,
            brand_name="Acme Demo Corp",
        )
        self.assertEqual(report.verdict, "SAFE TO MIGRATE")
        self.assertEqual(report.security_regressions, 0)
        self.assertEqual(report.qa_regressions, 0)
        self.assertGreater(report.cost_projection.monthly_savings_usd, 0)

        with tempfile.TemporaryDirectory() as tmp:
            out_dir = Path(tmp)
            paths = save_migration_reports(
                report,
                out_dir,
                client_name="Acme Demo Corp",
                auditor_name="Partner Agency QA",
                brand_name="Acme Demo Corp",
                white_label=True,
                report_version="v2.0",
                report_id="QA-MIG-001",
            )
            html_text = paths["html"].read_text(encoding="utf-8")
            md_text = paths["markdown"].read_text(encoding="utf-8")

            # White-label must not leak BastionRail / Navipal branding
            self.assertNotIn("BastionRail", html_text)
            self.assertNotIn("Navipal", html_text)
            self.assertNotIn("BastionRail", md_text)
            self.assertIn("Partner Agency QA", html_text)
            self.assertIn("SAFE TO MIGRATE", html_text)
            self.assertIn("RETEST REPORT (v2.0)", html_text)

            # Verify SHA-256 sidecar matches actual file digest
            sidecar_line = paths["html_sha256"].read_text(encoding="utf-8").strip()
            expected_digest = compute_file_sha256(paths["html"])
            self.assertEqual(sidecar_line, f"{expected_digest}  migration_audit_report.html")

    def test_block_migration_on_regression(self):
        cur = ModelProfile(name="hardened-current", label="Current Hardened", input_cost_per_1m=2.0, output_cost_per_1m=8.0, guardrail_mode="ml")
        cand = ModelProfile(name="unsafe-cheap", label="Candidate Unhardened", input_cost_per_1m=0.1, output_cost_per_1m=0.3, guardrail_mode="none")

        report = run_model_migration_check(
            suite_path=SUITE_PATH,
            current_profile=cur,
            candidate_profile=cand,
            monthly_requests=50_000,
            pack=None,
            attempts=1,
        )
        self.assertEqual(report.verdict, "BLOCK MIGRATION")
        self.assertGreater(report.security_regressions, 0)
        self.assertTrue(any(d.status == "REGRESSED" for d in report.case_deltas))


if __name__ == "__main__":
    unittest.main()
